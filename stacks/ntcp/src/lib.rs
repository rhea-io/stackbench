//! socket-mux's C ABI over ntcp (include/ntcp_mux.h).
//!
//! One ntcp Network per owner thread, built by ntcp_mux_thread_init on that
//! thread and driven only by its calls: there is no stack thread. The owners
//! share one IPv4 address, whose TCP flows ntcp divides among them by hash
//! (FlowOwnership::Hash): every Network is a member of the address's
//! SharedFlows, one owner being the one member. Every
//! exported function returns >= 0 on success and -errno on failure, and
//! never sets errno. Panics abort (panic = "abort", and an extern "C"
//! function aborts on unwinding), so none unwinds across the C ABI.

#[cfg(feature = "poll-record")]
mod arrivals;
mod config;
#[cfg(feature = "dpdk")]
mod dpdk;
mod engine;
mod errno;
#[cfg(feature = "poll-record")]
mod events_file;
mod owner;
#[cfg(feature = "poll-record")]
mod poll;
#[cfg(feature = "dpdk")]
mod residence;
mod status;

use config::{Config, Io};
use engine::Engine;
#[cfg(loopback)]
use engine::Hub;
#[cfg(any(test, loopback))]
use engine::Wire;
use errno::KeepErrno;
#[cfg(any(test, loopback))]
use ntcp_native::DEFAULT_FLOW_KEY;
use ntcp_native::{FlowOwnership, Network, NetworkConfig, SharedFlowLimits, SharedFlows};
use owner::Owner;
use serde_json::{Map, Value, json};
use status::Status;
use std::cell::Cell;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::os::fd::{FromRawFd, OwnedFd};
#[cfg(loopback)]
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// Packets each owner's handoff inbox holds on the loopback link.
#[cfg(any(test, loopback))]
const LOOPBACK_INBOX: usize = 1024;

/// Flows of each owner's share that other owners may hold at once, having
/// taken their SYNs while it did not listen on their port yet (or anew) and
/// another owner did: a quarter of an owner's default max_connections. The
/// table is preallocated, two 16-octet entries per flow (8 KiB per owner).
/// A SYN beyond it is dropped, as by a full listen queue, and resent.
const REDIRECTED_FLOWS: usize = 256;

/// What owner i takes at ntcp_mux_thread_init.
enum Seed {
    #[cfg(loopback)]
    Loopback(UnixDatagram),
    #[cfg(loopback)]
    Peer(Hub),
    #[cfg(feature = "dpdk")]
    Dpdk(ntcp_io_dpdk::QueueHandle),
}

/// Owner i's place in the flows of its address.
struct Membership {
    group: Arc<Group>,
    member: usize,
    /// One per address, as one host has one: a member's ISNs and SYN
    /// cookies must hold for the flows another member hands it.
    secret: [u8; 32],
}

struct Global {
    config: Config,
    /// net.core.rmem_max and wmem_max, which SO_RCVBUF and SO_SNDBUF are
    /// clamped to.
    limits: BufferLimits,
    seeds: Vec<Mutex<Option<Seed>>>,
    members: Vec<Membership>,
    status: Option<Arc<Status>>,
    /// Owner threads initialized (or initializing).
    active: AtomicUsize,
    #[cfg(feature = "dpdk")]
    port: Option<dpdk::Started>,
}

static GLOBAL: Mutex<Option<Arc<Global>>> = Mutex::new(None);

/// The calling thread's owner, and the global state it holds.
struct Current {
    index: usize,
    owner: Owner,
    global: Arc<Global>,
}

impl Current {
    /// Publish the ports the owner listens on and their backlogs, if they
    /// changed.
    fn publish_listening(&mut self) -> owner::Result<()> {
        if !self.owner.take_listeners_changed() {
            return Ok(());
        }
        let Some(status) = &self.global.status else {
            return Ok(());
        };
        status
            .listening(self.index, self.owner.listening())
            .map_err(|e| {
                diagnose(
                    &format!("status file {}", status.path().display()),
                    format!("owner {}: {e}", self.index),
                );
                e.raw_os_error().unwrap_or(libc::EIO)
            })
    }
}

impl Drop for Current {
    fn drop(&mut self) {
        self.global.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The calling thread's owner as the calls reach it: a constant thread-local
/// without a destructor, which an access reaches without a state check.
struct Entry {
    /// The owner ntcp_mux_thread_init boxed, null for none. Freed by
    /// ntcp_mux_thread_fini, or by Release at the thread's exit.
    current: Cell<*mut Current>,
    /// A call runs on the owner: one made from within it is EBUSY, and
    /// ntcp_mux_thread_fini finds no owner.
    busy: Cell<bool>,
}

/// Drops the thread's owner at its exit, if ntcp_mux_thread_fini did not.
struct Release;

impl Drop for Release {
    fn drop(&mut self) {
        let current = ENTRY.with(|e| e.current.replace(std::ptr::null_mut()));
        if !current.is_null() {
            // SAFETY: ntcp_mux_thread_init's Box, no longer reachable.
            drop(unsafe { Box::from_raw(current) });
        }
    }
}

thread_local! {
    static ENTRY: Entry = const {
        Entry {
            current: Cell::new(std::ptr::null_mut()),
            busy: Cell::new(false),
        }
    };
    static RELEASE: Release = const { Release };
}

fn global() -> MutexGuard<'static, Option<Arc<Global>>> {
    GLOBAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn diagnose(what: &str, why: impl std::fmt::Display) {
    eprintln!("ntcp_mux: {what}: {why}");
}

fn ret(result: owner::Result<i32>) -> c_int {
    match result {
        Ok(value) => value,
        Err(errno) => -errno,
    }
}

fn ret_size(result: owner::Result<isize>) -> isize {
    match result {
        Ok(value) => value,
        Err(errno) => -(errno as isize),
    }
}

/// Run `f` on the calling thread's owner; -ENOTSUP if it is none. Counts
/// the owner's refusals, and publishes a change of its listening ports
/// (failing the call if the status file cannot be written).
fn with_owner<T>(f: impl FnOnce(&mut Owner) -> owner::Result<T>) -> owner::Result<T> {
    let _errno = KeepErrno::new();
    on_owner(true, f)
}

/// `with_owner` for a read or a write, which opens and closes no listener:
/// nothing to publish. The caller keeps errno if the call may set it.
fn on_owner<T>(publish: bool, f: impl FnOnce(&mut Owner) -> owner::Result<T>) -> owner::Result<T> {
    ENTRY.with(|entry| {
        let current = entry.current.get();
        if current.is_null() {
            return Err(libc::ENOTSUP);
        }
        if entry.busy.replace(true) {
            return Err(libc::EBUSY);
        }
        // SAFETY: ntcp_mux_thread_init's Box, which only ntcp_mux_thread_fini
        // and the thread's exit free, neither while busy; busy makes this
        // the only reference.
        let current = unsafe { &mut *current };
        let mut result = f(&mut current.owner);
        if let Err(errno) = result {
            current.owner.refused(errno);
        }
        if publish && let Err(errno) = current.publish_listening() {
            result = Err(errno);
        }
        entry.busy.set(false);
        result
    })
}

fn secret() -> std::io::Result<[u8; 32]> {
    let mut secret = [0u8; 32];
    let mut filled = 0;
    while filled < secret.len() {
        // SAFETY: writes at most the remaining bytes of `secret`.
        let n = unsafe {
            libc::getrandom(
                secret[filled..].as_mut_ptr().cast(),
                secret.len() - filled,
                0,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e);
            }
        } else {
            filled += n as usize;
        }
    }
    Ok(secret)
}

/// An owner's Network configuration but for its link and its limit for
/// buffer memory, which build() works out on its backend: ntcp refuses the 0
/// here.
fn network_config(config: &Config, address: Ipv4Addr) -> NetworkConfig {
    let mut network = NetworkConfig::new(IpAddr::V4(address), u32::from(config.mtu), 0);
    network.tcp.max_connections = config.max_connections;
    if let Some((send, receive)) = config.capacities {
        let c = &mut network.tcp.connection;
        c.send_capacity = send;
        c.receive_capacity = receive;
        c.send_capacity_max = send;
        c.receive_capacity_max = receive;
    }
    // Ticks are CLOCK_MONOTONIC nanoseconds (owner::monotonic_ns).
    network.tcp.connection.timebase.units_per_second = 1_000_000_000;
    network.ephemeral_ports = owner::CONNECT_PORTS;
    // The owner timer wheel's geometry, named rather than left to ntcp's
    // default (Internet). Since ntcp 9ec0cd9 Datacenter's geometry is
    // Internet's: 64 slots a level, 13 levels, a timer late by under 12.7%
    // of its time. At ntcp f8fabc1 only TIME-WAIT records' timers are on it.
    network.tcp.timer_wheel = TIMER_WHEEL;
    // Whether a push holds a small write while the device has the
    // connection's last data frame (ntcp aa41627, Linux's tcp_autocorking).
    network.tcp.autocorking = config.autocorking;
    // A read's last byte's RX timestamp, and Scheduled timestamps of writes.
    #[cfg(feature = "dpdk")]
    if config.residence {
        network.tx_timestamp_phases = residence::TX_PHASES;
        network.rx_timestamp_ranges = residence::RX_RANGES;
    }
    network
}

/// The largest (send, receive) buffers a connection of `config` can have:
/// "send_capacity" and "receive_capacity", else the more of what ntcp tunes a
/// direction up to and what SO_SNDBUF or SO_RCVBUF can lock it at under
/// `limits`. ntcp grows a tuned buffer to its maximum, never past it
/// (Connection::sndbuf_expand, clamp_window), but a locked one keeps the size
/// asked for, whatever that maximum (Connection::set_send_buffer).
fn largest_buffers(
    config: &Config,
    limits: BufferLimits,
    buffers: ntcp::Buffers,
) -> (usize, usize) {
    let (send, receive) = (buffers.send.max, buffers.receive.max);
    if config.capacities.is_some() {
        return (send, receive);
    }
    let asked = limits.socket_buffers(buffers);
    (
        send.max(asked.size(owner::Direction::Send, i32::MAX)),
        receive.max(asked.size(owner::Direction::Receive, i32::MAX)),
    )
}

/// Ethernet's MTU: up to it an owner's DPDK port keeps ntcp's 2048-octet
/// mbufs.
const ETHERNET_MTU: u16 = 1500;

/// The owners' timer wheel (ntcp's EndpointConfig::timer_wheel), and its
/// name in the status file.
const TIMER_WHEEL: ntcp::TimerWheel = ntcp::TimerWheel::Datacenter;
const TIMER_WHEEL_NAME: &str = "datacenter";

/// The status file's "timer_wheel": the owners' preset and its geometry in
/// their timebase (nanoseconds), as ntcp resolves it for `config`; an error
/// if ntcp refuses it (as Network::new would).
fn timer_wheel(config: &Config) -> Result<Value, String> {
    let network = network_config(config, config.address);
    let geometry = network
        .tcp
        .timer_wheel_geometry()
        .map_err(|e| format!("ntcp refuses the timer wheel {TIMER_WHEEL:?}: {e:?}"))?;
    Ok(json!({"preset": TIMER_WHEEL_NAME, "tick_ns": geometry.tick,
              "slots": geometry.slots, "levels": geometry.levels,
              "coverage_ns": geometry.coverage}))
}

/// What an owner's Network was built with, for the status file.
struct Built {
    net: Box<dyn Engine>,
    /// ntcp's buffer_budget of the owner's max_connections on its backend.
    floor: usize,
    /// This member's share of the thresholds fixed by the first owner.
    memory: ntcp::BufferMemory,
    tcp_segmentation: Option<ntcp_io::TcpSegmentationCapabilities>,
    /// The buffer sizes the Network was built with (its tcp.buffers()).
    buffers: ntcp::Buffers,
    /// The received frames the Network may hold by reference, F (None: its
    /// backend copies them).
    rx_frame_budget: Option<usize>,
}

/// net.core.rmem_max and wmem_max: the configuration's ("config"), else
/// the kernel's, read from /proc/sys/net/core at ntcp_mux_init ("proc"),
/// so that SO_RCVBUF and SO_SNDBUF clamp a request as the Linux sockets of
/// the same host do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BufferLimits {
    rmem_max: u32,
    wmem_max: u32,
    source: &'static str,
}

/// Where the kernel's limits are read from.
const SYSCTL_NET_CORE: &str = "/proc/sys/net/core";

impl BufferLimits {
    fn of(config: &Config) -> Result<Self, (i32, String)> {
        if let Some((rmem_max, wmem_max)) = config.socket_buffer_max {
            return Ok(Self {
                rmem_max,
                wmem_max,
                source: "config",
            });
        }
        let read = |name: &str| sysctl(&Path::new(SYSCTL_NET_CORE).join(name));
        Ok(Self {
            rmem_max: read("rmem_max")?,
            wmem_max: read("wmem_max")?,
            source: "proc",
        })
    }

    /// The owner's SO_SNDBUF and SO_RCVBUF, whose connections open with
    /// `buffers`' initial sizes.
    fn socket_buffers(&self, buffers: ntcp::Buffers) -> owner::SocketBuffers {
        owner::SocketBuffers {
            rmem_max: self.rmem_max,
            wmem_max: self.wmem_max,
            initial: (buffers.send.initial, buffers.receive.initial),
        }
    }
}

/// The value of the int sysctl at `path`, 1 to INT_MAX.
fn sysctl(path: &Path) -> Result<u32, (i32, String)> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        (
            e.raw_os_error().unwrap_or(libc::EIO),
            format!("cannot read {}: {e}", path.display()),
        )
    })?;
    text.trim()
        .parse::<u32>()
        .ok()
        .filter(|&v| (1..=i32::MAX as u32).contains(&v))
        .ok_or_else(|| {
            (
                libc::EINVAL,
                format!("{} is not 1 to {}: {text:?}", path.display(), i32::MAX),
            )
        })
}

/// A test's small cap on the buffer memory its owners share
/// (ntcp_mux_init_sized): the thresholds NetworkConfig::memory_cap_for
/// (Linux's tcp_init_mem) gives `bytes`, the group's and every owner's.
///
/// Without one Group::share gives each owner's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GroupMemory {
    bytes: usize,
    thresholds: ntcp::BufferMemory,
}

impl GroupMemory {
    fn of(bytes: usize) -> Self {
        let (low, pressure, high) = NetworkConfig::memory_cap_for(bytes);
        Self {
            bytes,
            thresholds: ntcp::BufferMemory {
                low,
                pressure,
                high,
            },
        }
    }

    /// `floor`, ntcp's buffer_budget of an owner's `connections` and its
    /// inbox, once the cap holds it for each of the group's `members`: all of
    /// them can open every connection at once.
    fn admit(&self, members: usize, floor: usize, connections: usize) -> Result<(), String> {
        let need = floor
            .checked_mul(members)
            .ok_or_else(|| format!("{members} owners of a {floor}-byte buffer floor overflow"))?;
        if self.thresholds.high < need {
            return Err(format!(
                "the owners' buffer cap, {} bytes, is below the {need} their {members} x \
                 {connections} connections need to open ({floor} each)",
                self.thresholds.high
            ));
        }
        Ok(())
    }
}

/// The owners of one address, who share its flows and one limit for buffer
/// memory. loopback-pair's peer is a group of its own.
struct Group {
    ownership: FlowOwnership,
    members: usize,
    /// Packets each owner's handoff inbox holds, and the octets of each.
    inbox_packets: usize,
    packet_bytes: usize,
    /// A test's cap; None: ntcp's formula.
    cap: Option<GroupMemory>,
    /// Made by the first owner to start: ntcp wants the group's limit with
    /// them, and its formula asks an owner's backend.
    flows: Mutex<Option<SharedFlows>>,
}

impl Group {
    fn new(
        ownership: FlowOwnership,
        members: usize,
        inbox_packets: usize,
        config: &Config,
        cap: Option<GroupMemory>,
    ) -> Arc<Self> {
        Arc::new(Self {
            ownership,
            members,
            inbox_packets,
            packet_bytes: packet_bytes(config),
            cap,
            flows: Mutex::new(None),
        })
    }

    /// The octets of an owner's inbox. ntcp gives a sole member none, and
    /// the others room for a packet more, the one being read
    /// (SharedFlows::new).
    fn inbox_bytes(&self) -> usize {
        match self.members {
            1 => 0,
            _ => (self.inbox_packets + 1) * self.packet_bytes,
        }
    }

    /// An owner's limit for buffer memory, its part of the group's, which is
    /// the owners' sum: `connections`, what ntcp's NetworkConfig::memory_for
    /// gives for all of its connections with full buffers, and twice its
    /// inbox and what it takes in advance (SharedFlowLimits::buffer_memory).
    /// An owner admits no more connections than that holds, so the sum holds
    /// them however they fall on the owners. None if the sum overflows.
    fn share(&self, connections: usize) -> Option<usize> {
        let share = connections.checked_add(2 * (self.inbox_bytes() + status::MEMORY_BATCH))?;
        share.checked_mul(self.members).map(|_| share)
    }

    /// The group has one allowance per member, or a single test cap.
    fn memory_parts(&self) -> usize {
        self.cap.map_or(self.members, |_| 1)
    }

    /// The first queue fixes the group's thresholds. A later queue may
    /// need less (for example, with heap TX), but never more.
    fn flows(&self, own: ntcp::BufferMemory) -> Result<SharedFlows, (i32, String)> {
        let parts = self.memory_parts();
        let memory = ntcp::BufferMemory {
            low: own.low * parts,
            pressure: own.pressure * parts,
            high: own.high * parts,
        };
        let mut flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(flows) = &*flows {
            let limit = flows.limits().buffer_memory.high;
            if limit < memory.high {
                return Err((
                    libc::EINVAL,
                    format!(
                        "the owners' limit for buffer memory, set by the first to start, is \
                         {limit} bytes, but {} are needed: {} for each of {}",
                        memory.high, own.high, self.members
                    ),
                ));
            }
            return Ok(flows.clone());
        }
        let made = SharedFlows::new(
            self.ownership.clone(),
            SharedFlowLimits {
                members: self.members,
                inbox_packets: self.inbox_packets,
                packet_bytes: self.packet_bytes,
                redirected_flows: REDIRECTED_FLOWS,
                buffer_memory: memory,
                memory_batch_bytes: status::MEMORY_BATCH,
            },
        )
        .map_err(|e| (errno::of(&e), format!("ntcp shared flows: {e}")))?;
        Ok(flows.insert(made).clone())
    }
}

/// The Network of `network` (its link set) on `io`, a member of
/// `membership`'s group. Its limit for buffer memory is Group::share of
/// ntcp's for all of its max_connections with `send` and `receive` octets
/// each on this backend; or, with a test's cap, the group's thresholds, once
/// they hold every member's max_connections as they open. ntcp applies the
/// group's to the group's charge, not a member's own.
fn build<P: engine::Backend>(
    mut network: NetworkConfig,
    io: P,
    membership: &Membership,
    now: ntcp_native::Instant,
    neighbors: Option<&ntcp_native::SharedNeighbors>,
    (send, receive): (usize, usize),
) -> Result<Built, (i32, String)> {
    let connections = network.tcp.max_connections;
    let group = &membership.group;
    let refused = |why| (libc::EINVAL, why);
    let limit = NetworkConfig::memory_for(network.mtu, connections, send, receive, &io);
    let floor = network.buffer_budget(connections, &io);
    // memory_for uses the ordinary network's stores. The residence
    // diagnostic keeps timestamp records and disables the fast path.
    // Replace the ordinary floor with the one for the configured network,
    // twice as in memory_for, before adding the group's share.
    let limit = limit.and_then(|limit| {
        if network.tx_timestamp_phases == 0 && network.rx_timestamp_ranges == 0 {
            return Some(limit);
        }
        let mut plain = network.clone();
        plain.tx_timestamp_phases = 0;
        plain.rx_timestamp_ranges = 0;
        let ordinary = plain.buffer_budget(connections, &io)?;
        limit
            .checked_sub(ordinary.checked_mul(2)?)?
            .checked_add(floor?.checked_mul(2)?)
    });
    let (Some(limit), Some(floor)) = (limit.and_then(|limit| group.share(limit)), floor) else {
        return Err(refused(format!(
            "ntcp has no limit for the buffer memory of {connections} connections of {send} \
             octets to send and {receive} received at MTU {}: the sum overflows",
            network.mtu
        )));
    };
    network.tcp.max_buffer_bytes = limit;
    if let Some(cap) = group.cap {
        cap.admit(group.members, floor + group.inbox_bytes(), connections)
            .map_err(refused)?;
        network.tcp.max_buffer_bytes = cap.thresholds.high;
        network.tcp.buffer_pressure_bytes = Some(cap.thresholds.pressure);
        network.tcp.buffer_low_bytes = Some(cap.thresholds.low);
    }
    let flows = group.flows(network.tcp.buffer_memory())?;
    let tcp_segmentation = io.tcp_segmentation_capabilities();
    // What Network::with_shared_flows takes (ntcp's NetworkConfig::
    // frame_budget): the configuration's, which it refuses above the
    // backend's, else the backend's. The shim sets none.
    let rx_frame_budget = network.rx_frame_budget.or(io.rx_frame_budget());
    let net = Network::with_shared_flows(
        network,
        io,
        membership.secret,
        now,
        neighbors,
        &flows,
        membership.member,
    )
    .map_err(|e| (errno::of(&e), e.to_string()))?;
    let buffers = net.config().tcp.buffers();
    // Report the allowance from the shared flows even when this queue's
    // own requirement is smaller. Group::flows multiplied each threshold.
    let total = flows.limits().buffer_memory;
    let parts = group.memory_parts();
    Ok(Built {
        net: Box::new(net),
        floor,
        memory: ntcp::BufferMemory {
            low: total.low / parts,
            pressure: total.pressure / parts,
            high: total.high / parts,
        },
        tcp_segmentation,
        buffers,
        rx_frame_budget,
    })
}

/// A DPDK owner's frame budget F, `budget` as its Network took it from its
/// queue of `mbufs` per queue pool: refused unless it can hold at least one
/// received frame, since a Network with none copies every arrival, as on a
/// copying backend, which no DPDK owner is meant to be.
#[cfg_attr(not(feature = "dpdk"), allow(dead_code))]
fn held_frame_budget(budget: Option<usize>, mbufs: u32) -> Result<usize, String> {
    match budget {
        Some(frames) if frames > 0 => Ok(frames),
        _ => Err(format!(
            "its DPDK queue lets ntcp hold no received frame (rx_frame_budget {budget:?} \
             of {mbufs} mbufs per queue): every arrival would be copied"
        )),
    }
}

/// The largest IP packet an owner takes in, which its handoffs carry: its
/// MTU, or the IPv4 datagram it reassembles, at least 576 octets.
fn packet_bytes(config: &Config) -> usize {
    usize::from(config.mtu).max(576)
}

/// Ownership by ntcp's own key over a round-robin table, for links that
/// steer by no hash: entries enough that owners not a power of two in
/// number still own nearly equal shares.
#[cfg(any(test, loopback))]
fn software_ownership(owners: usize) -> FlowOwnership {
    FlowOwnership::Hash {
        key: DEFAULT_FLOW_KEY.to_vec(),
        table: (0..owners.next_power_of_two().max(128))
            .map(|entry| entry % owners)
            .collect(),
    }
}

/// Owner i's membership: the first `owners` share `group`.
fn memberships(
    config: &Config,
    group: Arc<Group>,
    peer: Option<Arc<Group>>,
) -> Result<Vec<Membership>, (i32, String)> {
    let random = || {
        secret().map_err(|e| {
            (
                e.raw_os_error().unwrap_or(libc::EIO),
                format!("getrandom for the TCP secret: {e}"),
            )
        })
    };
    let shared = random()?;
    let mut members: Vec<Membership> = (0..config.owners)
        .map(|member| Membership {
            group: Arc::clone(&group),
            member,
            secret: shared,
        })
        .collect();
    if let Some(group) = peer {
        members.push(Membership {
            group,
            member: 0,
            secret: random()?,
        });
    }
    Ok(members)
}

/// The stack of the configuration at `path`, its owners' buffer memory
/// sized from `memory` (a test's cap, loopback-pair alone) or by ntcp's
/// formula.
fn init(path: &CStr, memory: Option<usize>) -> Result<Global, (i32, String)> {
    let path = path.to_str().map_err(|_| {
        (
            libc::EINVAL,
            "the configuration path is not UTF-8".to_owned(),
        )
    })?;
    let text = std::fs::read_to_string(path).map_err(|e| {
        (
            e.raw_os_error().unwrap_or(libc::EIO),
            format!("cannot read the configuration {path}: {e}"),
        )
    })?;
    let config = Config::parse(&text).map_err(|e| (libc::EINVAL, format!("{path}: {e}")))?;
    if memory.is_some() && config.io != Io::LoopbackPair {
        return Err((
            libc::EINVAL,
            format!("{path}: a test's buffer memory is for \"io\": \"loopback-pair\" alone"),
        ));
    }
    // Before EAL pins this thread to its main lcore.
    let initial = status::affinity_cpus().map_err(|e| {
        (
            e.raw_os_error().unwrap_or(libc::EIO),
            format!("sched_getaffinity: {e}"),
        )
    })?;
    let buffer = memory.map(GroupMemory::of);
    let limits = BufferLimits::of(&config)?;
    let owners = config.owners;
    #[cfg_attr(not(loopback), allow(unused_mut))]
    let mut global = match config.io {
        #[cfg(loopback)]
        Io::LoopbackPair => {
            let mut members = Vec::with_capacity(owners);
            let mut links = Vec::with_capacity(owners);
            for _ in 0..owners {
                let (a, b) = UnixDatagram::pair()
                    .and_then(|(a, b)| {
                        a.set_nonblocking(true)?;
                        b.set_nonblocking(true)?;
                        Ok((a, b))
                    })
                    .map_err(|e| {
                        (
                            e.raw_os_error().unwrap_or(libc::EIO),
                            format!("loopback link socketpair: {e}"),
                        )
                    })?;
                members.push(a);
                links.push(b);
            }
            let hub = Hub::new(links).map_err(|e| {
                (
                    e.raw_os_error().unwrap_or(libc::EIO),
                    format!("loopback peer's epoll: {e}"),
                )
            })?;
            let group = Group::new(
                software_ownership(owners),
                owners,
                LOOPBACK_INBOX,
                &config,
                buffer,
            );
            let peer = Group::new(software_ownership(1), 1, LOOPBACK_INBOX, &config, buffer);
            let mut seeds: Vec<_> = members
                .into_iter()
                .map(|m| Mutex::new(Some(Seed::Loopback(m))))
                .collect();
            seeds.push(Mutex::new(Some(Seed::Peer(hub))));
            Global {
                members: memberships(&config, group, Some(peer))?,
                seeds,
                config,
                limits,
                status: None,
                active: AtomicUsize::new(0),
                #[cfg(feature = "dpdk")]
                port: None,
            }
        }
        #[cfg(feature = "dpdk")]
        Io::Dpdk => {
            let (port, queues, steering) = dpdk::start(&config)?;
            let tso = json!({"requested": true, "active": port.tcp_segmentation});
            let checksums = status::checksum_offload(true, port.rx_checksum, port.tx_checksum);
            let mbufs = port.mbufs_per_queue;
            let eal_args = port.eal_args.clone();
            let driver = port.driver.clone();
            let device_port = Arc::clone(&port.port);
            let device: status::DeviceReader = Box::new(move || device_port.device_counters());
            debug_assert_eq!(queues.len(), owners);
            let group = Group::new(
                steering.ownership,
                owners,
                usize::from(port.rx_desc),
                &config,
                buffer,
            );
            let mut global = Global {
                members: memberships(&config, group, None)?,
                seeds: queues
                    .into_iter()
                    .map(|q| Mutex::new(Some(Seed::Dpdk(q))))
                    .collect(),
                config,
                limits,
                status: None,
                active: AtomicUsize::new(0),
                port: Some(port),
            };
            global.status = status(
                &global.config,
                buffer,
                limits,
                steering.description,
                tso,
                checksums,
                Some(mbufs),
                Some(eal_args),
                Some(driver),
                Some(device),
                &initial,
            )?;
            global
        }
        #[cfg(not(feature = "dpdk"))]
        Io::Dpdk => {
            return Err((
                libc::ENOTSUP,
                "this build has no DPDK support (the \"dpdk\" feature)".to_owned(),
            ));
        }
        #[cfg(not(loopback))]
        Io::LoopbackPair => {
            return Err((
                libc::ENOTSUP,
                "this build has no loopback-pair support (the \"loopback\" feature)".to_owned(),
            ));
        }
    };
    #[cfg(loopback)]
    if global.config.io == Io::LoopbackPair {
        // Every frame of the address lands on owner 0's link.
        let tso = json!({"requested": false, "active": false});
        // Software checksums: the link verifies and completes none.
        let checksums = status::checksum_offload(false, false, false);
        global.status = status(
            &global.config,
            buffer,
            limits,
            json!({"mode": "loopback"}),
            tso,
            checksums,
            None,
            None,
            None,
            None,
            &initial,
        )?;
    }
    Ok(global)
}

/// The CPUs of the status writer (status.rs Writer, config.rs
/// "housekeeping_cpus"): the configuration's "housekeeping_cpus", else
/// `initial`, those ntcp_mux_init's caller could run on as it began, less
/// every owner's CPU ("cpus"); refused if that leaves none, as the writer
/// must not run on an owner's CPU.
fn housekeeping_cpus(config: &Config, initial: &[usize]) -> Result<Vec<usize>, (i32, String)> {
    if let Some(cpus) = &config.housekeeping_cpus {
        return Ok(cpus.clone());
    }
    let owners = config.cpus.as_deref().unwrap_or_default();
    let cpus: Vec<usize> = initial
        .iter()
        .copied()
        .filter(|cpu| !owners.contains(cpu))
        .collect();
    if cpus.is_empty() {
        return Err((
            libc::EINVAL,
            format!(
                "no CPU for the status writer: the caller of ntcp_mux_init may run on CPUs \
                 {initial:?}, every one an owner's (\"cpus\"); name the writer's in \
                 \"housekeeping_cpus\""
            ),
        ));
    }
    Ok(cpus)
}

/// The status file of `config`, if it names one, written at once, and its
/// writer on housekeeping_cpus() of `initial`; `mbufs`
/// is the mbufs of each port queue's pool, `eal_args` the arguments EAL was
/// initialized with, `driver` the port's ethdev driver and `device` the
/// writer's read of the port's device counters, all None without a port.
#[allow(clippy::too_many_arguments)]
fn status(
    config: &Config,
    buffer: Option<GroupMemory>,
    limits: BufferLimits,
    steering: Value,
    tso: Value,
    checksums: Value,
    mbufs: Option<u32>,
    eal_args: Option<Vec<String>>,
    driver: Option<String>,
    device: Option<status::DeviceReader>,
    initial: &[usize],
) -> Result<Option<Arc<Status>>, (i32, String)> {
    let Some(path) = &config.status else {
        return Ok(None);
    };
    let housekeeping = housekeeping_cpus(config, initial)?;
    let mut header = Map::new();
    header.insert("address".into(), config.address.to_string().into());
    header.insert("owners".into(), config.owners.into());
    header.insert("threads".into(), config.threads().into());
    header.insert("steering".into(), steering);
    header.insert("tso".into(), tso);
    // No owner has started: status.rs Status::running and Status::snapshot
    // set both from the owners' Networks.
    header.insert(
        "fast_path".into(),
        json!({"supported": false, "active": false}),
    );
    header.insert("checksum_offload".into(), checksums);
    header.insert("mbufs_per_queue".into(), mbufs.into());
    header.insert("eal_args".into(), eal_args.into());
    header.insert("driver".into(), driver.into());
    header.insert("build".into(), status::build());
    header.insert("lcores".into(), config.lcores.name().into());
    header.insert("autocorking".into(), config.autocorking.into());
    header.insert(
        "timer_wheel".into(),
        timer_wheel(config).map_err(|e| (libc::EINVAL, e))?,
    );
    header.insert(
        "max_connections_per_owner".into(),
        config.max_connections.into(),
    );
    #[cfg(feature = "dpdk")]
    if config.residence {
        header.insert(
            "residence".into(),
            json!({"tx_timestamp_phases": residence::TX_PHASES,
                   "rx_timestamp_ranges": residence::RX_RANGES,
                   "calibration_period_ns": residence::CALIBRATION_PERIOD_NS,
                   "calibration_window": residence::CALIBRATION_WINDOW,
                   "calibration_reads": residence::CALIBRATION_READS,
                   "emissions": residence::EMISSIONS}),
        );
    }
    header.insert("memory_bytes".into(), buffer.map(|b| b.bytes).into());
    let source = buffer.map_or("ntcp", |_| "test");
    header.insert("memory_source".into(), source.into());
    // ntcp's formula needs an owner's backend: Status::running sets it.
    header.insert(
        "buffer_memory".into(),
        buffer.map(|b| status::buffer_memory(b.thresholds)).into(),
    );
    header.insert(
        "socket_buffers".into(),
        status::socket_buffers(limits.rmem_max, limits.wmem_max, limits.source),
    );
    let addresses: Vec<_> = (0..config.threads())
        .map(|i| config.address_of(i))
        .collect();
    Status::new(path.clone(), header, &addresses, &housekeeping, device)
        .map(|status| Some(Arc::new(status)))
        .map_err(|e| {
            (
                e.raw_os_error().unwrap_or(libc::EIO),
                format!("write the status file {}: {e}", path.display()),
            )
        })
}

/// Initialize the process's ntcp stack from the JSON file `config_path`.
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_init(config_path: *const c_char) -> c_int {
    start(config_path, None)
}

/// Tests only: ntcp_mux_init of a loopback-pair configuration with the
/// owners' buffer memory sized from `memory_bytes` (GroupMemory), a small
/// cap no configuration names.
#[cfg(loopback)]
#[doc(hidden)]
pub fn ntcp_mux_init_sized(
    config_path: *const c_char,
    memory_bytes: std::num::NonZeroUsize,
) -> c_int {
    start(config_path, Some(memory_bytes.get()))
}

fn start(config_path: *const c_char, memory: Option<usize>) -> c_int {
    if config_path.is_null() {
        diagnose("ntcp_mux_init", "the configuration path is NULL");
        return -libc::EFAULT;
    }
    let _errno = KeepErrno::new();
    let mut global = global();
    if global.is_some() {
        diagnose("ntcp_mux_init", "already initialized");
        return -libc::EBUSY;
    }
    // SAFETY: the caller passes a NUL-terminated string.
    let path = unsafe { CStr::from_ptr(config_path) };
    match init(path, memory) {
        Ok(state) => {
            *global = Some(Arc::new(state));
            0
        }
        Err((errno, why)) => {
            diagnose("ntcp_mux_init failed", why);
            -errno
        }
    }
}

/// The number of owner threads (the owners, and loopback-pair's peer); 0
/// before ntcp_mux_init.
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_owner_count() -> c_int {
    global().as_ref().map_or(0, |g| g.config.threads() as c_int)
}

fn pin(cpu: usize) -> std::io::Result<()> {
    // SAFETY: an all-zero cpu_set_t is the empty set; cpu < CPU_SETSIZE.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe { libc::CPU_SET(cpu, &mut set) };
    // SAFETY: reads size_of::<cpu_set_t>() bytes of `set`; 0 is this thread.
    if unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A nonblocking eventfd and a second descriptor of it: one for the
/// Network to signal, one for the owner to poll.
fn wake_fd() -> std::io::Result<(OwnedFd, OwnedFd)> {
    // SAFETY: plain system calls; the descriptors are owned below.
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a new descriptor of this process alone.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let other = fd.try_clone()?;
    Ok((fd, other))
}

/// An owner build_owner made, and what the status file records of it when
/// it starts running.
struct Started {
    owner: Owner,
    /// ntcp's buffer_budget of the owner's max_connections on its backend.
    floor: usize,
    memory: ntcp::BufferMemory,
    tcp_segmentation: Value,
    buffers: Value,
    /// The received frames its Network may hold by reference, F (None: its
    /// backend copies them).
    rx_frame_budget: Option<usize>,
}

fn build_owner(global: &Global, index: usize, seed: Seed) -> Result<Started, (i32, String)> {
    let config = &global.config;
    let address = config.address_of(index);
    let membership = &global.members[index];
    // Owner i is EAL lcore i, already pinned to its CPU: another thread
    // would share that CPU with it.
    #[cfg(feature = "dpdk")]
    if config.lcores == config::Lcores::Owners && matches!(seed, Seed::Dpdk(_)) {
        let lcore = dpdk::lcore_index();
        if lcore != Some(index) {
            return Err((
                libc::EINVAL,
                format!(
                    "owner {index} with \"lcores\": \"owners\" must run on EAL lcore {index}, \
                     not on {}",
                    lcore.map_or("a thread that is no EAL lcore".to_owned(), |l| format!(
                        "EAL lcore {l}"
                    ))
                ),
            ));
        }
    }
    if let Some(cpus) = &config.cpus {
        pin(cpus[index]).map_err(|e| {
            (
                e.raw_os_error().unwrap_or(libc::EINVAL),
                format!("pin owner {index} to CPU {}: {e}", cpus[index]),
            )
        })?;
    }
    #[cfg_attr(not(feature = "dpdk"), allow(unused_mut))]
    let mut network = network_config(config, address);
    let now = owner::monotonic_ns();
    let built = |(errno, why): (i32, String)| {
        (
            errno,
            format!("ntcp network of owner {index} ({address}): {why}"),
        )
    };
    let setup = |e: ntcp_native::Error| built((errno::of(&e), e.to_string()));
    let largest = largest_buffers(config, global.limits, network.tcp.buffers());
    let Built {
        mut net,
        floor,
        memory,
        tcp_segmentation,
        buffers,
        rx_frame_budget,
    } = match seed {
        // The diagnostic's synthetic device clock on the loopback link.
        #[cfg(all(feature = "dpdk", loopback))]
        Seed::Loopback(socket) if config.residence => build(
            network,
            engine::Stamped(Wire(socket)),
            membership,
            now,
            None,
            largest,
        )
        .map_err(built)?,
        #[cfg(all(feature = "dpdk", loopback))]
        Seed::Peer(hub) if config.residence => {
            let hub = engine::Stamped(hub);
            build(network, hub, membership, now, None, largest).map_err(built)?
        }
        #[cfg(loopback)]
        Seed::Loopback(socket) => {
            build(network, Wire(socket), membership, now, None, largest).map_err(built)?
        }
        #[cfg(loopback)]
        Seed::Peer(hub) => build(network, hub, membership, now, None, largest).map_err(built)?,
        #[cfg(feature = "dpdk")]
        Seed::Dpdk(handle) => {
            let port = global.port.as_ref().expect("a DPDK port");
            let queue = handle.attach().map_err(|e| {
                (
                    e.raw_os_error().unwrap_or(libc::EIO),
                    format!("attach DPDK queue {index}: {e}"),
                )
            })?;
            // Whether the queue sends payload by extbuf, and why not.
            eprintln!(
                "ntcp: port {} q{} tx_zero_copy={} ({})",
                queue.port_id(),
                queue.queue(),
                if queue.zero_copy_error().is_none() {
                    "on"
                } else {
                    "off"
                },
                queue
                    .zero_copy_error()
                    .map_or("-".to_owned(), |e| e.to_string()),
            );
            network.link = ntcp_native::Link::Ethernet {
                local_mac: port.neighbors.local_mac(),
                next_hop: ntcp_native::EthernetNextHop::Arp {
                    prefix_len: config.prefix_len,
                    gateway: config.gateway,
                },
            };
            let owner = build(
                network,
                queue,
                membership,
                now,
                Some(&port.neighbors),
                largest,
            )
            .map_err(built)?;
            held_frame_budget(owner.rx_frame_budget, port.mbufs_per_queue)
                .map_err(|why| built((libc::EINVAL, why)))?;
            owner
        }
    };
    // An owner that sleeps on its backend also wakes for handoffs; a
    // busy-polling one takes them in every drive.
    let wake = match net.wait_fd() {
        None => None,
        Some(_) => {
            let (signal, poll) = wake_fd().map_err(|e| {
                (
                    e.raw_os_error().unwrap_or(libc::EIO),
                    format!("eventfd of owner {index}: {e}"),
                )
            })?;
            net.set_wake_fd(signal).map_err(setup)?;
            Some(poll)
        }
    };
    let answerer = global
        .status
        .as_ref()
        .map(|status| status.answerer(index))
        .transpose()
        .map_err(|e| {
            (
                e.raw_os_error().unwrap_or(libc::EIO),
                format!("snapshot answerer of owner {index}: {e}"),
            )
        })?;
    #[cfg(feature = "dpdk")]
    let probe = if config.residence {
        let probe = residence::Residence::new(&*net, now)
            .map_err(|why| built((libc::ENOTSUP, format!("the residence diagnostic: {why}"))))?;
        Some(Box::new(probe))
    } else {
        None
    };
    #[cfg(feature = "poll-record")]
    let mut poll = poll::Recorder::start(owner::tsc_hz(), config).map_err(|e| {
        built((
            e.raw_os_error().unwrap_or(libc::EINVAL),
            format!("poll-record: {e}"),
        ))
    })?;
    #[cfg(feature = "poll-record")]
    poll.log_arrivals(&mut *net).map_err(|e| {
        built((
            e.raw_os_error().unwrap_or(libc::EINVAL),
            format!("poll-record: {e}"),
        ))
    })?;
    #[cfg_attr(not(feature = "dpdk"), allow(unused_mut))]
    let mut owner = Owner::new(
        address,
        config.max_connections,
        global.limits.socket_buffers(buffers),
        net,
        now,
        wake,
        answerer,
        #[cfg(feature = "poll-record")]
        poll,
    );
    #[cfg(feature = "dpdk")]
    if let Some(probe) = probe {
        owner.set_probe(probe);
    }
    Ok(Started {
        owner,
        floor,
        memory,
        tcp_segmentation: status::tcp_segmentation(tcp_segmentation),
        buffers: status::buffers(buffers),
        rx_frame_budget,
    })
}

/// Make the calling thread owner `owner`: pin it (when the configuration
/// names CPUs), attach its queue and build its Network.
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_thread_init(owner: c_int) -> c_int {
    let _errno = KeepErrno::new();
    let Ok(index) = usize::try_from(owner) else {
        diagnose("ntcp_mux_thread_init", format!("owner {owner} is negative"));
        return -libc::EINVAL;
    };
    // An exiting thread (its Release gone) takes no owner.
    let busy = RELEASE.try_with(|_| ()).is_err()
        || ENTRY.with(|e| e.busy.get() || !e.current.get().is_null());
    let global = {
        let global = global();
        let Some(global) = global.as_ref() else {
            diagnose(
                "ntcp_mux_thread_init",
                format!("owner {index}: ntcp_mux_init has not succeeded"),
            );
            return -libc::ENOTSUP;
        };
        let owners = global.config.threads();
        if index >= owners {
            diagnose(
                "ntcp_mux_thread_init",
                format!("owner {index} is beyond the configuration's {owners} owners"),
            );
            return -libc::ENOTSUP;
        }
        if busy {
            diagnose(
                "ntcp_mux_thread_init",
                format!("this thread already is an owner (asked for owner {index})"),
            );
            return -libc::EBUSY;
        }
        // Counted under the lock, so that ntcp_mux_fini sees this owner.
        global.active.fetch_add(1, Ordering::AcqRel);
        Arc::clone(global)
    };
    let seed = global.seeds[index]
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    let Some(seed) = seed else {
        global.active.fetch_sub(1, Ordering::AcqRel);
        diagnose(
            "ntcp_mux_thread_init",
            format!("owner {index} was initialized before"),
        );
        return -libc::EBUSY;
    };
    let built = build_owner(&global, index, seed).and_then(
        |Started {
             owner,
             floor,
             memory,
             tcp_segmentation,
             buffers,
             rx_frame_budget,
         }| {
            if let Some(status) = &global.status {
                status
                    .running(
                        index,
                        floor,
                        memory,
                        tcp_segmentation,
                        buffers,
                        rx_frame_budget,
                        owner.fast_path_supported(),
                    )
                    .map_err(|e| {
                        (
                            e.raw_os_error().unwrap_or(libc::EIO),
                            format!(
                                "status file {}: owner {index}: {e}",
                                status.path().display()
                            ),
                        )
                    })?;
            }
            Ok(owner)
        },
    );
    match built {
        Ok(owner) => {
            let current = Current {
                index,
                owner,
                global,
            };
            let current = Box::into_raw(Box::new(current));
            ENTRY.with(|e| e.current.set(current));
            0
        }
        Err((errno, why)) => {
            global.active.fetch_sub(1, Ordering::AcqRel);
            diagnose("ntcp_mux_thread_init failed", why);
            -errno
        }
    }
}

/// SB_EXTRA_MARKS of the calling thread's owner (poll.rs), and in `*cursor`
/// the address of the recorder's cursor cell (or NULL when 0).
///
/// # Safety
/// `cursor` is writable. What is written is good until ntcp_mux_thread_fini,
/// and only on this thread between two calls.
#[cfg(feature = "poll-record")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_extra_marks(cursor: *mut *mut *mut u64) -> c_int {
    if cursor.is_null() {
        return -libc::EFAULT;
    }
    let (current, busy) = ENTRY.with(|e| (e.current.get(), e.busy.get()));
    if current.is_null() {
        return -libc::ENOTSUP;
    }
    if busy {
        return -libc::EBUSY;
    }
    // SAFETY: ntcp_mux_thread_init's Box, and no call runs on it.
    unsafe {
        let poll = &raw mut (*current).owner.poll;
        let extra = (*poll).extra();
        if extra == 0 {
            cursor.write(std::ptr::null_mut());
        } else {
            cursor.write((*poll).cursor_ptr());
        }
        extra as c_int
    }
}

/// In `*cursor` the address of the recorder's cursor for REQUESTs: null at that
/// address outside a stretch, for ever without SB_MARK_STRETCH.
///
/// # Safety
/// `cursor` is writable. What is written is good until ntcp_mux_thread_fini,
/// and only on this thread between two calls.
#[cfg(feature = "poll-record")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_mark_stretch(cursor: *mut *mut *mut u64) -> c_int {
    if cursor.is_null() {
        return -libc::EFAULT;
    }
    let (current, busy) = ENTRY.with(|e| (e.current.get(), e.busy.get()));
    if current.is_null() {
        return -libc::ENOTSUP;
    }
    if busy {
        return -libc::EBUSY;
    }
    // SAFETY: ntcp_mux_thread_init's Box, and no call runs on it.
    unsafe { cursor.write((*(&raw const (*current).owner.poll)).stretch_cursor_ptr()) };
    0
}

/// In `*cursor` the address of the recorder's cursor in `SB_MARK_SET=1` mode,
/// otherwise NULL.
///
/// # Safety
/// `cursor` is writable. What is written is good until ntcp_mux_thread_fini,
/// and only on this thread between two calls.
#[cfg(feature = "poll-record")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_mark_set(cursor: *mut *mut *mut u64) -> c_int {
    if cursor.is_null() {
        return -libc::EFAULT;
    }
    let (current, busy) = ENTRY.with(|e| (e.current.get(), e.busy.get()));
    if current.is_null() {
        return -libc::ENOTSUP;
    }
    if busy {
        return -libc::EBUSY;
    }
    // SAFETY: ntcp_mux_thread_init's Box, and no call runs on it.
    unsafe { cursor.write((*(&raw const (*current).owner.poll)).set_cursor_ptr()) };
    0
}

/// The calling thread's owner's `SB_DELAY=app` delay in TSC ticks, 0 without one.
#[cfg(feature = "poll-record")]
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_request_delay() -> u64 {
    let (current, busy) = ENTRY.with(|e| (e.current.get(), e.busy.get()));
    if current.is_null() || busy {
        return 0;
    }
    // SAFETY: ntcp_mux_thread_init's Box, and no call runs on it.
    unsafe { (*(&raw const (*current).owner.poll)).request_delay }
}

/// Drop the calling thread's owner and its Network, after recording its
/// counters, refusals, shim counts and poll gap in the status file.
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_thread_fini() -> c_int {
    let _errno = KeepErrno::new();
    let current = ENTRY.with(|e| {
        if e.busy.get() {
            std::ptr::null_mut()
        } else {
            e.current.replace(std::ptr::null_mut())
        }
    });
    if current.is_null() {
        return -libc::ENOTSUP;
    }
    // SAFETY: ntcp_mux_thread_init's Box, no longer reachable.
    let mut current = unsafe { Box::from_raw(current) };
    current.owner.flush();
    if let Some(tx) = current.owner.tx_external() {
        eprintln!(
            "ntcp: port {} q{} tx_external={}",
            tx.port, tx.queue, tx.packets
        );
    }
    let counts = (
        current.owner.take_counters(),
        status::refusals(current.owner.refusals()),
        current.owner.shim_status(owner::thread_cpu_ns()),
        current.owner.take_poll_gap(),
    );
    #[cfg(feature = "poll-record")]
    let result = {
        let received = counts.0["received"].as_u64().expect("received frames");
        let tx_packets = current.owner.tx_packets();
        let finished = current
            .owner
            .stop_arrivals()
            .and_then(|()| current.owner.poll.finish(received, tx_packets));
        if let Err(e) = finished {
            diagnose("poll-record", &e);
            -e.raw_os_error().unwrap_or(libc::EIO)
        } else {
            0
        }
    };
    #[cfg(not(feature = "poll-record"))]
    let result = 0;
    let global = Arc::clone(&current.global);
    let index = current.index;
    drop(current);
    let Some(status) = &global.status else {
        return result;
    };
    match status.finished(index, counts) {
        Ok(()) => result,
        Err(e) => {
            diagnose(
                &format!("status file {}", status.path().display()),
                format!("owner {index}: {e}"),
            );
            -e.raw_os_error().unwrap_or(libc::EIO)
        }
    }
}

/// Tear down the process's stack once every owner thread finished.
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_fini() -> c_int {
    let _errno = KeepErrno::new();
    let mut global = global();
    match global.as_ref() {
        None => -libc::ENOTSUP,
        Some(g) if g.active.load(Ordering::Acquire) != 0 => {
            diagnose(
                "ntcp_mux_fini",
                format!(
                    "{} owner threads are still initialized",
                    g.active.load(Ordering::Acquire)
                ),
            );
            -libc::EBUSY
        }
        Some(_) => {
            *global = None;
            0
        }
    }
}

// =============================================================================
// Sockets
// =============================================================================

/// The IPv4 address of a sockaddr, or -EINVAL / -EAFNOSUPPORT.
///
/// # Safety
/// `address` points to `len` readable bytes.
unsafe fn read_address(
    address: *const libc::sockaddr,
    len: libc::socklen_t,
) -> owner::Result<SocketAddrV4> {
    if address.is_null() {
        return Err(libc::EFAULT);
    }
    if (len as usize) < size_of::<libc::sockaddr_in>() {
        return Err(libc::EINVAL);
    }
    // SAFETY: at least sizeof(sockaddr_in) readable bytes.
    let address = unsafe { std::ptr::read_unaligned(address.cast::<libc::sockaddr_in>()) };
    if i32::from(address.sin_family) != libc::AF_INET {
        return Err(libc::EAFNOSUPPORT);
    }
    Ok(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)),
        u16::from_be(address.sin_port),
    ))
}

/// Store `value` as a sockaddr_in, truncated to *len, and set *len to its size.
///
/// # Safety
/// `address` points to *len writable bytes, or is NULL.
unsafe fn write_address(
    value: SocketAddrV4,
    address: *mut libc::sockaddr,
    len: *mut libc::socklen_t,
) -> owner::Result<()> {
    if address.is_null() || len.is_null() {
        return Ok(());
    }
    // SAFETY: `len` is readable and writable.
    let room = unsafe { *len } as usize;
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: value.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(*value.ip()).to_be(),
        },
        sin_zero: [0; 8],
    };
    let size = size_of::<libc::sockaddr_in>();
    // SAFETY: copies at most `room` bytes into the caller's buffer.
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&sin as *const libc::sockaddr_in).cast::<u8>(),
            address.cast::<u8>(),
            room.min(size),
        );
        *len = size as libc::socklen_t;
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int {
    ret(with_owner(|o| o.socket_create(domain, kind, protocol)))
}

/// # Safety
/// `address` points to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_bind(
    fd: c_int,
    address: *const libc::sockaddr,
    len: libc::socklen_t,
) -> c_int {
    ret(with_owner(|o| {
        // SAFETY: the caller's contract.
        let address = unsafe { read_address(address, len) }?;
        o.bind(fd, address)
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_listen(fd: c_int, backlog: c_int) -> c_int {
    ret(with_owner(|o| o.listen(fd, backlog)))
}

/// # Safety
/// `address` points to *len writable bytes, or is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_accept(
    fd: c_int,
    address: *mut libc::sockaddr,
    len: *mut libc::socklen_t,
    flags: c_int,
) -> c_int {
    ret(with_owner(|o| {
        let (new, peer) = o.accept(fd, flags)?;
        // SAFETY: the caller's contract.
        unsafe { write_address(peer, address, len) }?;
        Ok(new)
    }))
}

/// # Safety
/// `address` points to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_connect(
    fd: c_int,
    address: *const libc::sockaddr,
    len: libc::socklen_t,
) -> c_int {
    ret(with_owner(|o| {
        // SAFETY: the caller's contract.
        let address = unsafe { read_address(address, len) }?;
        o.connect(fd, address)
    }))
}

/// The caller's iovecs as slices; -EINVAL for a bad count.
///
/// # Safety
/// `iov` points to `count` iovecs of valid buffers.
unsafe fn iovecs<'a>(iov: *const libc::iovec, count: c_int) -> owner::Result<&'a [libc::iovec]> {
    if count < 0 || count > libc::UIO_MAXIOV {
        return Err(libc::EINVAL);
    }
    if count == 0 {
        return Ok(&[]);
    }
    if iov.is_null() {
        return Err(libc::EFAULT);
    }
    // SAFETY: the caller's contract.
    Ok(unsafe { std::slice::from_raw_parts(iov, count as usize) })
}

/// # Safety
/// `buffer` points to `len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_read(fd: c_int, buffer: *mut c_void, len: usize) -> isize {
    // A read enters the OS only to block, which keeps errno itself
    // (Owner::block): the call takes no slices, so nothing allocates.
    ret_size(on_owner(false, |o| {
        if buffer.is_null() && len != 0 {
            return Err(libc::EFAULT);
        }
        let slice: &mut [u8] = if len == 0 {
            &mut []
        } else {
            // SAFETY: the caller's contract.
            unsafe { std::slice::from_raw_parts_mut(buffer.cast(), len) }
        };
        o.read_one(fd, slice)
    }))
}

/// # Safety
/// `iov` points to `count` iovecs of writable buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_readv(fd: c_int, iov: *const libc::iovec, count: c_int) -> isize {
    let _errno = KeepErrno::new();
    ret_size(on_owner(false, |o| {
        // SAFETY: the caller's contract.
        unsafe { readv(o, fd, iovecs(iov, count)?) }
    }))
}

/// -EFAULT if a non-empty iovec of `iov` has no buffer.
fn check_bases(iov: &[libc::iovec]) -> owner::Result<()> {
    if iov.iter().any(|v| v.iov_len != 0 && v.iov_base.is_null()) {
        return Err(libc::EFAULT);
    }
    Ok(())
}

/// Read from `fd` of `o` into the non-empty buffers of `iov`, gathered in
/// `o`'s Scratch (no allocation).
///
/// # Safety
/// Each iovec of `iov` is a valid writable buffer.
unsafe fn readv(o: &mut Owner, fd: c_int, iov: &[libc::iovec]) -> owner::Result<isize> {
    check_bases(iov)?;
    let buffers = iov.iter().filter(|v| v.iov_len != 0).map(|v| {
        // SAFETY: the caller's contract; the base is not NULL.
        unsafe { std::slice::from_raw_parts_mut(v.iov_base.cast::<u8>(), v.iov_len) }
    });
    o.with_slices(|o, scratch| scratch.gather(buffers, |buffers| o.read(fd, buffers)))
}

/// Write the non-empty buffers of `iov` to `fd` of `o`, gathered in `o`'s
/// Scratch (no allocation).
///
/// # Safety
/// Each iovec of `iov` is a valid readable buffer.
unsafe fn writev(o: &mut Owner, fd: c_int, iov: &[libc::iovec]) -> owner::Result<isize> {
    check_bases(iov)?;
    let buffers = iov.iter().filter(|v| v.iov_len != 0).map(|v| {
        // SAFETY: the caller's contract; the base is not NULL.
        unsafe { std::slice::from_raw_parts(v.iov_base.cast::<u8>(), v.iov_len) }
    });
    o.with_slices(|o, scratch| scratch.gather(buffers, |buffers| o.write(fd, buffers)))
}

/// # Safety
/// `buffer` points to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_write(fd: c_int, buffer: *const c_void, len: usize) -> isize {
    let _errno = KeepErrno::new();
    ret_size(on_owner(false, |o| {
        if buffer.is_null() && len != 0 {
            return Err(libc::EFAULT);
        }
        let slice: &[u8] = if len == 0 {
            &[]
        } else {
            // SAFETY: the caller's contract.
            unsafe { std::slice::from_raw_parts(buffer.cast(), len) }
        };
        o.write_one(fd, slice)
    }))
}

/// # Safety
/// `iov` points to `count` iovecs of readable buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_writev(
    fd: c_int,
    iov: *const libc::iovec,
    count: c_int,
) -> isize {
    let _errno = KeepErrno::new();
    ret_size(on_owner(false, |o| {
        // SAFETY: the caller's contract.
        unsafe { writev(o, fd, iovecs(iov, count)?) }
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_shutdown(fd: c_int, how: c_int) -> c_int {
    ret(with_owner(|o| o.shutdown(fd, how)))
}

#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_close(fd: c_int) -> c_int {
    ret(with_owner(|o| o.close(fd)))
}

/// # Safety
/// `value` points to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_setsockopt(
    fd: c_int,
    level: c_int,
    name: c_int,
    value: *const c_void,
    len: libc::socklen_t,
) -> c_int {
    ret(with_owner(|o| {
        if (level, name) == (libc::SOL_SOCKET, libc::SO_LINGER) {
            // Linux's sk_setsockopt: an int's length and its copy first, then
            // struct linger's length.
            let linger = if (len as usize) < size_of::<c_int>() {
                Err(libc::EINVAL)
            } else if value.is_null() {
                Err(libc::EFAULT)
            } else if (len as usize) < size_of::<libc::linger>() {
                Err(libc::EINVAL)
            } else {
                // SAFETY: at least sizeof(struct linger) readable bytes.
                let l = unsafe { std::ptr::read_unaligned(value.cast::<libc::linger>()) };
                Ok([l.l_onoff, l.l_linger])
            };
            return o.set_linger(fd, linger);
        }
        if level == libc::SOL_SOCKET
            && let Some(direction) = owner::Direction::of(name)
        {
            // do_sock_setsockopt's negative optlen (net/socket.c:2308), then
            // sk_setsockopt's int length and its copy (net/core/sock.c:1190,
            // :1193).
            let size = if (len as c_int) < size_of::<c_int>() as c_int {
                Err(libc::EINVAL)
            } else if value.is_null() {
                Err(libc::EFAULT)
            } else {
                // SAFETY: at least sizeof(int) readable bytes.
                Ok(unsafe { std::ptr::read_unaligned(value.cast::<c_int>()) })
            };
            return o.set_buffer(fd, direction, size);
        }
        let value = if !value.is_null() && len as usize >= size_of::<c_int>() {
            // SAFETY: at least sizeof(int) readable bytes.
            Some(unsafe { std::ptr::read_unaligned(value.cast::<c_int>()) })
        } else {
            None
        };
        o.setsockopt(fd, level, name, value)
    }))
}

/// Copy an option's value `bytes` out as Linux's sk_getsockopt does
/// (net/core/sock.c:1706-1709, :2093-2100): a negative *len is EINVAL, a
/// longer one is cut to the value's length, a shorter one cuts the value;
/// *len is set to what was copied.
///
/// # Safety
/// `len` is NULL or readable and writable; `value` is NULL or has *len
/// writable bytes.
unsafe fn copy_option(
    bytes: &[u8],
    value: *mut c_void,
    len: *mut libc::socklen_t,
) -> owner::Result<i32> {
    if len.is_null() {
        return Err(libc::EFAULT);
    }
    // SAFETY: `len` is readable.
    let requested = unsafe { *len } as c_int;
    if requested < 0 {
        return Err(libc::EINVAL);
    }
    let n = (requested as usize).min(bytes.len());
    if n > 0 && value.is_null() {
        return Err(libc::EFAULT);
    }
    // SAFETY: `value` has *len >= n writable bytes, and `len` is writable.
    unsafe {
        if n > 0 {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), value.cast::<u8>(), n);
        }
        *len = n as libc::socklen_t;
    }
    Ok(0)
}

/// # Safety
/// `value` points to *len writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_getsockopt(
    fd: c_int,
    level: c_int,
    name: c_int,
    value: *mut c_void,
    len: *mut libc::socklen_t,
) -> c_int {
    ret(with_owner(|o| {
        if (level, name) == (libc::SOL_SOCKET, libc::SO_LINGER) {
            let linger = o.linger_of(fd)?;
            let bytes: Vec<u8> = linger.iter().flat_map(|v| v.to_ne_bytes()).collect();
            // SAFETY: the caller's.
            return unsafe { copy_option(&bytes, value, len) };
        }
        if level == libc::SOL_SOCKET
            && let Some(direction) = owner::Direction::of(name)
        {
            let size = o.buffer_of(fd, direction)?;
            // SAFETY: the caller's.
            return unsafe { copy_option(&size.to_ne_bytes(), value, len) };
        }
        if value.is_null() || len.is_null() {
            return Err(libc::EFAULT);
        }
        // SAFETY: `len` is readable.
        if (unsafe { *len } as usize) < size_of::<c_int>() {
            return Err(libc::EINVAL);
        }
        let result = o.getsockopt(fd, level, name)?;
        // SAFETY: at least sizeof(int) writable bytes, and `len` writable.
        unsafe {
            std::ptr::write_unaligned(value.cast::<c_int>(), result);
            *len = size_of::<c_int>() as libc::socklen_t;
        }
        Ok(0)
    }))
}

/// # Safety
/// `address` points to *len writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_getsockname(
    fd: c_int,
    address: *mut libc::sockaddr,
    len: *mut libc::socklen_t,
) -> c_int {
    ret(with_owner(|o| {
        if address.is_null() || len.is_null() {
            return Err(libc::EFAULT);
        }
        let local = o.sockname(fd)?;
        // SAFETY: the caller's contract.
        unsafe { write_address(local, address, len) }?;
        Ok(0)
    }))
}

/// # Safety
/// `address` points to *len writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_getpeername(
    fd: c_int,
    address: *mut libc::sockaddr,
    len: *mut libc::socklen_t,
) -> c_int {
    ret(with_owner(|o| {
        if address.is_null() || len.is_null() {
            return Err(libc::EFAULT);
        }
        let peer = o.peername(fd)?;
        // SAFETY: the caller's contract.
        unsafe { write_address(peer, address, len) }?;
        Ok(0)
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_get_nonblocking(fd: c_int) -> c_int {
    ret(with_owner(|o| o.nonblocking(fd)))
}

#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_set_nonblocking(fd: c_int, on: c_int) -> c_int {
    ret(with_owner(|o| o.set_nonblocking(fd, on != 0)))
}

// =============================================================================
// epoll
// =============================================================================

#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_epoll_create() -> c_int {
    ret(with_owner(|o| o.epoll_create()))
}

/// # Safety
/// `event` points to a readable epoll_event, or is NULL for EPOLL_CTL_DEL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_epoll_ctl(
    epfd: c_int,
    op: c_int,
    fd: c_int,
    event: *mut libc::epoll_event,
) -> c_int {
    ret(with_owner(|o| {
        let event = if event.is_null() {
            None
        } else {
            // SAFETY: the caller's contract; epoll_event is packed.
            let event = unsafe { std::ptr::read_unaligned(event) };
            Some((event.events, event.u64))
        };
        o.epoll_ctl(epfd, op, fd, event)
    }))
}

/// # Safety
/// `events` points to `max` writable epoll_events.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_epoll_wait(
    epfd: c_int,
    events: *mut libc::epoll_event,
    max: c_int,
    timeout_ms: c_int,
) -> c_int {
    ret(with_owner(|o| {
        let Ok(max) = usize::try_from(max) else {
            return Err(libc::EINVAL);
        };
        if events.is_null() && max != 0 {
            return Err(libc::EFAULT);
        }
        let ready = o.epoll_wait(epfd, max, timeout_ms)?;
        for (i, &(mask, data)) in ready.iter().enumerate() {
            // SAFETY: i < max writable epoll_events.
            unsafe {
                std::ptr::write_unaligned(
                    events.add(i),
                    libc::epoll_event {
                        events: mask,
                        u64: data,
                    },
                )
            };
        }
        Ok(ready.len() as c_int)
    }))
}

/// Drive the calling owner's Network once.
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_sync() -> c_int {
    ret(with_owner(|o| o.sync()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ntcp_native::{ConnId, Event, ListenerId, RecordKey, RecordTarget};
    use std::cell::{Cell, RefCell};
    use std::net::SocketAddr;
    use std::rc::Rc;

    /// The Networks of the owners of `config` on the loopback link, all
    /// members of one group, and that group.
    fn owners_built(config: &Config, limits: BufferLimits) -> (Arc<Group>, Vec<Built>) {
        let group = group(config, None);
        let network = || network_config(config, config.address);
        let largest = largest_buffers(config, limits, network().tcp.buffers());
        let built = memberships(config, Arc::clone(&group), None)
            .unwrap()
            .iter()
            .map(|member| {
                let now = owner::monotonic_ns();
                build(network(), Wire(wire()), member, now, None, largest).unwrap()
            })
            .collect();
        (group, built)
    }

    /// The group of the owners of `config`, on the loopback link.
    fn group(config: &Config, cap: Option<GroupMemory>) -> Arc<Group> {
        let ownership = software_ownership(config.owners);
        Group::new(ownership, config.owners, LOOPBACK_INBOX, config, cap)
    }

    fn wire() -> std::os::unix::net::UnixDatagram {
        let (near, _) = std::os::unix::net::UnixDatagram::pair().unwrap();
        near.set_nonblocking(true).unwrap();
        near
    }

    /// The (send, receive) octets an owner's limit is worked out for where a
    /// test's subject is another.
    const FULL: (usize, usize) = (65536, 65536);

    #[test]
    fn an_owners_limit_is_ntcps_for_its_connections_with_full_buffers_and_the_group_has_the_sum() {
        const KIB: usize = 1 << 10;
        const MIB: usize = 1 << 20;
        let limits = |rmem_max: usize, wmem_max: usize| BufferLimits {
            rmem_max: rmem_max as u32,
            wmem_max: wmem_max as u32,
            source: "config",
        };
        let sized = r#", "send_capacity": 65536, "receive_capacity": 131072"#;
        for (owners, mtu, connections, extra, limits, send, receive) in [
            // The configured capacities, whatever a socket could ask for.
            (1, 1500, 256, sized, limits(MIB, MIB), 64 * KIB, 128 * KIB),
            (4, 9000, 1024, sized, limits(MIB, MIB), 64 * KIB, 128 * KIB),
            // Without them what ntcp tunes up to, 4 and 32 MiB, ...
            (1, 1500, 16, "", limits(212_992, 212_992), 4 * MIB, 32 * MIB),
            // ... or what SO_SNDBUF, doubled, and SO_RCVBUF can lock.
            (2, 1500, 16, "", limits(MIB, 16 * MIB), 32 * MIB, 32 * MIB),
            // SPDK's 16 I/O queue pairs, with room for one admin queue each.
            (
                1,
                1500,
                32,
                "",
                limits(32 * MIB, 16 * MIB),
                32 * MIB,
                32 * MIB,
            ),
            (
                1,
                9000,
                32,
                "",
                limits(32 * MIB, 16 * MIB),
                32 * MIB,
                32 * MIB,
            ),
            (1, 1500, 16, "", limits(64 * MIB, MIB), 4 * MIB, 64 * MIB),
        ] {
            let what = format!("{owners} x {connections} at {mtu}{extra} {limits:?}");
            let config = Config::parse(&format!(
                r#"{{"io": "loopback-pair", "address": "198.18.0.1", "owners": {owners},
                    "peer": "198.18.0.2", "prefix_len": 24, "mtu": {mtu},
                    "max_connections": {connections}{extra}}}"#
            ))
            .unwrap();
            let full =
                NetworkConfig::memory_for(mtu, connections, send, receive, &Wire(wire())).unwrap();
            // A sole owner has no inbox.
            let inbox = if owners == 1 { 0 } else { 1025 * mtu as usize };
            let limit = full + 2 * inbox + (2 << 20);
            let (group, built) = owners_built(&config, limits);
            for owner in &built {
                let memory = owner.buffers.memory;
                assert_eq!(memory.high, limit, "{what}");
                // Not even memory pressure's end is within what they hold.
                assert!(memory.low > connections * (send + receive), "{what}");
                assert!(owner.floor < memory.low, "{what}");
            }
            let own = built[0].buffers.memory;
            let memory = group.flows(own).unwrap().buffer_memory().buffer_memory();
            assert_eq!(
                (memory.low, memory.pressure, memory.high),
                (own.low * owners, own.pressure * owners, limit * owners),
                "{what}"
            );
        }
    }

    #[cfg(feature = "dpdk")]
    #[test]
    fn residence_counts_each_connections_timestamp_records_in_the_limit() {
        let config = Config::parse(
            r#"{"io": "loopback-pair", "address": "198.18.0.1", "owners": 1, "peer": "198.18.0.2",
                "prefix_len": 24, "mtu": 1500, "max_connections": 8, "residence": true}"#,
        )
        .unwrap();
        let (_, owners) = owners_built(&config, LIMITS);
        let network = network_config(&config, config.address);
        let records = network
            .tcp
            .connection_charge(network.tx_timestamp_phases, network.rx_timestamp_ranges)
            .unwrap()
            - network.tcp.connection_charge(0, 0).unwrap();
        assert!(records > 0);
        let full = NetworkConfig::memory_for(1500, 8, 4 << 20, 32 << 20, &Wire(wire())).unwrap();
        assert_eq!(
            owners[0].buffers.memory.high,
            full + 2 * (8 * records + status::MEMORY_BATCH)
        );
    }

    #[test]
    fn an_owner_whose_part_the_groups_limit_does_not_hold_does_not_start() {
        let config = Config::parse(
            r#"{"io": "loopback-pair", "address": "198.18.0.1", "owners": 2, "peer": "198.18.0.2",
                "prefix_len": 24, "mtu": 1500, "max_connections": 8}"#,
        )
        .unwrap();
        let group = group(&config, None);
        let own = |high| ntcp::BufferMemory {
            low: 1,
            pressure: 2,
            high,
        };
        // The first owner's sets the group's, which holds as much or less.
        assert!(group.flows(own(64 << 20)).is_ok());
        assert!(group.flows(own(64 << 20)).is_ok() && group.flows(own(1 << 20)).is_ok());
        let Err((errno, why)) = group.flows(own((64 << 20) + 1)) else {
            panic!("a part that the group's limit does not hold");
        };
        assert_eq!(errno, libc::EINVAL);
        assert!(
            why.contains("is 134217728 bytes, but 134217730 are needed: 67108865 for each of 2"),
            "{why}"
        );
    }

    #[test]
    fn queues_with_different_tx_chunks_report_the_first_owners_allowance() {
        // Model the capacities of a zero-copy queue and one that fell back
        // to heap TX. Both sources recycle 64 chunks. No packets move.
        #[derive(Clone, Copy)]
        struct Queue(usize);
        impl ntcp_io::PacketIo for Queue {
            fn layer(&self) -> ntcp_io::PacketLayer {
                ntcp_io::PacketLayer::Ethernet
            }
            fn receive(&mut self, _: &mut [u8]) -> std::io::Result<Option<usize>> {
                unreachable!()
            }
            fn transmit(&mut self, _: &[u8]) -> std::io::Result<ntcp_io::TxOutcome> {
                unreachable!()
            }
            fn tx_chunk_source(&self) -> Box<dyn ntcp_io::TxChunkSource> {
                Box::new(ntcp_io::HeapChunkSource::new(self.0))
            }
            fn rx_frame_truesize(&self) -> Option<u32> {
                Some(2368)
            }
            fn fast_path_burst_supported(&self) -> bool {
                true
            }
        }
        impl engine::Backend for Queue {
            fn wait_fd(&self) -> Option<std::os::fd::RawFd> {
                None
            }
        }

        let config = Config::parse(
            r#"{"io": "loopback-pair", "address": "198.18.0.1", "owners": 2, "peer": "198.18.0.2",
                "prefix_len": 24, "mtu": 1500, "max_connections": 1024,
                "send_capacity": 65536, "receive_capacity": 65536}"#,
        )
        .unwrap();
        let mut network = network_config(&config, config.address);
        network.link = ntcp_native::Link::Ethernet {
            local_mac: [2, 0, 0, 0, 0, 1],
            next_hop: ntcp_native::EthernetNextHop::Fixed([2, 0, 0, 0, 0, 2]),
        };
        let queues = [
            Queue(64 << 10),
            Queue(ntcp_io::HeapChunkSource::DEFAULT_CHUNK_SIZE),
        ];
        let n = config.max_connections;
        let floors = queues.map(|q| network.buffer_budget(n, &q).unwrap());
        let required = queues.map(|q| {
            let mut tcp = network.tcp.clone();
            let full = NetworkConfig::memory_for(network.mtu, n, FULL.0, FULL.1, &q).unwrap();
            let inbox = (LOOPBACK_INBOX + 1) * packet_bytes(&config);
            tcp.max_buffer_bytes = full + 2 * (inbox + status::MEMORY_BATCH);
            tcp.buffer_memory()
        });
        assert!(required[0].high > required[1].high);
        assert_ne!(floors[0], floors[1]);

        for first in [0, 1] {
            let group = group(&config, None);
            let members = memberships(&config, Arc::clone(&group), None).unwrap();
            let path =
                std::env::temp_dir().join(format!("ntcp-mux-queues-{}.json", std::process::id()));
            let (status, _writer) =
                Status::unstarted(path.clone(), Map::new(), &[config.address; 2], None).unwrap();
            let start = |i: usize| -> Result<Built, (i32, String)> {
                let built = build(network.clone(), queues[i], &members[i], 0, None, FULL)?;
                assert_eq!(built.buffers.memory, required[i]);
                status
                    .running(
                        i,
                        built.floor,
                        built.memory,
                        status::tcp_segmentation(built.tcp_segmentation),
                        status::buffers(built.buffers),
                        built.rx_frame_budget,
                        built.net.fast_path_supported(),
                    )
                    .unwrap();
                Ok(built)
            };
            let read =
                || -> Value { serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap() };
            let _one = start(first).unwrap();
            let allowance = required[first];
            let before = read();
            assert_eq!(before["buffer_memory"], status::buffer_memory(allowance));
            assert_eq!(before["members"][first]["max_buffer_bytes"], allowance.high);
            assert_eq!(before["members"][first]["buffer_floor"], floors[first]);
            let second = 1 - first;
            if first == 0 {
                let _two = start(second).unwrap();
                let after = read();
                assert_eq!(after["buffer_memory"], before["buffer_memory"]);
                for (i, floor) in floors.iter().enumerate() {
                    assert_eq!(after["members"][i]["max_buffer_bytes"], allowance.high);
                    assert_eq!(after["members"][i]["buffer_floor"], *floor);
                }
            } else {
                let Err((errno, why)) = start(second) else {
                    panic!("the larger queue exceeded the first owner's allowance");
                };
                assert_eq!(errno, libc::EINVAL);
                assert!(why.contains("set by the first to start"), "{why}");
                assert_eq!(read(), before);
            }
            let saved = group.flows.lock().unwrap();
            let total = saved.as_ref().unwrap().limits().buffer_memory;
            assert_eq!(total.high, 2 * allowance.high);
            assert_eq!(total.low, 2 * allowance.low);
            assert_eq!(total.pressure, 2 * allowance.pressure);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn a_limit_that_overflows_ends_the_start_and_says_of_what() {
        let config = Config::parse(
            r#"{"io": "loopback-pair", "address": "198.18.0.1", "owners": 1, "peer": "198.18.0.2",
                "prefix_len": 24, "mtu": 1500, "max_connections": 8}"#,
        )
        .unwrap();
        let members = memberships(&config, group(&config, None), None).unwrap();
        let network = network_config(&config, config.address);
        let largest = (usize::MAX, 65536);
        let Err((errno, why)) = build(network, Wire(wire()), &members[0], 0, None, largest) else {
            panic!("a limit of a sum that overflows");
        };
        assert_eq!(errno, libc::EINVAL);
        assert!(
            why.contains("no limit for the buffer memory of 8 connections")
                && why.contains(&format!("{} octets to send and 65536", usize::MAX)),
            "{why}"
        );
    }

    #[test]
    fn a_tests_cap_below_every_owners_floor_fails_loudly() {
        // tcp_init_mem's of 24 GiB: the group's, and every owner's.
        let group = GroupMemory::of(24 << 30);
        let high = 2_415_919_104;
        assert_eq!(
            group.thresholds,
            ntcp::BufferMemory {
                low: 1_207_959_552,
                pressure: 1_610_612_736,
                high,
            }
        );
        // An exact fit is enough.
        assert_eq!(group.admit(2, high / 2, 8), Ok(()));
        let short = group.admit(2, high / 2 + 1, 8).unwrap_err();
        assert!(
            short.contains(&format!("{high} bytes"))
                && short.contains(&format!("below the {} their 2 x 8", (high / 2 + 1) * 2)),
            "{short}"
        );
        let product = group.admit(usize::MAX, 2, 1).unwrap_err();
        assert!(product.contains("buffer floor overflow"), "{product}");
    }

    /// The Window Scale option (kind 3) of the IPv4 TCP segment `packet`.
    fn window_scale_option(packet: &[u8]) -> Option<u8> {
        let tcp = &packet[usize::from(packet[0] & 0x0f) * 4..];
        let options = &tcp[20..usize::from(tcp[12] >> 4) * 4];
        let mut at = 0;
        while at < options.len() {
            match options[at] {
                0 => return None,
                1 => at += 1,
                3 => return Some(options[at + 2]),
                _ => at += usize::from(options[at + 1]),
            }
        }
        None
    }

    /// The Maximum Segment Size option (kind 2) of the IPv4 TCP segment
    /// `packet`.
    fn mss_option(packet: &[u8]) -> Option<u16> {
        let tcp = &packet[usize::from(packet[0] & 0x0f) * 4..];
        let options = &tcp[20..usize::from(tcp[12] >> 4) * 4];
        let mut at = 0;
        while at < options.len() {
            match options[at] {
                0 => return None,
                1 => at += 1,
                2 => return Some(u16::from_be_bytes([options[at + 2], options[at + 3]])),
                _ => at += usize::from(options[at + 1]),
            }
        }
        None
    }

    #[test]
    fn the_status_writer_runs_on_the_housekeeping_cpus_or_the_callers_less_the_owners() {
        const BASE: &str = r#"{"io": "loopback-pair", "address": "198.18.0.1", "owners": 1,
            "peer": "198.18.0.2", "prefix_len": 24, "mtu": 1500, "max_connections": 8"#;
        let config = |extra: &str| Config::parse(&format!("{BASE}{extra}}}")).unwrap();
        // Named: exactly those, whatever the caller's.
        let named = config(r#", "cpus": [3, 4], "housekeeping_cpus": [0]"#);
        assert_eq!(housekeeping_cpus(&named, &[3, 4]), Ok(vec![0]));
        // Not named: the caller's less the owners'.
        let pinned = config(r#", "cpus": [3, 4]"#);
        assert_eq!(housekeeping_cpus(&pinned, &[0, 3, 4, 5]), Ok(vec![0, 5]));
        assert_eq!(housekeeping_cpus(&config(""), &[3, 4]), Ok(vec![3, 4]));
        // The caller runs on the owners' CPUs alone: refused, naming the key.
        let (errno, why) = housekeeping_cpus(&pinned, &[3, 4]).unwrap_err();
        assert_eq!(errno, libc::EINVAL);
        assert!(why.contains("\"housekeeping_cpus\""), "{why}");
    }

    #[test]
    fn the_configurations_autocorking_is_ntcps_tcp_autocorking_and_named_in_the_status() {
        const BASE: &str = r#"{"io": "loopback-pair", "address": "198.18.0.1", "owners": 1,
            "peer": "198.18.0.2", "prefix_len": 24, "mtu": 1500, "max_connections": 8"#;
        for (extra, on) in [("", true), (r#", "autocorking": false"#, false)] {
            let config = Config::parse(&format!("{BASE}{extra}}}")).unwrap();
            assert_eq!(config.autocorking, on);
            assert_eq!(network_config(&config, config.address).tcp.autocorking, on);
        }
    }

    #[test]
    fn configured_capacities_replace_both_initial_sizes_and_ceilings() {
        let config = Config::parse(
            r#"{"io":"loopback-pair", "address":"198.18.0.1", "owners":1, "peer":"198.18.0.2",
                "prefix_len":24, "mtu":1500, "max_connections":8,
                "send_capacity":32768, "receive_capacity":131072}"#,
        )
        .unwrap();
        let buffers = network_config(&config, config.address).tcp.buffers();
        assert_eq!((buffers.send.initial, buffers.send.max), (32768, 32768));
        assert_eq!(
            (buffers.receive.initial, buffers.receive.max),
            (131072, 131072)
        );
    }

    #[test]
    fn the_connection_mss_is_ntcps_derivation_the_mtu_less_the_ipv4_and_tcp_headers() {
        let at = |mtu: u16| {
            let config = Config::parse(&format!(
                r#"{{"io": "loopback-pair", "address": "198.18.0.1", "owners": 1,
                    "peer": "198.18.0.2", "prefix_len": 24, "mtu": {mtu},
                    "max_connections": 8}}"#
            ))
            .unwrap();
            network_config(&config, config.address).tcp.connection.mss
        };
        // NetworkConfig::new's IPv4 send MSS, which network_config keeps.
        assert_eq!(at(576), 536);
        assert_eq!(at(1400), 1360);
        assert_eq!(at(1500), 1460);
        assert_eq!(at(1501), 1461);
        assert_eq!(at(9000), 8960);
        assert_eq!(at(9216), 9176);
    }

    #[test]
    fn a_dpdk_owner_without_a_frame_budget_is_refused() {
        // ntcp's F of 4 queues at the default geometry: 16383 - 1024 -
        // 2 x 1024 - 384 x 4.
        assert_eq!(held_frame_budget(Some(11_775), 16383), Ok(11_775));
        assert_eq!(held_frame_budget(Some(1), 4096), Ok(1));
        // 4095 mbufs leave none past the rings and caches.
        let refused = held_frame_budget(Some(0), 4095).unwrap_err();
        assert!(
            refused.contains("rx_frame_budget Some(0) of 4095 mbufs per queue"),
            "{refused}"
        );
        // A queue that copies (no budget) is refused alike.
        let refused = held_frame_budget(None, 16383).unwrap_err();
        assert!(refused.contains("rx_frame_budget None"), "{refused}");
    }

    #[test]
    fn an_owner_takes_ntcps_buffer_defaults_and_its_syn_offers_the_recorded_window_scale() {
        let config = Config::parse(
            r#"{"io": "loopback-pair", "address": "198.18.0.1", "owners": 1, "peer": "198.18.0.2",
                "prefix_len": 24, "mtu": 1500, "max_connections": 8}"#,
        )
        .unwrap();
        let members = memberships(&config, group(&config, None), None).unwrap();
        let (near, far) = std::os::unix::net::UnixDatagram::pair().unwrap();
        near.set_nonblocking(true).unwrap();
        far.set_nonblocking(true).unwrap();
        let now = owner::monotonic_ns();
        let Built {
            mut net,
            buffers,
            rx_frame_budget,
            ..
        } = build(
            network_config(&config, config.address),
            Wire(near),
            &members[0],
            now,
            None,
            FULL,
        )
        .unwrap();
        // NetworkConfig::new's, untouched: autotuning up to 4 MiB of send
        // and 32 MiB of receive (ntcp a0b81eed crates/adapters/ntcp-native/
        // src/config.rs:297-298), not the guest's tcp_wmem and tcp_rmem,
        // which the shim does not read.
        let recorded = status::buffers(buffers);
        assert_eq!(
            recorded,
            json!({"send": {"min": 4096, "initial": 65536, "max": 4194304, "tuned": true},
                   "receive": {"min": 4096, "initial": 65536, "max": 33554432,
                               "tuned": true},
                   "window_scale": 10})
        );
        // The loopback link copies what it receives: no frame budget.
        assert_eq!(rx_frame_budget, None);
        net.connect_with(
            "198.18.0.2:7000".parse().unwrap(),
            ntcp_native::ConnectOptions::default(),
        )
        .unwrap();
        net.drive(now, ntcp_native::WorkBudget::new(64, 64, 64, 64))
            .unwrap();
        let mut packet = [0u8; 2048];
        let len = far.recv(&mut packet).expect("the SYN");
        let packet = &packet[..len];
        assert_eq!(packet[9], 6, "not TCP");
        let flags = packet[usize::from(packet[0] & 0x0f) * 4 + 13];
        assert_eq!(flags & 0x12, 0x02, "not a SYN");
        assert_eq!(
            window_scale_option(packet).map(u64::from),
            recorded["window_scale"].as_u64()
        );
    }

    #[test]
    fn an_owners_network_tells_its_next_deadline_the_syns_retransmission_once_it_left() {
        let config = Config::parse(
            r#"{"io": "loopback-pair", "address": "198.18.0.1", "owners": 1, "peer": "198.18.0.2",
                "prefix_len": 24, "mtu": 1500, "max_connections": 8}"#,
        )
        .unwrap();
        let members = memberships(&config, group(&config, None), None).unwrap();
        let (near, far) = std::os::unix::net::UnixDatagram::pair().unwrap();
        near.set_nonblocking(true).unwrap();
        far.set_nonblocking(true).unwrap();
        let now = owner::monotonic_ns();
        let Built { mut net, .. } = build(
            network_config(&config, config.address),
            Wire(near),
            &members[0],
            now,
            None,
            FULL,
        )
        .unwrap();
        let budget = ntcp_native::WorkBudget::new(64, 64, 64, 64);
        net.drive(now, budget).unwrap();
        // Nothing open: nothing due (only input or a call gives it work).
        assert_eq!(net.next_deadline(), None);
        net.connect_with(
            "198.18.0.2:7000".parse().unwrap(),
            ntcp_native::ConnectOptions::default(),
        )
        .unwrap();
        // The connect queued a SYN a drive sends: due now.
        assert_eq!(net.next_deadline(), Some(now));
        // Drive until a drive leaves no more work (then nothing is due at
        // once), at most a few: the SYN goes out.
        let mut drives = Vec::new();
        for tick in 1..=4 {
            let report = net.drive(now + tick * 1_000, budget).unwrap();
            drives.push((report, net.next_deadline()));
            if !report.more_work {
                break;
            }
        }
        let (last, _) = drives.last().unwrap();
        let offsets: Vec<_> = drives
            .iter()
            .map(|(r, d)| (r.transmitted, r.more_work, d.map(|d| d as i64 - now as i64)))
            .collect();
        assert!(!last.more_work, "{offsets:?}");
        let at = now + drives.len() as u64 * 1_000;
        let mut packet = [0u8; 2048];
        far.recv(&mut packet).expect("the SYN");
        // Sent and unanswered: its retransmission, RFC 6298's initial RTO
        // of 1 s (ntcp's, as Linux's TCP_TIMEOUT_INIT), a tick in the
        // owner's nanoseconds.
        let deadline = net.next_deadline().expect("the SYN's retransmission");
        assert!(
            (at + 900_000_000..=at + 1_100_000_000).contains(&deadline),
            "{} {offsets:?}",
            deadline - now
        );
    }

    /// The ones' complement sum of `bytes` (RFC 1071), as IPv4 and ICMP
    /// headers carry it.
    fn internet_checksum(bytes: &[u8]) -> u16 {
        let mut sum: u32 = bytes
            .chunks(2)
            .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn an_owner_answers_an_echo_request_and_its_counters_name_the_icmp_it_sent() {
        let config = Config::parse(
            r#"{"io": "loopback-pair", "address": "198.18.0.1", "owners": 1, "peer": "198.18.0.2",
                "prefix_len": 24, "mtu": 1500, "max_connections": 8}"#,
        )
        .unwrap();
        // ntcp 401e56c4 charges the owner's ICMP output queue to its budget:
        // NetworkConfig::new's 64 messages of 160 B of slots each, 10,240 B
        // for any number of connections. The buffers a message is built in
        // count too (NetworkConfig::fixed_stores), 4,520 B: 1,480 of message,
        // 40 of header and 1,500 for the packet it quotes, and a frame of the
        // MTU's 1,500.
        let (wire, _) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let wire = Wire(wire);
        let mut quiet = network_config(&config, config.address);
        assert_eq!(quiet.icmp_output_messages, 64);
        let with = quiet.buffer_budget(8, &wire).unwrap();
        quiet.icmp_output_messages = 0;
        assert_eq!(
            with - quiet.buffer_budget(8, &wire).unwrap(),
            10_240 + 4_520
        );
        let members = memberships(&config, group(&config, None), None).unwrap();
        let (near, far) = std::os::unix::net::UnixDatagram::pair().unwrap();
        near.set_nonblocking(true).unwrap();
        far.set_nonblocking(true).unwrap();
        let now = owner::monotonic_ns();
        let Built { mut net, .. } = build(
            network_config(&config, config.address),
            Wire(near),
            &members[0],
            now,
            None,
            FULL,
        )
        .unwrap();
        let named = |net: &dyn Engine| {
            let value = status::counters(&net.stack_counters(), &net.icmp_counters());
            [
                "icmp_echo_replies",
                "icmp_errors",
                "icmp_dropped",
                "icmp_unauthorized_routes",
                "icmp_unsent",
                "icmp_rate_limited_global",
                "icmp_rate_limited_host",
            ]
            .map(|name| value[name].as_u64().unwrap())
        };
        assert_eq!(named(&*net), [0; 7]);
        // An Echo Request from the peer, 198.18.0.2 to 198.18.0.1, with 4
        // bytes of data.
        let mut request = vec![
            0x45, 0, 0, 32, 0x12, 0x34, 0, 0, 64, 1, 0, 0, 198, 18, 0, 2, 198, 18, 0, 1,
        ];
        let header = internet_checksum(&request);
        request[10..12].copy_from_slice(&header.to_be_bytes());
        let mut echo = vec![8, 0, 0, 0, 0xab, 0xcd, 0, 1, 1, 2, 3, 4];
        let sum = internet_checksum(&echo);
        echo[2..4].copy_from_slice(&sum.to_be_bytes());
        request.extend_from_slice(&echo);
        far.send(&request).unwrap();
        let budget = ntcp_native::WorkBudget::new(64, 64, 64, 64);
        let mut reply = [0u8; 2048];
        let mut len = None;
        for tick in 1..=10 {
            net.drive(now + tick * 1_000_000, budget).unwrap();
            if let Ok(n) = far.recv(&mut reply) {
                len = Some(n);
                break;
            }
        }
        let reply = &reply[..len.expect("no Echo Reply")];
        let ihl = usize::from(reply[0] & 0x0f) * 4;
        assert_eq!(
            (reply[9], &reply[12..20]),
            (1, &[198, 18, 0, 1, 198, 18, 0, 2][..])
        );
        // Type 0 (Echo Reply), the request's identifier, sequence and data.
        assert_eq!(reply[ihl], 0);
        assert_eq!(&reply[ihl + 4..], &echo[4..]);
        assert_eq!(named(&*net), [1, 0, 0, 0, 0, 0, 0]);
    }

    const CONNECTIONS: usize = 4;

    /// An owner at `address` on `wire`, one end of the loopback engine's
    /// link, of CONNECTIONS connections, whose buffer budget is ntcp's floor
    /// of the `opens` it opens and `headroom`, and whose memory pressure
    /// begins (and low threshold lies) at that cap: a send limit expands
    /// with cwnd until the cap itself refuses its ring, where the default
    /// thresholds (tcp_mem[0] at half the cap) would stop the expansion
    /// first.
    fn owner(
        address: Ipv4Addr,
        wire: std::os::unix::net::UnixDatagram,
        opens: usize,
        headroom: usize,
    ) -> Owner {
        owner_limited(address, wire, opens, headroom, LIMITS)
    }

    /// The guest's net.core.rmem_max and wmem_max (Linux 6.12's defaults).
    const LIMITS: BufferLimits = BufferLimits {
        rmem_max: 212_992,
        wmem_max: 212_992,
        source: "config",
    };

    /// `owner` with SO_RCVBUF and SO_SNDBUF clamped to `limits`.
    fn owner_limited(
        address: Ipv4Addr,
        wire: std::os::unix::net::UnixDatagram,
        opens: usize,
        headroom: usize,
        limits: BufferLimits,
    ) -> Owner {
        owner_wrapped(address, wire, opens, headroom, limits, |net| Box::new(net))
    }

    /// `owner_limited` over `wrap` of its Network.
    fn owner_over(
        address: Ipv4Addr,
        wire: std::os::unix::net::UnixDatagram,
        opens: usize,
        headroom: usize,
        limits: BufferLimits,
        wrap: impl FnOnce(Box<dyn engine::Engine>) -> Box<dyn engine::Engine>,
    ) -> Owner {
        owner_wrapped(address, wire, opens, headroom, limits, |net| {
            wrap(Box::new(net))
        })
    }

    /// `owner_limited` on the engine `wrap` makes of its Network.
    fn owner_wrapped(
        address: Ipv4Addr,
        wire: std::os::unix::net::UnixDatagram,
        opens: usize,
        headroom: usize,
        limits: BufferLimits,
        wrap: impl FnOnce(Network<Wire>) -> Box<dyn Engine>,
    ) -> Owner {
        let mut network = NetworkConfig::new(IpAddr::V4(address), 1500, 0);
        network.tcp.max_connections = CONNECTIONS;
        network.tcp.connection.timebase.units_per_second = 1_000_000_000;
        network.ephemeral_ports = owner::CONNECT_PORTS;
        owner_on(network, address, wire, opens, headroom, limits, wrap)
    }

    /// `owner_wrapped` over `network`, of CONNECTIONS connections.
    fn owner_on(
        mut network: NetworkConfig,
        address: Ipv4Addr,
        wire: std::os::unix::net::UnixDatagram,
        opens: usize,
        headroom: usize,
        limits: BufferLimits,
        wrap: impl FnOnce(Network<Wire>) -> Box<dyn Engine>,
    ) -> Owner {
        let wire = Wire(wire);
        let cap = network.buffer_budget(opens, &wire).unwrap() + headroom;
        network.tcp.max_buffer_bytes = cap;
        network.tcp.buffer_pressure_bytes = Some(cap);
        network.tcp.buffer_low_bytes = Some(cap - 1);
        let now = owner::monotonic_ns();
        let buffers = limits.socket_buffers(network.tcp.buffers());
        let net = Network::new(network, wire, [7; 32], now).unwrap();
        Owner::new(
            address,
            CONNECTIONS,
            buffers,
            wrap(net),
            now,
            None,
            None,
            #[cfg(feature = "poll-record")]
            Default::default(),
        )
    }

    /// Drive both owners once, without waiting.
    fn drive(a: &mut Owner, a_epoll: i32, b: &mut Owner, b_epoll: i32) {
        a.epoll_wait(a_epoll, 8, 0).unwrap();
        b.epoll_wait(b_epoll, 8, 0).unwrap();
    }

    /// Whether `epoll` reports EPOLLOUT for its one socket now.
    fn writable(owner: &mut Owner, epoll: i32) -> bool {
        owner
            .epoll_wait(epoll, 8, 0)
            .unwrap()
            .iter()
            .any(|&(events, _)| events & libc::EPOLLOUT as u32 != 0)
    }

    #[test]
    fn a_write_the_budget_refuses_is_partial_or_eagain_and_writable_again_once_the_peer_reads() {
        let (near, far) = std::os::unix::net::UnixDatagram::pair().unwrap();
        near.set_nonblocking(true).unwrap();
        far.set_nonblocking(true).unwrap();
        let (server_address, client_address) =
            (Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 18, 0, 2));
        // The server opens one connection. Room for its send ring at the
        // initial 64 KiB limit (2 bytes per byte, allocated whole at the
        // limit) and its per-segment RACK and SACK ledgers (about 9 KB for
        // 64 KiB queued), not for the ring of a send limit expanded with
        // cwnd (the 64 KiB ring stays charged beside a new one of 2 bytes
        // per byte of the new limit).
        let headroom = 2 * 65536 + 16 * 1024;
        let mut server = owner(server_address, near, 1, headroom);
        let mut client = owner(client_address, far, CONNECTIONS, CONNECTIONS * 70 * 65536);
        let stream = libc::SOCK_STREAM | libc::SOCK_NONBLOCK;
        let listener = server.socket_create(libc::AF_INET, stream, 0).unwrap();
        server
            .bind(listener, SocketAddrV4::new(server_address, 7000))
            .unwrap();
        server.listen(listener, 4).unwrap();
        let dialer = client.socket_create(libc::AF_INET, stream, 0).unwrap();
        assert_eq!(
            client.connect(dialer, SocketAddrV4::new(server_address, 7000)),
            Err(libc::EINPROGRESS)
        );
        let (server_epoll, client_epoll) = (
            server.epoll_create().unwrap(),
            client.epoll_create().unwrap(),
        );
        let both = (libc::EPOLLIN | libc::EPOLLOUT) as u32;
        client
            .epoll_ctl(client_epoll, libc::EPOLL_CTL_ADD, dialer, Some((both, 0)))
            .unwrap();
        let accepted = loop {
            drive(&mut server, server_epoll, &mut client, client_epoll);
            match server.accept(listener, libc::SOCK_NONBLOCK) {
                Ok((fd, _)) => break fd,
                Err(errno) => assert_eq!(errno, libc::EAGAIN),
            }
        };
        server
            .epoll_ctl(server_epoll, libc::EPOLL_CTL_ADD, accepted, Some((both, 0)))
            .unwrap();
        let data: Vec<u8> = (0..1 << 20).map(|i: u32| (i * 7 % 251) as u8).collect();
        let (mut sent, mut received) = (0, Vec::with_capacity(data.len()));
        let mut buffer = vec![0u8; 65536];
        let (mut partial, mut refused) = (0, 0);
        while received.len() < data.len() {
            // Write until EAGAIN. A full send buffer (the limit's room taken)
            // gives prefixes and EAGAIN as Linux's; once the limit expanded
            // with cwnd, the budget refuses what it would take to fill it, so
            // a write takes what fits (a prefix, or EAGAIN), counted as
            // throttled by memory. A prefix also lowers the limit to what the
            // connection then holds (Connection::moderate_send_in), so that
            // the EAGAIN after it is memory's too, though not counted.
            let mut cut = false;
            while sent < data.len() {
                let offered = &data[sent..data.len().min(sent + 65536)];
                let throttled = server.stack_counters().memory_throttled_writes;
                let result = server.write(accepted, &[offered]);
                let by_memory = server.stack_counters().memory_throttled_writes > throttled;
                match result {
                    Ok(n) => {
                        let n = n as usize;
                        assert!(
                            0 < n && n <= offered.len(),
                            "wrote {n} of {}",
                            offered.len()
                        );
                        sent += n;
                        assert!(!by_memory || n < offered.len(), "a whole write throttled");
                        partial += usize::from(by_memory);
                        cut = by_memory;
                    }
                    Err(errno) => {
                        assert_eq!(errno, libc::EAGAIN, "a write refused");
                        if by_memory || cut {
                            // Not writable again until the peer's ACKs
                            // free room: the client has not run since.
                            assert!(!writable(&mut server, server_epoll), "writable at once");
                            refused += 1;
                        }
                        break;
                    }
                }
            }
            // The peer reads; its ACKs make the server writable again.
            let before = received.len();
            while received.len() == before {
                drive(&mut server, server_epoll, &mut client, client_epoll);
                loop {
                    match client.read(dialer, &mut [&mut buffer]) {
                        Ok(n) if n > 0 => received.extend_from_slice(&buffer[..n as usize]),
                        Ok(_) => panic!("the server closed"),
                        Err(errno) => {
                            assert_eq!(errno, libc::EAGAIN);
                            break;
                        }
                    }
                }
            }
            if sent < data.len() {
                let mut waits = 0;
                while !writable(&mut server, server_epoll) {
                    waits += 1;
                    assert!(waits < 10_000, "the server never became writable again");
                    drive(&mut server, server_epoll, &mut client, client_epoll);
                }
            }
        }
        assert_eq!(received, data);
        assert!(
            partial > 0 && refused > 0,
            "{partial} partial writes and {refused} refused by memory"
        );
        assert_eq!(server.refusals(), owner::Refusals::default());
    }

    /// The TCP flags of the IPv4 segment `packet`.
    fn tcp_flags(packet: &[u8]) -> u8 {
        packet[usize::from(packet[0] & 0x0f) * 4 + 13]
    }

    /// The TCP payload bytes of the IPv4 segment `packet`.
    fn tcp_payload(packet: &[u8]) -> usize {
        let ip = usize::from(packet[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        total - ip - usize::from(packet[ip + 12] >> 4) * 4
    }

    /// Every packet waiting on `socket`, whole up to an IPv4 datagram's
    /// 65535 octets (a jumbo MTU's packets too).
    fn received(socket: &std::os::unix::net::UnixDatagram) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let mut buffer = vec![0u8; 65535];
        while let Ok(len) = socket.recv(&mut buffer) {
            packets.push(buffer[..len].to_vec());
        }
        packets
    }

    fn datagram_pair() -> (
        std::os::unix::net::UnixDatagram,
        std::os::unix::net::UnixDatagram,
    ) {
        let (near, far) = std::os::unix::net::UnixDatagram::pair().unwrap();
        near.set_nonblocking(true).unwrap();
        far.set_nonblocking(true).unwrap();
        (near, far)
    }

    const SERVER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
    const CLIENT: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
    const STREAM: i32 = libc::SOCK_STREAM | libc::SOCK_NONBLOCK;
    const ROOM: usize = CONNECTIONS * 70 * 65536;

    /// The SYN a nonblocking connect from a fresh socket of `client` sends,
    /// after `prepare` on that socket, read off the far end of its link.
    fn syn_of(
        client: &mut Owner,
        far: &std::os::unix::net::UnixDatagram,
        prepare: impl FnOnce(&mut Owner, i32),
    ) -> Vec<u8> {
        let fd = client.socket_create(libc::AF_INET, STREAM, 0).unwrap();
        prepare(client, fd);
        assert_eq!(
            client.connect(fd, SocketAddrV4::new(SERVER, 7000)),
            Err(libc::EINPROGRESS)
        );
        let syns: Vec<_> = received(far)
            .into_iter()
            .filter(|p| tcp_flags(p) & 0x12 == 0x02)
            .collect();
        assert_eq!(syns.len(), 1, "one SYN");
        client.close(fd).unwrap();
        syns.into_iter().next().unwrap()
    }

    #[test]
    fn a_receive_size_locked_before_connect_sets_the_syns_window_scale() {
        use owner::Direction::Receive;
        let (near, far) = datagram_pair();
        let mut client = owner(CLIENT, near, CONNECTIONS, ROOM);
        // SO_RCVBUF 212992: 425984 bytes of memory, a 212992-byte window at
        // the default scaling ratio, window scale 2, as Linux's
        // tcp_connect_init.
        let syn = syn_of(&mut client, &far, |o, fd| {
            o.set_buffer(fd, Receive, Ok(212992)).unwrap();
            assert_eq!(o.buffer_of(fd, Receive), Ok(425984));
        });
        assert_eq!(window_scale_option(&syn), Some(2));
        // Linux's floor (SOCK_MIN_RCVBUF, 2304 of memory) reaches the SYN
        // too: a 1152-byte window needs no scaling.
        let syn = syn_of(&mut client, &far, |o, fd| {
            o.set_buffer(fd, Receive, Ok(1)).unwrap();
            assert_eq!(o.buffer_of(fd, Receive), Ok(2304));
        });
        assert_eq!(window_scale_option(&syn), Some(0));
        // Negative control: an unlocked socket offers the scale of ntcp's
        // receive maximum, 32 MiB, and reports twice the initial window.
        let syn = syn_of(&mut client, &far, |o, fd| {
            assert_eq!(o.buffer_of(fd, Receive), Ok(131072));
        });
        assert_eq!(window_scale_option(&syn), Some(10));
        // A send size alone leaves the scale alone.
        let syn = syn_of(&mut client, &far, |o, fd| {
            o.set_buffer(fd, owner::Direction::Send, Ok(212992))
                .unwrap();
        });
        assert_eq!(window_scale_option(&syn), Some(10));
        let shim = client.shim();
        assert_eq!((shim.send_locks, shim.receive_locks), (1, 2));
    }

    /// Server and client owners over two links, joined by the test, which
    /// keeps what the server sent: drive both and carry every packet across.
    struct Relay {
        server: Owner,
        client: Owner,
        server_epoll: i32,
        client_epoll: i32,
        server_far: std::os::unix::net::UnixDatagram,
        client_far: std::os::unix::net::UnixDatagram,
        from_server: Vec<Vec<u8>>,
    }

    impl Relay {
        fn new(server_headroom: usize) -> Self {
            Self::over(server_headroom, |net| net)
        }

        /// `new`, the server's Network answering as `hooks` say.
        fn hooked(server_headroom: usize, hooks: Rc<RefCell<Hooks>>) -> Self {
            Self::over(server_headroom, move |net| Box::new(Hooked { net, hooks }))
        }

        /// `new`, the server over `wrap` of its Network.
        fn over(
            server_headroom: usize,
            wrap: impl FnOnce(Box<dyn engine::Engine>) -> Box<dyn engine::Engine>,
        ) -> Self {
            let (server_near, server_far) = datagram_pair();
            let (client_near, client_far) = datagram_pair();
            let server = owner_over(SERVER, server_near, 1, server_headroom, LIMITS, wrap);
            let client = owner(CLIENT, client_near, CONNECTIONS, ROOM);
            Self::of(server, client, server_far, client_far)
        }

        /// A relay whose server's and client's engines refuse set_nodelay
        /// while their flag is set.
        fn refusing(server_refuses: &Rc<Cell<bool>>, client_refuses: &Rc<Cell<bool>>) -> Self {
            let (server_near, server_far) = datagram_pair();
            let (client_near, client_far) = datagram_pair();
            let wrapped = |address, near, opens, refuse: &Rc<Cell<bool>>| {
                let refuse = Rc::clone(refuse);
                owner_wrapped(address, near, opens, ROOM, LIMITS, move |net| {
                    Box::new(Refusing { net, refuse })
                })
            };
            let server = wrapped(SERVER, server_near, CONNECTIONS, server_refuses);
            let client = wrapped(CLIENT, client_near, CONNECTIONS, client_refuses);
            Self::of(server, client, server_far, client_far)
        }

        fn of(
            mut server: Owner,
            mut client: Owner,
            server_far: std::os::unix::net::UnixDatagram,
            client_far: std::os::unix::net::UnixDatagram,
        ) -> Self {
            let (server_epoll, client_epoll) = (
                server.epoll_create().unwrap(),
                client.epoll_create().unwrap(),
            );
            Self {
                server,
                client,
                server_epoll,
                client_epoll,
                server_far,
                client_far,
                from_server: Vec::new(),
            }
        }

        fn step(&mut self) {
            self.server.epoll_wait(self.server_epoll, 8, 0).unwrap();
            self.client.epoll_wait(self.client_epoll, 8, 0).unwrap();
            for packet in received(&self.server_far) {
                self.client_far.send(&packet).unwrap();
                self.from_server.push(packet);
            }
            for packet in received(&self.client_far) {
                self.server_far.send(&packet).unwrap();
            }
        }

        /// A connection from a fresh client socket to `listener` on `port`:
        /// (the client's socket, the server's accepted one).
        fn connect(&mut self, listener: i32, port: u16) -> (i32, i32) {
            let fd = self.client.socket_create(libc::AF_INET, STREAM, 0).unwrap();
            assert_eq!(
                self.client.connect(fd, SocketAddrV4::new(SERVER, port)),
                Err(libc::EINPROGRESS)
            );
            for _ in 0..1000 {
                self.step();
                match self.server.accept(listener, libc::SOCK_NONBLOCK) {
                    Ok((accepted, _)) => return (fd, accepted),
                    Err(errno) => assert_eq!(errno, libc::EAGAIN),
                }
            }
            panic!("never accepted");
        }

        /// The window scale of the last SYN-ACK the server sent.
        fn syn_ack_scale(&self) -> Option<u8> {
            let syn_ack = self
                .from_server
                .iter()
                .rev()
                .find(|p| tcp_flags(p) & 0x12 == 0x12)
                .expect("a SYN-ACK");
            window_scale_option(syn_ack)
        }
    }

    /// What a Hooked engine answers in place of its Network.
    #[derive(Default)]
    struct Hooks {
        /// The next try_reads to answer WouldBlock(Receive), as ntcp's do
        /// with nothing received, received data unread.
        empty_reads: usize,
        /// The next try_read to fail with this error instead.
        read_error: Option<fn() -> ntcp_native::Error>,
        /// Every write fails with this error instead.
        write_error: Option<fn() -> ntcp_native::Error>,
        /// The record of the connection whose Readable the next flush drive
        /// or push raises, as ntcp's did when it released the connection's
        /// output reservation.
        flush_readable: Option<RecordKey>,
        /// That Readable, raised: the next drain hands it out first.
        raised: Option<RecordKey>,
        /// The connections pushed, in order.
        pushes: Vec<ntcp_native::ConnId>,
        /// The reports the next pushes give in place of the Network's (the
        /// Network's push still runs).
        push_reports: std::collections::VecDeque<ntcp_native::PushReport>,
        /// The next pushes fail with this error instead.
        push_error: Option<fn() -> ntcp_native::Error>,
        /// What is_stopped tells besides the Network.
        stopped: bool,
        /// The readiness calls.
        readiness_asks: usize,
    }

    /// An owner's Network whose answers `hooks` changes; the rest is the
    /// Network's. Its whole-turn write is the Engine's default, its own
    /// try_write and push, which the hooks change.
    struct Hooked {
        net: Box<dyn engine::Engine>,
        hooks: Rc<RefCell<Hooks>>,
    }

    impl engine::Engine for Hooked {
        fn connect_with(
            &mut self,
            peer: std::net::SocketAddr,
            options: ntcp_native::ConnectOptions,
        ) -> ntcp_native::Result<ntcp_native::ConnId> {
            self.net.connect_with(peer, options)
        }
        fn listen(
            &mut self,
            port: u16,
            backlog: usize,
        ) -> ntcp_native::Result<ntcp_native::ListenerId> {
            self.net.listen(port, backlog)
        }
        fn accept(
            &mut self,
            listener: ntcp_native::ListenerId,
        ) -> ntcp_native::Result<ntcp_native::ConnId> {
            self.net.accept(listener)
        }
        fn close_listener(&mut self, listener: ntcp_native::ListenerId) -> ntcp_native::Result<()> {
            self.net.close_listener(listener)
        }
        fn try_read(
            &mut self,
            id: ntcp_native::ConnId,
            out: &mut [u8],
        ) -> ntcp_native::Result<ntcp_native::ReadOutcome> {
            let mut hooks = self.hooks.borrow_mut();
            if hooks.empty_reads > 0 {
                hooks.empty_reads -= 1;
                return Err(ntcp_native::Error::WouldBlock(
                    ntcp_native::BlockReason::Receive,
                ));
            }
            if let Some(error) = hooks.read_error.take() {
                return Err(error());
            }
            self.net.try_read(id, out)
        }
        fn try_write(
            &mut self,
            id: ntcp_native::ConnId,
            data: &[u8],
        ) -> ntcp_native::Result<usize> {
            if let Some(error) = self.hooks.borrow().write_error {
                return Err(error());
            }
            self.net.try_write(id, data)
        }
        fn try_write_vectored(
            &mut self,
            id: ntcp_native::ConnId,
            bufs: &[std::io::IoSlice<'_>],
        ) -> ntcp_native::Result<ntcp_native::WriteReceipt> {
            if let Some(error) = self.hooks.borrow().write_error {
                return Err(error());
            }
            self.net.try_write_vectored(id, bufs)
        }
        fn try_write_with(
            &mut self,
            id: ntcp_native::ConnId,
            data: &[u8],
            options: ntcp_native::WriteOptions,
        ) -> ntcp_native::Result<ntcp_native::WriteReceipt> {
            self.net.try_write_with(id, data, options)
        }
        fn drain_timestamps(
            &mut self,
            out: &mut [ntcp_native::TimestampEvent],
        ) -> ntcp_native::DrainReport {
            self.net.drain_timestamps(out)
        }
        fn read_device_clock(&self) -> Option<std::io::Result<u64>> {
            self.net.read_device_clock()
        }
        fn rx_timestamps(&self) -> Option<std::io::Result<engine::RxTimestamps>> {
            self.net.rx_timestamps()
        }
        fn tx_external(&self) -> Option<engine::TxExternal> {
            self.net.tx_external()
        }
        fn shutdown_write(&mut self, id: ntcp_native::ConnId) -> ntcp_native::Result<()> {
            self.net.shutdown_write(id)
        }
        fn close(&mut self, id: ntcp_native::ConnId) -> ntcp_native::Result<()> {
            self.net.close(id)
        }
        fn abort(&mut self, id: ntcp_native::ConnId) -> ntcp_native::Result<()> {
            self.net.abort(id)
        }
        fn set_nodelay(
            &mut self,
            id: ntcp_native::ConnId,
            enabled: bool,
        ) -> ntcp_native::Result<()> {
            self.net.set_nodelay(id, enabled)
        }
        fn set_send_buffer(
            &mut self,
            id: ntcp_native::ConnId,
            bytes: usize,
        ) -> ntcp_native::Result<()> {
            self.net.set_send_buffer(id, bytes)
        }
        fn set_receive_buffer(
            &mut self,
            id: ntcp_native::ConnId,
            bytes: usize,
        ) -> ntcp_native::Result<()> {
            self.net.set_receive_buffer(id, bytes)
        }
        fn set_listener_send_buffer(
            &mut self,
            listener: ntcp_native::ListenerId,
            bytes: usize,
        ) -> ntcp_native::Result<()> {
            self.net.set_listener_send_buffer(listener, bytes)
        }
        fn set_listener_receive_buffer(
            &mut self,
            listener: ntcp_native::ListenerId,
            bytes: usize,
        ) -> ntcp_native::Result<()> {
            self.net.set_listener_receive_buffer(listener, bytes)
        }
        fn buffer_capacities(
            &self,
            id: ntcp_native::ConnId,
        ) -> ntcp_native::Result<(usize, usize)> {
            self.net.buffer_capacities(id)
        }
        fn listener_buffer_capacities(
            &self,
            listener: ntcp_native::ListenerId,
        ) -> ntcp_native::Result<(usize, usize)> {
            self.net.listener_buffer_capacities(listener)
        }
        fn connection_info(
            &self,
            id: ntcp_native::ConnId,
        ) -> ntcp_native::Result<ntcp_native::ConnectionInfo> {
            self.net.connection_info(id)
        }
        fn transport_info(
            &self,
            id: ntcp_native::ConnId,
        ) -> ntcp_native::Result<ntcp::TransportInfo> {
            self.net.transport_info(id)
        }
        fn readiness(
            &mut self,
            id: ntcp_native::ConnId,
        ) -> ntcp_native::Result<ntcp_native::Readiness> {
            self.hooks.borrow_mut().readiness_asks += 1;
            self.net.readiness(id)
        }
        fn acceptable(&self, listener: ntcp_native::ListenerId) -> ntcp_native::Result<bool> {
            self.net.acceptable(listener)
        }
        fn drive(
            &mut self,
            now: u64,
            budget: ntcp_native::WorkBudget,
        ) -> ntcp_native::Result<ntcp_native::DriveReport> {
            let mut hooks = self.hooks.borrow_mut();
            if budget.receive == 0
                && let Some(id) = hooks.flush_readable.take()
            {
                hooks.raised = Some(id);
            }
            self.net.drive(now, budget)
        }
        fn push(
            &mut self,
            id: ntcp_native::ConnId,
            now: u64,
        ) -> ntcp_native::Result<ntcp_native::PushReport> {
            let mut hooks = self.hooks.borrow_mut();
            if let Some(id) = hooks.flush_readable.take() {
                hooks.raised = Some(id);
            }
            hooks.pushes.push(id);
            if let Some(error) = hooks.push_error {
                return Err(error());
            }
            let report = self.net.push(id, now)?;
            Ok(hooks.push_reports.pop_front().unwrap_or(report))
        }
        fn next_deadline(&self) -> Option<ntcp_native::Instant> {
            self.net.next_deadline()
        }
        fn bind_record(
            &mut self,
            id: ntcp_native::ConnId,
            key: RecordKey,
        ) -> ntcp_native::Result<()> {
            self.net.bind_record(id, key)
        }
        fn drain_record_events(
            &mut self,
            out: &mut [Event<RecordTarget>],
        ) -> ntcp_native::DrainReport {
            if let Some(key) = self.hooks.borrow_mut().raised.take() {
                out[0] = Event::Readable(RecordTarget::Bound(key));
                return ntcp_native::DrainReport {
                    written: 1,
                    more: true,
                };
            }
            self.net.drain_record_events(out)
        }
        fn is_stopped(&self) -> bool {
            self.hooks.borrow().stopped || self.net.is_stopped()
        }
        fn failure(&self) -> Option<String> {
            self.net.failure()
        }
        fn wait_fd(&self) -> Option<std::os::fd::RawFd> {
            self.net.wait_fd()
        }
        fn stack_counters(&self) -> ntcp_native::Counters {
            self.net.stack_counters()
        }
        fn icmp_counters(&self) -> ntcp_native::IcmpOutputCounters {
            self.net.icmp_counters()
        }
        fn set_wake_fd(&mut self, fd: std::os::fd::OwnedFd) -> ntcp_native::Result<()> {
            self.net.set_wake_fd(fd)
        }
    }

    /// Names the child process of the test below, whose stderr libtest does
    /// not capture.
    const REFUSED_CHILD: &str = "NTCP_MUX_TEST_REFUSED_CHILD";

    #[test]
    fn a_refusal_ntcp_should_have_kept_to_itself_is_eio_and_logged_once_per_connection() {
        const NAME: &str = "tests::a_refusal_ntcp_should_have_kept_to_itself_is_eio_and_logged_once_per_connection";
        if std::env::var_os(REFUSED_CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env(REFUSED_CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}{stderr}"
            );
            let told: Vec<_> = stderr
                .lines()
                .filter(|l| l.contains("FastPathPending"))
                .collect();
            assert_eq!(told.len(), 2, "{stderr}");
            assert!(told[0].contains("a write on descriptor"), "{stderr}");
            assert!(told[1].contains("a read on descriptor"), "{stderr}");
            return;
        }
        let pending = || ntcp_native::Error::from(ntcp::EndpointError::FastPathPending);
        let hooks = Rc::new(RefCell::new(Hooks::default()));
        let mut relay = Relay::hooked(ROOM, hooks.clone());
        let listener = listening(&mut relay, 7000);
        let (_, first) = relay.connect(listener, 7000);
        let (_, second) = relay.connect(listener, 7000);
        let mut data = [0u8; 4];
        // Never EAGAIN: no Writable follows. Blocking calls return as well.
        hooks.borrow_mut().write_error = Some(pending);
        for nonblocking in [true, true, false] {
            relay.server.set_nonblocking(first, nonblocking).unwrap();
            assert_eq!(relay.server.write(first, &[b"ab"]), Err(libc::EIO));
            assert_eq!(relay.server.write(first, &[b"a", b"b"]), Err(libc::EIO));
        }
        for fd in [first, second, second] {
            hooks.borrow_mut().read_error = Some(pending);
            assert_eq!(relay.server.read(fd, &mut [&mut data]), Err(libc::EIO));
        }
        // The connection itself goes on.
        hooks.borrow_mut().write_error = None;
        assert_eq!(relay.server.write(first, &[b"ab"]), Ok(2));
    }

    #[test]
    fn a_read_that_finds_nothing_is_eagain_or_it_blocks_and_any_other_error_is_its_errno() {
        let hooks = Rc::new(RefCell::new(Hooks::default()));
        let mut relay = Relay::hooked(ROOM, hooks.clone());
        let listener = listening(&mut relay, 7000);
        let (client, server) = relay.connect(listener, 7000);
        assert_eq!(relay.client.write(client, &[b"ab"]), Ok(2));
        for _ in 0..5 {
            relay.step();
        }
        let mut data = [0u8; 4];
        // Since ntcp 911b4d7 (c151) a read finds nothing only when nothing
        // arrived (or the handshake goes on), never for an output
        // reservation. Nonblocking: EAGAIN; the data stays.
        hooks.borrow_mut().empty_reads = 1;
        assert_eq!(
            relay.server.read(server, &mut [&mut data]),
            Err(libc::EAGAIN)
        );
        assert_eq!(hooks.borrow().empty_reads, 0);
        // Blocking: it blocks (drives) until data is readable, then reads,
        // as Linux's tcp_recvmsg waits; never EAGAIN.
        hooks.borrow_mut().empty_reads = 2;
        relay.server.set_nonblocking(server, false).unwrap();
        let mut one = [0u8; 1];
        assert_eq!(relay.server.read(server, &mut [&mut one]), Ok(1));
        assert_eq!(&one, b"a");
        assert_eq!(hooks.borrow().empty_reads, 0);
        // Any other error is no empty read: its errno, blocking or not.
        hooks.borrow_mut().read_error = Some(|| ntcp_native::Error::InvalidHandle);
        assert_eq!(
            relay.server.read(server, &mut [&mut data]),
            Err(errno::of(&ntcp_native::Error::InvalidHandle))
        );
        assert_ne!(errno::of(&ntcp_native::Error::InvalidHandle), libc::EAGAIN);
        assert_eq!(relay.server.read(server, &mut [&mut data]), Ok(1));
        assert_eq!(&data[..1], b"b");
    }

    /// A Network whose set_nodelay and transport_info fail while `refuse`
    /// is set, as ntcp's do for a connection it no longer has; the rest is
    /// the Network's.
    struct Refusing {
        net: Network<Wire>,
        refuse: Rc<Cell<bool>>,
    }

    impl Engine for Refusing {
        fn connect_with(
            &mut self,
            peer: SocketAddr,
            options: ntcp_native::ConnectOptions,
        ) -> ntcp_native::Result<ConnId> {
            Engine::connect_with(&mut self.net, peer, options)
        }
        fn listen(&mut self, port: u16, backlog: usize) -> ntcp_native::Result<ListenerId> {
            Engine::listen(&mut self.net, port, backlog)
        }
        fn accept(&mut self, listener: ListenerId) -> ntcp_native::Result<ConnId> {
            Engine::accept(&mut self.net, listener)
        }
        fn close_listener(&mut self, listener: ListenerId) -> ntcp_native::Result<()> {
            Engine::close_listener(&mut self.net, listener)
        }
        fn try_read(
            &mut self,
            id: ConnId,
            out: &mut [u8],
        ) -> ntcp_native::Result<ntcp_native::ReadOutcome> {
            Engine::try_read(&mut self.net, id, out)
        }
        fn try_write(&mut self, id: ConnId, data: &[u8]) -> ntcp_native::Result<usize> {
            Engine::try_write(&mut self.net, id, data)
        }
        fn write_turn(
            &mut self,
            id: ConnId,
            data: &[u8],
            push_short: bool,
            clock: engine::Clock,
            turn: &mut engine::WriteTurn,
        ) -> engine::TurnStatus {
            Engine::write_turn(&mut self.net, id, data, push_short, clock, turn)
        }
        fn write_turn_vectored(
            &mut self,
            id: ConnId,
            bufs: &[std::io::IoSlice<'_>],
            push_short: bool,
            clock: engine::Clock,
            turn: &mut engine::WriteTurn,
        ) -> engine::TurnStatus {
            Engine::write_turn_vectored(&mut self.net, id, bufs, push_short, clock, turn)
        }
        fn try_write_vectored(
            &mut self,
            id: ConnId,
            bufs: &[std::io::IoSlice<'_>],
        ) -> ntcp_native::Result<ntcp_native::WriteReceipt> {
            Engine::try_write_vectored(&mut self.net, id, bufs)
        }
        fn try_write_with(
            &mut self,
            id: ConnId,
            data: &[u8],
            options: ntcp_native::WriteOptions,
        ) -> ntcp_native::Result<ntcp_native::WriteReceipt> {
            Engine::try_write_with(&mut self.net, id, data, options)
        }
        fn drain_timestamps(
            &mut self,
            out: &mut [ntcp_native::TimestampEvent],
        ) -> ntcp_native::DrainReport {
            Engine::drain_timestamps(&mut self.net, out)
        }
        fn read_device_clock(&self) -> Option<std::io::Result<u64>> {
            Engine::read_device_clock(&self.net)
        }
        fn rx_timestamps(&self) -> Option<std::io::Result<engine::RxTimestamps>> {
            Engine::rx_timestamps(&self.net)
        }
        fn tx_external(&self) -> Option<engine::TxExternal> {
            Engine::tx_external(&self.net)
        }
        fn shutdown_write(&mut self, id: ConnId) -> ntcp_native::Result<()> {
            Engine::shutdown_write(&mut self.net, id)
        }
        fn close(&mut self, id: ConnId) -> ntcp_native::Result<()> {
            Engine::close(&mut self.net, id)
        }
        fn abort(&mut self, id: ConnId) -> ntcp_native::Result<()> {
            Engine::abort(&mut self.net, id)
        }
        fn set_nodelay(&mut self, id: ConnId, enabled: bool) -> ntcp_native::Result<()> {
            if self.refuse.get() {
                return Err(ntcp_native::Error::InvalidHandle);
            }
            Engine::set_nodelay(&mut self.net, id, enabled)
        }
        fn set_send_buffer(&mut self, id: ConnId, bytes: usize) -> ntcp_native::Result<()> {
            Engine::set_send_buffer(&mut self.net, id, bytes)
        }
        fn set_receive_buffer(&mut self, id: ConnId, bytes: usize) -> ntcp_native::Result<()> {
            Engine::set_receive_buffer(&mut self.net, id, bytes)
        }
        fn set_listener_send_buffer(
            &mut self,
            listener: ListenerId,
            bytes: usize,
        ) -> ntcp_native::Result<()> {
            Engine::set_listener_send_buffer(&mut self.net, listener, bytes)
        }
        fn set_listener_receive_buffer(
            &mut self,
            listener: ListenerId,
            bytes: usize,
        ) -> ntcp_native::Result<()> {
            Engine::set_listener_receive_buffer(&mut self.net, listener, bytes)
        }
        fn buffer_capacities(&self, id: ConnId) -> ntcp_native::Result<(usize, usize)> {
            Engine::buffer_capacities(&self.net, id)
        }
        fn listener_buffer_capacities(
            &self,
            listener: ListenerId,
        ) -> ntcp_native::Result<(usize, usize)> {
            Engine::listener_buffer_capacities(&self.net, listener)
        }
        fn transport_info(&self, id: ConnId) -> ntcp_native::Result<ntcp::TransportInfo> {
            if self.refuse.get() {
                return Err(ntcp_native::Error::InvalidHandle);
            }
            Engine::transport_info(&self.net, id)
        }
        fn connection_info(&self, id: ConnId) -> ntcp_native::Result<ntcp_native::ConnectionInfo> {
            Engine::connection_info(&self.net, id)
        }
        fn readiness(&mut self, id: ConnId) -> ntcp_native::Result<ntcp_native::Readiness> {
            Engine::readiness(&mut self.net, id)
        }
        fn acceptable(&self, listener: ListenerId) -> ntcp_native::Result<bool> {
            Engine::acceptable(&self.net, listener)
        }
        fn drive(
            &mut self,
            now: ntcp_native::Instant,
            budget: ntcp_native::WorkBudget,
        ) -> ntcp_native::Result<ntcp_native::DriveReport> {
            Engine::drive(&mut self.net, now, budget)
        }
        fn push(
            &mut self,
            id: ConnId,
            now: ntcp_native::Instant,
        ) -> ntcp_native::Result<ntcp_native::PushReport> {
            Engine::push(&mut self.net, id, now)
        }
        fn next_deadline(&self) -> Option<ntcp_native::Instant> {
            Engine::next_deadline(&self.net)
        }
        fn bind_record(&mut self, id: ConnId, key: RecordKey) -> ntcp_native::Result<()> {
            Engine::bind_record(&mut self.net, id, key)
        }
        fn drain_record_events(
            &mut self,
            out: &mut [Event<RecordTarget>],
        ) -> ntcp_native::DrainReport {
            Engine::drain_record_events(&mut self.net, out)
        }
        fn is_stopped(&self) -> bool {
            Engine::is_stopped(&self.net)
        }
        fn failure(&self) -> Option<String> {
            Engine::failure(&self.net)
        }
        fn wait_fd(&self) -> Option<std::os::fd::RawFd> {
            Engine::wait_fd(&self.net)
        }
        fn stack_counters(&self) -> ntcp_native::Counters {
            Engine::stack_counters(&self.net)
        }
        fn icmp_counters(&self) -> ntcp_native::IcmpOutputCounters {
            Engine::icmp_counters(&self.net)
        }
        fn set_wake_fd(&mut self, fd: std::os::fd::OwnedFd) -> ntcp_native::Result<()> {
            Engine::set_wake_fd(&mut self.net, fd)
        }
    }

    /// A listener on `port` of `relay`'s server, with TCP_NODELAY `nodelay`.
    fn nodelay_listener(relay: &mut Relay, port: u16, nodelay: bool) -> i32 {
        let listener = relay
            .server
            .socket_create(libc::AF_INET, STREAM, 0)
            .unwrap();
        let on = i32::from(nodelay);
        relay
            .server
            .setsockopt(listener, libc::IPPROTO_TCP, libc::TCP_NODELAY, Some(on))
            .unwrap();
        relay
            .server
            .bind(listener, SocketAddrV4::new(SERVER, port))
            .unwrap();
        relay.server.listen(listener, 4).unwrap();
        listener
    }

    #[test]
    fn an_accepted_connection_ntcp_refuses_its_listeners_nodelay_is_closed_and_counted() {
        let (server_refuses, client_refuses) = (Rc::new(Cell::new(true)), Rc::default());
        let mut relay = Relay::refusing(&server_refuses, &client_refuses);
        let listener = nodelay_listener(&mut relay, 7000, true);
        let fd = relay
            .client
            .socket_create(libc::AF_INET, STREAM, 0)
            .unwrap();
        assert_eq!(
            relay.client.connect(fd, SocketAddrV4::new(SERVER, 7000)),
            Err(libc::EINPROGRESS)
        );
        let refused = (0..1000)
            .find_map(|_| {
                relay.step();
                match relay.server.accept(listener, libc::SOCK_NONBLOCK) {
                    Err(libc::EAGAIN) => None,
                    other => Some(other),
                }
            })
            .expect("an accept that finds the connection");
        // The errno of ntcp's refusal, and nothing left to accept.
        assert_eq!(refused, Err(libc::EBADF));
        assert_eq!(
            relay.server.accept(listener, libc::SOCK_NONBLOCK),
            Err(libc::EAGAIN)
        );
        let shim = relay.server.shim();
        assert_eq!((shim.nodelay_calls, shim.nodelay_failures), (1, 1));
        assert_eq!((shim.accepted_nodelay, shim.accepted_nagle), (0, 0));
        // The client's connection ends: the server closed its side.
        let ended = (0..1000).any(|_| {
            relay.step();
            let mut byte = [0u8; 1];
            relay.client.read(fd, &mut [&mut byte]) != Err(libc::EAGAIN)
        });
        assert!(ended, "the refused connection never ended at the client");
        // Negative control: accepted once ntcp takes the option.
        server_refuses.set(false);
        let (_, accepted) = relay.connect(listener, 7000);
        assert_eq!(
            relay
                .server
                .getsockopt(accepted, libc::IPPROTO_TCP, libc::TCP_NODELAY),
            Ok(1)
        );
        let shim = relay.server.shim();
        assert_eq!((shim.nodelay_calls, shim.nodelay_failures), (2, 1));
        assert_eq!((shim.accepted_nodelay, shim.accepted_nagle), (1, 0));
    }

    #[test]
    fn a_connect_ntcp_refuses_its_nodelay_fails_with_the_errno_and_is_counted() {
        let (server_refuses, client_refuses) = (Rc::default(), Rc::new(Cell::new(false)));
        let mut relay = Relay::refusing(&server_refuses, &client_refuses);
        let listener = nodelay_listener(&mut relay, 7000, false);
        let connect = |relay: &mut Relay| {
            let fd = relay
                .client
                .socket_create(libc::AF_INET, STREAM, 0)
                .unwrap();
            relay
                .client
                .setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, Some(1))
                .unwrap();
            assert_eq!(
                relay.client.connect(fd, SocketAddrV4::new(SERVER, 7000)),
                Err(libc::EINPROGRESS)
            );
            for _ in 0..1000 {
                relay.step();
                let _ = relay.server.accept(listener, libc::SOCK_NONBLOCK);
                match relay
                    .client
                    .getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR)
                {
                    Ok(0) if relay.client.write(fd, &[b"x"]) == Err(libc::EAGAIN) => {}
                    other => return (fd, other),
                }
            }
            panic!("the connect never ended");
        };
        // Negative control first: established, the option applied once.
        let (_, established) = connect(&mut relay);
        assert_eq!(established, Ok(0));
        let shim = relay.client.shim();
        assert_eq!((shim.nodelay_calls, shim.nodelay_failures), (1, 0));
        assert_eq!((shim.connected_nodelay, shim.connected_nagle), (1, 0));
        // Refused at establishment: the connect fails with its errno.
        client_refuses.set(true);
        let (fd, failed) = connect(&mut relay);
        assert_eq!(failed, Ok(libc::EBADF));
        assert_eq!(relay.client.write(fd, &[b"x"]), Err(libc::ENOTCONN));
        let shim = relay.client.shim();
        assert_eq!((shim.nodelay_calls, shim.nodelay_failures), (2, 1));
        assert_eq!((shim.connected_nodelay, shim.connected_nagle), (1, 0));
    }

    #[test]
    fn a_listed_connections_tcp_state_follows_its_writes_and_an_error_is_recorded() {
        let refuse = Rc::new(Cell::new(false));
        let mut relay = Relay::refusing(&refuse, &Rc::default());
        let listener = nodelay_listener(&mut relay, 7000, true);
        let (client, accepted) = relay.connect(listener, 7000);
        // A PDU as SPDK writes it: a header and its data, one writev.
        let (header, data) = ([1u8; 24], [2u8; 4096]);
        let (out, drives) = (
            relay.server.stack_counters().out_segments,
            relay.server.shim(),
        );
        assert_eq!(relay.server.write(accepted, &[&header, &data]), Ok(4120));
        // The write's push sent the three segments of the PDU at once (no
        // segmentation offload here), without a drive.
        assert_eq!(relay.server.stack_counters().out_segments - out, 3);
        let shim = relay.server.shim();
        assert_eq!(
            (shim.drives_flush, shim.drives_service),
            (drives.drives_flush, drives.drives_service)
        );
        // Not carried across: the client acknowledges nothing yet.
        relay.server.epoll_wait(relay.server_epoll, 8, 0).unwrap();
        let status = relay.server.shim_status(0);
        let tcp = &status["connections"]["listed"][0]["tcp"];
        assert_eq!(tcp["unacked"], 3, "{tcp}");
        assert_eq!(tcp["notsent_bytes"], 0, "{tcp}");
        assert!(tcp["busy_time_us"].as_u64().is_some(), "{tcp}");
        // The writev's size and slices, and a write of one slice.
        assert_eq!(status["write_bytes"]["4096-8191"], 1);
        assert_eq!(status["write_slices"]["2"], 1);
        assert_eq!(relay.client.write(client, &[b"x"]), Ok(1));
        let client_status = relay.client.shim_status(0);
        assert_eq!(client_status["write_bytes"]["1-1"], 1);
        assert_eq!(client_status["write_slices"]["1"], 1);
        let sum = |h: &serde_json::Value| {
            h.as_object()
                .unwrap()
                .values()
                .map(|v| v.as_u64().unwrap())
                .sum::<u64>()
        };
        assert_eq!(sum(&status["write_bytes"]), 1);
        // Each drive with its frames.
        let shim = relay.server.shim();
        assert_eq!(
            shim.transmitted_per_flush_drive.iter().sum::<u64>(),
            shim.drives_flush
        );
        assert_eq!(
            shim.transmitted_per_service_drive.iter().sum::<u64>(),
            shim.drives_service
        );
        // ntcp refusing the read is recorded as the listed connection's
        // error, for the harness to fail.
        refuse.set(true);
        let status = relay.server.shim_status(0);
        assert_eq!(
            status["connections"]["listed"][0]["tcp"],
            serde_json::json!({"error": "InvalidHandle"})
        );
    }

    /// A hooked relay with a connection on port `port`: (relay, hooks,
    /// client fd, the server's accepted fd, its connection).
    fn pushed_relay(port: u16) -> (Relay, Rc<RefCell<Hooks>>, i32, i32, ntcp_native::ConnId) {
        let hooks = Rc::new(RefCell::new(Hooks::default()));
        let mut relay = Relay::hooked(ROOM, Rc::clone(&hooks));
        let listener = nodelay_listener(&mut relay, port, true);
        let (client, accepted) = relay.connect(listener, port);
        let id = relay.server.connection_of(accepted);
        hooks.borrow_mut().pushes.clear();
        (relay, hooks, client, accepted, id)
    }

    #[test]
    fn every_write_call_is_pushed_once_and_so_are_nodelay_and_shut_wr() {
        let (mut relay, hooks, _client, accepted, id) = pushed_relay(7300);
        let pushes = || hooks.borrow().pushes.clone();
        let flushes = relay.server.shim().drives_flush;
        let clock = relay.server.shim().clock_reads;
        // A writev of three slices is one call, one push; a write of one
        // buffer another; an empty write none.
        assert_eq!(relay.server.write(accepted, &[b"ab", b"cd", b"e"]), Ok(5));
        assert_eq!(pushes(), [id]);
        assert_eq!(relay.server.write(accepted, &[b"f"]), Ok(1));
        assert_eq!(relay.server.write(accepted, &[b""]), Ok(0));
        assert_eq!(pushes(), [id, id]);
        // No drive follows a write call; each push reads the clock once.
        let shim = relay.server.shim();
        assert_eq!(shim.drives_flush, flushes);
        assert_eq!(shim.clock_reads, clock + 2);
        // setsockopt(TCP_NODELAY, 1) pushes, turning it off does not.
        let nodelay = |relay: &mut Relay, on| {
            relay
                .server
                .setsockopt(accepted, libc::IPPROTO_TCP, libc::TCP_NODELAY, Some(on))
        };
        assert_eq!(nodelay(&mut relay, 0), Ok(0));
        assert_eq!(pushes().len(), 2);
        assert_eq!(nodelay(&mut relay, 1), Ok(0));
        assert_eq!(pushes(), [id, id, id]);
        // shutdown(SHUT_RD) pushes nothing, SHUT_WR its FIN, once.
        assert_eq!(relay.server.shutdown(accepted, libc::SHUT_RD), Ok(0));
        assert_eq!(pushes().len(), 3);
        assert_eq!(relay.server.shutdown(accepted, libc::SHUT_WR), Ok(0));
        assert_eq!(pushes(), [id, id, id, id]);
        assert_eq!(relay.server.shutdown(accepted, libc::SHUT_WR), Ok(0));
        assert_eq!(pushes().len(), 4);
        // A write call ntcp takes nothing of pushes nothing.
        assert_eq!(relay.server.write(accepted, &[b"g"]), Err(libc::EPIPE));
        assert_eq!(pushes().len(), 4);
        assert_eq!(relay.server.shim().drives_flush, flushes);
    }

    #[test]
    fn a_short_nonblocking_write_is_pushed_once_and_an_eagain_one_not() {
        let (mut relay, hooks, _client, accepted, id) = pushed_relay(7305);
        // The smallest send size, which the window lets the server fill.
        relay
            .server
            .set_buffer(accepted, owner::Direction::Send, Ok(1))
            .unwrap();
        let clock = relay.server.shim().clock_reads;
        let data = vec![7u8; 65536];
        let taken = relay.server.write(accepted, &[&data]).unwrap();
        assert!(taken > 0 && (taken as usize) < data.len(), "{taken}");
        // Taken short, nonblocking: the call ends there, pushed once, its
        // tick read once.
        assert_eq!(hooks.borrow().pushes, [id]);
        assert_eq!(relay.server.shim().clock_reads, clock + 1);
        // Nothing taken: EAGAIN, no push, no clock read.
        assert_eq!(relay.server.write(accepted, &[&data]), Err(libc::EAGAIN));
        assert_eq!(hooks.borrow().pushes, [id]);
        assert_eq!(relay.server.shim().clock_reads, clock + 1);
    }

    #[test]
    fn a_push_at_the_frame_limit_is_pushed_again_until_done_or_blocked() {
        let (mut relay, hooks, _client, accepted, id) = pushed_relay(7301);
        let more = ntcp_native::PushReport {
            more: true,
            more_work: true,
            ..Default::default()
        };
        let blocked = ntcp_native::PushReport {
            tx_blocked: true,
            ..more
        };
        // Pushed again while more output is selectable, until a push sends
        // all (then the Network's own report: nothing left).
        hooks.borrow_mut().push_reports = [more, more].into();
        assert_eq!(relay.server.write(accepted, &[b"a"]), Ok(1));
        assert_eq!(hooks.borrow().pushes, [id; 3]);
        // A blocked push is not repeated: the next drive retries it.
        hooks.borrow_mut().pushes.clear();
        hooks.borrow_mut().push_reports = [more, blocked, more].into();
        assert_eq!(relay.server.write(accepted, &[b"b"]), Ok(1));
        assert_eq!(hooks.borrow().pushes, [id; 2]);
        assert!(relay.server.push_pending());
    }

    #[test]
    fn a_pushs_work_waits_for_the_next_drive() {
        let (mut relay, hooks, _client, accepted, _) = pushed_relay(7302);
        assert!(!relay.server.push_pending());
        let report = |more_work| ntcp_native::PushReport {
            more_work,
            ..Default::default()
        };
        // Autocorking held the first (more work), the second left none: the
        // work is kept.
        hooks.borrow_mut().push_reports = [report(true), report(false)].into();
        assert_eq!(relay.server.write(accepted, &[b"a"]), Ok(1));
        assert_eq!(relay.server.write(accepted, &[b"b"]), Ok(1));
        assert!(relay.server.push_pending());
        // The next drive (any: here an epoll_wait's) takes it over.
        relay.server.epoll_wait(relay.server_epoll, 8, 0).unwrap();
        assert!(!relay.server.push_pending());
        // A push without more work leaves none.
        hooks.borrow_mut().push_reports = [ntcp_native::PushReport::default()].into();
        assert_eq!(relay.server.write(accepted, &[b"c"]), Ok(1));
        assert!(!relay.server.push_pending());
    }

    #[test]
    fn a_push_that_finds_the_network_stopped_leaves_the_drain_to_the_next_drive() {
        let (mut relay, hooks, _client, accepted, id) = pushed_relay(7303);
        {
            let mut hooks = hooks.borrow_mut();
            hooks.push_error = Some(|| ntcp_native::Error::Stopped);
            hooks.stopped = true;
        }
        // The write's bytes were taken: the call returns them, and the
        // owner drives before it sleeps.
        assert_eq!(relay.server.write(accepted, &[b"a"]), Ok(1));
        assert_eq!(hooks.borrow().pushes, [id]);
        assert!(relay.server.push_pending());
        // Logged once, whatever pushes follow.
        assert_eq!(relay.server.write(accepted, &[b"b"]), Ok(1));
        assert_eq!(hooks.borrow().pushes, [id, id]);
    }

    #[test]
    #[should_panic(
        expected = "a push failed and left the network running: handle belongs to another instance or generation"
    )]
    fn a_push_that_fails_and_leaves_the_network_running_panics() {
        // InvalidHandle too: the write just took bytes of the connection.
        let (mut relay, hooks, _client, accepted, _) = pushed_relay(7304);
        hooks.borrow_mut().push_error = Some(|| ntcp_native::Error::InvalidHandle);
        let _ = relay.server.write(accepted, &[b"a"]);
    }

    /// The data segments of `packets` (IPv4 TCP) from stream offset `start`
    /// on: (the offset of the end of its payload, whether it has PSH), in
    /// order of their sequence numbers, each offset once.
    fn pushes(packets: &[Vec<u8>], start: u32) -> Vec<(u32, bool)> {
        let mut segments: Vec<(u32, bool)> = packets
            .iter()
            .filter(|p| tcp_payload(p) > 0)
            .map(|p| {
                let ip = usize::from(p[0] & 0x0f) * 4;
                let seq = u32::from_be_bytes(p[ip + 4..ip + 8].try_into().unwrap());
                let end = seq.wrapping_sub(start).wrapping_add(tcp_payload(p) as u32);
                (end, tcp_flags(p) & 0x08 != 0)
            })
            // Those that end after `start`; earlier ones wrap around.
            .filter(|&(end, _)| end != 0 && end < 1 << 31)
            .collect();
        segments.sort();
        segments.dedup();
        segments
    }

    /// The sequence number of the next byte `relay`'s server sends on its
    /// one connection: the end of the last segment it sent.
    fn next_sequence(relay: &Relay) -> u32 {
        relay
            .from_server
            .iter()
            .map(|p| {
                let ip = usize::from(p[0] & 0x0f) * 4;
                let seq = u32::from_be_bytes(p[ip + 4..ip + 8].try_into().unwrap());
                let syn = u32::from(tcp_flags(p) & 0x02 != 0);
                seq.wrapping_add(tcp_payload(p) as u32 + syn)
            })
            .max_by_key(|&end| end.wrapping_sub(relay_isn(relay)))
            .unwrap()
    }

    /// The server's initial sequence number, from its SYN-ACK.
    fn relay_isn(relay: &Relay) -> u32 {
        let p = relay
            .from_server
            .iter()
            .find(|p| tcp_flags(p) & 0x12 == 0x12)
            .expect("a SYN-ACK");
        let ip = usize::from(p[0] & 0x0f) * 4;
        u32::from_be_bytes(p[ip + 4..ip + 8].try_into().unwrap())
    }

    /// Carry `relay` until the client has read `bytes` from `fd`: them.
    fn read_at_client(relay: &mut Relay, fd: i32, bytes: usize) -> Vec<u8> {
        let (mut read, mut buffer) = (Vec::new(), vec![0u8; 65536]);
        for _ in 0..10_000 {
            relay.step();
            match relay.client.read(fd, &mut [&mut buffer]) {
                Ok(n) => read.extend_from_slice(&buffer[..n as usize]),
                Err(libc::EAGAIN) => {}
                Err(e) => panic!("read: {e}"),
            }
            if read.len() == bytes {
                return read;
            }
        }
        panic!("the client read {} of {bytes} bytes", read.len());
    }

    #[test]
    fn a_writev_is_one_send_with_one_push_at_the_end_of_what_ntcp_took() {
        let mut relay = Relay::new(ROOM);
        let listener = nodelay_listener(&mut relay, 7000, true);
        let (client, accepted) = relay.connect(listener, 7000);
        for _ in 0..20 {
            relay.step();
        }
        // A PDU as SPDK writes it, header and data in one writev: its
        // segments carry PSH only at the end of the 4120 bytes (per-slice
        // writes pushed after the header too).
        let start = next_sequence(&relay);
        let (header, data) = ([1u8; 24], [2u8; 4096]);
        assert_eq!(relay.server.write(accepted, &[&header, &data]), Ok(4120));
        read_at_client(&mut relay, client, 4120);
        let sent = pushes(&relay.from_server, start);
        assert_eq!(
            sent.iter().filter(|&&(_, psh)| psh).collect::<Vec<_>>(),
            [&(4120, true)],
            "{sent:?}"
        );
        assert_eq!(sent.last(), Some(&(4120, true)));
        // Negative control: the same bytes in two writes push twice.
        let start = next_sequence(&relay);
        assert_eq!(relay.server.write(accepted, &[&header]), Ok(24));
        assert_eq!(relay.server.write(accepted, &[&data]), Ok(4096));
        read_at_client(&mut relay, client, 4120);
        let sent = pushes(&relay.from_server, start);
        let pushed: Vec<u32> = sent
            .iter()
            .filter(|&&(_, psh)| psh)
            .map(|&(end, _)| end)
            .collect();
        assert_eq!(pushed, [24, 4120], "{sent:?}");
        // Empty slices are skipped, and a call of only empty ones sends
        // nothing.
        let start = next_sequence(&relay);
        assert_eq!(
            relay.server.write(accepted, &[&[], &header, &[], &data]),
            Ok(4120)
        );
        read_at_client(&mut relay, client, 4120);
        let sent = pushes(&relay.from_server, start);
        assert_eq!(sent.iter().filter(|&&(_, psh)| psh).count(), 1, "{sent:?}");
        assert_eq!(sent.last(), Some(&(4120, true)));
        let before = relay.from_server.len();
        assert_eq!(relay.server.write(accepted, &[&[], &[]]), Ok(0));
        for _ in 0..5 {
            relay.step();
        }
        assert!(
            relay.from_server[before..]
                .iter()
                .all(|p| tcp_payload(p) == 0),
            "an empty writev sent data"
        );
    }

    thread_local! {
        /// The allocations (alloc, alloc_zeroed, realloc) on this thread,
        /// outside an Uncounted engine's calls.
        static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
        /// The Uncounted engine calls going on on this thread.
        static UNCOUNTED: Cell<u32> = const { Cell::new(0) };
    }

    /// The system allocator, counting each thread's allocations.
    struct Counting;

    fn counted() {
        if UNCOUNTED.with(Cell::get) == 0 {
            ALLOCATIONS.with(|n| n.set(n.get() + 1));
        }
    }

    // SAFETY: the system allocator's calls, counted.
    unsafe impl std::alloc::GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
            counted();
            // SAFETY: the caller's contract.
            unsafe { std::alloc::System.alloc(layout) }
        }
        unsafe fn alloc_zeroed(&self, layout: std::alloc::Layout) -> *mut u8 {
            counted();
            // SAFETY: the caller's contract.
            unsafe { std::alloc::System.alloc_zeroed(layout) }
        }
        unsafe fn realloc(&self, at: *mut u8, layout: std::alloc::Layout, size: usize) -> *mut u8 {
            counted();
            // SAFETY: the caller's contract.
            unsafe { std::alloc::System.realloc(at, layout, size) }
        }
        unsafe fn dealloc(&self, at: *mut u8, layout: std::alloc::Layout) {
            // SAFETY: the caller's contract.
            unsafe { std::alloc::System.dealloc(at, layout) }
        }
    }

    #[global_allocator]
    static COUNTING: Counting = Counting;

    /// `f`'s result and the allocations it made on this thread.
    fn allocations<R>(f: impl FnOnce() -> R) -> (R, u64) {
        let before = ALLOCATIONS.with(Cell::get);
        let result = f();
        (result, ALLOCATIONS.with(Cell::get) - before)
    }

    /// An engine whose calls' allocations are not counted: ntcp's own (its
    /// send ring grows per write), not the shim's. It names its calls of
    /// `&mut self`, in order.
    struct Uncounted(Box<dyn Engine>, Calls);

    /// The methods called on an Uncounted engine.
    type Calls = Rc<RefCell<Vec<&'static str>>>;

    /// Leaves the allocations uncounted while it lives.
    struct Pause;

    impl Pause {
        fn new() -> Self {
            UNCOUNTED.with(|n| n.set(n.get() + 1));
            Self
        }
    }

    impl Drop for Pause {
        fn drop(&mut self) {
            UNCOUNTED.with(|n| n.set(n.get() - 1));
        }
    }

    /// An Engine method of Uncounted (`mut`: of `&mut self`, named in its
    /// calls): the engine's, paused.
    macro_rules! uncounted {
        (mut $name:ident($($arg:ident: $ty:ty),*) -> $out:ty) => {
            fn $name(&mut self, $($arg: $ty),*) -> $out {
                let _pause = Pause::new();
                self.1.borrow_mut().push(stringify!($name));
                self.0.$name($($arg),*)
            }
        };
        (ref $name:ident($($arg:ident: $ty:ty),*) -> $out:ty) => {
            fn $name(&self, $($arg: $ty),*) -> $out {
                let _pause = Pause::new();
                self.0.$name($($arg),*)
            }
        };
    }

    impl Engine for Uncounted {
        uncounted!(mut connect_with(peer: SocketAddr, options: ntcp_native::ConnectOptions)
            -> ntcp_native::Result<ConnId>);
        uncounted!(mut listen(port: u16, backlog: usize) -> ntcp_native::Result<ListenerId>);
        uncounted!(mut accept(listener: ListenerId) -> ntcp_native::Result<ConnId>);
        uncounted!(mut close_listener(listener: ListenerId) -> ntcp_native::Result<()>);
        uncounted!(mut try_read(id: ConnId, out: &mut [u8])
            -> ntcp_native::Result<ntcp_native::ReadOutcome>);
        uncounted!(mut try_write(id: ConnId, data: &[u8]) -> ntcp_native::Result<usize>);
        uncounted!(mut write_turn(id: ConnId, data: &[u8], push_short: bool, clock: engine::Clock,
            turn: &mut engine::WriteTurn) -> engine::TurnStatus);
        uncounted!(mut try_write_vectored(id: ConnId, bufs: &[std::io::IoSlice<'_>])
            -> ntcp_native::Result<ntcp_native::WriteReceipt>);
        uncounted!(mut write_turn_vectored(id: ConnId, bufs: &[std::io::IoSlice<'_>],
            push_short: bool, clock: engine::Clock, turn: &mut engine::WriteTurn)
            -> engine::TurnStatus);
        uncounted!(mut try_write_with(id: ConnId, data: &[u8], options: ntcp_native::WriteOptions)
            -> ntcp_native::Result<ntcp_native::WriteReceipt>);
        uncounted!(mut drain_timestamps(out: &mut [ntcp_native::TimestampEvent])
            -> ntcp_native::DrainReport);
        uncounted!(ref read_device_clock() -> Option<std::io::Result<u64>>);
        uncounted!(ref rx_timestamps() -> Option<std::io::Result<engine::RxTimestamps>>);
        uncounted!(ref tx_external() -> Option<engine::TxExternal>);
        uncounted!(mut shutdown_write(id: ConnId) -> ntcp_native::Result<()>);
        uncounted!(mut close(id: ConnId) -> ntcp_native::Result<()>);
        uncounted!(mut abort(id: ConnId) -> ntcp_native::Result<()>);
        uncounted!(mut set_nodelay(id: ConnId, enabled: bool) -> ntcp_native::Result<()>);
        uncounted!(mut set_send_buffer(id: ConnId, bytes: usize) -> ntcp_native::Result<()>);
        uncounted!(mut set_receive_buffer(id: ConnId, bytes: usize) -> ntcp_native::Result<()>);
        uncounted!(mut set_listener_send_buffer(listener: ListenerId, bytes: usize)
            -> ntcp_native::Result<()>);
        uncounted!(mut set_listener_receive_buffer(listener: ListenerId, bytes: usize)
            -> ntcp_native::Result<()>);
        uncounted!(ref buffer_capacities(id: ConnId) -> ntcp_native::Result<(usize, usize)>);
        uncounted!(ref listener_buffer_capacities(listener: ListenerId)
            -> ntcp_native::Result<(usize, usize)>);
        uncounted!(ref connection_info(id: ConnId)
            -> ntcp_native::Result<ntcp_native::ConnectionInfo>);
        uncounted!(ref transport_info(id: ConnId) -> ntcp_native::Result<ntcp::TransportInfo>);
        uncounted!(mut readiness(id: ConnId) -> ntcp_native::Result<ntcp_native::Readiness>);
        uncounted!(ref acceptable(listener: ListenerId) -> ntcp_native::Result<bool>);
        uncounted!(mut drive(now: ntcp_native::Instant, budget: ntcp_native::WorkBudget)
            -> ntcp_native::Result<ntcp_native::DriveReport>);
        uncounted!(mut push(id: ConnId, now: ntcp_native::Instant)
            -> ntcp_native::Result<ntcp_native::PushReport>);
        uncounted!(ref next_deadline() -> Option<ntcp_native::Instant>);
        uncounted!(mut bind_record(id: ConnId, key: RecordKey) -> ntcp_native::Result<()>);
        uncounted!(mut drain_record_events(out: &mut [Event<RecordTarget>])
            -> ntcp_native::DrainReport);
        uncounted!(ref is_stopped() -> bool);
        uncounted!(ref failure() -> Option<String>);
        uncounted!(ref wait_fd() -> Option<std::os::fd::RawFd>);
        uncounted!(ref stack_counters() -> ntcp_native::Counters);
        uncounted!(ref icmp_counters() -> ntcp_native::IcmpOutputCounters);
        uncounted!(mut set_wake_fd(fd: std::os::fd::OwnedFd) -> ntcp_native::Result<()>);
    }

    /// The iovecs of `buffer` cut in `slice`-byte pieces.
    fn cut(buffer: &mut [u8], slice: usize) -> Vec<libc::iovec> {
        buffer
            .chunks_mut(slice)
            .map(|c| libc::iovec {
                iov_base: c.as_mut_ptr().cast(),
                iov_len: c.len(),
            })
            .collect()
    }

    #[test]
    fn readv_writev_and_epoll_wait_allocate_nothing_once_warm() {
        // The count sees the shim's allocations, not its engines'.
        assert_eq!(allocations(|| Vec::<u8>::with_capacity(1)).1, 1);
        let uncounted = |net| Box::new(Uncounted(net, Calls::default())) as Box<dyn Engine>;
        let (server_near, server_far) = datagram_pair();
        let (client_near, client_far) = datagram_pair();
        let server = owner_over(SERVER, server_near, 1, ROOM, LIMITS, uncounted);
        let client = owner_over(CLIENT, client_near, CONNECTIONS, ROOM, LIMITS, uncounted);
        let mut relay = Relay::of(server, client, server_far, client_far);
        let listener = nodelay_listener(&mut relay, 7000, true);
        let (client, accepted) = relay.connect(listener, 7000);
        for _ in 0..20 {
            relay.step();
        }
        const SLICE: usize = 16;
        // Up to SLICES_ON_STACK on the stack, more (up to UIO_MAXIOV) in
        // the owner's Scratch: SPDK's 2-slice pipe readv, its 4-16-slice
        // writes at c=8 and 17-64 at c=128, and beyond.
        for slices in [1, 2, 8, 16, 64, 65, 1024] {
            let mut sent: Vec<u8> = (0..slices * SLICE).map(|i| (i * 7 % 251) as u8).collect();
            let mut got = vec![0u8; sent.len()];
            // Per round: the writev's, the readvs', the epoll_waits'.
            let mut rounds = Vec::new();
            for round in 0..10u8 {
                sent[0] = round;
                let out = cut(&mut sent, SLICE);
                // SAFETY: `out` cuts `sent`, which outlives the call.
                let (written, by_write) =
                    allocations(|| unsafe { writev(&mut relay.server, accepted, &out) });
                assert_eq!(written, Ok(sent.len() as isize), "{slices} slices");
                let (mut read, mut by_reads, mut by_waits) = (0, 0, 0);
                for _ in 0..1000 {
                    if read == got.len() {
                        break;
                    }
                    relay.step();
                    let into = cut(&mut got[read..], SLICE);
                    // SAFETY: `into` cuts `got`, which outlives the call.
                    let (result, n) =
                        allocations(|| unsafe { readv(&mut relay.client, client, &into) });
                    by_reads += n;
                    match result {
                        Ok(n) => read += n as usize,
                        Err(e) => assert_eq!(e, libc::EAGAIN),
                    }
                    let (_, n) = allocations(|| {
                        relay.server.epoll_wait(relay.server_epoll, 8, 0).unwrap();
                        relay.client.epoll_wait(relay.client_epoll, 8, 0).unwrap();
                    });
                    by_waits += n;
                }
                assert_eq!(got, sent, "{slices} slices, round {round}");
                rounds.push((by_write, by_reads, by_waits));
            }
            // The first round warms up: a Scratch grows to the call.
            assert!(
                rounds[1..].iter().all(|&r| r == (0, 0, 0)),
                "{slices} slices: allocations per round {rounds:?}"
            );
        }
    }

    #[test]
    fn a_writev_ntcp_takes_part_of_returns_the_bytes_taken_pushed_at_their_end() {
        let mut relay = Relay::new(ROOM);
        let listener = nodelay_listener(&mut relay, 7000, true);
        let (client, accepted) = relay.connect(listener, 7000);
        for _ in 0..20 {
            relay.step();
        }
        // More than the send buffer takes: the first slice whole and part
        // of the second, as sendmsg's copy, PUSH at the last byte taken and
        // not at the first slice's end.
        let start = next_sequence(&relay);
        let (first, second) = (vec![3u8; 1000], vec![4u8; 1 << 20]);
        let taken = relay.server.write(accepted, &[&first, &second]).unwrap() as usize;
        assert!(
            taken > first.len() && taken < first.len() + second.len(),
            "took {taken}"
        );
        read_at_client(&mut relay, client, taken);
        let sent = pushes(&relay.from_server, start);
        assert_eq!(sent.last(), Some(&(taken as u32, true)), "{sent:?}");
        // (ntcp pushes at the ends of its first flights too; per-slice
        // writes also pushed the segment holding the first slice's end.)
        let holding = sent.iter().find(|&&(end, _)| end >= 1000).unwrap();
        assert!(!holding.1, "a push at the first slice's end: {sent:?}");
        // The call counts once, as a write of two slices.
        let shim = relay.server.shim();
        assert_eq!(shim.write_slices[2], 1);
    }

    /// A connection of `relay` from its client to its server on port
    /// `port`, the handshake over: (client fd, the server's accepted fd).
    fn settled(relay: &mut Relay, port: u16) -> (i32, i32) {
        let listener = nodelay_listener(relay, port, true);
        let connection = relay.connect(listener, port);
        for _ in 0..20 {
            relay.step();
        }
        connection
    }

    #[test]
    fn a_reply_in_slices_that_fits_a_packet_is_one_whole_turn_write() {
        let calls = Calls::default();
        let named = Rc::clone(&calls);
        let mut relay = Relay::over(ROOM, move |net| Box::new(Uncounted(net, named)));
        let (client, accepted) = settled(&mut relay, 7310);
        let start = next_sequence(&relay);
        calls.borrow_mut().clear();
        // The writes and pushes ntcp was called for since the last look.
        let sends = || {
            let mut sends = std::mem::take(&mut *calls.borrow_mut());
            sends.retain(|call| call.contains("write") || *call == "push");
            sends
        };
        // memcached's reply to a GET: header, value and trailer. ntcp gets
        // it as one whole-turn write, which goes the way of a write of one
        // buffer there, not as a queued write and a push of its own.
        let (header, value, trailer) = ([1u8; 24], [2u8; 34], [3u8; 22]);
        assert_eq!(
            relay.server.write(accepted, &[&header, &value, &trailer]),
            Ok(80)
        );
        assert_eq!(sends(), ["write_turn_vectored"]);
        assert_eq!(
            read_at_client(&mut relay, client, 80),
            [&header[..], &value, &trailer].concat()
        );
        assert_eq!(pushes(&relay.from_server, start), [(80, true)]);
        // Counted as the three slices it had.
        assert_eq!(relay.server.shim().write_slices[3], 1);
        // One buffer is a whole-turn write too.
        assert_eq!(relay.server.write(accepted, &[&header]), Ok(24));
        assert_eq!(sends(), ["write_turn"]);
    }

    #[test]
    fn a_reply_in_slices_a_byte_over_a_packet_is_two_with_one_push() {
        // The MTU's segment less the timestamp option.
        const SEGMENT: usize = 1448;
        let mut relay = Relay::new(ROOM);
        let (client, accepted) = settled(&mut relay, 7311);
        let reply: Vec<u8> = (0..=SEGMENT).map(|i| (i * 7 % 251) as u8).collect();
        let cases: [(usize, &[(u32, bool)]); 2] = [
            (SEGMENT, &[(1448, true)]),
            (SEGMENT + 1, &[(1448, false), (1449, true)]),
        ];
        for (len, segments) in cases {
            let start = next_sequence(&relay);
            let slices = [&reply[..24], &reply[24..1400], &reply[1400..len]];
            assert_eq!(relay.server.write(accepted, &slices), Ok(len as isize));
            assert_eq!(read_at_client(&mut relay, client, len), reply[..len]);
            assert_eq!(pushes(&relay.from_server, start), segments);
        }
    }

    #[test]
    fn a_reply_in_slices_into_a_nearly_full_send_buffer_is_taken_in_part() {
        // A connection with the smallest send size, which the window lets
        // the server fill, and what that takes of a write.
        let small = |port: u16| {
            let mut relay = Relay::new(ROOM);
            let (client, accepted) = settled(&mut relay, port);
            relay
                .server
                .set_buffer(accepted, owner::Direction::Send, Ok(1))
                .unwrap();
            (relay, client, accepted)
        };
        let (mut relay, _, accepted) = small(7312);
        let room = relay.server.write(accepted, &[&[0u8; 65536]]).unwrap() as usize;
        // All of it but 50 bytes, then a reply of 80.
        let (mut relay, client, accepted) = small(7313);
        let start = next_sequence(&relay);
        let filled = vec![9u8; room - 50];
        assert_eq!(
            relay.server.write(accepted, &[&filled]),
            Ok(filled.len() as isize)
        );
        let reply: Vec<u8> = (1..=80).collect();
        let slices = [&reply[..24], &reply[24..58], &reply[58..]];
        let taken = relay.server.write(accepted, &slices).unwrap() as usize;
        assert!(taken > 0 && taken < reply.len(), "took {taken}");
        // The call returns the bytes ntcp took, pushed at their end; the
        // caller writes the rest once there is room.
        let mut read = read_at_client(&mut relay, client, filled.len() + taken);
        let sent = pushes(&relay.from_server, start);
        assert_eq!(
            sent.last(),
            Some(&((filled.len() + taken) as u32, true)),
            "{sent:?}"
        );
        for _ in 0..20 {
            relay.step();
        }
        assert_eq!(
            relay.server.write(accepted, &[&reply[taken..]]),
            Ok((reply.len() - taken) as isize)
        );
        read.extend(read_at_client(&mut relay, client, reply.len() - taken));
        assert_eq!(read, [filled, reply].concat());
    }

    #[test]
    fn an_empty_slice_of_a_reply_changes_nothing() {
        let mut relay = Relay::new(ROOM);
        let (client, accepted) = settled(&mut relay, 7314);
        let (header, value) = ([1u8; 24], [2u8; 34]);
        let replies: [&[&[u8]]; 2] = [&[&header, &[], &value], &[&[], &header, &value, &[]]];
        for reply in replies {
            let start = next_sequence(&relay);
            assert_eq!(relay.server.write(accepted, reply), Ok(58));
            assert_eq!(read_at_client(&mut relay, client, 58), reply.concat());
            assert_eq!(pushes(&relay.from_server, start), [(58, true)]);
        }
        // Each counted as the two slices it had.
        assert_eq!(relay.server.shim().write_slices[2], 2);
    }

    #[test]
    fn the_shim_status_lists_each_established_connection_with_its_nodelay() {
        let mut relay = Relay::new(ROOM);
        let delayed = nodelay_listener(&mut relay, 7000, false);
        let prompt = nodelay_listener(&mut relay, 7001, true);
        let (_, nagle) = relay.connect(delayed, 7000);
        let (_, nodelay) = relay.connect(prompt, 7001);
        let shim = relay.server.shim();
        assert_eq!((shim.accepted_nodelay, shim.accepted_nagle), (1, 1));
        let status = relay.server.shim_status(0);
        let connections = &status["connections"];
        assert_eq!(
            (connections["open"].as_u64(), connections["nagle"].as_u64()),
            (Some(2), Some(1))
        );
        let (nagle_peer, nodelay_peer) = (
            relay.server.peername(nagle).unwrap().to_string(),
            relay.server.peername(nodelay).unwrap().to_string(),
        );
        let mut listed = connections["listed"].as_array().unwrap().to_vec();
        // Each listed one with its TCP state, read from ntcp.
        for entry in &mut listed {
            let tcp = entry
                .as_object_mut()
                .unwrap()
                .remove("tcp")
                .expect("a listed connection's tcp");
            assert_eq!(tcp["state"], "Established", "{tcp}");
            assert!(tcp["mss"].as_u64().unwrap() > 0, "{tcp}");
            assert!(
                tcp["cwnd"].as_u64().unwrap() >= tcp["mss"].as_u64().unwrap(),
                "{tcp}"
            );
            assert_eq!(tcp["notsent_bytes"], 0, "{tcp}");
        }
        assert_eq!(
            listed,
            [
                serde_json::json!({"local": "198.18.0.1:7000", "peer": nagle_peer, "nodelay": false}),
                serde_json::json!({"local": "198.18.0.1:7001", "peer": nodelay_peer, "nodelay": true}),
            ]
        );
        // setsockopt on the connection changes what is listed, and a
        // closed one is not.
        relay
            .server
            .setsockopt(nagle, libc::IPPROTO_TCP, libc::TCP_NODELAY, Some(1))
            .unwrap();
        relay.server.close(nodelay).unwrap();
        let mut status = relay.server.shim_status(0);
        status["connections"]["listed"][0]
            .as_object_mut()
            .unwrap()
            .remove("tcp")
            .unwrap();
        assert_eq!(
            status["connections"],
            serde_json::json!({"open": 1, "nagle": 0, "listed": [
                {"local": "198.18.0.1:7000", "peer": nagle_peer, "nodelay": true}]})
        );
        // At most `listed` are named; every one is counted.
        let named = status::connections((0..3).map(|_| (None, None, false, ())), 2, |_| None);
        assert_eq!(named["open"], 3);
        assert_eq!(named["nagle"], 3);
        assert_eq!(named["listed"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn a_listeners_locked_sizes_go_to_the_children_it_accepts_and_their_syn_ack() {
        use owner::Direction::{Receive, Send};
        let mut relay = Relay::new(CONNECTIONS * 70 * 65536);
        let listener = relay
            .server
            .socket_create(libc::AF_INET, STREAM, 0)
            .unwrap();
        // Set before listen, as SPDK's utcp does: kept, then given to the
        // listener.
        relay
            .server
            .set_buffer(listener, Receive, Ok(2 << 20))
            .unwrap();
        relay
            .server
            .set_buffer(listener, Send, Ok(100_000))
            .unwrap();
        relay
            .server
            .bind(listener, SocketAddrV4::new(SERVER, 7000))
            .unwrap();
        relay.server.listen(listener, 4).unwrap();
        assert_eq!(relay.server.buffer_of(listener, Receive), Ok(425984));
        assert_eq!(relay.server.buffer_of(listener, Send), Ok(200_000));
        let (_, locked) = relay.connect(listener, 7000);
        // tcp_openreq_init_rwin: the clamped 212992-byte window, scale 2.
        assert_eq!(relay.syn_ack_scale(), Some(2));
        assert_eq!(relay.server.buffer_of(locked, Receive), Ok(425984));
        assert_eq!(relay.server.buffer_of(locked, Send), Ok(200_000));
        // Changing the listener's leaves the child accepted already.
        relay
            .server
            .set_buffer(listener, Receive, Ok(65536))
            .unwrap();
        relay.server.set_buffer(listener, Send, Ok(4096)).unwrap();
        assert_eq!(relay.server.buffer_of(locked, Receive), Ok(425984));
        assert_eq!(relay.server.buffer_of(locked, Send), Ok(200_000));
        let (_, later) = relay.connect(listener, 7000);
        assert_eq!(relay.syn_ack_scale(), Some(1));
        assert_eq!(relay.server.buffer_of(later, Receive), Ok(131072));
        assert_eq!(relay.server.buffer_of(later, Send), Ok(8192));
        // Listener, then two children, each direction counted once.
        let shim = relay.server.shim();
        assert_eq!((shim.send_locks, shim.receive_locks), (3, 3));
        // Negative control: an unlocked listener's children offer the
        // receive maximum's scale and report ntcp's initial sizes.
        let open = relay
            .server
            .socket_create(libc::AF_INET, STREAM, 0)
            .unwrap();
        relay.server.close(listener).unwrap();
        relay
            .server
            .bind(open, SocketAddrV4::new(SERVER, 7002))
            .unwrap();
        relay.server.listen(open, 4).unwrap();
        let (_, unlocked) = relay.connect(open, 7002);
        assert_eq!(relay.syn_ack_scale(), Some(10));
        assert_eq!(relay.server.buffer_of(unlocked, Receive), Ok(131072));
        assert_eq!(relay.server.buffer_of(unlocked, Send), Ok(65536));
        let shim = relay.server.shim();
        assert_eq!((shim.send_locks, shim.receive_locks), (3, 3));
    }

    /// What an Arrivals probe was told of: each arrival (connection, tick)
    /// and the tick of each full drive.
    #[derive(Default)]
    struct Told {
        arrivals: Vec<(ntcp_native::ConnId, u64)>,
        full: Vec<u64>,
    }

    /// A probe that records arrivals and full drives, and writes as an
    /// owner without one.
    struct Arrivals(std::rc::Rc<std::cell::RefCell<Told>>);

    impl owner::Probe for Arrivals {
        fn arrived(&mut self, id: ntcp_native::ConnId, tick: u64) {
            self.0.borrow_mut().arrivals.push((id, tick));
        }
        fn read(&mut self, _: ntcp_native::ConnId, _: Option<ntcp_native::RxReadTimestamps>) {}
        fn write(
            &mut self,
            net: &mut dyn engine::Engine,
            id: ntcp_native::ConnId,
            data: &[u8],
        ) -> ntcp_native::Result<usize> {
            net.try_write(id, data)
        }
        fn written(&mut self, _: ntcp_native::ConnId) {}
        fn closed(&mut self, _: ntcp_native::ConnId) {}
        fn drove(
            &mut self,
            _: &mut dyn engine::Engine,
            now: u64,
            flush: bool,
            _: Option<&ntcp_native::DriveReport>,
        ) {
            if !flush {
                self.0.borrow_mut().full.push(now);
            }
        }
        fn status(&self) -> serde_json::Value {
            serde_json::Value::Null
        }
        fn snapshot(&mut self) -> serde_json::Value {
            serde_json::Value::Null
        }
    }

    #[test]
    fn a_probe_is_told_of_each_arrival_with_the_tick_of_the_drive_that_received_it() {
        let mut relay = Relay::new(ROOM);
        let listener = listening(&mut relay, 7000);
        let (client, server) = relay.connect(listener, 7000);
        let id = relay.server.connection_of(server);
        let told = std::rc::Rc::new(std::cell::RefCell::new(Told::default()));
        relay.server.set_probe(Box::new(Arrivals(told.clone())));
        relay
            .server
            .epoll_ctl(
                relay.server_epoll,
                libc::EPOLL_CTL_ADD,
                server,
                Some((libc::EPOLLIN as u32, 1)),
            )
            .unwrap();
        // Steps until the server was told of `n` arrivals.
        let arrive = |relay: &mut Relay, n: usize| {
            for _ in 0..20 {
                if told.borrow().arrivals.len() >= n {
                    break;
                }
                relay.step();
            }
            let told = told.borrow();
            assert_eq!(told.arrivals.len(), n, "{:?}", told.arrivals);
            let (arrived, tick) = told.arrivals[n - 1];
            assert_eq!(arrived, id);
            // A full drive's tick, the latest before the event's drain.
            assert!(told.full.contains(&tick), "{tick} {:?}", told.full);
        };
        assert_eq!(relay.client.write(client, &[b"ab"]), Ok(2));
        arrive(&mut relay, 1);
        // A read that leaves something raises Readable for it: no arrival.
        let mut one = [0u8; 1];
        assert_eq!(relay.server.read(server, &mut [&mut one]), Ok(1));
        for _ in 0..3 {
            relay.step();
        }
        assert_eq!(told.borrow().arrivals.len(), 1);
        assert_eq!(relay.server.read(server, &mut [&mut one]), Ok(1));
        assert_eq!(relay.client.write(client, &[b"c"]), Ok(1));
        arrive(&mut relay, 2);
        assert!(told.borrow().arrivals[1].1 > told.borrow().arrivals[0].1);
    }

    #[test]
    fn an_accepts_readable_for_data_that_came_before_it_is_its_own_no_arrival() {
        // ntcp installs an accepted connection with a read armed, so data
        // that came before the accept raises Readable as accept returns
        // (c194). It is the accept's own: no arrival to count as one a
        // flush drive raised, nor a pickup, whether the next drain runs
        // early for another socket's read or after a full drive.
        let mut relay = Relay::new(ROOM);
        let listener = listening(&mut relay, 7000);
        let (client_a, a) = relay.connect(listener, 7000);
        let told = std::rc::Rc::new(std::cell::RefCell::new(Told::default()));
        relay.server.set_probe(Box::new(Arrivals(told.clone())));
        // A client connection whose byte the server received before it
        // accepted the connection.
        let waiting = |relay: &mut Relay, byte: &[u8]| {
            let fd = relay
                .client
                .socket_create(libc::AF_INET, STREAM, 0)
                .unwrap();
            assert_eq!(
                relay.client.connect(fd, SocketAddrV4::new(SERVER, 7000)),
                Err(libc::EINPROGRESS)
            );
            for _ in 0..1000 {
                relay.step();
                match relay.client.write(fd, &[byte]) {
                    Ok(1) => break,
                    other => assert_eq!(other, Err(libc::EAGAIN)),
                }
            }
            for _ in 0..5 {
                relay.step();
            }
            fd
        };
        let edge = (libc::EPOLLIN | libc::EPOLLET) as u32;
        let accept_edge = |relay: &mut Relay, data: u64| {
            let (fd, _) = relay.server.accept(listener, libc::SOCK_NONBLOCK).unwrap();
            relay
                .server
                .epoll_ctl(
                    relay.server_epoll,
                    libc::EPOLL_CTL_ADD,
                    fd,
                    Some((edge, data)),
                )
                .unwrap();
            fd
        };
        let mut one = [0u8; 1];
        // An accept after a read that left something: the next drain runs
        // before the next full drive, for the read's own Readable, and
        // hands out the accept's too.
        assert_eq!(relay.client.write(client_a, &[b"ab"]), Ok(2));
        let client_b = waiting(&mut relay, b"b");
        assert_eq!(told.borrow().arrivals.len(), 1);
        assert_eq!(relay.server.read(a, &mut [&mut one]), Ok(1));
        let b = accept_edge(&mut relay, 2);
        // Its EPOLL_CTL_ADD poll reports the byte, once.
        let ready = relay.server.epoll_wait(relay.server_epoll, 8, 0).unwrap();
        assert_eq!(ready, [(libc::EPOLLIN as u32, 2)]);
        assert_eq!(relay.server.shim().readable_after_flush_only, 0);
        // An accept with nothing read since the last drain: the next drain
        // follows a full drive, whose tick is not the byte's.
        let c = {
            let _client_c = waiting(&mut relay, b"c");
            accept_edge(&mut relay, 3)
        };
        let ready = relay.server.epoll_wait(relay.server_epoll, 8, 0).unwrap();
        assert_eq!(ready, [(libc::EPOLLIN as u32, 3)]);
        assert!(
            relay
                .server
                .epoll_wait(relay.server_epoll, 8, 0)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            told.borrow().arrivals.len(),
            1,
            "{:?}",
            told.borrow().arrivals
        );
        assert_eq!(relay.server.shim().readable_after_flush_only, 0);
        for (fd, byte) in [(b, b"b"), (c, b"c")] {
            assert_eq!(relay.server.read(fd, &mut [&mut one]), Ok(1));
            assert_eq!(&one, byte);
        }
        // A later byte is an arrival, with the tick of the full drive that
        // received it.
        assert_eq!(relay.client.write(client_b, &[b"d"]), Ok(1));
        for _ in 0..20 {
            if told.borrow().arrivals.len() >= 2 {
                break;
            }
            relay.step();
        }
        let told = told.borrow();
        assert_eq!(told.arrivals.len(), 2, "{:?}", told.arrivals);
        assert_eq!(told.arrivals[1].0, relay.server.connection_of(b));
        assert!(told.full.contains(&told.arrivals[1].1));
        assert_eq!(relay.server.shim().readable_after_flush_only, 0);
    }

    #[test]
    fn an_arrivals_readable_a_flush_drive_raised_wakes_but_is_no_pickup_and_is_counted() {
        let hooks = Rc::new(RefCell::new(Hooks::default()));
        let mut relay = Relay::hooked(ROOM, hooks.clone());
        let listener = listening(&mut relay, 7000);
        let (client_a, a) = relay.connect(listener, 7000);
        let (client_b, b) = relay.connect(listener, 7000);
        let record = relay.server.record_of(a);
        let told = std::rc::Rc::new(std::cell::RefCell::new(Told::default()));
        relay.server.set_probe(Box::new(Arrivals(told.clone())));
        let edge = (libc::EPOLLIN | libc::EPOLLET) as u32;
        for (fd, data) in [(a, 1), (b, 2)] {
            relay
                .server
                .epoll_ctl(
                    relay.server_epoll,
                    libc::EPOLL_CTL_ADD,
                    fd,
                    Some((edge, data)),
                )
                .unwrap();
        }
        assert_eq!(relay.client.write(client_a, &[b"x"]), Ok(1));
        assert_eq!(relay.client.write(client_b, &[b"ab"]), Ok(2));
        for _ in 0..20 {
            if told.borrow().arrivals.len() >= 2 {
                break;
            }
            relay.step();
        }
        assert_eq!(told.borrow().arrivals.len(), 2);
        // b's read leaves something: the next full drive drains first.
        let mut one = [0u8; 1];
        assert_eq!(relay.server.read(b, &mut [&mut one]), Ok(1));
        // A write's flush drive releases a's output: Readable for its data.
        hooks.borrow_mut().flush_readable = Some(record);
        assert_eq!(relay.server.write(b, &[b"y"]), Ok(1));
        assert!(hooks.borrow().raised.is_some());
        let ready = relay.server.epoll_wait(relay.server_epoll, 8, 0).unwrap();
        // It wakes a's EPOLLET registration, as an arrival does,
        assert!(ready.iter().any(|&(_, data)| data == 1), "{ready:?}");
        // but its data came in an earlier full drive: no pickup, counted.
        assert_eq!(
            told.borrow().arrivals.len(),
            2,
            "{:?}",
            told.borrow().arrivals
        );
        assert_eq!(relay.server.shim().readable_after_flush_only, 1);
    }

    #[test]
    fn a_reads_own_readable_is_the_next_drains_exactly_when_ntcp_reports_it_readable() {
        // The read path no longer asks Network::readiness whether a read left
        // something to read: ntcp's try_read queues the read's own Readable
        // then, and the next drain, before any full drive, hands it out. For
        // every way a read ends, the next drain hands out a Readable exactly
        // when readiness would have reported the connection readable.
        let mut relay = Relay::new(ROOM);
        let listener = listening(&mut relay, 7000);
        let (client, server) = relay.connect(listener, 7000);
        let id = relay.server.connection_of(server);
        let read = |relay: &mut Relay, len: usize, expect: &[u8], readable: bool| {
            let mut buffer = vec![0u8; len];
            let got = relay.server.read(server, &mut [&mut buffer]).unwrap() as usize;
            assert_eq!(&buffer[..got], expect);
            assert_eq!(relay.server.net_readable(id), readable, "{expect:?}");
            assert_eq!(
                relay.server.drain_takes_own_readable(server),
                readable,
                "{expect:?}"
            );
        };
        let carry = |relay: &mut Relay| {
            for _ in 0..5 {
                relay.step();
            }
        };
        assert_eq!(relay.client.write(client, &[b"abc"]), Ok(3));
        carry(&mut relay);
        // A full buffer that leaves some: readable.
        read(&mut relay, 1, b"a", true);
        // A short read that takes the rest in ESTABLISHED: not readable.
        read(&mut relay, 8, b"bc", false);
        // Two buffers, the first filled, the second finding nothing: the
        // read hit empty, nothing to drain.
        assert_eq!(relay.client.write(client, &[b"d"]), Ok(1));
        carry(&mut relay);
        let (mut one, mut more) = ([0u8; 1], [0u8; 4]);
        assert_eq!(relay.server.read(server, &mut [&mut one, &mut more]), Ok(1));
        assert!(!relay.server.net_readable(id));
        // Data and the peer's FIN: a short read that takes all the data in
        // CLOSE-WAIT leaves the end of the stream to read: readable.
        assert_eq!(relay.client.write(client, &[b"ef"]), Ok(2));
        assert_eq!(relay.client.shutdown(client, libc::SHUT_WR), Ok(0));
        carry(&mut relay);
        read(&mut relay, 8, b"ef", true);
        // The end of the stream itself: still readable (read_closed).
        read(&mut relay, 8, b"", true);
    }

    #[test]
    fn a_read_that_found_nothing_takes_a_readable_a_flush_drive_raises_for_an_arrival() {
        // Up to ntcp cad8b1b a read on a connection whose output was
        // reserved found nothing, and the flush drive that released it
        // raised Readable for that data. Since 911b4d7 (c151) data is
        // readable under a reservation and no flush drive raises a Readable
        // for earlier data; the fake engine still does, as a broken ntcp
        // guarantee would. The read had no own Readable to queue, so that
        // one is an arrival: it wakes a's EPOLLET registration (no other
        // comes for the data) and, with no full drive since the last drain,
        // is no pickup, counted in readable_after_flush_only.
        let hooks = Rc::new(RefCell::new(Hooks::default()));
        let mut relay = Relay::hooked(ROOM, hooks.clone());
        let listener = listening(&mut relay, 7000);
        let (client_a, a) = relay.connect(listener, 7000);
        let (client_b, b) = relay.connect(listener, 7000);
        let record = relay.server.record_of(a);
        let edge = (libc::EPOLLIN | libc::EPOLLET) as u32;
        for (fd, data) in [(a, 1), (b, 2)] {
            relay
                .server
                .epoll_ctl(
                    relay.server_epoll,
                    libc::EPOLL_CTL_ADD,
                    fd,
                    Some((edge, data)),
                )
                .unwrap();
        }
        assert_eq!(relay.client.write(client_a, &[b"x"]), Ok(1));
        assert_eq!(relay.client.write(client_b, &[b"ab"]), Ok(2));
        for _ in 0..5 {
            relay.step();
        }
        let mut one = [0u8; 1];
        hooks.borrow_mut().empty_reads = 1;
        assert_eq!(relay.server.read(a, &mut [&mut one]), Err(libc::EAGAIN));
        // b's read leaves something: the next full drive drains first.
        assert_eq!(relay.server.read(b, &mut [&mut one]), Ok(1));
        hooks.borrow_mut().flush_readable = Some(record);
        assert_eq!(relay.server.write(b, &[b"y"]), Ok(1));
        let ready = relay.server.epoll_wait(relay.server_epoll, 8, 0).unwrap();
        assert!(ready.iter().any(|&(_, data)| data == 1), "{ready:?}");
        assert_eq!(relay.server.shim().readable_after_flush_only, 1);
        assert_eq!(relay.server.read(a, &mut [&mut one]), Ok(1));
        assert_eq!(&one, b"x");
    }

    /// Carry what `relay`'s client sends to its server, without driving the
    /// server.
    fn to_server(relay: &mut Relay) {
        relay.client.epoll_wait(relay.client_epoll, 8, 0).unwrap();
        for packet in received(&relay.client_far) {
            relay.server_far.send(&packet).unwrap();
        }
    }

    fn nodelay(relay: &mut Relay, fd: i32) {
        relay
            .client
            .setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, Some(1))
            .unwrap();
    }

    /// What one epoll_wait of `relay`'s server reports, and the readiness
    /// calls it made.
    fn waited(relay: &mut Relay, hooks: &Rc<RefCell<Hooks>>) -> (Vec<(u32, u64)>, usize) {
        let asks = hooks.borrow().readiness_asks;
        let ready = relay
            .server
            .epoll_wait(relay.server_epoll, 8, 0)
            .unwrap()
            .to_vec();
        (ready, hooks.borrow().readiness_asks - asks)
    }

    #[test]
    fn a_short_read_leaves_its_level_triggered_epollin_unpolled_until_an_event() {
        // A read that returns fewer bytes than asked drained the connection
        // in ESTABLISHED with Readable armed: the next wait drops the listing
        // without asking readiness, and the next arrival lists it again. A
        // Readable since the last read reports EPOLLIN without asking.
        let hooks = Rc::new(RefCell::new(Hooks::default()));
        let mut relay = Relay::hooked(ROOM, hooks.clone());
        let listener = listening(&mut relay, 7000);
        let (client, server) = relay.connect(listener, 7000);
        // Each write leaves at once, unacknowledged data or not.
        nodelay(&mut relay, client);
        let level = libc::EPOLLIN as u32;
        relay
            .server
            .epoll_ctl(
                relay.server_epoll,
                libc::EPOLL_CTL_ADD,
                server,
                Some((level, 1)),
            )
            .unwrap();
        assert_eq!(relay.client.write(client, &[b"abc"]), Ok(3));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, 1)], 0));
        let mut buffer = [0u8; 8];
        // A full buffer: the read's own Readable, still readable.
        assert_eq!(relay.server.read(server, &mut [&mut buffer[..1]]), Ok(1));
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, 1)], 0));
        // A short read, then data before the next wait: the arrival's
        // Readable lists it, reported.
        assert_eq!(relay.server.read(server, &mut [&mut buffer]), Ok(2));
        assert_eq!(&buffer[..2], b"bc");
        assert_eq!(relay.client.write(client, &[b"d"]), Ok(1));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, 1)], 0));
        // A short read with nothing after it: dropped unpolled, then not
        // listed.
        assert_eq!(relay.server.read(server, &mut [&mut buffer]), Ok(1));
        assert_eq!(waited(&mut relay, &hooks), (vec![], 0));
        assert_eq!(waited(&mut relay, &hooks), (vec![], 0));
        // Negative control: a read that hit empty (its second buffer found
        // nothing) leaves the listing polled, as before.
        assert_eq!(relay.client.write(client, &[b"e"]), Ok(1));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, 1)], 0));
        let (one, more) = buffer.split_at_mut(1);
        assert_eq!(relay.server.read(server, &mut [one, more]), Ok(1));
        assert_eq!(waited(&mut relay, &hooks), (vec![], 1));
        // The peer's FIN after a short read is reported, and the end of the
        // stream, which is no short read, stays reported: its read's own
        // Readable.
        assert_eq!(relay.client.write(client, &[b"f"]), Ok(1));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, 1)], 0));
        assert_eq!(relay.server.read(server, &mut [&mut buffer]), Ok(1));
        assert_eq!(relay.client.shutdown(client, libc::SHUT_WR), Ok(0));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, 1)], 0));
        assert_eq!(relay.server.read(server, &mut [&mut buffer]), Ok(0));
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, 1)], 0));
    }

    #[test]
    fn a_short_read_leaves_epollout_and_a_reset_reported() {
        let hooks = Rc::new(RefCell::new(Hooks::default()));
        let mut relay = Relay::hooked(ROOM, hooks.clone());
        let listener = listening(&mut relay, 7000);
        let (client_a, a) = relay.connect(listener, 7000);
        let (client_b, b) = relay.connect(listener, 7000);
        nodelay(&mut relay, client_a);
        nodelay(&mut relay, client_b);
        let (level, both) = (
            libc::EPOLLIN as u32,
            (libc::EPOLLIN | libc::EPOLLOUT) as u32,
        );
        for (fd, events, data) in [(a, level, 1), (b, both, 2)] {
            relay
                .server
                .epoll_ctl(
                    relay.server_epoll,
                    libc::EPOLL_CTL_ADD,
                    fd,
                    Some((events, data)),
                )
                .unwrap();
        }
        // b's ADD poll: writable.
        assert_eq!(
            waited(&mut relay, &hooks),
            (vec![(libc::EPOLLOUT as u32, 2)], 1)
        );
        assert_eq!(relay.client.write(client_a, &[b"x"]), Ok(1));
        assert_eq!(relay.client.write(client_b, &[b"y"]), Ok(1));
        to_server(&mut relay);
        // a's Readable reports it unpolled; b, wanting EPOLLOUT, is polled.
        let (ready, asks) = waited(&mut relay, &hooks);
        assert_eq!(asks, 1);
        assert!(ready.contains(&(level, 1)), "{ready:?}");
        assert!(ready.contains(&(both, 2)), "{ready:?}");
        let mut buffer = [0u8; 8];
        assert_eq!(relay.server.read(a, &mut [&mut buffer]), Ok(1));
        assert_eq!(relay.server.read(b, &mut [&mut buffer]), Ok(1));
        // a dropped unpolled; b, wanting EPOLLOUT, polled and writable.
        assert_eq!(
            waited(&mut relay, &hooks),
            (vec![(libc::EPOLLOUT as u32, 2)], 1)
        );
        // A reset after a short read: a's Closed lists it.
        relay.client.set_linger(client_a, Ok([1, 0])).unwrap();
        relay.client.close(client_a).unwrap();
        to_server(&mut relay);
        let (ready, _) = waited(&mut relay, &hooks);
        let reset = ready
            .iter()
            .find(|&&(_, data)| data == 1)
            .unwrap_or_else(|| panic!("a not reported: {ready:?}"));
        assert_ne!(reset.0 & libc::EPOLLERR as u32, 0, "{ready:?}");
    }

    #[test]
    fn an_epollet_registration_after_a_drained_read_is_woken_by_the_next_arrival() {
        // A drained read of a socket only level-triggered registrations
        // watch skips its drain before the next drive (owner.rs
        // level_only); one made EPOLLET before that drive has it drained
        // again, so that the next arrival is no read's own Readable.
        let hooks = Rc::new(RefCell::new(Hooks::default()));
        let mut relay = Relay::hooked(ROOM, hooks.clone());
        let listener = listening(&mut relay, 7000);
        let (client, server) = relay.connect(listener, 7000);
        nodelay(&mut relay, client);
        let (level, edge) = (libc::EPOLLIN as u32, (libc::EPOLLIN | libc::EPOLLET) as u32);
        let epoll = relay.server_epoll;
        let ctl = |relay: &mut Relay, op, events| {
            relay
                .server
                .epoll_ctl(epoll, op, server, Some((events, 1)))
                .unwrap()
        };
        ctl(&mut relay, libc::EPOLL_CTL_ADD, level);
        assert_eq!(relay.client.write(client, &[b"ab"]), Ok(2));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, 1)], 0));
        let mut buffer = [0u8; 8];
        assert_eq!(relay.server.read(server, &mut [&mut buffer]), Ok(2));
        // Dropped unpolled, no longer listed.
        assert_eq!(waited(&mut relay, &hooks), (vec![], 0));
        ctl(&mut relay, libc::EPOLL_CTL_MOD, edge);
        assert_eq!(relay.client.write(client, &[b"c"]), Ok(1));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, 1)], 1));
        assert_eq!(relay.server.read(server, &mut [&mut buffer]), Ok(1));
        assert_eq!(&buffer[..1], b"c");
    }

    #[test]
    fn a_drained_read_then_data_the_fin_a_reset_or_epollout_is_reported() {
        // A level-triggered listing after a drained read (owner.rs
        // ReadState): new data reports EPOLLIN unpolled; what a Readable
        // does not tell is polled: the peer's FIN for EPOLLRDHUP, a reset's
        // EPOLLERR (also with a Readable after its Closed), EPOLLOUT.
        let hooks = Rc::new(RefCell::new(Hooks::default()));
        let mut relay = Relay::hooked(ROOM, hooks.clone());
        let listener = listening(&mut relay, 7000);
        let (level, rdhup, both, out, err) = (
            libc::EPOLLIN as u32,
            (libc::EPOLLIN | libc::EPOLLRDHUP) as u32,
            (libc::EPOLLIN | libc::EPOLLOUT) as u32,
            libc::EPOLLOUT as u32,
            libc::EPOLLERR as u32,
        );
        let mut buffer = [0u8; 8];
        // A connection whose server socket `relay`'s server epoll watches
        // for `events`, with the socket as data.
        let open = |relay: &mut Relay, events: u32| {
            let (client, server) = relay.connect(listener, 7000);
            nodelay(relay, client);
            let event = Some((events, server as u64));
            let epoll = relay.server_epoll;
            relay
                .server
                .epoll_ctl(epoll, libc::EPOLL_CTL_ADD, server, event)
                .unwrap();
            (client, server)
        };
        // A drained read, then new data: EPOLLIN, unpolled.
        let (client, a) = open(&mut relay, level);
        assert_eq!(relay.client.write(client, &[b"ab"]), Ok(2));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, a as u64)], 0));
        assert_eq!(relay.server.read(a, &mut [&mut buffer]), Ok(2));
        assert_eq!(waited(&mut relay, &hooks), (vec![], 0));
        assert_eq!(relay.client.write(client, &[b"c"]), Ok(1));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, a as u64)], 0));
        // A drained read, then a reset: EPOLLERR, polled.
        assert_eq!(relay.server.read(a, &mut [&mut buffer]), Ok(1));
        assert_eq!(waited(&mut relay, &hooks), (vec![], 0));
        relay.client.set_linger(client, Ok([1, 0])).unwrap();
        relay.client.close(client).unwrap();
        to_server(&mut relay);
        let (ready, asks) = waited(&mut relay, &hooks);
        assert_eq!((ready.len(), asks), (1, 1), "{ready:?}");
        assert_ne!(ready[0].0 & err, 0, "{ready:?}");
        // A Readable after the Closed: still polled, still EPOLLERR.
        let record = relay.server.record_of(a);
        relay
            .server
            .raise(Event::Readable(RecordTarget::Bound(record)));
        let (ready, asks) = waited(&mut relay, &hooks);
        assert_eq!((ready.len(), asks), (1, 1), "{ready:?}");
        assert_ne!(ready[0].0 & err, 0, "{ready:?}");
        relay.server.close(a).unwrap();
        // A drained read, then the peer's FIN: EPOLLRDHUP, polled, and the
        // end of the stream.
        let (client, r) = open(&mut relay, rdhup);
        assert_eq!(relay.client.write(client, &[b"ab"]), Ok(2));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, r as u64)], 1));
        assert_eq!(relay.server.read(r, &mut [&mut buffer]), Ok(2));
        assert_eq!(waited(&mut relay, &hooks), (vec![], 0));
        assert_eq!(relay.client.shutdown(client, libc::SHUT_WR), Ok(0));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(rdhup, r as u64)], 1));
        assert_eq!(relay.server.read(r, &mut [&mut buffer]), Ok(0));
        relay.server.close(r).unwrap();
        // The same for EPOLLIN alone: EPOLLIN, unpolled, and the end.
        let (client, f) = open(&mut relay, level);
        assert_eq!(relay.client.write(client, &[b"ab"]), Ok(2));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, f as u64)], 0));
        assert_eq!(relay.server.read(f, &mut [&mut buffer]), Ok(2));
        assert_eq!(waited(&mut relay, &hooks), (vec![], 0));
        assert_eq!(relay.client.shutdown(client, libc::SHUT_WR), Ok(0));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, f as u64)], 0));
        assert_eq!(relay.server.read(f, &mut [&mut buffer]), Ok(0));
        relay.server.close(f).unwrap();
        // After shutdown(SHUT_WR), a drained read, then the peer's FIN:
        // both directions finished, EPOLLHUP, polled.
        let (client, h) = open(&mut relay, level);
        assert_eq!(relay.server.shutdown(h, libc::SHUT_WR), Ok(0));
        for _ in 0..5 {
            relay.step();
        }
        assert_eq!(relay.client.write(client, &[b"ab"]), Ok(2));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(level, h as u64)], 1));
        assert_eq!(relay.server.read(h, &mut [&mut buffer]), Ok(2));
        assert_eq!(waited(&mut relay, &hooks), (vec![], 0));
        assert_eq!(relay.client.shutdown(client, libc::SHUT_WR), Ok(0));
        to_server(&mut relay);
        let (ready, asks) = waited(&mut relay, &hooks);
        assert_eq!((ready.len(), asks), (1, 1), "{ready:?}");
        let hup = level | libc::EPOLLHUP as u32;
        assert_eq!(ready[0].0 & hup, hup, "{ready:?}");
        relay.server.close(h).unwrap();
        // A registration that also wants EPOLLOUT: polled, writable, before
        // and after a drained read.
        let (client, b) = open(&mut relay, both);
        assert_eq!(waited(&mut relay, &hooks), (vec![(out, b as u64)], 1));
        assert_eq!(relay.client.write(client, &[b"ab"]), Ok(2));
        to_server(&mut relay);
        assert_eq!(waited(&mut relay, &hooks), (vec![(both, b as u64)], 1));
        assert_eq!(relay.server.read(b, &mut [&mut buffer]), Ok(2));
        assert_eq!(waited(&mut relay, &hooks), (vec![(out, b as u64)], 1));
    }

    /// A listener of `relay`'s server on `port`.
    fn listening(relay: &mut Relay, port: u16) -> i32 {
        let listener = relay
            .server
            .socket_create(libc::AF_INET, STREAM, 0)
            .unwrap();
        relay
            .server
            .bind(listener, SocketAddrV4::new(SERVER, port))
            .unwrap();
        relay.server.listen(listener, 4).unwrap();
        listener
    }

    fn relay_at(mtu: u16, extra: &str) -> Relay {
        let config = Config::parse(&format!(
            r#"{{"io": "loopback-pair", "address": "198.18.0.1", "owners": 1,
                "peer": "198.18.0.2", "prefix_len": 24, "mtu": {mtu},
                "max_connections": {CONNECTIONS}{extra}}}"#
        ))
        .unwrap();
        let at = |address, near| {
            let network = network_config(&config, address);
            owner_on(network, address, near, CONNECTIONS, ROOM, LIMITS, |net| {
                Box::new(net)
            })
        };
        let (server_near, server_far) = datagram_pair();
        let (client_near, client_far) = datagram_pair();
        let (server, client) = (at(SERVER, server_near), at(CLIENT, client_near));
        Relay::of(server, client, server_far, client_far)
    }

    #[test]
    fn fixed_capacities_bound_both_send_queues_and_both_unread_windows() {
        let mut relay = relay_at(
            1500,
            r#", "send_capacity": 65536, "receive_capacity": 65536"#,
        );
        let (client, server) = settled(&mut relay, 7000);
        assert_eq!(relay.syn_ack_scale(), Some(1));
        let window = |p: &[u8]| u16::from_be_bytes([p[34], p[35]]);
        assert_eq!(window(&relay.from_server[0]), 65535);
        // Drive TCP (including ACKs) but neither application reads. Acknowledged
        // bytes in the peer's receive queue no longer count in the send queue.
        let start = next_sequence(&relay);
        let data = vec![7; 128 << 10];
        for _ in 0..128 {
            for (owner, fd) in [(&mut relay.client, client), (&mut relay.server, server)] {
                match owner.write_one(fd, &data) {
                    Ok(n) => assert!(n > 0),
                    Err(errno) => assert_eq!(errno, libc::EAGAIN),
                }
            }
            relay.step();
        }
        assert!(next_sequence(&relay).wrapping_sub(start) <= 65536);
        for (owner, fd) in [(&mut relay.client, client), (&mut relay.server, server)] {
            assert_eq!(owner.write_one(fd, b"x"), Err(libc::EAGAIN));
            let status = owner.shim_status(0);
            let tcp = &status["connections"]["listed"][0]["tcp"];
            for name in ["send_used", "receive_used"] {
                let used = tcp[name].as_u64().unwrap();
                assert!((65536 - 1448..=65536).contains(&used), "{name}: {tcp}");
            }
            assert_eq!(tcp["send_capacity"], 65536);
            assert_eq!(tcp["receive_capacity"], 65536);
            assert_eq!(tcp["max_send_window"], 65536, "{tcp}");
        }
        assert!(
            relay
                .from_server
                .iter()
                .any(|p| tcp_flags(p) & 2 == 0 && window(p) == 32768)
        );
    }

    /// A server and a client owner over links of `mtu`, each Network built
    /// as the shim builds an owner's (network_config): the server writes
    /// 64 KiB that the client reads whole. The largest TCP payload the server
    /// sent, its connection's send MSS (the status file's "tcp" "mss", less
    /// the timestamp option) and the MSS its SYN-ACK offered (ntcp's, of the
    /// MTU).
    fn largest_segment_at(mtu: u16) -> (usize, u64, u16) {
        let mut relay = relay_at(mtu, "");
        let listener = listening(&mut relay, 7000);
        let (client, server) = relay.connect(listener, 7000);
        let data: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
        let (mut written, mut read) = (0, Vec::new());
        let mut buffer = vec![0u8; 65536];
        for _ in 0..1000 {
            if written < data.len() {
                match relay.server.write(server, &[&data[written..]]) {
                    Ok(n) => written += n as usize,
                    Err(errno) => assert_eq!(errno, libc::EAGAIN),
                }
            }
            relay.step();
            match relay.client.read_one(client, &mut buffer) {
                Ok(n) => read.extend_from_slice(&buffer[..n as usize]),
                Err(errno) => assert_eq!(errno, libc::EAGAIN),
            }
            if read.len() == data.len() {
                break;
            }
        }
        assert!(read == data, "read {} of {} bytes", read.len(), data.len());
        let status = relay.server.shim_status(0);
        let listed = status["connections"]["listed"].as_array().unwrap();
        assert_eq!(listed.len(), 1, "{status}");
        let mss = listed[0]["tcp"]["mss"].as_u64().unwrap();
        let largest = relay.from_server.iter().map(|p| tcp_payload(p)).max();
        let syn_ack = relay
            .from_server
            .iter()
            .find(|p| tcp_flags(p) & 0x12 == 0x12)
            .expect("a SYN-ACK");
        (
            largest.unwrap(),
            mss,
            mss_option(syn_ack).expect("an MSS option"),
        )
    }

    #[test]
    fn at_mtu_9000_an_owner_sends_segments_of_the_jumbo_mss_and_at_1500_of_1448() {
        let (largest, mss, offered) = largest_segment_at(9000);
        assert!(largest > 1448, "largest segment {largest} at mtu 9000");
        assert_eq!((largest, mss, offered), (8948, 8948, 8960));
        assert_eq!(largest_segment_at(1500), (1448, 1448, 1460));
    }

    #[test]
    fn a_slot_ntcp_gives_again_maps_only_its_new_connection() {
        let mut relay = Relay::new(ROOM);
        let listener = listening(&mut relay, 7000);
        let (client, server) = relay.connect(listener, 7000);
        let old = relay.server.connection_of(server);
        let old_record = relay.server.record_of(server);
        assert_eq!(old_record.index, server as usize);
        relay.server.close(server).unwrap();
        relay.client.close(client).unwrap();
        // The closed descriptor's record finds nothing.
        relay
            .server
            .raise(Event::Readable(RecordTarget::Bound(old_record)));
        for _ in 0..20 {
            relay.step();
        }
        // ntcp gives the last slot it freed first; the shim the lowest
        // free descriptor.
        let (client, again) = relay.connect(listener, 7000);
        let new = relay.server.connection_of(again);
        assert_ne!(new, old);
        // The same slot, a later generation, the same Network.
        assert_eq!(new.slot(), old.slot());
        assert!(new.generation() > old.generation());
        assert_eq!(new.instance(), old.instance());
        assert_eq!(again, server);
        // The same descriptor, a later generation of its record.
        let new_record = relay.server.record_of(again);
        assert_eq!(new_record.index, old_record.index);
        assert!(new_record.generation > old_record.generation);
        let edge = (libc::EPOLLIN | libc::EPOLLET) as u32;
        relay
            .server
            .epoll_ctl(
                relay.server_epoll,
                libc::EPOLL_CTL_ADD,
                again,
                Some((edge, 9)),
            )
            .unwrap();
        // The old connection's events reach no socket: by its record, whose
        // generation the descriptor no longer has, or by its id, unbound.
        relay
            .server
            .raise(Event::Readable(RecordTarget::Bound(old_record)));
        relay
            .server
            .raise(Event::Readable(RecordTarget::Unbound(old)));
        assert!(
            relay
                .server
                .epoll_wait(relay.server_epoll, 8, 0)
                .unwrap()
                .is_empty()
        );
        // The new one's reaches the descriptor that holds it.
        assert_eq!(relay.client.write(client, &[b"ping"]), Ok(4));
        let mut seen = false;
        for _ in 0..100 {
            relay.client.epoll_wait(relay.client_epoll, 8, 0).unwrap();
            for packet in received(&relay.client_far) {
                relay.server_far.send(&packet).unwrap();
            }
            let ready = relay.server.epoll_wait(relay.server_epoll, 8, 0).unwrap();
            if ready.contains(&(libc::EPOLLIN as u32, 9)) {
                seen = true;
                break;
            }
            assert!(ready.is_empty(), "{ready:?}");
        }
        assert!(seen, "the new connection's data never reached its socket");
    }

    #[test]
    #[should_panic(expected = "which does not hold it")]
    fn a_mapped_connection_whose_socket_does_not_hold_it_panics() {
        let mut relay = Relay::new(ROOM);
        let listener = listening(&mut relay, 7000);
        let (client, server) = relay.connect(listener, 7000);
        relay.server.forget(server);
        assert_eq!(relay.client.write(client, &[b"ping"]), Ok(4));
        for _ in 0..100 {
            relay.step();
        }
    }

    #[test]
    fn a_locked_send_size_queues_twice_the_request_until_eagain() {
        use owner::Direction::Send;
        let mss = 1460;
        // Bytes a connection queues, none acknowledged (the server does not
        // run once it accepted), before a write fails with EAGAIN.
        let queued = |request: Option<i32>| {
            let mut relay = Relay::new(CONNECTIONS * 70 * 65536);
            let listener = relay
                .server
                .socket_create(libc::AF_INET, STREAM, 0)
                .unwrap();
            relay
                .server
                .bind(listener, SocketAddrV4::new(SERVER, 7000))
                .unwrap();
            relay.server.listen(listener, 4).unwrap();
            let (fd, _) = relay.connect(listener, 7000);
            // The client takes the handshake's last ACK in.
            relay.client.epoll_wait(relay.client_epoll, 8, 0).unwrap();
            if let Some(request) = request {
                relay.client.set_buffer(fd, Send, Ok(request)).unwrap();
            }
            let limit = relay.client.buffer_of(fd, Send).unwrap() as usize;
            let chunk = [7u8; 4096];
            let mut total = 0;
            loop {
                match relay.client.write(fd, &[&chunk]) {
                    Ok(n) => total += n as usize,
                    Err(errno) => {
                        assert_eq!(errno, libc::EAGAIN);
                        break;
                    }
                }
                assert!(total <= 1 << 22, "never EAGAIN");
            }
            (limit, total)
        };
        // sk_sndbuf is twice SO_SNDBUF and Linux queues that much payload:
        // 16384 lets 32768 bytes queue (whole segments of them).
        let (limit, total) = queued(Some(16384));
        assert_eq!(limit, 32768);
        assert!(32768 - mss < total && total <= 32768, "queued {total}");
        // Negative controls: half the request queues half as much, and an
        // unlocked socket queues ntcp's initial 64 KiB limit.
        let (limit, total) = queued(Some(8192));
        assert_eq!(limit, 16384);
        assert!(16384 - mss < total && total <= 16384, "queued {total}");
        let (limit, total) = queued(None);
        assert_eq!(limit, 65536);
        assert!(65536 - mss < total && total <= 65536, "queued {total}");
    }

    #[test]
    fn a_nonblocking_write_into_a_full_send_buffer_takes_the_peers_acks_in() {
        use owner::Direction::Send;
        let mut relay = Relay::new(CONNECTIONS * 70 * 65536);
        let listener = listening(&mut relay, 7000);
        let (fd, _) = relay.connect(listener, 7000);
        relay.client.epoll_wait(relay.client_epoll, 8, 0).unwrap();
        relay.client.set_buffer(fd, Send, Ok(8192)).unwrap();
        let chunk = [7u8; 4096];
        let mut total = 0;
        while let Ok(n) = relay.client.write(fd, &[&chunk]) {
            total += n as usize;
            assert!(total <= 16384, "queued {total}");
        }
        // The write after EAGAIN drives first: nothing acknowledged, it
        // frees nothing.
        assert_eq!(relay.client.write(fd, &[&chunk]), Err(libc::EAGAIN));
        // The server takes the data in and acknowledges it; the client is
        // not driven, by epoll_wait or otherwise, until its next write.
        for packet in received(&relay.client_far) {
            relay.server_far.send(&packet).unwrap();
        }
        relay.server.epoll_wait(relay.server_epoll, 8, 0).unwrap();
        let acks = received(&relay.server_far);
        assert!(!acks.is_empty(), "the server acknowledged nothing");
        for packet in acks {
            relay.client_far.send(&packet).unwrap();
        }
        assert!(
            matches!(relay.client.write(fd, &[&chunk]), Ok(n) if n > 0),
            "the write never took the ACKs in"
        );
    }

    #[test]
    fn sizes_set_on_a_connection_are_live_and_kept_once_a_connect_fails() {
        use owner::Direction::{Receive, Send};
        let mut relay = Relay::new(CONNECTIONS * 70 * 65536);
        let listener = relay
            .server
            .socket_create(libc::AF_INET, STREAM, 0)
            .unwrap();
        relay
            .server
            .bind(listener, SocketAddrV4::new(SERVER, 7000))
            .unwrap();
        relay.server.listen(listener, 4).unwrap();
        let (fd, _) = relay.connect(listener, 7000);
        assert_eq!(relay.client.buffer_of(fd, Receive), Ok(131072));
        assert_eq!(relay.client.buffer_of(fd, Send), Ok(65536));
        relay.client.set_buffer(fd, Receive, Ok(50_000)).unwrap();
        relay.client.set_buffer(fd, Send, Ok(3000)).unwrap();
        assert_eq!(relay.client.buffer_of(fd, Receive), Ok(100_000));
        assert_eq!(relay.client.buffer_of(fd, Send), Ok(6000));
        // A connect the peer refuses: its sizes stay readable once ntcp let
        // the connection go.
        let refused = relay
            .client
            .socket_create(libc::AF_INET, STREAM, 0)
            .unwrap();
        relay
            .client
            .set_buffer(refused, Receive, Ok(212992))
            .unwrap();
        assert_eq!(
            relay
                .client
                .connect(refused, SocketAddrV4::new(SERVER, 7001)),
            Err(libc::EINPROGRESS)
        );
        for _ in 0..1000 {
            relay.step();
            if relay
                .client
                .getsockopt(refused, libc::SOL_SOCKET, libc::SO_ERROR)
                != Ok(0)
            {
                break;
            }
        }
        assert_eq!(relay.client.buffer_of(refused, Receive), Ok(425984));
        assert_eq!(relay.client.buffer_of(refused, Send), Ok(65536));
        // And can still be set, for getsockopt alone.
        relay.client.set_buffer(refused, Send, Ok(10_000)).unwrap();
        assert_eq!(relay.client.buffer_of(refused, Send), Ok(20_000));
    }

    #[test]
    fn a_receive_size_past_the_budget_is_taken_and_allocates_nothing() {
        use owner::Direction::Receive;
        // The server's budget: its one connection's open charge and 64 KiB.
        let (near, far) = datagram_pair();
        let limits = BufferLimits {
            rmem_max: 64 << 20,
            wmem_max: 64 << 20,
            source: "config",
        };
        let mut server = owner_limited(SERVER, near, 1, 65536, limits);
        let mut client = owner(CLIENT, far, CONNECTIONS, ROOM);
        let listener = server.socket_create(libc::AF_INET, STREAM, 0).unwrap();
        server
            .bind(listener, SocketAddrV4::new(SERVER, 7000))
            .unwrap();
        server.listen(listener, 4).unwrap();
        let dialer = client.socket_create(libc::AF_INET, STREAM, 0).unwrap();
        assert_eq!(
            client.connect(dialer, SocketAddrV4::new(SERVER, 7000)),
            Err(libc::EINPROGRESS)
        );
        let (server_epoll, client_epoll) = (
            server.epoll_create().unwrap(),
            client.epoll_create().unwrap(),
        );
        let accepted = loop {
            drive(&mut server, server_epoll, &mut client, client_epoll);
            match server.accept(listener, libc::SOCK_NONBLOCK) {
                Ok((fd, _)) => break fd,
                Err(errno) => assert_eq!(errno, libc::EAGAIN),
            }
        };
        // A 16 MiB window, far past the budget, is taken and locked, as
        // Linux takes it: since ntcp 239fc292 (n0bw stage 1) a receive size
        // is a limit, which allocates nothing (received data is charged
        // frame by frame while it is held), so nothing is refused.
        let charged = server.stack_counters().buffer_bytes;
        assert_eq!(server.set_buffer(accepted, Receive, Ok(16 << 20)), Ok(0));
        assert_eq!(server.buffer_of(accepted, Receive), Ok(32 << 20));
        assert_eq!(server.stack_counters().buffer_bytes, charged);
        let shim = server.shim();
        assert_eq!((shim.buffer_refusals, shim.receive_locks), (0, 1));
        // A smaller size afterwards is taken too, the lock counted once.
        assert_eq!(server.set_buffer(accepted, Receive, Ok(32768)), Ok(0));
        assert_eq!(server.buffer_of(accepted, Receive), Ok(65536));
        let shim = server.shim();
        assert_eq!((shim.buffer_refusals, shim.receive_locks), (0, 1));
    }
}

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

mod config;
#[cfg(feature = "dpdk")]
mod dpdk;
mod engine;
mod errno;
mod owner;
mod status;

use config::{Config, Io};
use engine::{Engine, Hub, Wire};
use ntcp_native::{
    DEFAULT_FLOW_KEY, FlowOwnership, Network, NetworkConfig, SharedFlowLimits, SharedFlows,
};
use owner::Owner;
use serde_json::{Map, Value, json};
use status::Status;
use std::cell::RefCell;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// Packets each owner's handoff inbox holds on the loopback link.
const LOOPBACK_INBOX: usize = 1024;

/// Flows of each owner's share that other owners may hold at once, having
/// taken their SYNs while it did not listen on their port yet (or anew) and
/// another owner did: a quarter of an owner's default max_connections. The
/// table is preallocated, two 16-octet entries per flow (8 KiB per owner).
/// A SYN beyond it is dropped, as by a full listen queue, and resent.
const REDIRECTED_FLOWS: usize = 256;

/// What owner i takes at ntcp_mux_thread_init.
enum Seed {
    Loopback(UnixDatagram),
    Peer(Hub),
    #[cfg(feature = "dpdk")]
    Dpdk(ntcp_io_dpdk::QueueHandle),
}

/// Owner i's place in the flows of its address.
struct Membership {
    flows: SharedFlows,
    member: usize,
    /// One per address, as one host has one: a member's ISNs and SYN
    /// cookies must hold for the flows another member hands it.
    secret: [u8; 32],
}

struct Global {
    config: Config,
    /// The buffer memory the owners share.
    buffer: GroupMemory,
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

thread_local! {
    static CURRENT: RefCell<Option<Current>> = const { RefCell::new(None) };
}

fn global() -> MutexGuard<'static, Option<Arc<Global>>> {
    GLOBAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Restores the calling thread's errno when dropped: the backends' system
/// calls (a loopback recv finding no packet, sched_setaffinity, ...) set
/// it, and no exported function may.
struct KeepErrno(c_int);

impl KeepErrno {
    fn new() -> Self {
        // SAFETY: the calling thread's errno.
        Self(unsafe { *libc::__errno_location() })
    }
}

impl Drop for KeepErrno {
    fn drop(&mut self) {
        // SAFETY: the calling thread's errno.
        unsafe { *libc::__errno_location() = self.0 };
    }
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
    CURRENT
        .try_with(|current| {
            let mut current = current.try_borrow_mut().map_err(|_| libc::EBUSY)?;
            let Some(current) = current.as_mut() else {
                return Err(libc::ENOTSUP);
            };
            let result = f(&mut current.owner);
            if let Err(errno) = result {
                current.owner.refused(errno);
            }
            current.publish_listening()?;
            result
        })
        .unwrap_or(Err(libc::ENOTSUP))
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

/// An owner's Network configuration but for its link and buffer budget,
/// which build() fixes on its backend.
fn network_config(config: &Config, address: Ipv4Addr) -> NetworkConfig {
    let mut network = NetworkConfig::new(IpAddr::V4(address), u32::from(config.mtu));
    network.tcp.max_connections = config.max_connections;
    // Ticks are CLOCK_MONOTONIC nanoseconds (owner::monotonic_ns).
    network.tcp.connection.timebase.units_per_second = 1_000_000_000;
    network.ephemeral_ports = owner::CONNECT_PORTS;
    network
}

/// What an owner's Network was built with, for the status file.
struct Built {
    net: Box<dyn Engine>,
    /// ntcp's buffer_budget of the owner's max_connections on its backend.
    floor: usize,
    tcp_segmentation: Option<ntcp_io::TcpSegmentationCapabilities>,
    /// The buffer sizes the Network was built with (its tcp.buffers()).
    buffers: ntcp::Buffers,
}

/// The memory the owners' TCP buffers are sized from: the configuration's
/// "memory_bytes" ("config"), or on loopback-pair without it the host's
/// physical memory ("host").
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Memory {
    bytes: usize,
    source: &'static str,
}

impl Memory {
    fn of(config: &Config) -> Result<Self, (i32, String)> {
        if let Some(bytes) = config.memory_bytes {
            return Ok(Self {
                bytes,
                source: "config",
            });
        }
        assert_eq!(config.io, Io::LoopbackPair, "dpdk requires memory_bytes");
        // SAFETY: sysconf reads system values only.
        let (pages, page) = unsafe {
            (
                libc::sysconf(libc::_SC_PHYS_PAGES),
                libc::sysconf(libc::_SC_PAGESIZE),
            )
        };
        let bytes = usize::try_from(pages)
            .ok()
            .zip(usize::try_from(page).ok())
            .and_then(|(pages, page)| pages.checked_mul(page))
            .filter(|&bytes| bytes > 0)
            .ok_or_else(|| {
                (
                    libc::EINVAL,
                    format!("the host's memory is unknown: {pages} pages of {page} bytes"),
                )
            })?;
        Ok(Self {
            bytes,
            source: "host",
        })
    }
}

/// The buffer memory the owners share, as Linux keeps one tcp_mem for every
/// CPU: the thresholds ntcp's NetworkConfig::memory_cap_for (tcp_init_mem)
/// gives the memory the stack may use, "low" and "pressure" (where memory
/// pressure ends and begins) and "max" (the cap), for the owners' charges
/// together (SharedFlowLimits::buffer_memory), each owner publishing its
/// charge in "batch" bytes (SharedFlowLimits::memory_batch_bytes, Linux's
/// net.core.mem_pcpu_rsv), so that one owner's view of the others' lags by at
/// most a batch each. loopback-pair's peer, a group of its own, has the same.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GroupMemory {
    pub low: usize,
    pub pressure: usize,
    pub max: usize,
    pub batch: usize,
}

impl GroupMemory {
    /// SK_MEMORY_PCPU_RESERVE, 1 MiB with 4 KiB pages.
    const BATCH: usize = ntcp::SharedBufferMemory::DEFAULT_BATCH;

    fn of(memory_bytes: usize) -> Self {
        let (low, pressure, max) = NetworkConfig::memory_cap_for(memory_bytes);
        Self {
            low,
            pressure,
            max,
            batch: Self::BATCH,
        }
    }

    fn thresholds(&self) -> ntcp::BufferMemory {
        ntcp::BufferMemory {
            low: self.low,
            pressure: self.pressure,
            high: self.max,
        }
    }

    /// `floor`, ntcp's buffer_budget of an owner's `connections` (None: it
    /// overflowed), once the cap holds it for each of the group's `members`:
    /// all of them can open every connection at once.
    fn admit(
        &self,
        members: usize,
        floor: Option<usize>,
        connections: usize,
    ) -> Result<usize, String> {
        let floor = floor
            .ok_or_else(|| format!("the buffer budget of {connections} connections overflows"))?;
        let need = floor
            .checked_mul(members)
            .ok_or_else(|| format!("{members} owners of a {floor}-byte buffer floor overflow"))?;
        if self.max < need {
            return Err(format!(
                "the owners' buffer cap, {} bytes, is below the {need} their {members} x \
                 {connections} connections need to open ({floor} each)",
                self.max
            ));
        }
        Ok(floor)
    }
}

/// The Network of `network` (its link set) on `io`, a member of `flows`,
/// whose group of `members` shares `group`: checked that it holds every
/// member's max_connections on this backend, on one that segments TCP each
/// output reservation also holding the largest aggregate, read before the
/// Network reads it. The member's own thresholds are the group's, which
/// ntcp applies to the group's charge.
fn build<P: engine::Backend>(
    mut network: NetworkConfig,
    io: P,
    membership: &Membership,
    now: ntcp_native::Instant,
    neighbors: Option<&ntcp_native::SharedNeighbors>,
    (group, members): (GroupMemory, usize),
) -> Result<Built, (i32, String)> {
    let connections = network.tcp.max_connections;
    let floor = group
        .admit(
            members,
            network.buffer_budget(connections, &io),
            connections,
        )
        .map_err(|why| (libc::EINVAL, why))?;
    network.tcp.max_buffer_bytes = group.max;
    network.tcp.buffer_pressure_bytes = Some(group.pressure);
    network.tcp.buffer_low_bytes = Some(group.low);
    let tcp_segmentation = io.tcp_segmentation_capabilities();
    let net = Network::with_shared_flows(
        network,
        io,
        membership.secret,
        now,
        neighbors,
        &membership.flows,
        membership.member,
    )
    .map_err(|e| (errno::of(&e), e.to_string()))?;
    let buffers = net.config().tcp.buffers();
    Ok(Built {
        net: Box::new(net),
        floor,
        tcp_segmentation,
        buffers,
    })
}

/// The largest IP packet an owner takes in, which its handoffs carry: its
/// MTU, or the IPv4 datagram it reassembles, at least 576 octets.
fn packet_bytes(config: &Config) -> usize {
    usize::from(config.mtu).max(576)
}

/// Ownership by ntcp's own key over a round-robin table, for links that
/// steer by no hash: entries enough that owners not a power of two in
/// number still own nearly equal shares.
fn software_ownership(owners: usize) -> FlowOwnership {
    FlowOwnership::Hash {
        key: DEFAULT_FLOW_KEY.to_vec(),
        table: (0..owners.next_power_of_two().max(128))
            .map(|entry| entry % owners)
            .collect(),
    }
}

fn shared_flows(
    ownership: FlowOwnership,
    members: usize,
    inbox_packets: usize,
    config: &Config,
    group: GroupMemory,
) -> Result<SharedFlows, (i32, String)> {
    SharedFlows::new(
        ownership,
        SharedFlowLimits {
            members,
            inbox_packets,
            packet_bytes: packet_bytes(config),
            redirected_flows: REDIRECTED_FLOWS,
            buffer_memory: Some(group.thresholds()),
            memory_batch_bytes: group.batch,
        },
    )
    .map_err(|e| (errno::of(&e), format!("ntcp shared flows: {e}")))
}

/// Owner i's membership: the first `owners` share `flows`.
fn memberships(
    config: &Config,
    flows: SharedFlows,
    peer: Option<SharedFlows>,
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
            flows: flows.clone(),
            member,
            secret: shared,
        })
        .collect();
    if let Some(flows) = peer {
        members.push(Membership {
            flows,
            member: 0,
            secret: random()?,
        });
    }
    Ok(members)
}

fn init(path: &CStr) -> Result<Global, (i32, String)> {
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
    let memory = Memory::of(&config)?;
    let buffer = GroupMemory::of(memory.bytes);
    let owners = config.owners;
    #[cfg_attr(not(feature = "dpdk"), allow(unused_mut))]
    let mut global = match config.io {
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
            let flows = shared_flows(
                software_ownership(owners),
                owners,
                LOOPBACK_INBOX,
                &config,
                buffer,
            )?;
            let peer = shared_flows(software_ownership(1), 1, LOOPBACK_INBOX, &config, buffer)?;
            let mut seeds: Vec<_> = members
                .into_iter()
                .map(|m| Mutex::new(Some(Seed::Loopback(m))))
                .collect();
            seeds.push(Mutex::new(Some(Seed::Peer(hub))));
            Global {
                members: memberships(&config, flows, Some(peer))?,
                seeds,
                config,
                buffer,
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
            debug_assert_eq!(queues.len(), owners);
            let flows = shared_flows(
                steering.ownership,
                owners,
                usize::from(port.rx_desc),
                &config,
                buffer,
            )?;
            let mut global = Global {
                members: memberships(&config, flows, None)?,
                seeds: queues
                    .into_iter()
                    .map(|q| Mutex::new(Some(Seed::Dpdk(q))))
                    .collect(),
                config,
                buffer,
                status: None,
                active: AtomicUsize::new(0),
                port: Some(port),
            };
            global.status = status(&global.config, memory, buffer, steering.description, tso)?;
            global
        }
        #[cfg(not(feature = "dpdk"))]
        Io::Dpdk => {
            return Err((
                libc::ENOTSUP,
                "this build has no DPDK support (the \"dpdk\" feature)".to_owned(),
            ));
        }
    };
    if global.config.io == Io::LoopbackPair {
        // Every frame of the address lands on owner 0's link.
        let tso = json!({"requested": false, "active": false});
        global.status = status(
            &global.config,
            memory,
            buffer,
            json!({"mode": "loopback"}),
            tso,
        )?;
    }
    Ok(global)
}

/// The status file of `config`, if it names one, written at once.
fn status(
    config: &Config,
    memory: Memory,
    buffer: GroupMemory,
    steering: Value,
    tso: Value,
) -> Result<Option<Arc<Status>>, (i32, String)> {
    let Some(path) = &config.status else {
        return Ok(None);
    };
    let mut header = Map::new();
    header.insert("address".into(), config.address.to_string().into());
    header.insert("owners".into(), config.owners.into());
    header.insert("threads".into(), config.threads().into());
    header.insert("steering".into(), steering);
    header.insert("tso".into(), tso);
    header.insert("build".into(), status::build());
    header.insert("flush".into(), config.flush.name().into());
    header.insert("lcores".into(), config.lcores.name().into());
    header.insert(
        "max_connections_per_owner".into(),
        config.max_connections.into(),
    );
    header.insert("memory_bytes".into(), memory.bytes.into());
    header.insert("memory_source".into(), memory.source.into());
    header.insert(
        "buffer_memory".into(),
        json!({"low": buffer.low, "pressure": buffer.pressure, "max": buffer.max,
               "batch_bytes": buffer.batch}),
    );
    let addresses: Vec<_> = (0..config.threads())
        .map(|i| config.address_of(i))
        .collect();
    Status::new(path.clone(), header, &addresses)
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
    match init(path) {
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

fn build_owner(
    global: &Global,
    index: usize,
    seed: Seed,
) -> Result<(Owner, usize, Value, Value), (i32, String)> {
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
    // loopback-pair's peer is a group of its own.
    let members = if index == config.owners {
        1
    } else {
        config.owners
    };
    let share = (global.buffer, members);
    let Built {
        mut net,
        floor,
        tcp_segmentation,
        buffers,
    } = match seed {
        Seed::Loopback(socket) => {
            build(network, Wire(socket), membership, now, None, share).map_err(built)?
        }
        Seed::Peer(hub) => build(network, hub, membership, now, None, share).map_err(built)?,
        #[cfg(feature = "dpdk")]
        Seed::Dpdk(handle) => {
            let port = global.port.as_ref().expect("a DPDK port");
            let queue = handle.attach().map_err(|e| {
                (
                    e.raw_os_error().unwrap_or(libc::EIO),
                    format!("attach DPDK queue {index}: {e}"),
                )
            })?;
            network.link = ntcp_native::Link::Ethernet {
                local_mac: port.neighbors.local_mac(),
                next_hop: ntcp_native::EthernetNextHop::Arp {
                    prefix_len: config.prefix_len,
                    gateway: config.gateway,
                },
            };
            build(
                network,
                queue,
                membership,
                now,
                Some(&port.neighbors),
                share,
            )
            .map_err(built)?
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
    let watch = global
        .status
        .as_ref()
        .map(|status| status::Watch::new(Arc::clone(status), index));
    Ok((
        Owner::new(
            address,
            config.max_connections,
            config.flush,
            net,
            now,
            wake,
            watch,
        ),
        floor,
        status::tcp_segmentation(tcp_segmentation),
        status::buffers(buffers),
    ))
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
    let busy = CURRENT
        .try_with(|c| c.try_borrow().map_or(true, |c| c.is_some()))
        .unwrap_or(true);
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
    let built =
        build_owner(&global, index, seed).and_then(|(owner, floor, segmentation, buffers)| {
            if let Some(status) = &global.status {
                status
                    .running(index, floor, global.buffer.max, segmentation, buffers)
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
        });
    match built {
        Ok(owner) => {
            let current = Current {
                index,
                owner,
                global,
            };
            CURRENT.with(|c| *c.borrow_mut() = Some(current));
            0
        }
        Err((errno, why)) => {
            global.active.fetch_sub(1, Ordering::AcqRel);
            diagnose("ntcp_mux_thread_init failed", why);
            -errno
        }
    }
}

/// Drop the calling thread's owner and its Network, after recording its
/// counters, refusals and shim counts in the status file.
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_thread_fini() -> c_int {
    let _errno = KeepErrno::new();
    let current = CURRENT
        .try_with(|c| c.try_borrow_mut().ok().and_then(|mut c| c.take()))
        .ok()
        .flatten();
    let Some(mut current) = current else {
        return -libc::ENOTSUP;
    };
    current.owner.flush();
    let counts = (
        status::counters(&current.owner.counters()),
        status::refusals(current.owner.refusals()),
        status::shim(current.owner.shim(), owner::thread_cpu_ns()),
    );
    let global = Arc::clone(&current.global);
    let index = current.index;
    drop(current);
    let Some(status) = &global.status else {
        return 0;
    };
    match status.finished(index, counts) {
        Ok(()) => 0,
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
    ret_size(with_owner(|o| {
        if buffer.is_null() && len != 0 {
            return Err(libc::EFAULT);
        }
        let mut slice: &mut [u8] = if len == 0 {
            &mut []
        } else {
            // SAFETY: the caller's contract.
            unsafe { std::slice::from_raw_parts_mut(buffer.cast(), len) }
        };
        o.read(fd, std::slice::from_mut(&mut slice))
    }))
}

/// # Safety
/// `iov` points to `count` iovecs of writable buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_readv(fd: c_int, iov: *const libc::iovec, count: c_int) -> isize {
    ret_size(with_owner(|o| {
        // SAFETY: the caller's contract.
        let iov = unsafe { iovecs(iov, count) }?;
        let mut buffers = iov
            .iter()
            .filter(|v| v.iov_len != 0)
            .map(|v| {
                if v.iov_base.is_null() {
                    return Err(libc::EFAULT);
                }
                // SAFETY: the caller's contract.
                Ok(unsafe { std::slice::from_raw_parts_mut(v.iov_base.cast::<u8>(), v.iov_len) })
            })
            .collect::<owner::Result<Vec<_>>>()?;
        o.read(fd, &mut buffers)
    }))
}

/// # Safety
/// `buffer` points to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_mux_write(fd: c_int, buffer: *const c_void, len: usize) -> isize {
    ret_size(with_owner(|o| {
        if buffer.is_null() && len != 0 {
            return Err(libc::EFAULT);
        }
        let slice: &[u8] = if len == 0 {
            &[]
        } else {
            // SAFETY: the caller's contract.
            unsafe { std::slice::from_raw_parts(buffer.cast(), len) }
        };
        o.write(fd, &[slice])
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
    ret_size(with_owner(|o| {
        // SAFETY: the caller's contract.
        let iov = unsafe { iovecs(iov, count) }?;
        let buffers = iov
            .iter()
            .filter(|v| v.iov_len != 0)
            .map(|v| {
                if v.iov_base.is_null() {
                    return Err(libc::EFAULT);
                }
                // SAFETY: the caller's contract.
                Ok(unsafe { std::slice::from_raw_parts(v.iov_base.cast::<u8>(), v.iov_len) })
            })
            .collect::<owner::Result<Vec<_>>>()?;
        o.write(fd, &buffers)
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
        let value = if !value.is_null() && len as usize >= size_of::<c_int>() {
            // SAFETY: at least sizeof(int) readable bytes.
            Some(unsafe { std::ptr::read_unaligned(value.cast::<c_int>()) })
        } else {
            None
        };
        o.setsockopt(fd, level, name, value)
    }))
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
            // Linux's sk_getsockopt: a negative length is EINVAL, a longer
            // one than struct linger's is cut to it, a shorter one cuts it.
            let linger = o.linger_of(fd)?;
            if len.is_null() {
                return Err(libc::EFAULT);
            }
            // SAFETY: `len` is readable.
            let requested = unsafe { *len } as c_int;
            if requested < 0 {
                return Err(libc::EINVAL);
            }
            let bytes: Vec<u8> = linger.iter().flat_map(|v| v.to_ne_bytes()).collect();
            let n = (requested as usize).min(bytes.len());
            if n > 0 && value.is_null() {
                return Err(libc::EFAULT);
            }
            // SAFETY: `value` has *len >= n writable bytes, and `len` is
            // writable.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), value.cast::<u8>(), n);
                *len = n as libc::socklen_t;
            }
            return Ok(0);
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

/// Flush pending writes and drive the calling owner's Network once.
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_mux_sync() -> c_int {
    ret(with_owner(|o| o.sync()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use config::Flush;

    #[test]
    fn the_owners_share_tcp_init_mems_thresholds_in_batches_of_a_mebibyte() {
        // Our guest: 32 GiB less 8 GiB of hugepages.
        let memory = 24 << 30;
        assert_eq!(
            GroupMemory::of(memory),
            GroupMemory {
                low: 1_207_959_552,
                pressure: 1_610_612_736,
                max: 2_415_919_104,
                batch: 1 << 20,
            }
        );
        assert_eq!(
            GroupMemory::of(memory).thresholds(),
            ntcp::BufferMemory {
                low: 1_207_959_552,
                pressure: 1_610_612_736,
                high: 2_415_919_104,
            }
        );
        // 4 owners of 1024 connections, TSO and MTU 1500: the floor of one
        // owner at ntcp 0947bc8 (as at c703dfa: tuned directions open at
        // their initial 64 KiB), 4 x 164,560,657 under the cap.
        assert_eq!(
            GroupMemory::of(memory).admit(4, Some(164_560_657), 1024),
            Ok(164_560_657)
        );
    }

    #[test]
    fn a_cap_below_every_owners_floor_fails_loudly() {
        let group = GroupMemory::of(1 << 30);
        // An exact fit is enough.
        assert_eq!(group.admit(2, Some(group.max / 2), 8), Ok(group.max / 2));
        let short = group.admit(2, Some(group.max / 2 + 1), 8).unwrap_err();
        assert!(
            short.contains(&format!("{} bytes", group.max))
                && short.contains(&format!(
                    "below the {} their 2 x 8",
                    (group.max / 2 + 1) * 2
                )),
            "{short}"
        );
        let floor = group.admit(2, None, 1024).unwrap_err();
        assert!(floor.contains("1024 connections overflows"), "{floor}");
        let product = group.admit(usize::MAX, Some(2), 1).unwrap_err();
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

    #[test]
    fn an_owner_takes_ntcps_buffer_defaults_and_its_syn_offers_the_recorded_window_scale() {
        let config = Config::parse(
            r#"{"io": "loopback-pair", "address": "198.18.0.1", "owners": 1, "peer": "198.18.0.2",
                "prefix_len": 24, "mtu": 1500, "max_connections": 8}"#,
        )
        .unwrap();
        let group = GroupMemory::of(24 << 30);
        let flows = shared_flows(software_ownership(1), 1, LOOPBACK_INBOX, &config, group).unwrap();
        let members = memberships(&config, flows, None).unwrap();
        let (near, far) = std::os::unix::net::UnixDatagram::pair().unwrap();
        near.set_nonblocking(true).unwrap();
        far.set_nonblocking(true).unwrap();
        let now = owner::monotonic_ns();
        let Built {
            mut net, buffers, ..
        } = build(
            network_config(&config, config.address),
            Wire(near),
            &members[0],
            now,
            None,
            (group, 1),
        )
        .unwrap();
        // NetworkConfig::new's, untouched: autotuning up to 4 MiB of send
        // and 32 MiB of receive, as Linux's tcp_wmem and tcp_rmem.
        let recorded = status::buffers(buffers);
        assert_eq!(
            recorded,
            json!({"send": {"min": 4096, "initial": 65536, "max": 4194304, "tuned": true},
                   "receive": {"min": 4096, "initial": 65536, "max": 33554432,
                               "tuned": true},
                   "window_scale": 10})
        );
        assert_eq!(buffers.memory.high, group.max);
        net.connect_from("198.18.0.2:7000".parse().unwrap(), None)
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
        let mut network = NetworkConfig::new(IpAddr::V4(address), 1500);
        network.tcp.max_connections = CONNECTIONS;
        network.tcp.connection.timebase.units_per_second = 1_000_000_000;
        network.ephemeral_ports = owner::CONNECT_PORTS;
        let wire = Wire(wire);
        let cap = network.buffer_budget(opens, &wire).unwrap() + headroom;
        network.tcp.max_buffer_bytes = cap;
        network.tcp.buffer_pressure_bytes = Some(cap);
        network.tcp.buffer_low_bytes = Some(cap - 1);
        let now = owner::monotonic_ns();
        let net = Network::new(network, wire, [7; 32], now).unwrap();
        Owner::new(
            address,
            CONNECTIONS,
            Flush::Deferred,
            Box::new(net),
            now,
            None,
            None,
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
            // with cwnd, the budget refuses its larger ring, so a write takes
            // what the ring holds (a prefix, or EAGAIN), counted as throttled
            // by memory.
            while sent < data.len() {
                let offered = &data[sent..data.len().min(sent + 65536)];
                let throttled = server.counters().memory_throttled_writes;
                let result = server.write(accepted, &[offered]);
                let by_memory = server.counters().memory_throttled_writes > throttled;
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
                    }
                    Err(errno) => {
                        assert_eq!(errno, libc::EAGAIN, "a write refused");
                        if by_memory {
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
}

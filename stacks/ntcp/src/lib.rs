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
    max_buffer_bytes: usize,
    tcp_segmentation: Option<ntcp_io::TcpSegmentationCapabilities>,
}

/// Bytes of an owner's buffer budget per byte of a connection's send
/// capacity beyond ntcp's admission floor. ntcp charges a connection what it
/// allocates, and NetworkConfig::buffer_budget, the floor that admits
/// connections at their open charge beside the output reservations, leaves
/// no room to write: a connection's writes add a send ring of 2 bytes per
/// byte of its send capacity and RACK and SACK ledgers of 68 bytes per byte
/// it holds queued (64 + 4, until ntcp keeps them per segment, its card A),
/// as buffer_budget's documentation in ntcp tells.
const SEND_BYTES_PER_BYTE: usize = 2 + 68;

/// An owner's buffer budget (tcp.max_buffer_bytes): `floor`, ntcp's
/// buffer_budget of `connections` (None: it overflowed), plus
/// SEND_BYTES_PER_BYTE per byte of each connection's `send_capacity`, so
/// that every connection can fill its send buffer. Until ntcp sizes the cap
/// itself (its card E).
fn buffer_cap(
    floor: Option<usize>,
    connections: usize,
    send_capacity: usize,
) -> Result<usize, String> {
    let floor =
        floor.ok_or_else(|| format!("the buffer budget of {connections} connections overflows"))?;
    connections
        .checked_mul(SEND_BYTES_PER_BYTE)
        .and_then(|bytes| bytes.checked_mul(send_capacity))
        .and_then(|headroom| floor.checked_add(headroom))
        .ok_or_else(|| {
            format!(
                "the buffer budget of {connections} connections of {send_capacity} send bytes \
                 overflows"
            )
        })
}

/// The Network of `network` (its link set) on `io`, a member of `flows`.
/// Its buffer budget (buffer_cap) holds the owner's max_connections on this
/// backend, each with a full send buffer, and on a backend that segments TCP
/// each output reservation the largest aggregate, read before the Network
/// reads it.
fn build<P: engine::Backend>(
    mut network: NetworkConfig,
    io: P,
    membership: &Membership,
    now: ntcp_native::Instant,
    neighbors: Option<&ntcp_native::SharedNeighbors>,
) -> Result<Built, (i32, String)> {
    let connections = network.tcp.max_connections;
    network.tcp.max_buffer_bytes = buffer_cap(
        network.buffer_budget(connections, &io),
        connections,
        network.tcp.connection.send_capacity,
    )
    .map_err(|why| (libc::EINVAL, why))?;
    let (max_buffer_bytes, tcp_segmentation) = (
        network.tcp.max_buffer_bytes,
        io.tcp_segmentation_capabilities(),
    );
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
    Ok(Built {
        net: Box::new(net),
        max_buffer_bytes,
        tcp_segmentation,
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
) -> Result<SharedFlows, (i32, String)> {
    SharedFlows::new(
        ownership,
        SharedFlowLimits {
            members,
            inbox_packets,
            packet_bytes: packet_bytes(config),
            redirected_flows: REDIRECTED_FLOWS,
            // A budget per member, each its own tcp thresholds: ntcp's
            // shared group budget (a batch above 0) waits for its liveness
            // follow-up.
            buffer_memory: None,
            memory_batch_bytes: 0,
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
            let flows = shared_flows(software_ownership(owners), owners, LOOPBACK_INBOX, &config)?;
            let peer = shared_flows(software_ownership(1), 1, LOOPBACK_INBOX, &config)?;
            let mut seeds: Vec<_> = members
                .into_iter()
                .map(|m| Mutex::new(Some(Seed::Loopback(m))))
                .collect();
            seeds.push(Mutex::new(Some(Seed::Peer(hub))));
            Global {
                members: memberships(&config, flows, Some(peer))?,
                seeds,
                config,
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
            )?;
            let mut global = Global {
                members: memberships(&config, flows, None)?,
                seeds: queues
                    .into_iter()
                    .map(|q| Mutex::new(Some(Seed::Dpdk(q))))
                    .collect(),
                config,
                status: None,
                active: AtomicUsize::new(0),
                port: Some(port),
            };
            global.status = status(&global.config, steering.description, tso)?;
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
        global.status = status(&global.config, json!({"mode": "loopback"}), tso)?;
    }
    Ok(global)
}

/// The status file of `config`, if it names one, written at once.
fn status(
    config: &Config,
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
) -> Result<(Owner, usize, Value), (i32, String)> {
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
    let Built {
        mut net,
        max_buffer_bytes,
        tcp_segmentation,
    } = match seed {
        Seed::Loopback(socket) => {
            build(network, Wire(socket), membership, now, None).map_err(built)?
        }
        Seed::Peer(hub) => build(network, hub, membership, now, None).map_err(built)?,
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
            build(network, queue, membership, now, Some(&port.neighbors)).map_err(built)?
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
        max_buffer_bytes,
        status::tcp_segmentation(tcp_segmentation),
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
    let built = build_owner(&global, index, seed).and_then(|(owner, budget, segmentation)| {
        if let Some(status) = &global.status {
            status.running(index, budget, segmentation).map_err(|e| {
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

//! One owner thread's engine: its ntcp Network and its descriptor table.
//!
//! Descriptors (sockets and epoll instances) are small integers in a
//! namespace of this owner alone. Nothing runs between calls: epoll_wait,
//! sync and the blocking calls drive the Network on the calling thread.
//!
//! Readiness. ntcp reports what a connection is ready for now
//! (`Network::readiness`) and whether a listener has a connection to
//! accept (`Network::acceptable`), and tells of changes by events: a
//! condition readiness reports false is armed, so the change that makes
//! it true raises Readable or Writable; Connected, Closed and Acceptable
//! need no arming. `Owner::readiness` derives a socket's epoll mask from
//! them and the shim's own state (SO_ERROR, shutdown, a failed connect),
//! as Linux's tcp_poll does; it is the one place the epoll code asks.
//! Each epoll instance keeps a ready list, as Linux's ep_poll: the events
//! of a socket list its registrations, and epoll_wait polls the listed
//! ones again, drops those not ready (the poll armed them), reports the
//! rest and keeps a level-triggered one listed while it is ready; an
//! EPOLLET one is reported once per event. A level-triggered listing skips
//! the poll where the socket's events since its last read tell the answer
//! (`ReadState`): readable after a Readable, not after a draining read.
//! Every read re-arms Readable,
//! so a read that leaves something to read has ntcp raise Readable for
//! its own sake: that event wakes no EPOLLET registration, which Linux
//! wakes for arrivals only. ntcp raises Readable on every arrival of data
//! or the peer's FIN, also while earlier data is unread, but at most once
//! per connection per drain. ntcp queues a read's own Readable as the read
//! returns, and only a full drive receives arrivals (a flush drive's
//! budget receives nothing), so the first drain after a read, which runs
//! before the next full drive, hands out its own and no arrival of it: a
//! Readable that drain hands out for a socket read since the last drain
//! is the read's own. A read that drained its socket (data, fewer bytes
//! than asked) skips that drain where nothing tells the two apart: no
//! probe, and only level-triggered registrations, which every Readable
//! lists alike (`Owner::level_only`; an EPOLLET registration made before
//! the next drain asks for it again). Its own Readable, queued only for the
//! end of the stream, then comes with the next drive's events, and an
//! arrival of that drive may be taken for it, which changes nothing they
//! report. The shim does not ask ntcp whether the read left something.
//! These are ntcp-native's guarantees since 911b4d7 (lines as at
//! f8fabc1): try_read's doc (lib.rs:1837-1854: a read leaves its Readable
//! queued iff readiness would report it readable, also while the
//! connection's output is reserved), Connection::raised (lib.rs:68-87) and
//! readiness (lib.rs:1642-1644), which share one readable predicate with no
//! term for a reservation since c151, and Network::drive (driver.rs:94: a
//! drive with `budget.receive` 0 receives nothing). An accept is the same:
//! ntcp installs the connection with a read armed and refreshes it
//! (ntcp-native a78a47c8 lib.rs:1319, 1620-1621), so data or a FIN that
//! came before the accept, in a full drive whose drain could not name the
//! connection yet, raises Readable as the accept returns. That is the
//! accept's own, no arrival: an EPOLLET registration learns of the data by
//! its EPOLL_CTL_ADD poll, as Linux's ep_insert polls, and the probe has
//! no tick of its frames (residence.rs: no pickup). The first drain after
//! an accept also runs before the next full drive.
//!
//! Push. Where Linux's sendmsg ends in tcp_push, the owner pushes the
//! connection (ntcp's `Network::push`, since aa41627): once at the end of
//! every write call that ntcp accepted bytes of (all the slices of a writev
//! or sendmsg, or the writes of one buffer, are one call), and after
//! setsockopt(TCP_NODELAY, 1) and shutdown(SHUT_WR) on a connection, which
//! Linux pushes inside the call. A write call without a probe makes its
//! write and that push one turn of the network (`Network::write_turn`, of
//! several slices `Network::write_turn_vectored`), the push's tick read
//! after the write; a push that leaves more pushes on as any. A push sends
//! that connection's output alone, again while it stops at ntcp's frame
//! limit with backend room left; timers, input and the other connections'
//! output stay with the drives. With autocorking (ntcp's `tcp.autocorking`,
//! the configuration's "autocorking", on by default) a push on a device
//! that completes frames later (DPDK) holds a small write while an earlier
//! data frame of the connection is still in the device, as Linux's
//! tcp_should_autocork; the next drive sends it. A push that held output,
//! left output for want of backend room or stopped at the frame limit
//! reports more work: the owner drives before it sleeps, and it sleeps no
//! later than the earliest of its last drive's deadline and those its
//! pushes reported since (`idle`). No write waits for a later flush (the
//! hybrid flush that drove only the first write since the last flush at
//! once is retired). The owner counts (`Shim`) how many events each
//! epoll_wait returned, the drives of each kind and how long epoll_waits
//! took and spun with nothing ready, and every read of the clock it makes
//! (`Shim::clock_reads`).
//!
//! Clock. Every drive, a flush's too, and every push reads the clock afresh
//! for the tick it gives ntcp (`Owner::now`), never one taken before: a
//! push's tick is no older than the write it sends, as ntcp's RTT samples,
//! RACK and timers take it for the segments' send time. An epoll_wait reads
//! it only for each pass's drives (one, more while the receive ring holds a
//! backlog: `Owner::receive_budget`): the first drive's tick is the base of
//! its timeout (which so starts no earlier than the call) and of its
//! wait_ns, and each pass's last tells whether the timeout passed and, for
//! the pass that finds events, ends the wait: one read per drive, as
//! Linux's busy poll reads the time once per iteration. A backend with a descriptor reads it
//! again before it sleeps, for how long.
//!
//! Tables. Descriptors are indices of one table, as Linux's fd array. A
//! connection's record is its descriptor: the connect or accept that gives
//! the shim a connection binds it (`Network::bind_record`) to the
//! descriptor's index and generation (`RecordKey`) in the same call, before
//! any drain, and ntcp's drains name a bound connection's events by that
//! key (`RecordTarget::Bound`), decided as each drain hands them out: what
//! arrived before the bind comes with the next drain, bound. An event finds
//! its socket by the index and one compare of the generation, so that an
//! event of a connection whose descriptor was closed, and perhaps reused
//! since, finds nothing. Events of connections no accept took yet
//! (`RecordTarget::Unbound`) are dropped: the accepted socket's first
//! EPOLL_CTL_ADD or MOD polls it, as Linux's ep_insert does. ntcp's
//! listener ids find their descriptor by the slot of ntcp's table they name
//! (`Slots`, ListenerId::slot), checked whole (instance, slot and
//! generation), so that no lookup hashes. A socket holds its epoll
//! registrations, each naming its instance, whose ready list (indexed by
//! the instance's descriptor) it writes directly: an event's listing looks
//! up nothing past its socket. A descriptor reused while an instance still
//! lists it, or bound to a socket that holds no connection, is a bug of the
//! shim and panics.
//!
//! Shared flows. Every owner on the address is a member of its flows: a
//! packet a member receives for another member's flow is handed to that
//! member, and an owner that sleeps on its backend's descriptor also wakes
//! for handoffs (its wake eventfd).
//!
//! Probe. With "residence" in the configuration (a diagnostic,
//! residence.rs) the owner tells its `Probe` of every read, write, close
//! and drive, each push as a drive with the flush budget (it transmits
//! only), and of every Readable a drive's arrival raised; without, it
//! has none, and each of those places only tests for it. An arrival's
//! Readable that a drain hands out with no full drive since the last drain
//! was raised by a flush drive. Up to ntcp cad8b1b that was one that
//! released the connection's output reservation, while which ntcp made the
//! data received no readable (its frames came in an earlier full drive, of
//! a tick not known). Since 911b4d7 (c151) data stays readable while the
//! output is reserved (ntcp-native lib.rs:1852-1854; raised, lib.rs:68-87,
//! and readiness, lib.rs:1642-1644, no longer exclude it), so no flush
//! drive raises a Readable for earlier data. Such a Readable still wakes as
//! an arrival, as Linux's release_sock wakes for the backlog it processes,
//! but the probe is not told of it; `Shim::readable_after_flush_only`
//! counts it, and a nonzero count now means ntcp broke that guarantee.
//! A snapshot takes
//! the probe's record with `Probe::snapshot`, the final status with
//! `Probe::status`.

use crate::engine::{Engine, TurnStatus, WriteTurn};
use crate::errno;
use ntcp_native::{
    BlockReason, ConnId, ConnectOptions, DriveReport, Error, Event, ListenerId, PushReport,
    ReadOutcome, RecordKey, RecordTarget, RxReadTimestamps, WorkBudget,
};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::ops::{ControlFlow, RangeInclusive};
use std::os::fd::{AsRawFd, OwnedFd};

/// Work per category in one drive of epoll_wait, sync and blocking calls.
/// `Config::settings` can change what it receives (`Owner::work_budget_receive`).
pub const WORK_BUDGET: WorkBudget = WorkBudget::new(64, 64, 64, 64);

/// Work per drive of a flush: transmit only; input and timers wait for the
/// next epoll_wait or sync.
const FLUSH_BUDGET: WorkBudget = WorkBudget::new(0, WORK_BUDGET.transmit, 0, 0);

const EVENT_BATCH: usize = 64;

/// The local ports ntcp picks for connects of unbound sockets.
pub const CONNECT_PORTS: RangeInclusive<u16> = 49152..=60999;

/// The local ports bind(port 0) and listen of an unbound socket pick from,
/// apart from ntcp's own.
const BIND_PORTS: RangeInclusive<u16> = 61000..=65535;

/// Linux's default net.core.somaxconn (since 5.4), which __sys_listen
/// clamps a listen backlog to.
const SOMAXCONN: u32 = 4096;

/// The most descriptors an owner holds at once.
const MAX_DESCRIPTORS: usize = 1 << 20;

/// Longest sleep on the backend's descriptor without a timer or deadline.
const MAX_IDLE_NS: u64 = 10_000_000;

const EPOLLIN: u32 = libc::EPOLLIN as u32;
const EPOLLOUT: u32 = libc::EPOLLOUT as u32;
const EPOLLERR: u32 = libc::EPOLLERR as u32;
const EPOLLHUP: u32 = libc::EPOLLHUP as u32;
const EPOLLRDHUP: u32 = libc::EPOLLRDHUP as u32;
const EPOLLET: u32 = libc::EPOLLET as u32;
const EPOLLONESHOT: u32 = libc::EPOLLONESHOT as u32;
const EPOLLEXCLUSIVE: u32 = libc::EPOLLEXCLUSIVE as u32;
/// An event that may change every condition (Linux's wakeup without a key).
const ANY: u32 = u32::MAX;

type Fd = usize;
pub type Result<T> = std::result::Result<T, i32>;

/// CLOCK_MONOTONIC in nanoseconds: one origin for every owner, as the
/// members of a port's shared neighbor table need.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a valid timespec to write.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// The calling thread's CPU time in nanoseconds (CLOCK_THREAD_CPUTIME_ID:
/// its run time, as schedstat counts it).
pub fn thread_cpu_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a valid timespec to write.
    let result = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    assert_eq!(
        result,
        0,
        "CLOCK_THREAD_CPUTIME_ID: {}",
        std::io::Error::last_os_error()
    );
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    /// Not connected, bound or listening.
    Fresh,
    Listening(ListenerId),
    Connecting(ConnId),
    /// Established once; `closed` tells whether it ended since.
    Connected(ConnId),
    /// The connect failed (SO_ERROR holds why).
    Failed,
}

struct Socket {
    nonblocking: bool,
    state: State,
    /// The bound address (INADDR_ANY or the owner's) and port; for
    /// connections, the local address ntcp used.
    local: Option<SocketAddrV4>,
    /// bind(port 0) picked `local`'s port.
    picked_port: bool,
    /// A listener's backlog as ntcp took it (after the clamp of listen).
    backlog: usize,
    peer: Option<SocketAddrV4>,
    nodelay: bool,
    reuseaddr: bool,
    reuseport: bool,
    linger: Linger,
    /// The (send, receive) ntcp sizes SO_SNDBUF and SO_RCVBUF locked, None
    /// for a direction left to ntcp: an unconnected socket's go to its
    /// listener (listen) or connection (connect, before the SYN); an
    /// accepted socket has its listener's.
    locked: (Option<usize>, Option<usize>),
    /// The connection's or listener's live sizes when last read, which
    /// getsockopt reports once ntcp no longer has them (a failed connect).
    sizes: Option<(usize, usize)>,
    /// Pending SO_ERROR (positive errno), 0 for none.
    error: i32,
    /// The number of the drain after this socket's last read that did not
    /// find it empty, or after its accept (0: none): a Readable that drain
    /// hands out is the read's or the accept's own.
    read_drain: u64,
    /// One more than the owner's full drives (drives_service) when a
    /// nonblocking write last returned EAGAIN (0: none since a write
    /// tried): the next write drives first while it is current.
    blocked_write: u64,
    /// What the events since the last read tell of its readability.
    read: ReadState,
    /// A read returned the end of the stream.
    eof: bool,
    /// shutdown(SHUT_RD): reads return 0.
    read_shut: bool,
    /// shutdown(SHUT_WR): writes fail with EPIPE.
    write_shut: bool,
    /// The connection ended (both FINs, a reset, a timeout, the network
    /// stopped).
    closed: bool,
    /// `Owner::errno_of` told of its connection.
    refusal_logged: bool,
    /// Its registrations with epoll instances, at most one each, in the
    /// order they were made.
    registrations: Vec<Registration>,
    /// Its registrations with EPOLLET, among `registrations`.
    edge_watchers: usize,
}

impl Socket {
    fn new(nonblocking: bool) -> Self {
        Self {
            nonblocking,
            state: State::Fresh,
            local: None,
            picked_port: false,
            backlog: 0,
            peer: None,
            nodelay: false,
            reuseaddr: false,
            reuseport: false,
            linger: Linger::DEFAULT,
            locked: (None, None),
            sizes: None,
            error: 0,
            read_drain: 0,
            blocked_write: 0,
            read: ReadState::Unknown,
            eof: false,
            read_shut: false,
            write_shut: false,
            closed: false,
            refusal_logged: false,
            registrations: Vec::new(),
            edge_watchers: 0,
        }
    }

    fn take_error(&mut self) -> i32 {
        std::mem::take(&mut self.error)
    }
}

/// What the shim knows of a socket's readability without asking ntcp, from
/// its last read and the events since; a level-triggered EPOLLIN listing
/// (`Owner::collect`) needs no poll while it knows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadState {
    /// Ask readiness.
    Unknown,
    /// A Readable came since the last read, and nothing else that may change
    /// the socket's readability (a Closed, a shutdown, ...): ntcp raises
    /// Readable when data or the end arrives or a read leaves something to
    /// read (try_read, Connection::raised), and only a read takes it away.
    Readable,
    /// The last read returned data, fewer bytes than asked, and no event
    /// that may make the socket readable came since: ntcp's read drained the
    /// connection with Readable armed (try_read), so the next data or end
    /// raises Readable, whose notify ends this (ntcp-native db9b6ed6
    /// lib.rs:149, 2134, 2178).
    Drained,
}

/// The conditions a Readable event may change (`Owner::notify`'s key).
const READABLE: u32 = EPOLLIN | EPOLLRDHUP;

/// SO_LINGER as Linux's net/core/sock.c keeps it: SOCK_LINGER and
/// sk_lingertime apart, so that clearing l_onoff leaves the time getsockopt
/// still reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Linger {
    on: bool,
    /// Whole seconds; None is MAX_SCHEDULE_TIMEOUT, an unbounded wait.
    seconds: Option<u32>,
}

impl Linger {
    pub const DEFAULT: Self = Self {
        on: false,
        seconds: Some(0),
    };

    /// setsockopt's struct linger {l_onoff, l_linger}.
    pub fn set(self, onoff: i32, linger: i32) -> Self {
        if onoff == 0 {
            return Self { on: false, ..self };
        }
        // `unsigned long t_sec = ling.l_linger`: on the supported 64-bit ABIs
        // only a negative int reaches MAX_SCHEDULE_TIMEOUT / HZ.
        Self {
            on: true,
            seconds: u32::try_from(linger).ok(),
        }
    }

    /// struct linger as Linux reports it: sk_lingertime / HZ into an int,
    /// an unbounded time LONG_MAX / HZ truncated, here for CONFIG_HZ=1000.
    pub fn get(self) -> [i32; 2] {
        const UNBOUNDED: i32 = (i64::MAX / 1000) as i32;
        [
            i32::from(self.on),
            self.seconds.map_or(UNBOUNDED, |seconds| seconds as i32),
        ]
    }

    /// tcp_close's `sock_flag(sk, SOCK_LINGER) && !sk->sk_lingertime`: the
    /// close is an abort.
    fn aborts(self) -> bool {
        self.on && self.seconds == Some(0)
    }

    /// How long a close waits for its FIN's acknowledgement (inet_release's
    /// timeout): None for no wait, Some(None) for an unbounded one.
    fn wait_ns(self) -> Option<Option<u64>> {
        match self.seconds {
            _ if !self.on || self.aborts() => None,
            Some(seconds) => Some(Some(u64::from(seconds) * 1_000_000_000)),
            None => Some(None),
        }
    }
}

/// Linux's SOCK_MIN_RCVBUF on x86-64 (include/net/sock.h:2466-2469 at
/// v6.12.19): TCP_SKB_MIN_TRUESIZE, 2048 + SKB_DATA_ALIGN(sizeof(struct
/// sk_buff)), 2048 + 256 with a 232-byte sk_buff and 64-byte cache lines.
/// In bytes of socket memory, as sk_rcvbuf.
pub const SOCK_MIN_RCVBUF: u32 = 2304;
/// Linux's SOCK_MIN_SNDBUF, twice TCP_SKB_MIN_TRUESIZE (sock.h:2468).
pub const SOCK_MIN_SNDBUF: u32 = 2 * SOCK_MIN_RCVBUF;

/// Linux's TCP_RMEM_TO_WIN_SCALE and TCP_DEFAULT_SCALING_RATIO (128 of
/// 256): the window a receive buffer of socket memory allows is
/// sk_rcvbuf * scaling_ratio >> 8 (__tcp_win_from_space, tcp_full_space:
/// include/net/tcp.h:1540-1584 at v6.12.19, master's 1784-1813 and 1828),
/// half of it at the default ratio.
pub const TCP_RMEM_TO_WIN_SCALE: u32 = 8;
pub const TCP_DEFAULT_SCALING_RATIO: usize = 1 << (TCP_RMEM_TO_WIN_SCALE - 1);

/// SO_SNDBUF and SO_RCVBUF as Linux's sk_setsockopt applies them, with the
/// guest kernel's net.core.wmem_max and rmem_max.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketBuffers {
    /// net.core.rmem_max, at most INT_MAX (a proc_dointvec sysctl).
    pub rmem_max: u32,
    /// net.core.wmem_max, at most INT_MAX.
    pub wmem_max: u32,
    /// The (send, receive) sizes a connection opens with, ntcp's
    /// tcp.buffers() initial ones: what an unconnected socket reports.
    pub initial: (usize, usize),
}

/// Which buffer of a socket: SO_SNDBUF or SO_RCVBUF.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Send,
    Receive,
}

impl Direction {
    /// The direction an SOL_SOCKET option names, if it is SO_SNDBUF or
    /// SO_RCVBUF.
    pub fn of(name: i32) -> Option<Self> {
        match name {
            libc::SO_SNDBUF => Some(Self::Send),
            libc::SO_RCVBUF => Some(Self::Receive),
            _ => None,
        }
    }

    fn pick<T>(self, (send, receive): (T, T)) -> T {
        match self {
            Self::Send => send,
            Self::Receive => receive,
        }
    }
}

impl SocketBuffers {
    /// The socket memory setsockopt gives a request `value`: clamped to
    /// wmem_max or rmem_max as unsigned (net/core/sock.c:1321 and :1353, so
    /// a negative request is the largest), to INT_MAX / 2, doubled and
    /// raised to SOCK_MIN_SNDBUF or SOCK_MIN_RCVBUF (:1326-1329,
    /// __sock_set_rcvbuf :964-977).
    pub fn memory(&self, direction: Direction, value: i32) -> u32 {
        let (max, floor) = direction.pick((
            (self.wmem_max, SOCK_MIN_SNDBUF),
            (self.rmem_max, SOCK_MIN_RCVBUF),
        ));
        let clamped = (value as u32).min(max).min(i32::MAX as u32 / 2);
        (clamped * 2).max(floor)
    }

    /// The ntcp size of a request `value`: the size its socket memory
    /// allows (size_from_memory).
    pub fn size(&self, direction: Direction, value: i32) -> usize {
        size_from_memory(direction, self.memory(direction, value) as usize)
    }

    /// What getsockopt reports for an ntcp size of `bytes`: Linux's socket
    /// memory for it (memory_from_size), at most INT_MAX.
    pub fn reported(direction: Direction, bytes: usize) -> i32 {
        memory_from_size(direction, bytes).min(i32::MAX as usize) as i32
    }
}

/// ntcp's size, window bytes to receive or payload bytes to send, for
/// Linux's sk_rcvbuf or sk_sndbuf `memory`, as ntcp-socket's
/// buffer_size_from_memory (ntcp cce3865, crates/adapters/ntcp-socket/src/
/// runtime.rs).
///
/// Receive: the window a locked sk_rcvbuf allows, tcp_full_space,
/// memory * TCP_DEFAULT_SCALING_RATIO >> TCP_RMEM_TO_WIN_SCALE, half of it;
/// before the SYN it clamps the window and the window scale
/// (tcp_connect_init, net/ipv4/tcp_output.c:3912-3920 at v6.12.19, master's
/// :4203; tcp_openreq_init_rwin, net/ipv4/tcp_minisocks.c:431-433, master's
/// :449). SO_RCVBUF 212992 is 425984 bytes of memory, a 212992-byte window
/// and window scale 2. Known deviation: Linux measures the ratio again
/// (skb->len over skb->truesize) from the first segment larger than rcv_mss
/// and resets window_clamp from it even when SO_RCVBUF locked it
/// (tcp_measure_rcv_mss, net/ipv4/tcp_input.c:234-253 at v6.12.19,
/// master's 255-287); ntcp copies payload into its ring, one byte per
/// window byte, and keeps the default ratio.
///
/// Send: no halving. tcp_sendmsg charges the copied payload byte for byte
/// (sk_wmem_queued_add, net/ipv4/tcp.c:1280 at v6.12.19, master's :1383)
/// and writes stop once sk_wmem_queued reaches sk_sndbuf
/// (__sk_stream_memory_free, include/net/sock.h:1355, master's :1417), so
/// the payload limit is sk_sndbuf itself.
pub fn size_from_memory(direction: Direction, memory: usize) -> usize {
    match direction {
        Direction::Send => memory,
        Direction::Receive => (memory * TCP_DEFAULT_SCALING_RATIO) >> TCP_RMEM_TO_WIN_SCALE,
    }
}

/// Linux's sk_rcvbuf or sk_sndbuf for ntcp's `size`, what getsockopt
/// reports: the inverse of size_from_memory (receive: __tcp_space_from_win,
/// include/net/tcp.h:1553-1563), as ntcp-socket's buffer_memory_from_size.
pub fn memory_from_size(direction: Direction, size: usize) -> usize {
    match direction {
        Direction::Send => size,
        Direction::Receive => {
            size.saturating_mul(1 << TCP_RMEM_TO_WIN_SCALE) / TCP_DEFAULT_SCALING_RATIO
        }
    }
}

/// A socket's registration with an epoll instance (Socket::registrations).
struct Registration {
    /// The instance's descriptor, which indexes its ready list
    /// (Owner::ready_lists).
    epfd: Fd,
    events: u32,
    data: u64,
    /// On the instance's ready list.
    queued: bool,
    /// EPOLLONESHOT reported; disabled until EPOLL_CTL_MOD.
    disabled: bool,
}

/// An epoll instance; its registrations are its sockets', its ready list
/// the owner's (Owner::ready_lists).
#[derive(Default)]
struct Epoll {
    /// The sockets registered with it, each once.
    sockets: Vec<Fd>,
}

/// An ntcp handle: a connection's or a listener's. Two handles are the same
/// exactly when their instance, slot and generation all are.
pub(crate) trait Handle: Copy + Eq + std::fmt::Debug {
    /// The index of its entry in its Network's table, below
    /// tcp.max_connections or tcp.max_listeners.
    fn slot(&self) -> usize;
}

impl Handle for ListenerId {
    fn slot(&self) -> usize {
        ListenerId::slot(self)
    }
}

/// ntcp's listener ids to the descriptors that hold them, by the slot of
/// ntcp's table each names. ntcp gives a slot to another id only
/// once the shim closed the last one, which the shim removes first: an id
/// finds its descriptor only if the slot holds that very id.
struct Slots<I> {
    entries: Vec<Option<(I, Fd)>>,
}

impl<I: Handle> Slots<I> {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn get(&self, id: I) -> Option<Fd> {
        match self.entries.get(id.slot()) {
            Some(&Some((held, fd))) if held == id => Some(fd),
            _ => None,
        }
    }

    /// Map `id` to `fd`; its slot must be free.
    fn insert(&mut self, id: I, fd: Fd) {
        let slot = id.slot();
        if slot >= self.entries.len() {
            self.entries.resize_with(slot + 1, || None);
        }
        let entry = &mut self.entries[slot];
        assert!(
            entry.is_none(),
            "ntcp gave {id:?} the slot of {entry:?}, which the shim still holds"
        );
        *entry = Some((id, fd));
    }

    fn remove(&mut self, id: I) -> Option<Fd> {
        let entry = self.entries.get_mut(id.slot())?;
        match *entry {
            Some((held, _)) if held == id => entry.take().map(|(_, fd)| fd),
            _ => None,
        }
    }

    fn descriptors(&self) -> impl Iterator<Item = Fd> + '_ {
        self.entries.iter().flatten().map(|&(_, fd)| fd)
    }
}

enum Descriptor {
    Socket(Socket),
    Epoll(Epoll),
}

/// The bucket of each count of events an epoll_wait returned: the largest
/// count in it, and its name in the status file.
pub const EVENT_BUCKETS: [(usize, &str); 7] = [
    (1, "1"),
    (2, "2"),
    (3, "3"),
    (4, "4"),
    (8, "5-8"),
    (16, "9-16"),
    (usize::MAX, "17+"),
];

/// The bucket of EVENT_BUCKETS of `events` (at least 1) events.
fn event_bucket(events: usize) -> usize {
    EVENT_BUCKETS
        .iter()
        .position(|&(most, _)| events <= most)
        .expect("the last bucket has no bound")
}

/// The largest `work_budget_receive` any configuration allows: sizes the
/// histogram and lookup table in every run so memory does not differ between
/// values.
pub const MAX_WORK_BUDGET_RECEIVE: usize = crate::config::MAX_WORK_BUDGET_RECEIVE;

/// The seven buckets reported when `work_budget_receive <= 64` (up to
/// `"32-64"`). An eighth, `"65-128"`, is reported only when
/// `work_budget_receive > 64`.
pub const BASE_RECEIVE_BUCKETS: usize = 7;

/// The bucket of each count of frames a full drive received from the
/// backend: the largest count in it, and its name in the status file. ntcp
/// receives at most `work_budget_receive` frames a drive (handoffs of other
/// members and retained input aside, which it does not count received).
pub const RECEIVE_BUCKETS: [(usize, &str); 8] = [
    (0, "0"),
    (1, "1"),
    (3, "2-3"),
    (7, "4-7"),
    (15, "8-15"),
    (31, "16-31"),
    (64, "32-64"),
    (MAX_WORK_BUDGET_RECEIVE, "65-128"),
];
const _: () = assert!(RECEIVE_BUCKETS[BASE_RECEIVE_BUCKETS - 1].0 == 64);
const _: () = assert!(MAX_WORK_BUDGET_RECEIVE == 128);

/// How many entries of RECEIVE_BUCKETS the status file's
/// `received_per_drive` exposes for `work_budget_receive`: today's seven
/// buckets up to `"32-64"` for `<= 64`, and the eighth `"65-128"` only
/// above 64.
pub fn receive_bucket_count(work_budget_receive: usize) -> usize {
    if work_budget_receive > 64 {
        RECEIVE_BUCKETS.len()
    } else {
        BASE_RECEIVE_BUCKETS
    }
}

/// The index in RECEIVE_BUCKETS of each count of frames a full drive can
/// receive. An owner indexes its part up to its own budget
/// (`Owner::receive_bucket`), so a count above that is out of bounds (a panic,
/// which aborts).
const RECEIVE_BUCKET: [u8; MAX_WORK_BUDGET_RECEIVE + 1] = {
    let mut table = [0; MAX_WORK_BUDGET_RECEIVE + 1];
    let (mut received, mut bucket) = (0, 0);
    while received <= MAX_WORK_BUDGET_RECEIVE {
        if received > RECEIVE_BUCKETS[bucket].0 {
            bucket += 1;
        }
        table[received] = bucket as u8;
        received += 1;
    }
    table
};

/// The buckets of the frames a drive transmitted (DriveReport::transmitted:
/// a TSO aggregate counts its segments), by their largest count and name:
/// each count to 8, then powers of two.
pub const TRANSMIT_BUCKETS: [(usize, &str); 14] = [
    (0, "0"),
    (1, "1"),
    (2, "2"),
    (3, "3"),
    (4, "4"),
    (5, "5"),
    (6, "6"),
    (7, "7"),
    (8, "8"),
    (16, "9-16"),
    (32, "17-32"),
    (64, "33-64"),
    (128, "65-128"),
    (usize::MAX, "129+"),
];

/// The index in TRANSMIT_BUCKETS of `transmitted` frames.
pub fn transmit_bucket(transmitted: usize) -> usize {
    if transmitted <= 8 {
        return transmitted;
    }
    // 9-16 -> 9, 17-32 -> 10, ...: the bits of transmitted - 1, plus 5.
    let bits = (usize::BITS - (transmitted - 1).leading_zeros()) as usize;
    (bits + 5).min(TRANSMIT_BUCKETS.len() - 1)
}

/// The buffers of a read call: one (read, recv), or several (readv,
/// recvmsg). Owner::read_in is generic over them, so a read of one buffer
/// calls the network once per pass, without the slices' iteration.
trait ReadBuffers {
    /// The bytes the call asks for.
    fn wanted(&self) -> usize;
    /// `read` of each nonempty buffer in order, until it breaks.
    fn each(&mut self, read: impl FnMut(&mut [u8]) -> ControlFlow<()>);
    /// The one buffer of a scalar read; None for a vector.
    fn one(&mut self) -> Option<&mut [u8]>;
}

impl ReadBuffers for [u8] {
    fn wanted(&self) -> usize {
        self.len()
    }
    #[inline(always)]
    fn one(&mut self) -> Option<&mut [u8]> {
        Some(self)
    }
    #[inline(always)]
    fn each(&mut self, mut read: impl FnMut(&mut [u8]) -> ControlFlow<()>) {
        if !self.is_empty() {
            let _ = read(self);
        }
    }
}

impl ReadBuffers for [&mut [u8]] {
    fn wanted(&self) -> usize {
        self.iter().map(|b| b.len()).sum()
    }
    #[inline(always)]
    fn one(&mut self) -> Option<&mut [u8]> {
        None
    }
    #[inline(always)]
    fn each(&mut self, mut read: impl FnMut(&mut [u8]) -> ControlFlow<()>) {
        for buffer in self.iter_mut().filter(|b| !b.is_empty()) {
            if read(buffer).is_break() {
                break;
            }
        }
    }
}

/// The buckets of the bytes a write call asked to write: "0", then powers
/// of two ([2^(k-1), 2^k) at index k) up to a mebibyte, then the rest.
pub const WRITE_BYTE_BUCKETS: usize = 22;

/// The index of a write call of `bytes` in the WRITE_BYTE_BUCKETS, and its
/// name.
pub fn write_byte_bucket(bytes: usize) -> usize {
    ((usize::BITS - bytes.leading_zeros()) as usize).min(WRITE_BYTE_BUCKETS - 1)
}

pub fn write_byte_bucket_name(index: usize) -> String {
    match index {
        0 => "0".to_owned(),
        last if last == WRITE_BYTE_BUCKETS - 1 => format!("{}+", 1usize << (last - 1)),
        k => format!("{}-{}", 1usize << (k - 1), (1usize << k) - 1),
    }
}

/// The buckets of the non-empty slices of a write call (a write or send is
/// one; a writev or sendmsg its non-empty iovecs), by their largest count
/// and name.
pub const WRITE_SLICE_BUCKETS: [(usize, &str); 8] = [
    (0, "0"),
    (1, "1"),
    (2, "2"),
    (3, "3"),
    (4, "4"),
    (8, "5-8"),
    (16, "9-16"),
    (usize::MAX, "17+"),
];

/// The index in WRITE_SLICE_BUCKETS of a call of `slices`.
pub fn write_slice_bucket(slices: usize) -> usize {
    // The buckets of 0 to 4 slices are their counts.
    if slices <= 4 {
        return slices;
    }
    WRITE_SLICE_BUCKETS
        .iter()
        .position(|&(most, _)| slices <= most)
        .expect("the last bucket takes every count")
}

/// The shim's own counts of its epoll_waits, drives, clock reads and
/// aborting closes, among others, each only growing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Shim {
    /// The epoll_waits that returned events, by EVENT_BUCKETS of how many.
    pub events_per_wait: [u64; EVENT_BUCKETS.len()],
    /// The epoll_waits that returned none (their timeout passed).
    pub empty_epoll_waits: u64,
    /// Closes with SO_LINGER on and a zero time that aborted their
    /// connection (a reset, not a FIN).
    pub aborts: u64,
    /// Nanoseconds inside epoll_waits: from the tick of an epoll_wait's
    /// first service drive (no clock read marks its entry) to the tick of
    /// the drive that found the events it returned or the first at or past
    /// its timeout (that drive's own work and the collection of the events
    /// after its tick are not in it). The same span as spin_ns.
    pub wait_ns: u64,
    /// Nanoseconds of those in which nothing was ready: from the tick of an
    /// epoll_wait's first service drive to the tick of the one that found
    /// the events it returned, or of the first at or past its timeout.
    /// Busy-polled (DPDK), the drives and spins between; on a backend with a
    /// descriptor, its sleeps too. Zero for an epoll_wait whose first drive
    /// finds events.
    pub spin_ns: u64,
    /// Reads of CLOCK_MONOTONIC (Owner::now): one per drive, one per push,
    /// one per sleep on a backend's descriptor and those of a lingering
    /// close's deadline. Not the thread CPU time read when a
    /// counter snapshot is answered, nor the residence diagnostic's own.
    pub clock_reads: u64,
    /// Drives with the flush budget (transmit only): connect's SYN, listen's
    /// waits for a closed listener's port and the final flush of the output
    /// pushes left (`Owner::flush`). Pushes are not drives.
    pub drives_flush: u64,
    /// Full drives: one per pass of epoll_wait's loop, per sync and per step
    /// of a blocking call or a lingering close.
    pub drives_service: u64,
    /// The full drives that returned a report, by RECEIVE_BUCKETS of how
    /// many frames they received from the backend (handoffs of other
    /// members aside).
    pub received_per_drive: [u64; RECEIVE_BUCKETS.len()],
    /// Sockets whose send direction SO_SNDBUF locked, each counted once:
    /// set on it, or on the listener that it was accepted from.
    pub send_locks: u64,
    /// Sockets whose receive direction SO_RCVBUF locked, likewise.
    pub receive_locks: u64,
    /// SO_SNDBUF and SO_RCVBUF settings ntcp's buffer budget refused
    /// (ENOMEM), which Linux never refuses. 0 since ntcp 239fc292, whose
    /// buffer setters allocate nothing (a receive size is a limit too).
    pub buffer_refusals: u64,
    /// Readables of arrivals a drain handed out with no full drive since
    /// the last drain: a flush drive raised them (module docs, Probe). Up to
    /// ntcp cad8b1b, as it released the connection's output reservation;
    /// since 911b4d7 data stays readable under a reservation, so this is 0
    /// by construction and a nonzero count means a broken ntcp guarantee.
    pub readable_after_flush_only: u64,
    /// Connections accepted with TCP_NODELAY on (taken from their
    /// listener), and with it off: Nagle holds their sub-MSS tails.
    pub accepted_nodelay: u64,
    pub accepted_nagle: u64,
    /// Connects established with TCP_NODELAY on (set before or while
    /// connecting), and with it off.
    pub connected_nodelay: u64,
    pub connected_nagle: u64,
    /// Calls of ntcp's set_nodelay (setsockopt TCP_NODELAY on a
    /// connection, and applying it at accept or establishment), and those
    /// ntcp refused.
    pub nodelay_calls: u64,
    pub nodelay_failures: u64,
    /// The drives with the flush budget (drives_flush) and the full drives
    /// (drives_service) that returned a report, by TRANSMIT_BUCKETS of the
    /// frames they transmitted.
    pub transmitted_per_flush_drive: [u64; TRANSMIT_BUCKETS.len()],
    pub transmitted_per_service_drive: [u64; TRANSMIT_BUCKETS.len()],
    /// The write calls on a socket (write, send, writev, sendmsg), by
    /// WRITE_BYTE_BUCKETS of the bytes they asked to write and by
    /// WRITE_SLICE_BUCKETS of their non-empty slices: what ntcp is offered,
    /// before it is taken.
    pub write_bytes: [u64; WRITE_BYTE_BUCKETS],
    pub write_slices: [u64; WRITE_SLICE_BUCKETS.len()],
}

impl Shim {
    /// The epoll_waits that returned events.
    pub fn epoll_waits(&self) -> u64 {
        self.events_per_wait.iter().sum()
    }

    /// Full drives that received no packet from the backend (handoffs of
    /// other members aside): their receive poll found none.
    pub fn polls_empty(&self) -> u64 {
        self.received_per_drive[0]
    }
}

/// The poll gap's buckets (status.rs "poll_gap"): residence.rs's, by TSC
/// cycles.
pub const POLL_GAP_SCHEME: &str = "TSC cycles: one bucket per value below 16, then 8 per power of two \
                                   up to u64::MAX; keys are lower bounds";

/// The TSC, read once per service (`Owner::service`) and per read or write
/// call on a socket (`Owner::serve_between`), and while recording (poll.rs)
/// before each further drive of a service and as a read returns bytes; never
/// else on a drive's path: no clock_gettime, no syscall.
#[inline(always)]
pub fn tsc() -> u64 {
    // SAFETY: RDTSC is on every x86_64 CPU, the shim's only target.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// The TSC's rate in cycles per second, measured once per process against
/// CLOCK_MONOTONIC over 10 ms (each end a TSC read between two clock reads,
/// at their midpoint) when the first owner is made, not on a drive's path.
pub fn tsc_hz() -> u64 {
    static HZ: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *HZ.get_or_init(|| {
        let pair = || {
            let before = monotonic_ns();
            let cycles = tsc();
            let after = monotonic_ns();
            (before + (after - before) / 2, cycles)
        };
        let (ns0, cycles0) = pair();
        std::thread::sleep(std::time::Duration::from_millis(10));
        let (ns1, cycles1) = pair();
        let hz = u128::from(cycles1 - cycles0) * 1_000_000_000 / u128::from(ns1 - ns0);
        u64::try_from(hz).expect("a TSC rate within u64")
    })
}

/// `ns` nanoseconds in cycles of a TSC of `hz`.
fn cycles_of(ns: u64, hz: u64) -> u64 {
    u64::try_from(u128::from(ns) * u128::from(hz) / 1_000_000_000).expect("cycles within u64")
}

/// Whether a call at TSC `now` serves first: `gap` cycles or more since the
/// last service's start at `last`. A TSC behind it (another CPU's,
/// unsynchronized) is no time.
#[inline(always)]
fn receive_due(now: u64, last: u64, gap: u64) -> bool {
    now.saturating_sub(last) >= gap
}

/// The time from the start of each of an owner's services (`Owner::service`:
/// one per pass of epoll_wait's loop, per sync and per step of a blocking
/// call or a lingering close; `Owner::serve_now`: one per read or write call
/// `receive_gap_ns` after the last) to the start of its next: the
/// longest the owner went without a receive, in TSC cycles, over
/// the owner's whole run whatever its connections: its first service has no
/// gap. A service reads the TSC once; the rest is a few additions, a
/// leading-zero count and a compare. The owner's copies of its counts for a
/// snapshot (`Owner::answer`) are taken out of the gap they fall in and
/// counted apart (`copied`).
pub struct PollGap {
    /// The TSC at the last service's start, moved on by the snapshot
    /// copies since; none before the first.
    last: Option<u64>,
    /// The gaps by residence::bucket of their cycles, their count and their
    /// sum, each only growing.
    buckets: [u64; crate::residence::BUCKETS],
    count: u64,
    sum: u64,
    /// The longest gap since the last read (`read`), and `count` then.
    max_since_read: u64,
    count_at_read: u64,
    /// The snapshot copies' count and cycles, each only growing, the
    /// longest since the last read and `copies` then.
    copies: u64,
    copy_sum: u64,
    copy_max_since_read: u64,
    copies_at_read: u64,
    /// tsc_hz(), with which the gaps are read.
    tsc_hz: u64,
}

/// What a read of a PollGap (`PollGap::read`) found: plain data, which
/// `value` names as the status file does (status.rs "poll_gap").
#[derive(Clone, Copy)]
pub struct PollGapRead {
    buckets: [u64; crate::residence::BUCKETS],
    count: u64,
    sum: u64,
    max_since_read: Option<u64>,
    copies: u64,
    copy_sum: u64,
    copy_max_since_read: Option<u64>,
    tsc_hz: u64,
}

impl Default for PollGapRead {
    fn default() -> Self {
        Self {
            buckets: [0; crate::residence::BUCKETS],
            count: 0,
            sum: 0,
            max_since_read: None,
            copies: 0,
            copy_sum: 0,
            copy_max_since_read: None,
            tsc_hz: 0,
        }
    }
}

impl PollGapRead {
    /// A read of `count` gaps, for tests.
    #[cfg(test)]
    pub fn counted(count: u64) -> Self {
        Self {
            count,
            ..Self::default()
        }
    }

    /// The gaps as the status file names them (status.rs "poll_gap").
    pub fn value(&self) -> serde_json::Value {
        let buckets: serde_json::Map<String, serde_json::Value> = self
            .buckets
            .iter()
            .enumerate()
            .filter(|&(_, &count)| count != 0)
            .map(|(index, &count)| {
                (
                    crate::residence::lower_bound(index).to_string(),
                    count.into(),
                )
            })
            .collect();
        serde_json::json!({
            "unit": "tsc_cycles",
            "tsc_hz": self.tsc_hz,
            "bucket_scheme": POLL_GAP_SCHEME,
            "count": self.count,
            "sum": self.sum,
            "buckets": buckets,
            "max_since_read": self.max_since_read,
            "snapshot_copy_count": self.copies,
            "snapshot_copy_sum": self.copy_sum,
            "snapshot_copy_max_since_read": self.copy_max_since_read,
        })
    }
}

impl PollGap {
    pub fn new(tsc_hz: u64) -> Self {
        Self {
            last: None,
            buckets: [0; crate::residence::BUCKETS],
            count: 0,
            sum: 0,
            max_since_read: 0,
            count_at_read: 0,
            copies: 0,
            copy_sum: 0,
            copy_max_since_read: 0,
            copies_at_read: 0,
            tsc_hz,
        }
    }

    /// A service started at TSC `now`. A TSC behind the last (another CPU's,
    /// unsynchronized) is a gap of 0.
    #[inline(always)]
    fn record(&mut self, now: u64) {
        if let Some(last) = self.last.replace(now) {
            let gap = now.saturating_sub(last);
            self.buckets[crate::residence::bucket(gap)] += 1;
            self.count += 1;
            self.sum += gap;
            self.max_since_read = self.max_since_read.max(gap);
        }
    }

    /// Whether a service is due at TSC `now`: `gap` cycles or more since
    /// the last service's start (`receive_due`); none before the first.
    #[inline(always)]
    fn due(&self, now: u64, gap: u64) -> bool {
        self.last.is_some_and(|last| receive_due(now, last, gap))
    }

    /// A snapshot copy took `cycles` (one TSC pair around it): counted,
    /// and taken out of the gap it falls in by moving the last service's
    /// start on by as much.
    fn copied(&mut self, cycles: u64) {
        if let Some(last) = &mut self.last {
            *last = last.saturating_add(cycles);
        }
        self.copies += 1;
        self.copy_sum += cycles;
        self.copy_max_since_read = self.copy_max_since_read.max(cycles);
    }

    /// Read the gaps into `out`, which starts both maxima anew: called only
    /// where the status file takes an owner's counts (a snapshot's copy,
    /// the owner's finish). A copy's own cycles are counted after it read
    /// them: a read holds the copies up to the previous read's.
    fn read(&mut self, out: &mut PollGapRead) {
        out.buckets = self.buckets;
        out.count = self.count;
        out.sum = self.sum;
        out.max_since_read = (self.count != self.count_at_read).then_some(self.max_since_read);
        out.copies = self.copies;
        out.copy_sum = self.copy_sum;
        out.copy_max_since_read =
            (self.copies != self.copies_at_read).then_some(self.copy_max_since_read);
        out.tsc_hz = self.tsc_hz;
        self.max_since_read = 0;
        self.count_at_read = self.count;
        self.copy_max_since_read = 0;
        self.copies_at_read = self.copies;
    }

    /// The gaps as the status file names them (status.rs "poll_gap"), which
    /// starts the maxima anew (`read`).
    pub fn take(&mut self) -> serde_json::Value {
        let mut read = PollGapRead::default();
        self.read(&mut read);
        read.value()
    }
}

/// A diagnostic that follows each request through the owner (residence.rs):
/// told of each read's last-byte timestamps, of each write call and its
/// writes, which it makes, of each close and of each drive.
pub trait Probe {
    /// The full drive at `tick` received an arrival of data (or the peer's
    /// FIN) on connection `id`: ntcp raised Readable for it, not for what a
    /// read left.
    fn arrived(&mut self, id: ConnId, tick: u64);
    /// A read of connection `id` returned data whose last byte has
    /// `timestamps`.
    fn read(&mut self, id: ConnId, timestamps: Option<RxReadTimestamps>);
    /// One write of a write call to connection `id`, made on `net`.
    fn write(
        &mut self,
        net: &mut dyn Engine,
        id: ConnId,
        data: &[u8],
    ) -> ntcp_native::Result<usize>;
    /// The write call to connection `id` ended, having written some.
    fn written(&mut self, id: ConnId);
    /// The owner closed connection `id`.
    fn closed(&mut self, id: ConnId);
    /// A drive at `now` with the flush budget (`flush`) or the full one
    /// returned `report`; a push is told as a drive with the flush budget,
    /// its report the frames it transmitted and whether it was blocked.
    fn drove(&mut self, net: &mut dyn Engine, now: u64, flush: bool, report: Option<&DriveReport>);
    /// What it recorded, for the status file's shim section.
    fn status(&self) -> serde_json::Value;
    /// status() for a counter snapshot, which may start a span anew (the
    /// residence diagnostic's longest drives).
    fn snapshot(&mut self) -> serde_json::Value;
}

/// The slices of a call (readv, writev, recvmsg, sendmsg) gathered on the
/// stack: SPDK's sock layer hands a sendmsg at most IOV_BATCH_SIZE (64)
/// iovecs, so all its calls fit; a call of more (up to UIO_MAXIOV) takes
/// the owner's Scratch.
pub const SLICES_ON_STACK: usize = 64;

/// Room for a call's slices past SLICES_ON_STACK, kept by the owner: it
/// grows to the most slices a call has had and never shrinks, so a steady
/// load allocates nothing. It holds no slice between calls.
#[derive(Default)]
pub struct Scratch(Vec<[usize; 2]>);

impl Scratch {
    /// `f` of `items` gathered in one slice: on the stack if their
    /// iterator's upper bound is at most SLICES_ON_STACK, else here.
    pub fn gather<T, R>(
        &mut self,
        items: impl IntoIterator<Item = T>,
        f: impl FnOnce(&mut [T]) -> R,
    ) -> R {
        // A slice reference or an IoSlice: two words, nothing to drop.
        const {
            assert!(
                size_of::<T>() == size_of::<[usize; 2]>()
                    && align_of::<T>() == align_of::<[usize; 2]>()
                    && !std::mem::needs_drop::<T>()
            )
        };
        let mut items = items.into_iter();
        match items.size_hint().1 {
            Some(most) if most <= SLICES_ON_STACK => {
                let mut on_stack =
                    [const { std::mem::MaybeUninit::<T>::uninit() }; SLICES_ON_STACK];
                let mut count = 0;
                for (slot, item) in on_stack.iter_mut().zip(&mut items) {
                    slot.write(item);
                    count += 1;
                }
                assert!(items.next().is_none(), "more than the {most} items told");
                // SAFETY: the first `count` are written.
                f(unsafe { std::slice::from_raw_parts_mut(on_stack.as_mut_ptr().cast(), count) })
            }
            most => {
                let mut gathered: Vec<T> = recycled(std::mem::take(&mut self.0));
                gathered.reserve(most.unwrap_or(0));
                gathered.extend(items);
                let result = f(&mut gathered);
                self.0 = recycled(gathered);
                result
            }
        }
    }
}

/// `vector`'s allocation, emptied, as a vector of `U`.
fn recycled<T, U>(mut vector: Vec<T>) -> Vec<U> {
    const { assert!(size_of::<T>() == size_of::<U>() && align_of::<T>() == align_of::<U>()) };
    vector.clear();
    let mut vector = std::mem::ManuallyDrop::new(vector);
    // SAFETY: an empty vector whose allocation has the size and alignment
    // of `capacity` U's, as of as many T's.
    unsafe { Vec::from_raw_parts(vector.as_mut_ptr().cast(), 0, vector.capacity()) }
}

/// Established connections the status lists per owner
/// (status::connections), the first by descriptor.
pub const CONNECTIONS_LISTED: usize = 64;

/// The established connections of `descriptors` (those the application
/// holds and that have not ended) into `out` (status::Connections): whether
/// each has TCP_NODELAY on and, for the first CONNECTIONS_LISTED, its TCP
/// state from `net` (status::transport). Allocates nothing past `out`'s
/// room for CONNECTIONS_LISTED, but for an error's text.
fn established(
    descriptors: &[Option<Descriptor>],
    net: &dyn Engine,
    out: &mut crate::status::Connections,
) {
    let established = descriptors.iter().filter_map(|d| match d {
        Some(Descriptor::Socket(s)) if !s.closed => match s.state {
            State::Connected(id) => Some((s.local, s.peer, s.nodelay, id)),
            _ => None,
        },
        _ => None,
    });
    // A listed connection is the Network's until the application closes
    // it: an error (InvalidHandle) is recorded as such, which the harness
    // judges a failure.
    out.fill(established, CONNECTIONS_LISTED, |id| {
        Some(net.transport_info(id).map_err(|e| format!("{e:?}")))
    });
}

/// `shim`'s counts as the status file names them (status::shim), with
/// `run_ns`, the established `connections`, as "residence" `probe`'s
/// record and as "tx" a DPDK queue's TX.
pub fn shim_value(
    shim: Shim,
    work_budget_receive: usize,
    run_ns: u64,
    connections: &crate::status::Connections,
    probe: Option<serde_json::Value>,
    tx: Option<crate::engine::TxExternal>,
) -> serde_json::Value {
    let mut value = crate::status::shim(shim, work_budget_receive, run_ns);
    value["connections"] = connections.value();
    if let Some(probe) = probe {
        value["residence"] = probe;
    }
    if let Some(tx) = tx {
        value["tx"] = crate::status::tx(&tx);
    }
    value
}

/// The calls the shim failed for want of room: EMFILE (a connection,
/// listener or descriptor table full, no free port to bind), ENOMEM (an open
/// or setter ntcp's buffer budget or the allocator refused) and
/// EADDRNOTAVAIL (a connect with no ephemeral port left to its peer; not the
/// EADDRNOTAVAIL of an address that is not the owner's).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Refusals {
    pub emfile: u64,
    pub enomem: u64,
    pub eaddrnotavail: u64,
}

pub struct Owner {
    address: Ipv4Addr,
    /// ntcp's connection limit, which also bounds a listener's backlog.
    max_connections: usize,
    buffers: SocketBuffers,
    net: Box<dyn Engine>,
    /// The last tick given to ntcp, which rejects time going backwards.
    last_tick: u64,
    descriptors: Vec<Option<Descriptor>>,
    /// Per descriptor, how often it was allocated: the generation of the
    /// RecordKey a connection's events name.
    generations: Vec<u64>,
    /// Per epoll instance's descriptor, its ready list: registered sockets
    /// that may be ready, each at most once (Registration::queued), in the
    /// order they were listed. A socket's registration writes it directly.
    ready_lists: Vec<VecDeque<Fd>>,
    listeners: Slots<ListenerId>,
    events: Vec<Event<RecordTarget>>,
    /// What the last epoll_wait returned, kept so that its storage serves
    /// every wait (it grows to the largest `max` asked for, then stays).
    ready: Vec<(u32, u64)>,
    /// The slices of a readv or writev call (with_slices).
    call_slices: Scratch,
    /// The IoSlices a vectored write hands ntcp.
    vectored: Scratch,
    /// What the last whole-turn write did, which the engine writes in place.
    turn: WriteTurn,
    /// A read since the last drain may have left its socket something to
    /// read (it neither found it empty nor drained it), or an accept: drain
    /// before the next full drive.
    read_left: bool,
    /// A full drive ran whose events no drain has handed out yet (one that
    /// reported none pending without a probe left nothing to hand out).
    full_undrained: bool,
    /// The drain going on (or the last) came after such a full drive: an
    /// arrival's Readable it hands out is that drive's.
    drain_after_full: bool,
    /// The drains begun so far, the one going on included.
    drains: u64,
    /// A push since the last drive reported more work (output autocorking
    /// held, output left for backend room or the frame limit): drive before
    /// sleeping.
    push_work: bool,
    /// Whether a drive found the network stopped and logged its failure:
    /// once per owner.
    stop_logged: bool,
    next_bind_port: u16,
    stopped: bool,
    /// Signalled by the members that hand this owner packets; polled with
    /// the backend's descriptor.
    wake: Option<OwnedFd>,
    refusals: Refusals,
    shim: Shim,
    poll_gap: PollGap,
    /// The TSC cycles from a service's start at which a read or write call
    /// serves first (`Owner::receive_gap`).
    receive_gap: u64,
    /// The configured `receive_gap_ns` from which `receive_gap` was computed.
    receive_gap_ns: u64,
    /// Target frames one service (`Owner::service`) receives before returning.
    receive_budget: usize,
    /// Frames one full drive receives (`WorkBudget::new`'s first argument).
    work_budget_receive: usize,
    /// Received-frame threshold at which `serve` drives again while ntcp
    /// reports `more_work`: `work_budget_receive.min(ntcp_io::RX_BURST_MAX)`.
    /// With `work_budget_receive > 64`, ntcp's fast-path drive returns after
    /// one burst of at most `ntcp_io::RX_BURST_MAX` (64) frames while unread
    /// fast-path data waits, with `more_work = true`.
    serve_full_receive: usize,
    /// RECEIVE_BUCKET up to `work_budget_receive`.
    receive_bucket: &'static [u8],
    /// A listener opened or closed since `take_listeners_changed`.
    listeners_changed: bool,
    /// The owner's end of the status file's snapshots (status.rs
    /// Answerer): a new request is one relaxed load in each drive.
    answerer: Option<crate::status::Answerer>,
    /// The residence diagnostic's (set_probe).
    probe: Option<Box<dyn Probe>>,
    #[cfg(feature = "poll-record")]
    pub(super) poll: crate::poll::Recorder,
    /// A unit test's clock in place of CLOCK_MONOTONIC.
    #[cfg(test)]
    clock: fn() -> u64,
    /// A unit test's TSC in place of RDTSC, for the services' starts.
    #[cfg(test)]
    cycles: fn() -> u64,
}

fn ipv4(address: SocketAddr) -> SocketAddrV4 {
    match address {
        SocketAddr::V4(a) => a,
        // The Network owns one IPv4 address.
        SocketAddr::V6(_) => unreachable!("an IPv4 Network has IPv4 tuples"),
    }
}

impl Owner {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        address: Ipv4Addr,
        max_connections: usize,
        buffers: SocketBuffers,
        settings: crate::config::Settings,
        net: Box<dyn Engine>,
        now: u64,
        wake: Option<OwnedFd>,
        answerer: Option<crate::status::Answerer>,
        #[cfg(feature = "poll-record")] poll: crate::poll::Recorder,
    ) -> Self {
        assert!(
            settings.work_budget_receive <= MAX_WORK_BUDGET_RECEIVE,
            "work_budget_receive {} exceeds {MAX_WORK_BUDGET_RECEIVE}",
            settings.work_budget_receive
        );
        // A unit test's counts of drives and clock reads per call are exact
        // on the real TSC: the tests of the calls' services set theirs.
        let receive_gap = if cfg!(test) {
            u64::MAX
        } else {
            Self::receive_gap(net.wait_fd().is_some(), tsc_hz(), settings.receive_gap_ns)
        };
        Self {
            address,
            max_connections,
            buffers,
            net,
            last_tick: now,
            descriptors: Vec::new(),
            generations: Vec::new(),
            ready_lists: Vec::new(),
            listeners: Slots::new(),
            events: vec![Event::NetworkStopped; EVENT_BATCH],
            ready: Vec::new(),
            call_slices: Scratch::default(),
            vectored: Scratch::default(),
            turn: WriteTurn::default(),
            read_left: false,
            full_undrained: false,
            drain_after_full: false,
            drains: 0,
            push_work: false,
            stop_logged: false,
            next_bind_port: *BIND_PORTS.start(),
            stopped: false,
            wake,
            refusals: Refusals::default(),
            shim: Shim::default(),
            poll_gap: PollGap::new(tsc_hz()),
            receive_gap,
            receive_gap_ns: settings.receive_gap_ns,
            receive_budget: settings.receive_budget,
            work_budget_receive: settings.work_budget_receive,
            serve_full_receive: settings.work_budget_receive.min(ntcp_io::RX_BURST_MAX),
            receive_bucket: {
                let all: &'static [u8] = &RECEIVE_BUCKET;
                &all[..=settings.work_budget_receive]
            },
            listeners_changed: false,
            answerer,
            probe: None,
            #[cfg(feature = "poll-record")]
            poll,
            #[cfg(test)]
            clock: monotonic_ns,
            #[cfg(test)]
            cycles: tsc,
        }
    }

    /// The cycles of a TSC of `hz` from a service's start at which a read
    /// or write call serves first (`serve_between`): `gap_ns` on
    /// a busy-polled backend (DPDK's, no descriptor: `wait`), whose RX ring
    /// is dropped from once full; never on one the owner sleeps on, whose
    /// arrivals the kernel queues.
    fn receive_gap(wait: bool, hz: u64, gap_ns: u64) -> u64 {
        if wait {
            u64::MAX
        } else {
            cycles_of(gap_ns, hz)
        }
    }

    /// The tuning settings for the status file's `"settings"`:
    /// `receive_budget` and `work_budget_receive` come from fields the data
    /// path uses; `receive_gap_ns` does not (the data path reads
    /// `receive_gap`, in cycles, which is "never" — `u64::MAX` — on a
    /// backend that waits); and `tx_flush_threshold` is the value given to
    /// ntcp's setter (or ntcp's default when unset).
    pub fn settings_status(&self, tx_flush_threshold: usize) -> serde_json::Value {
        crate::status::settings(
            self.receive_gap_ns,
            self.receive_budget,
            self.work_budget_receive,
            tx_flush_threshold,
        )
    }

    /// `f` of the owner and its Scratch for a call's slices, taken out for
    /// the call.
    pub fn with_slices<R>(&mut self, f: impl FnOnce(&mut Self, &mut Scratch) -> R) -> R {
        let mut scratch = std::mem::take(&mut self.call_slices);
        let result = f(self, &mut scratch);
        self.call_slices = scratch;
        result
    }

    /// Tell `probe` of every read, write, close and drive from now on.
    pub fn set_probe(&mut self, probe: Box<dyn Probe>) {
        self.probe = Some(probe);
    }

    /// The owner's shim counts as the status file names them, with
    /// `run_ns`, its thread's CPU time, and what its probe recorded.
    pub fn shim_status(&self, run_ns: u64) -> serde_json::Value {
        let mut connections = crate::status::Connections::default();
        established(&self.descriptors, &*self.net, &mut connections);
        shim_value(
            self.shim(),
            self.work_budget_receive,
            run_ns,
            &connections,
            self.probe.as_deref().map(|p| p.status()),
            self.net.tx_external(),
        )
    }

    /// Count a call that failed with `errno` if it was refused for room.
    pub fn refused(&mut self, errno: i32) {
        match errno {
            libc::EMFILE => self.refusals.emfile += 1,
            libc::ENOMEM => self.refusals.enomem += 1,
            _ => {}
        }
    }

    pub fn refusals(&self) -> Refusals {
        self.refusals
    }

    pub fn shim(&self) -> Shim {
        self.shim
    }

    /// The poll gap as the status file names it, starting its
    /// max_since_read anew (PollGap::take): for the owner's finish.
    pub fn take_poll_gap(&mut self) -> serde_json::Value {
        self.poll_gap.take()
    }

    /// Whether this owner's Network supports ntcp's fast path (which is then
    /// always on).
    pub fn fast_path_supported(&self) -> bool {
        self.net.fast_path_supported()
    }

    #[cfg(test)]
    pub fn stack_counters(&self) -> ntcp_native::Counters {
        self.net.stack_counters()
    }

    pub fn take_counters(&self) -> serde_json::Value {
        crate::status::take_counters(&*self.net)
    }

    pub fn tx_external(&self) -> Option<crate::engine::TxExternal> {
        self.net.tx_external()
    }

    /// Whether a listener opened or closed since the last call.
    pub fn take_listeners_changed(&mut self) -> bool {
        std::mem::take(&mut self.listeners_changed)
    }

    /// The local port and backlog of each listener of this owner.
    pub fn listening(&self) -> Vec<(u16, usize)> {
        self.listeners
            .descriptors()
            .filter_map(|fd| match &self.descriptors[fd] {
                Some(Descriptor::Socket(s)) => s.local.map(|a| (a.port(), s.backlog)),
                _ => None,
            })
            .collect()
    }

    // =========================================================================
    // Driving
    // =========================================================================

    /// The tick to give ntcp: the monotonic clock, read afresh and counted,
    /// never below the last.
    fn now(&mut self) -> u64 {
        self.shim.clock_reads += 1;
        self.last_tick = self.last_tick.max(self.clock());
        self.last_tick
    }

    #[cfg(not(test))]
    fn clock(&self) -> u64 {
        monotonic_ns()
    }

    #[cfg(test)]
    fn clock(&self) -> u64 {
        (self.clock)()
    }

    /// The TSC, for a service's start.
    #[cfg(not(test))]
    #[inline(always)]
    fn cycles(&self) -> u64 {
        tsc()
    }

    #[cfg(test)]
    fn cycles(&self) -> u64 {
        (self.cycles)()
    }

    fn drive<const FLUSH: bool>(&mut self) -> Option<DriveReport> {
        let (budget, kind) = if FLUSH {
            self.shim.drives_flush += 1;
            (FLUSH_BUDGET, "flush")
        } else {
            self.shim.drives_service += 1;
            let budget = WorkBudget {
                receive: self.work_budget_receive,
                ..WORK_BUDGET
            };
            (budget, "service")
        };
        let now = self.now();
        let report = match self.net.drive(now, budget) {
            Ok(report) => {
                // A snapshot below takes the stack counters through this drive.
                let sent = transmit_bucket(report.transmitted);
                if FLUSH {
                    self.shim.transmitted_per_flush_drive[sent] += 1;
                } else {
                    let received = usize::from(self.receive_bucket[report.received]);
                    self.shim.received_per_drive[received] += 1;
                    self.shim.transmitted_per_service_drive[sent] += 1;
                }
                Some(report)
            }
            // The network stopped, at this drive or before: since ntcp
            // 911b4d7 every drive error but Stopped and TimeWentBackwards
            // stops it first, its cause in failure(). The drain hands out
            // NetworkStopped; the cause is logged once.
            Err(e) if self.net.is_stopped() => {
                self.log_stop(&format!("the {kind} drive"), &e);
                None
            }
            // An error from a network that runs on is the shim's: Stopped
            // there is a broken ntcp contract, TimeWentBackwards a clock the
            // shim read wrong; nothing was done.
            Err(e) => panic!("the {kind} drive failed and left the network running: {e}"),
        };
        if let Some(probe) = &mut self.probe {
            probe.drove(&mut *self.net, now, FLUSH, report.as_ref());
        }
        // The drive sent what the pushes since the last left; the network's
        // next deadline, theirs included, is asked for before a sleep.
        self.push_work = false;
        if let Some(answerer) = &self.answerer
            && let Some(seq) = answerer.due()
        {
            self.answer(seq);
        }
        report
    }

    /// Answer snapshot request `seq` (status.rs Answerer): copy the owner's
    /// counts as plain data into its answer, made into the status file's
    /// values by the status writer, never here: no lock but the owner's own
    /// slot's try_lock, no syscall, no I/O, and an allocation only for the
    /// residence diagnostic's record or a listed connection's error. The
    /// counters are the stack's (Engine::stack_counters): the port's
    /// rx_nombuf and rx_missed are the writer's to read. One TSC pair times
    /// it, which PollGap takes out of the gap and counts.
    #[cold]
    #[inline(never)]
    fn answer(&mut self, seq: u64) {
        let start = tsc();
        let Self {
            answerer: Some(answerer),
            net,
            descriptors,
            probe,
            poll_gap,
            refusals,
            shim,
            work_budget_receive,
            ..
        } = self
        else {
            unreachable!("answer() follows a due answerer")
        };
        answerer.answer(seq, |raw| {
            let net = &**net;
            raw.counters = net.stack_counters();
            raw.icmp = net.icmp_counters();
            raw.rx_poll_window = net.take_rx_poll_window();
            raw.fast_path = crate::status::FastPath {
                supported: net.fast_path_supported(),
                active_flows: net.fast_path_active_flows(),
                stats: net.fast_path_stats(),
            };
            raw.refusals = *refusals;
            raw.shim = *shim;
            raw.work_budget_receive = *work_budget_receive;
            established(descriptors, net, &mut raw.connections);
            raw.tx = net.tx_external();
            raw.probe = probe.as_deref_mut().map(|p| p.snapshot());
            poll_gap.read(&mut raw.poll_gap);
        });
        poll_gap.copied(tsc().saturating_sub(start));
    }

    /// Drive with the flush budget until the pending output is out or the
    /// backend pushes back.
    fn flush_now(&mut self) {
        loop {
            let Some(report) = self.drive::<true>() else {
                break;
            };
            if report.transmitted < FLUSH_BUDGET.transmit || report.tx_blocked {
                break;
            }
        }
    }

    /// Log, once per owner, that `what` found the network stopped with
    /// `error`, and why ntcp stopped it (Network::failure). The next drain
    /// hands out NetworkStopped.
    fn log_stop(&mut self, what: &str, error: &Error) {
        if !self.stop_logged {
            self.stop_logged = true;
            let failure = self.net.failure();
            crate::diagnose(
                &format!("{what} found the network stopped ({error})"),
                failure.as_deref().unwrap_or("ntcp recorded no failure"),
            );
        }
    }

    /// Send what pushes left for the next drive (more work they reported),
    /// before the owner ends.
    pub fn flush(&mut self) {
        if self.push_work {
            self.flush_now();
        }
    }

    /// Linux's tcp_push of connection `id` (Network::push), where a write
    /// call, setsockopt(TCP_NODELAY, 1) or shutdown(SHUT_WR) ends: again
    /// while a push stops at ntcp's frame limit with backend room left. Its
    /// more work is kept for the next sleep (`idle`), which asks the network
    /// for its next deadline, the timers the push armed included.
    ///
    /// Each call site has just called ntcp successfully on `id` (a write it
    /// took bytes of, set_nodelay, shutdown_write) with no drive between, so
    /// ntcp cannot have released, closed or aborted it: an error of a
    /// network that runs on, InvalidHandle among them, is a bug and panics,
    /// as a drive's. A network that stopped is logged once (`log_stop`); the
    /// next drive drains its NetworkStopped.
    fn push(&mut self, id: ConnId) {
        loop {
            let now = self.now();
            let pushed = self.net.push(id, now);
            if !self.pushed(now, pushed) {
                return;
            }
        }
    }

    /// Take the outcome of a push at `now` (`push`'s, or a whole-turn
    /// write's): whether to push again.
    #[inline(always)]
    fn pushed(&mut self, now: u64, pushed: ntcp_native::Result<PushReport>) -> bool {
        match pushed {
            Ok(report) => self.pushed_report(now, report),
            Err(e) => self.push_failed(e),
        }
    }

    /// A push that failed with `error`: no more pushes. A network that
    /// stopped is logged once, its drain left to the next drive; an error
    /// of one that runs on is a bug (`push`).
    #[cold]
    #[inline(never)]
    fn push_failed(&mut self, error: Error) -> bool {
        if !self.net.is_stopped() {
            panic!("a push failed and left the network running: {error}");
        }
        self.log_stop("a push", &error);
        self.push_work = true;
        false
    }

    /// `pushed` of a push at `now` that reported `report`.
    #[inline(always)]
    fn pushed_report(&mut self, now: u64, report: PushReport) -> bool {
        if let Some(probe) = &mut self.probe {
            let sent = DriveReport {
                transmitted: report.transmitted,
                tx_blocked: report.tx_blocked,
                ..Default::default()
            };
            probe.drove(&mut *self.net, now, true, Some(&sent));
        }
        self.push_work |= report.more_work;
        report.more && !report.tx_blocked
    }

    /// The clock a whole-turn write reads for its push, as `now` reads it.
    fn clock_source(&self) -> crate::engine::Clock {
        crate::engine::Clock {
            floor: self.last_tick,
            #[cfg(test)]
            read: self.clock,
        }
    }

    /// A write call to connection `id` ends, having written some: push it.
    fn written(&mut self, id: ConnId) {
        if let Some(probe) = &mut self.probe {
            probe.written(id);
        }
        self.push(id);
    }

    /// Full drives, again while the last received at least
    /// `self.serve_full_receive` (`min(work_budget_receive,
    /// ntcp_io::RX_BURST_MAX)`) frames and reports more work, until
    /// `self.receive_budget` frames are in, and the events they raised; the
    /// last drive's report, and whether events remain.
    fn service(&mut self) -> (Option<DriveReport>, bool) {
        let now = self.cycles();
        self.serve(now)
    }

    /// A read or write call on a socket serves first once `self.receive_gap`
    /// (`receive_gap_ns`) passed since the last service's start
    /// (`serve_now`). One RDTSC; neither call reads a clock before its work
    /// otherwise.
    #[inline(always)]
    fn serve_between(&mut self) -> u64 {
        let now = self.cycles();
        if self.poll_gap.due(now, self.receive_gap) {
            self.serve_now(now);
        }
        now
    }

    /// A service started at TSC `now` within a read or write call: a wait's
    /// (`serve`), whose events wait in the ready lists for the next
    /// epoll_wait. Its start ends a poll gap, so that the gaps are the
    /// owner's longest without a receive.
    #[cold]
    #[inline(never)]
    fn serve_now(&mut self, now: u64) {
        self.serve(now);
    }

    /// `service`, started at TSC `now`.
    fn serve(&mut self, now: u64) -> (Option<DriveReport>, bool) {
        self.poll_gap.record(now);
        // The Readables of reads that left something to read, before an
        // arrival the drive receives joins them.
        if self.read_left {
            self.drain();
        }
        let mut received = 0;
        // Each drive's start: the first's is the service's, before the drain.
        #[cfg(feature = "poll-record")]
        let mut drive_start = now;
        let report = loop {
            let report = self.drive::<false>();
            let Some(r) = report else {
                break report;
            };
            #[cfg(feature = "poll-record")]
            if r.received != 0 {
                self.poll.round(drive_start, r.received);
            }
            received += r.received;
            if r.received < self.serve_full_receive
                || !r.more_work
                || received >= self.receive_budget
            {
                break report;
            }
            #[cfg(feature = "poll-record")]
            if self.poll.recording() {
                drive_start = self.cycles();
            }
        };
        // ntcp tells, as the drive returns, whether drain_events has anything
        // (DriveReport::events_pending, the state of its queues, so the last
        // drive's tells the earlier drives' events too): with nothing pending
        // a drain made before any other call on the Network hands out
        // nothing. Between the drives and here only a snapshot answer's stack_counters() (a read) runs,
        // and the probe: the residence diagnostic drains timestamps, which can
        // queue events, so with a probe the drain always runs. A drive that
        // failed reports nothing: its events (NetworkStopped among them) are
        // drained.
        let skip = self.probe.is_none() && report.is_some_and(|r| !r.events_pending);
        self.full_undrained = !skip;
        let more = if skip { false } else { self.drain() };
        (report, more)
    }

    fn drain(&mut self) -> bool {
        self.read_left = false;
        self.drain_after_full = std::mem::take(&mut self.full_undrained);
        self.drains += 1;
        // A drain hands out at most one event per connection: a few rounds
        // take them all; the bound only guards a livelock.
        for _ in 0..1024 {
            let report = self.net.drain_record_events(&mut self.events);
            for i in 0..report.written {
                let event = self.events[i];
                self.apply(event);
            }
            if !report.more || report.written == 0 {
                return report.more;
            }
        }
        true
    }

    /// Wait for packets, the next ntcp timer or `deadline`, whichever comes
    /// first, the timers as the network's next deadline tells them, asked
    /// once here, after the last drive (`report`) and the pushes since (ntcp
    /// 208759a0: neither reports it); a backend without a descriptor (DPDK)
    /// is busy-polled and never asks. A push since the last drive that
    /// reported more work does not wait: the caller drives first.
    fn idle(&mut self, report: Option<DriveReport>, deadline: Option<u64>) {
        if self.push_work {
            return;
        }
        let Some(fd) = self.net.wait_fd() else {
            std::hint::spin_loop();
            return;
        };
        let now = self.now();
        let mut until = now.saturating_add(MAX_IDLE_NS);
        for limit in [deadline, self.net.next_deadline()].into_iter().flatten() {
            until = until.min(limit);
        }
        let wait = until.saturating_sub(now);
        if wait == 0 {
            return;
        }
        let events = if report.is_some_and(|r| r.tx_blocked) {
            libc::POLLIN | libc::POLLOUT
        } else {
            libc::POLLIN
        };
        let mut pollfds = [
            libc::pollfd {
                fd,
                events,
                revents: 0,
            },
            libc::pollfd {
                fd: self.wake.as_ref().map_or(-1, |w| w.as_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let timeout = libc::timespec {
            tv_sec: (wait / 1_000_000_000) as libc::time_t,
            tv_nsec: (wait % 1_000_000_000) as libc::c_long,
        };
        // SAFETY: valid pollfds (a negative fd is ignored) and timespec,
        // live for the call.
        unsafe { libc::ppoll(pollfds.as_mut_ptr(), 2, &timeout, std::ptr::null()) };
        if pollfds[1].revents & libc::POLLIN != 0 {
            // Reset the eventfd: the next drive takes the handoffs.
            let mut count = 0u64;
            // SAFETY: reads 8 bytes into `count` from the nonblocking eventfd.
            unsafe { libc::read(pollfds[1].fd, (&raw mut count).cast(), 8) };
        }
    }

    /// One step of a blocking call: drive, and wait if there is nothing to do.
    /// It keeps errno, which the backend's system calls set, for a caller
    /// that does not (ntcp_mux_read).
    fn block(&mut self) {
        let _errno = errno::KeepErrno::new();
        let (report, more) = self.service();
        if !more && !report.is_some_and(|r| r.more_work) {
            self.idle(report, None);
        }
    }

    /// Bind connection `id`, which a connect or accept of this call just
    /// gave, to descriptor `fd`'s record, before any drain (module docs).
    /// With no drive between, ntcp cannot have let `id` go: an error of a
    /// network that runs on is a bug and panics, as a push's; a stopped one
    /// is logged once, and the next drain's NetworkStopped fails the socket.
    fn bind_record(&mut self, id: ConnId, fd: Fd) {
        let key = RecordKey {
            index: fd,
            generation: self.generations[fd],
        };
        match self.net.bind_record(id, key) {
            Ok(()) => {}
            Err(e) if self.net.is_stopped() => self.log_stop("a record bind", &e),
            Err(e) => panic!("a record bind failed and left the network running: {e}"),
        }
    }

    /// The descriptor and socket of the connection an event names: the one
    /// bound to its record, if that descriptor still holds the socket it
    /// was bound with (its generation); None for an unbound connection, one
    /// no accept took yet (module docs). A bound socket holds a connection
    /// (or lost it to a connect the network's stop failed); any other is a
    /// bug of the shim. Of `generations` and `descriptors` alone, so that
    /// the socket's registrations list it with no other lookup
    /// (`notify_socket`).
    #[inline(always)]
    fn bound<'a>(
        generations: &[u64],
        descriptors: &'a mut [Option<Descriptor>],
        target: RecordTarget,
    ) -> Option<(Fd, &'a mut Socket)> {
        let RecordTarget::Bound(key) = target else {
            return None;
        };
        if generations[key.index] != key.generation {
            return None;
        }
        match &mut descriptors[key.index] {
            // Closed since.
            None => None,
            Some(Descriptor::Socket(socket))
                if matches!(
                    socket.state,
                    State::Connecting(_) | State::Connected(_) | State::Failed
                ) =>
            {
                Some((key.index, socket))
            }
            _ => panic!(
                "record {key:?} binds descriptor {}, which does not hold it",
                key.index
            ),
        }
    }

    /// The descriptor of listener `id`, if the shim still maps it, which
    /// listens on it.
    fn listener_fd(&self, id: ListenerId) -> Option<Fd> {
        let fd = self.listeners.get(id)?;
        match &self.descriptors[fd] {
            Some(Descriptor::Socket(Socket {
                state: State::Listening(held),
                ..
            })) if *held == id => Some(fd),
            _ => panic!("listener {id:?} maps descriptor {fd}, which does not hold it"),
        }
    }

    fn apply(&mut self, event: Event<RecordTarget>) {
        match event {
            Event::Connected(target) => {
                let Some((fd, socket)) =
                    Self::bound(&self.generations, &mut self.descriptors, target)
                else {
                    return;
                };
                let nodelay = socket.nodelay;
                if let State::Connecting(id) = socket.state {
                    // TCP_NODELAY set before the connection existed applies
                    // now; a connection ntcp refuses it fails the connect.
                    let applied = if nodelay {
                        self.set_nodelay(id, true)
                    } else {
                        Ok(())
                    };
                    let socket = self.socket_mut(fd).expect("bound connection");
                    match applied {
                        Ok(()) => {
                            socket.state = State::Connected(id);
                            self.shim.connected_nodelay += u64::from(nodelay);
                            self.shim.connected_nagle += u64::from(!nodelay);
                        }
                        Err(e) => {
                            socket.state = State::Failed;
                            socket.error = errno::of(&e);
                            let _ = self.net.abort(id);
                        }
                    }
                }
                self.notify(fd, ANY, true);
            }
            Event::Readable(target) => {
                let drains = self.drains;
                if let Some((fd, socket)) =
                    Self::bound(&self.generations, &mut self.descriptors, target)
                {
                    let arrival = std::mem::take(&mut socket.read_drain) != drains;
                    let state = socket.state;
                    // Drained after the full drive that received it (a
                    // flush drive receives nothing): that drive's tick. With
                    // no full drive since the last drain, a flush drive
                    // raised it (module docs, Probe): no tick of its frames.
                    let after_flush = arrival && !self.drain_after_full;
                    self.shim.readable_after_flush_only += u64::from(after_flush);
                    if arrival
                        && !after_flush
                        && let Some(probe) = &mut self.probe
                        && let State::Connecting(id) | State::Connected(id) = state
                    {
                        probe.arrived(id, self.last_tick);
                    }
                    Self::notify_socket(&mut self.ready_lists, socket, fd, READABLE, arrival);
                }
            }
            Event::Writable(target) => {
                if let Some((fd, socket)) =
                    Self::bound(&self.generations, &mut self.descriptors, target)
                {
                    Self::notify_socket(&mut self.ready_lists, socket, fd, EPOLLOUT, true);
                }
            }
            Event::Closed { connection, reason } => {
                let Some((fd, socket)) =
                    Self::bound(&self.generations, &mut self.descriptors, connection)
                else {
                    return;
                };
                // A failed connect's sizes, for getsockopt once ntcp lets it
                // go.
                let connecting = match socket.state {
                    State::Connecting(id) => Some(id),
                    _ => None,
                };
                let sizes = connecting.and_then(|id| self.net.buffer_capacities(id).ok());
                let socket = self.socket_mut(fd).expect("bound connection");
                match socket.state {
                    State::Connecting(id) => {
                        socket.state = State::Failed;
                        socket.error = errno::refused(reason);
                        socket.sizes = sizes.or(socket.sizes);
                        let _ = self.net.close(id);
                    }
                    _ => {
                        socket.closed = true;
                        if reason.is_some_and(|r| r != ntcp_native::CloseReason::Normal) {
                            socket.error = errno::closed(reason);
                        }
                    }
                }
                self.notify(fd, ANY, true);
            }
            Event::Acceptable(listener) => {
                if let Some(fd) = self.listener_fd(listener) {
                    self.notify(fd, EPOLLIN, true);
                }
            }
            Event::NetworkStopped => {
                self.stopped = true;
                for fd in 0..self.descriptors.len() {
                    let Some(Descriptor::Socket(socket)) = &mut self.descriptors[fd] else {
                        continue;
                    };
                    match socket.state {
                        State::Fresh | State::Failed => continue,
                        State::Connecting(_) => socket.state = State::Failed,
                        State::Connected(_) => socket.closed = true,
                        State::Listening(_) => {}
                    }
                    socket.error = libc::ENETDOWN;
                    self.notify(fd, ANY, true);
                }
            }
            Event::PassiveError { .. } | Event::RouteAdvice { .. } => {}
        }
    }

    // =========================================================================
    // Descriptor table
    // =========================================================================

    fn allocate(&mut self, descriptor: Descriptor) -> Result<Fd> {
        if let Some(fd) = self.descriptors.iter().position(Option::is_none) {
            self.descriptors[fd] = Some(descriptor);
            self.generations[fd] += 1;
            return Ok(fd);
        }
        if self.descriptors.len() >= MAX_DESCRIPTORS {
            return Err(libc::EMFILE);
        }
        self.descriptors.push(Some(descriptor));
        self.generations.push(1);
        Ok(self.descriptors.len() - 1)
    }

    fn index(fd: i32) -> Result<Fd> {
        usize::try_from(fd).map_err(|_| libc::EBADF)
    }

    fn socket_mut(&mut self, fd: Fd) -> Result<&mut Socket> {
        Self::socket_in(&mut self.descriptors, fd)
    }

    /// `socket_mut` of `descriptors`, borrowing no other field of the owner.
    fn socket_in(descriptors: &mut [Option<Descriptor>], fd: Fd) -> Result<&mut Socket> {
        match descriptors.get_mut(fd) {
            Some(Some(Descriptor::Socket(socket))) => Ok(socket),
            Some(Some(Descriptor::Epoll(_))) => Err(libc::ENOTSOCK),
            _ => Err(libc::EBADF),
        }
    }

    fn socket(&mut self, fd: i32) -> Result<(Fd, &mut Socket)> {
        let fd = Self::index(fd)?;
        Ok((fd, self.socket_mut(fd)?))
    }

    fn epoll_mut(&mut self, fd: Fd) -> Result<&mut Epoll> {
        match self.descriptors.get_mut(fd) {
            Some(Some(Descriptor::Epoll(epoll))) => Ok(epoll),
            Some(Some(Descriptor::Socket(_))) => Err(libc::EINVAL),
            _ => Err(libc::EBADF),
        }
    }

    /// The epoll mask of socket `fd`, as Linux's tcp_poll reports it: what
    /// ntcp reports of its connection or listener, and the shim's own
    /// state. A condition ntcp reports false is armed: the change that
    /// makes it true raises an event.
    fn readiness(&mut self, fd: Fd) -> u32 {
        let Some(Some(Descriptor::Socket(socket))) = self.descriptors.get(fd) else {
            return 0;
        };
        Self::poll(&mut *self.net, socket)
    }

    /// `readiness` of `socket`, whose ntcp handles `net` holds.
    fn poll(net: &mut dyn Engine, socket: &Socket) -> u32 {
        let (state, error) = (socket.state, socket.error);
        let mut mask = 0;
        // Set only on connections.
        if socket.read_shut {
            mask |= EPOLLIN | EPOLLRDHUP;
        }
        if socket.write_shut {
            mask |= EPOLLOUT;
        }
        mask |= match state {
            State::Fresh | State::Failed => EPOLLOUT | EPOLLHUP,
            State::Listening(listener) => match net.acceptable(listener) {
                Ok(true) => EPOLLIN,
                _ => 0,
            },
            // Connected tells of its writability.
            State::Connecting(_) => 0,
            State::Connected(id) => match net.readiness(id) {
                Ok(readiness) => {
                    let mut mask = 0;
                    if readiness.readable {
                        mask |= EPOLLIN;
                    }
                    if readiness.writable {
                        mask |= EPOLLOUT;
                    }
                    if readiness.read_closed {
                        mask |= EPOLLIN | EPOLLRDHUP;
                    }
                    // Both directions finished: as Linux, the send side's
                    // end is writable too.
                    if readiness.closed {
                        mask |= EPOLLHUP | EPOLLOUT;
                    }
                    mask
                }
                // The Network stopped.
                Err(_) => EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLOUT,
            },
        };
        if error != 0 {
            mask |= EPOLLERR;
        }
        mask
    }

    /// Note an event of socket `fd` that may change the conditions `key`
    /// (`notify_socket`).
    fn notify(&mut self, fd: Fd, key: u32, edge: bool) {
        let Ok(socket) = Self::socket_in(&mut self.descriptors, fd) else {
            return;
        };
        Self::notify_socket(&mut self.ready_lists, socket, fd, key, edge);
    }

    /// Note an event of `socket`, descriptor `fd`, that may change the
    /// conditions `key`: list it on the ready lists of its registrations
    /// interested in them, the EPOLLET ones only if `edge`.
    #[inline(always)]
    fn notify_socket(
        ready_lists: &mut [VecDeque<Fd>],
        socket: &mut Socket,
        fd: Fd,
        key: u32,
        edge: bool,
    ) {
        // A Readable makes the socket readable until its next read; any
        // other event that may change its readability leaves it to readiness.
        if key == READABLE {
            socket.read = ReadState::Readable;
        } else if key & EPOLLIN != 0 {
            socket.read = ReadState::Unknown;
        }
        for registration in &mut socket.registrations {
            if !registration.queued
                && !registration.disabled
                && key & (registration.events | EPOLLERR | EPOLLHUP) != 0
                && (edge || registration.events & EPOLLET == 0)
            {
                registration.queued = true;
                ready_lists[registration.epfd].push_back(fd);
            }
        }
    }

    // =========================================================================
    // Sockets
    // =========================================================================

    pub fn socket_create(&mut self, domain: i32, kind: i32, protocol: i32) -> Result<i32> {
        if domain != libc::AF_INET {
            return Err(libc::EAFNOSUPPORT);
        }
        if kind & !(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) != libc::SOCK_STREAM {
            return Err(libc::EPROTONOSUPPORT);
        }
        if protocol != 0 && protocol != libc::IPPROTO_TCP {
            return Err(libc::EPROTONOSUPPORT);
        }
        let socket = Socket::new(kind & libc::SOCK_NONBLOCK != 0);
        let fd = self.allocate(Descriptor::Socket(socket))?;
        Ok(fd as i32)
    }

    fn port_bound(&self, port: u16) -> bool {
        self.descriptors.iter().any(|d| match d {
            Some(Descriptor::Socket(s)) => s.local.is_some_and(|a| a.port() == port),
            _ => false,
        })
    }

    fn pick_port(&mut self) -> Result<u16> {
        let span = usize::from(BIND_PORTS.end() - BIND_PORTS.start()) + 1;
        for _ in 0..span {
            let port = self.next_bind_port;
            self.next_bind_port = if port == *BIND_PORTS.end() {
                *BIND_PORTS.start()
            } else {
                port + 1
            };
            if !self.port_bound(port) {
                return Ok(port);
            }
        }
        Err(libc::EADDRINUSE)
    }

    pub fn bind(&mut self, fd: i32, address: SocketAddrV4) -> Result<i32> {
        let (fd, socket) = self.socket(fd)?;
        if socket.state != State::Fresh || socket.local.is_some() {
            return Err(libc::EINVAL);
        }
        if !address.ip().is_unspecified() && *address.ip() != self.address {
            return Err(libc::EADDRNOTAVAIL);
        }
        let (port, picked) = match address.port() {
            0 => (self.pick_port()?, true),
            port if self.port_bound(port) => return Err(libc::EADDRINUSE),
            port => (port, false),
        };
        let socket = self.socket_mut(fd)?;
        socket.local = Some(SocketAddrV4::new(*address.ip(), port));
        socket.picked_port = picked;
        Ok(0)
    }

    pub fn listen(&mut self, fd: i32, backlog: i32) -> Result<i32> {
        let (fd, socket) = self.socket(fd)?;
        match socket.state {
            State::Listening(_) => return Ok(0),
            State::Fresh => {}
            _ => return Err(libc::EINVAL),
        }
        if socket.local.is_none() {
            let port = self.pick_port()?;
            let socket = self.socket_mut(fd)?;
            socket.local = Some(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
            socket.picked_port = true;
        }
        // As Linux's __sys_listen compares it as unsigned against somaxconn:
        // a negative backlog is the largest, and 0 stays 0, for which ntcp
        // still holds one connection in each of the listener's SYN and
        // accept queues (backlog + 1). ntcp refuses one beyond its
        // connection limit.
        let backlog = ((backlog as u32).min(SOMAXCONN) as usize).min(self.max_connections);
        // A port bind picked may be one an earlier connection still holds in
        // ntcp: pick another.
        let mut attempts = usize::from(BIND_PORTS.end() - BIND_PORTS.start()) + 1;
        // A port bind named was free of descriptors, so ntcp holds it only
        // for a listener closed before, which it releases in the drives
        // after close_listener, one unaccepted child per transmit poll.
        let mut releases = self.max_connections + 1;
        let listener = loop {
            let socket = self.socket_mut(fd)?;
            let local = socket.local.expect("bound");
            let picked = socket.picked_port;
            match self.net.listen(local.port(), backlog) {
                Ok(listener) => break listener,
                Err(Error::Tcp(ntcp::EndpointError::AddressInUse)) if picked && attempts > 1 => {
                    attempts -= 1;
                    self.socket_mut(fd)?.local = None;
                    let port = self.pick_port()?;
                    self.socket_mut(fd)?.local = Some(SocketAddrV4::new(*local.ip(), port));
                }
                Err(Error::Tcp(ntcp::EndpointError::AddressInUse)) if !picked && releases > 0 => {
                    releases -= 1;
                    self.drive::<true>();
                }
                Err(e) => return Err(errno::of(&e)),
            }
        };
        // The sizes SO_SNDBUF and SO_RCVBUF locked before listen, for the
        // children it accepts; receive first, the one the budget may refuse.
        let (send, receive) = self.socket_mut(fd)?.locked;
        let applied = receive
            .map_or(Ok(()), |bytes| {
                self.net.set_listener_receive_buffer(listener, bytes)
            })
            .and_then(|()| {
                send.map_or(Ok(()), |bytes| {
                    self.net.set_listener_send_buffer(listener, bytes)
                })
            });
        if let Err(e) = applied {
            let _ = self.net.close_listener(listener);
            return Err(errno::of(&e));
        }
        self.listeners.insert(listener, fd);
        self.listeners_changed = true;
        let socket = self.socket_mut(fd)?;
        socket.state = State::Listening(listener);
        socket.backlog = backlog;
        Ok(0)
    }

    pub fn accept(&mut self, fd: i32, flags: i32) -> Result<(i32, SocketAddrV4)> {
        if flags & !(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) != 0 {
            return Err(libc::EINVAL);
        }
        let (fd, socket) = self.socket(fd)?;
        let State::Listening(listener) = socket.state else {
            return Err(libc::EINVAL);
        };
        let id = loop {
            match self.net.accept(listener) {
                Ok(id) => break id,
                Err(Error::WouldBlock(_)) => {
                    if self.socket_mut(fd)?.nonblocking {
                        return Err(libc::EAGAIN);
                    }
                    self.block();
                    // The listener may have been closed meanwhile.
                    if self.socket_mut(fd)?.state != State::Listening(listener) {
                        return Err(libc::EBADF);
                    }
                }
                Err(e) => return Err(errno::of(&e)),
            }
        };
        // Linux's child copies its listener's options when it is created;
        // here, when it is accepted. ntcp opened it with the listener's
        // locked buffer sizes (inet_csk_clone_lock copies sk_userlocks).
        let (nodelay, linger, locked) = {
            let listener = self.socket_mut(fd)?;
            (listener.nodelay, listener.linger, listener.locked)
        };
        let info = match self.net.connection_info(id) {
            Ok(info) => info,
            Err(e) => {
                let _ = self.net.close(id);
                return Err(errno::of(&e));
            }
        };
        let sizes = match self.net.buffer_capacities(id) {
            Ok(sizes) => sizes,
            Err(e) => {
                let _ = self.net.close(id);
                return Err(errno::of(&e));
            }
        };
        let mut socket = Socket::new(flags & libc::SOCK_NONBLOCK != 0);
        socket.state = State::Connected(id);
        socket.local = Some(ipv4(info.local));
        socket.peer = Some(ipv4(info.peer));
        socket.nodelay = nodelay;
        socket.linger = linger;
        socket.locked = locked;
        socket.sizes = Some(sizes);
        let peer = ipv4(info.peer);
        // A connection that ntcp refuses its listener's TCP_NODELAY is
        // closed: it would run with Nagle on behind the option's back.
        if nodelay && let Err(e) = self.set_nodelay(id, true) {
            let _ = self.net.close(id);
            return Err(errno::of(&e));
        }
        let new = match self.allocate(Descriptor::Socket(socket)) {
            Ok(new) => new,
            Err(e) => {
                let _ = self.net.close(id);
                return Err(e);
            }
        };
        self.shim.accepted_nodelay += u64::from(nodelay);
        self.shim.accepted_nagle += u64::from(!nodelay);
        self.shim.send_locks += u64::from(locked.0.is_some());
        self.shim.receive_locks += u64::from(locked.1.is_some());
        self.bind_record(id, new);
        // What came before the accept is readable at once: ntcp queued the
        // accept's own Readable for it, which the next drain hands out,
        // before the next full drive (module docs).
        self.socket_mut(new)?.read_drain = self.drains + 1;
        self.read_left = true;
        #[cfg(feature = "poll-record")]
        self.poll.accept(new, ipv4(info.local), peer);
        Ok((new as i32, peer))
    }

    pub fn connect(&mut self, fd: i32, peer: SocketAddrV4) -> Result<i32> {
        let (fd, socket) = self.socket(fd)?;
        match socket.state {
            State::Fresh => {}
            State::Connecting(_) => return Err(libc::EALREADY),
            State::Connected(_) => return Err(libc::EISCONN),
            State::Listening(_) | State::Failed => return Err(libc::EINVAL),
        }
        if peer.ip().is_unspecified() || peer.port() == 0 {
            return Err(libc::EADDRNOTAVAIL);
        }
        // Sizes locked before connect open the connection, before its SYN
        // sets the window scale (tcp_connect_init clamps window_clamp to a
        // locked sk_rcvbuf).
        let options = ConnectOptions {
            local_port: socket.local.map(|a| a.port()),
            send_buffer: socket.locked.0,
            receive_buffer: socket.locked.1,
        };
        let id = match self.net.connect_with(SocketAddr::V4(peer), options) {
            Ok(id) => id,
            Err(e) => {
                if matches!(e, Error::AddressNotAvailable) {
                    self.refusals.eaddrnotavail += 1;
                }
                return Err(errno::of(&e));
            }
        };
        let info = self.net.connection_info(id);
        let sizes = match self.net.buffer_capacities(id) {
            Ok(sizes) => sizes,
            Err(e) => {
                let _ = self.net.abort(id);
                return Err(errno::of(&e));
            }
        };
        let socket = self.socket_mut(fd)?;
        socket.state = State::Connecting(id);
        socket.peer = Some(peer);
        socket.sizes = Some(sizes);
        if let Ok(info) = info {
            socket.local = Some(ipv4(info.local));
        }
        let nonblocking = socket.nonblocking;
        self.bind_record(id, fd);
        // The SYN leaves at once.
        self.flush_now();
        if nonblocking {
            return Err(libc::EINPROGRESS);
        }
        loop {
            let socket = self.socket_mut(fd)?;
            match socket.state {
                State::Connected(_) => return Ok(0),
                State::Failed => return Err(socket.take_error()),
                _ => self.block(),
            }
        }
    }

    pub fn read(&mut self, fd: i32, buffers: &mut [&mut [u8]]) -> Result<isize> {
        self.read_in(fd, buffers)
    }

    /// `read` of one buffer (read, recv), without the slices' iteration.
    pub fn read_one(&mut self, fd: i32, buffer: &mut [u8]) -> Result<isize> {
        self.read_in(fd, buffer)
    }

    #[inline(always)]
    fn read_in<B: ReadBuffers + ?Sized>(&mut self, fd: i32, buffers: &mut B) -> Result<isize> {
        let fd = Self::index(fd)?;
        // No bytes asked: every buffer is empty.
        let wanted = buffers.wanted();
        if wanted == 0 {
            self.socket_mut(fd)?;
            return Ok(0);
        }
        self.serve_between();
        loop {
            // The socket, borrowed apart from the network and the probe.
            let socket = Self::socket_in(&mut self.descriptors, fd)?;
            // Borrowed, not copied: each call below copies the id it takes,
            // and a copy here would be a second one, made before the branch.
            let id = match socket.state {
                State::Connected(ref id) => id,
                State::Connecting(_) if socket.nonblocking => return Err(libc::EAGAIN),
                State::Connecting(_) => {
                    self.block();
                    continue;
                }
                State::Failed if socket.error != 0 => return Err(socket.take_error()),
                State::Fresh | State::Listening(_) | State::Failed => {
                    return Err(libc::ENOTCONN);
                }
            };
            if socket.read_shut || socket.eof {
                return Ok(0);
            }
            let nonblocking = socket.nonblocking;
            let mut total = 0usize;
            let mut empty = false;
            let mut failure = None;
            // One nonempty buffer (wanted is not 0) and no probe for its
            // timestamps: the bytes alone, zero at the end of the stream.
            if let Some(buffer) = buffers.one().filter(|_| self.probe.is_none()) {
                match self.net.try_read_len(*id, buffer) {
                    Ok(0) => socket.eof = true,
                    Ok(len) => total = len,
                    Err(Error::WouldBlock(BlockReason::Receive | BlockReason::Connecting)) => {
                        empty = true;
                    }
                    Err(e) => failure = Some(e),
                }
            } else {
                buffers.each(|buffer| {
                    match self.net.try_read(*id, buffer) {
                        Ok(ReadOutcome::Data {
                            len,
                            last_byte_timestamps,
                            ..
                        }) => {
                            total += len;
                            if let Some(probe) = &mut self.probe {
                                probe.read(*id, last_byte_timestamps);
                            }
                        }
                        Ok(ReadOutcome::Eof) => {
                            socket.eof = true;
                            return ControlFlow::Break(());
                        }
                        Ok(ReadOutcome::EmptyBuffer) => {}
                        // Nothing is readable now: none arrived, or the handshake
                        // goes on. Since ntcp 911b4d7 (c151) received data is
                        // readable whatever the connection's output holds.
                        Err(Error::WouldBlock(BlockReason::Receive | BlockReason::Connecting)) => {
                            empty = true;
                            return ControlFlow::Break(());
                        }
                        Err(e) => {
                            failure = Some(e);
                            return ControlFlow::Break(());
                        }
                    }
                    ControlFlow::Continue(())
                });
            }
            // The read re-armed Readable (ntcp's read_once) and ntcp queued
            // its own Readable if it left something to read: the next drain
            // hands it out, before the next full drive (module docs).
            let next = self.drains + 1;
            socket.read_drain = if empty { 0 } else { next };
            // Data alone, fewer bytes than asked: no end, error or empty read.
            // Any other read leaves it to readiness, or to the read's own
            // Readable, which the next drain hands out.
            let drained = !empty && failure.is_none() && !socket.eof && total > 0 && total < wanted;
            socket.read = if drained {
                ReadState::Drained
            } else {
                ReadState::Unknown
            };
            // A read that drained a socket without a probe or an EPOLLET
            // registration needs no drain before the next drive (module
            // docs).
            self.read_left |=
                !empty && !(drained && Self::level_only(socket, self.probe.is_none()));
            if total > 0 {
                #[cfg(feature = "poll-record")]
                self.poll.read(tsc, fd, total);
                return Ok(total as isize);
            }
            match failure {
                // A connection that ended reports its error once, then the
                // end of the stream.
                Some(Error::ConnectionClosed(reason)) => {
                    socket.eof = true;
                    let error = socket.take_error();
                    return match (error, reason) {
                        (0, Some(ntcp_native::CloseReason::Normal)) => Ok(0),
                        (0, reason) => Err(errno::closed(reason)),
                        (error, _) => Err(error),
                    };
                }
                Some(e) => return Err(self.errno_of(fd, "read", &e)),
                None => {}
            }
            if socket.eof {
                return Ok(0);
            }
            if nonblocking {
                return Err(libc::EAGAIN);
            }
            self.block();
        }
    }

    pub fn write(&mut self, fd: i32, buffers: &[&[u8]]) -> Result<isize> {
        self.write_in(fd, buffers)
    }

    /// `write` of one buffer (write, send), without the slices' iteration.
    pub fn write_one(&mut self, fd: i32, buffer: &[u8]) -> Result<isize> {
        self.write_in(fd, &[buffer])
    }

    #[inline(always)]
    fn write_in(&mut self, fd: i32, buffers: &[&[u8]]) -> Result<isize> {
        let fd = Self::index(fd)?;
        let wanted: usize = buffers.iter().map(|b| b.len()).sum();
        if matches!(self.descriptors.get(fd), Some(Some(Descriptor::Socket(_)))) {
            let slices = buffers.iter().filter(|b| !b.is_empty()).count();
            self.shim.write_bytes[write_byte_bucket(wanted)] += 1;
            self.shim.write_slices[write_slice_bucket(slices)] += 1;
        }
        if wanted == 0 {
            self.socket_mut(fd)?;
            return Ok(0);
        }
        // Before the write's own drive count is taken: a full drive here
        // takes ACKs in as a wait's would.
        let _entry = self.serve_between();
        let mut total = 0usize;
        loop {
            let service = self.shim.drives_service;
            let socket = self.socket_mut(fd)?;
            let id = match socket.state {
                State::Connected(id) => id,
                State::Connecting(_) if socket.nonblocking => return Err(libc::EAGAIN),
                State::Connecting(_) => {
                    self.block();
                    continue;
                }
                State::Failed if socket.error != 0 => return Err(socket.take_error()),
                State::Fresh | State::Listening(_) | State::Failed => {
                    return Err(libc::ENOTCONN);
                }
            };
            if socket.write_shut {
                if total > 0 {
                    break;
                }
                return Err(libc::EPIPE);
            }
            let nonblocking = socket.nonblocking;
            // A full send buffer frees only as the network takes the peer's
            // ACKs in, and a caller that retries a write without an
            // epoll_wait (mtd's usleep loop) never drives it: a write after
            // one that returned EAGAIN with no full drive since drives once
            // first, as a wait would. Each call tries ntcp once, so each
            // refused one is one memory_throttled_writes.
            if socket.blocked_write != 0 {
                let stale = socket.blocked_write == service + 1;
                socket.blocked_write = 0;
                if stale {
                    self.service();
                    continue;
                }
            }
            let mut failure = None;
            let mut skip = total;
            // A call of several slices (writev, sendmsg) is one send, as
            // Linux's: PUSH only on the last byte ntcp takes, so no slice's
            // end splits a segment or a TSO group; ntcp takes the slices up
            // to the first it cannot take whole, and that many bytes are
            // the call's, as sendmsg's copy. The residence diagnostic
            // writes slice by slice, each with its timestamps.
            if self.probe.is_none() {
                // No probe: the write and the push that ends the call, if
                // it does, in one turn of the network (the push's tick read
                // after the write, as `now` reads it), as `written` pushes;
                // a push that reports more goes on as `push`.
                let clock = self.clock_source();
                let turn = &mut self.turn;
                let status = if let [buffer] = buffers {
                    self.net
                        .write_turn(id, &buffer[skip..], nonblocking, clock, turn)
                } else {
                    let slices = buffers.iter().filter_map(|buffer| {
                        let from = skip;
                        skip = skip.saturating_sub(buffer.len());
                        (from < buffer.len()).then(|| std::io::IoSlice::new(&buffer[from..]))
                    });
                    let mut vectored = std::mem::take(&mut self.vectored);
                    let status = vectored.gather(slices, |rest| {
                        self.net
                            .write_turn_vectored(id, rest, nonblocking, clock, turn)
                    });
                    self.vectored = vectored;
                    status
                };
                match status {
                    TurnStatus::Written => total += turn.accepted,
                    TurnStatus::Pushed | TurnStatus::PushFailed => {
                        let (accepted, now) = (turn.accepted, turn.tick);
                        total += accepted;
                        self.shim.clock_reads += 1;
                        self.last_tick = now;
                        let again = if status == TurnStatus::Pushed {
                            self.pushed_report(now, self.turn.push)
                        } else {
                            let e = self.turn.error.take().expect("a failed push's error");
                            self.push_failed(e)
                        };
                        if again {
                            self.push(id);
                        }
                        break;
                    }
                    TurnStatus::WouldBlock => {}
                    TurnStatus::WriteFailed => failure = turn.error.take(),
                }
            } else {
                'buffers: for buffer in buffers {
                    if skip >= buffer.len() {
                        skip -= buffer.len();
                        continue;
                    }
                    let rest = &buffer[std::mem::take(&mut skip)..];
                    let written = match &mut self.probe {
                        None => self.net.try_write(id, rest),
                        Some(probe) => probe.write(&mut *self.net, id, rest),
                    };
                    match written {
                        // ntcp takes part of a write only when its send
                        // buffer fills (Network::try_write), as a refusal:
                        // the pass ends, and a blocking call goes on once a
                        // drive frees room.
                        Ok(n) if n == rest.len() => total += n,
                        Ok(n) => {
                            total += n;
                            break 'buffers;
                        }
                        Err(Error::WouldBlock(_)) => break 'buffers,
                        Err(e) => {
                            failure = Some(e);
                            break 'buffers;
                        }
                    }
                }
            }
            if let Some(e) = failure {
                let errno = self.errno_of(fd, "write", &e);
                if total > 0 {
                    self.written(id);
                    break;
                }
                let socket = self.socket_mut(fd)?;
                return Err(match e {
                    Error::ConnectionClosed(reason) => match socket.take_error() {
                        0 => errno::closed(reason),
                        error => error,
                    },
                    Error::Tcp(ntcp::EndpointError::Connection(ntcp::Error::InvalidState)) => {
                        libc::EPIPE
                    }
                    _ => errno,
                });
            }
            if total == wanted || (nonblocking && total > 0) {
                self.written(id);
                break;
            }
            if nonblocking {
                let stamp = self.shim.drives_service + 1;
                self.socket_mut(fd)?.blocked_write = stamp;
                return Err(libc::EAGAIN);
            }
            self.block();
        }
        #[cfg(feature = "poll-record")]
        self.poll.write(_entry, fd, total);
        Ok(total as isize)
    }

    /// The errno of ntcp's refusal `error` of `call` on socket `fd`. A
    /// FastPathPending, which ntcp-native keeps to itself, is a bug in ntcp:
    /// told on stderr, once per connection.
    #[cold]
    #[inline(never)]
    fn errno_of(&mut self, fd: Fd, call: &str, error: &Error) -> i32 {
        if matches!(error, Error::Tcp(ntcp::EndpointError::FastPathPending))
            && let Some(Some(Descriptor::Socket(socket))) = self.descriptors.get_mut(fd)
            && !std::mem::replace(&mut socket.refusal_logged, true)
        {
            crate::diagnose(
                &format!(
                    "a {call} on descriptor {fd} ({:?}, peer {:?}) fails with EIO",
                    socket.state, socket.peer
                ),
                format_args!("{error}, which ntcp must not return: a bug in ntcp"),
            );
        }
        errno::of(error)
    }

    pub fn shutdown(&mut self, fd: i32, how: i32) -> Result<i32> {
        let (fd, socket) = self.socket(fd)?;
        let (read, write) = match how {
            libc::SHUT_RD => (true, false),
            libc::SHUT_WR => (false, true),
            libc::SHUT_RDWR => (true, true),
            _ => return Err(libc::EINVAL),
        };
        let State::Connected(id) = socket.state else {
            return Err(libc::ENOTCONN);
        };
        let socket = self.socket_mut(fd)?;
        let shut = write && !socket.write_shut && !socket.closed;
        if shut {
            self.net
                .shutdown_write(id)
                .map_err(|e| self.errno_of(fd, "shutdown", &e))?;
        }
        let socket = self.socket_mut(fd)?;
        socket.read_shut |= read;
        socket.write_shut |= write;
        self.notify(fd, ANY, true);
        // The FIN leaves at once, behind the data written before it, as
        // Linux's tcp_shutdown pushes it.
        if shut {
            self.push(id);
        }
        Ok(0)
    }

    pub fn close(&mut self, fd: i32) -> Result<i32> {
        let fd = Self::index(fd)?;
        if !matches!(self.descriptors.get(fd), Some(Some(_))) {
            return Err(libc::EBADF);
        }
        match self.descriptors[fd].take().expect("checked") {
            Descriptor::Socket(socket) => {
                let mut lingering = None;
                match socket.state {
                    State::Connecting(id) | State::Connected(id) => {
                        if let Some(probe) = &mut self.probe {
                            probe.closed(id);
                        }
                        lingering = self
                            .close_connection(id, socket.linger)
                            .map(|wait| (id, wait));
                    }
                    State::Listening(listener) => {
                        self.listeners.remove(listener);
                        self.listeners_changed = true;
                        let _ = self.net.close_listener(listener);
                    }
                    State::Failed | State::Fresh => {}
                }
                for registration in socket.registrations {
                    let epfd = registration.epfd;
                    if let Ok(epoll) = self.epoll_mut(epfd) {
                        epoll.sockets.retain(|&s| s != fd);
                        self.ready_lists[epfd].retain(|&f| f != fd);
                    }
                }
                if let Some((id, wait)) = lingering {
                    self.linger(id, wait);
                }
            }
            Descriptor::Epoll(epoll) => {
                for socket in epoll.sockets {
                    if let Ok(socket) = self.socket_mut(socket)
                        && let Some(i) = socket.registrations.iter().position(|r| r.epfd == fd)
                    {
                        let registration = socket.registrations.remove(i);
                        socket.edge_watchers -= usize::from(registration.events & EPOLLET != 0);
                    }
                }
                self.ready_lists[fd].clear();
            }
        }
        Ok(0)
    }

    /// Close connection `id` as Linux's tcp_close with SO_LINGER `linger`;
    /// whether the caller is to wait for the FIN's acknowledgement, and how
    /// many nanoseconds at most (None: no bound).
    fn close_connection(&mut self, id: ConnId, linger: Linger) -> Option<Option<u64>> {
        // A connection already ended or in TIME-WAIT sends nothing, whatever
        // SO_LINGER says: ntcp's abort would end a TIME-WAIT early.
        let ended = self.net.connection_info(id).map_or(true, |info| {
            matches!(
                info.state,
                ntcp_native::State::Closed | ntcp_native::State::TimeWait
            )
        });
        if linger.aborts() && !ended {
            // Linux's tcp_disconnect, RFC 9293's ABORT: a reset from
            // SYN-RECEIVED, ESTABLISHED, FIN-WAIT-1/2 and CLOSE-WAIT, queued
            // data discarded, no TIME-WAIT. The next drive carries it out.
            if self.net.abort(id).is_ok() {
                self.shim.aborts += 1;
            }
            return None;
        }
        let _ = self.net.close(id);
        linger.wait_ns()
    }

    /// Linux's sk_stream_wait_close: drive while closed connection `id`'s
    /// FIN may still be unacknowledged, at most `wait` nanoseconds (None:
    /// no bound). Its end returns; the close itself carries on in later
    /// drives. Until the next drive carries the close out, the connection
    /// keeps the state it had (SYN-RECEIVED, ESTABLISHED, CLOSE-WAIT); a
    /// close that resets (unread data) or ends at once does not wait.
    fn linger(&mut self, id: ConnId, wait: Option<u64>) {
        use ntcp_native::State::*;
        let deadline = wait.map(|ns| self.now().saturating_add(ns));
        loop {
            let pending = self.net.connection_info(id).is_ok_and(|info| {
                matches!(
                    info.state,
                    SynReceived | Established | CloseWait | FinWait1 | Closing | LastAck
                )
            });
            if !pending || self.stopped || deadline.is_some_and(|d| self.now() >= d) {
                return;
            }
            let (report, more) = self.service();
            if !more && !report.is_some_and(|r| r.more_work) {
                self.idle(report, deadline);
            }
        }
    }

    /// setsockopt(SOL_SOCKET, SO_LINGER) with struct linger `value`, or the
    /// errno its decoding gave.
    pub fn set_linger(&mut self, fd: i32, value: Result<[i32; 2]>) -> Result<i32> {
        let (_, socket) = self.socket(fd)?;
        let [onoff, linger] = value?;
        socket.linger = socket.linger.set(onoff, linger);
        Ok(0)
    }

    /// getsockopt(SOL_SOCKET, SO_LINGER): struct linger.
    pub fn linger_of(&mut self, fd: i32) -> Result<[i32; 2]> {
        Ok(self.socket(fd)?.1.linger.get())
    }

    /// setsockopt(SOL_SOCKET, SO_SNDBUF or SO_RCVBUF) with the int `value`,
    /// or the errno its decoding gave: the request clamped and doubled as
    /// Linux's sk_setsockopt does (SocketBuffers::memory), the direction
    /// locked at the size that memory allows (size_from_memory). An unconnected
    /// socket keeps it for its listener or connection; a listener's
    /// children accepted from now on take it; a connection takes it now.
    /// Since ntcp 239fc292 neither size allocates (a receive size is a
    /// limit; received data is charged as it is held), so the budget
    /// refuses none, as Linux never does; a NoMemory ntcp gave would be
    /// ENOMEM, counted.
    pub fn set_buffer(&mut self, fd: i32, direction: Direction, value: Result<i32>) -> Result<i32> {
        let buffers = self.buffers;
        let (fd, socket) = self.socket(fd)?;
        let bytes = buffers.size(direction, value?);
        let state = socket.state;
        let applied = match (state, direction) {
            (State::Listening(l), Direction::Send) => self.net.set_listener_send_buffer(l, bytes),
            (State::Listening(l), Direction::Receive) => {
                self.net.set_listener_receive_buffer(l, bytes)
            }
            (State::Connecting(id) | State::Connected(id), Direction::Send) => {
                self.net.set_send_buffer(id, bytes)
            }
            (State::Connecting(id) | State::Connected(id), Direction::Receive) => {
                self.net.set_receive_buffer(id, bytes)
            }
            (State::Fresh | State::Failed, _) => Ok(()),
        };
        match applied {
            Ok(()) => {}
            // An ended connection keeps the size for getsockopt alone.
            Err(Error::ConnectionClosed(_) | Error::InvalidHandle | Error::Stopped) => {}
            Err(e) => {
                self.shim.buffer_refusals += u64::from(matches!(e, Error::NoMemory));
                return Err(self.errno_of(fd, "setsockopt", &e));
            }
        }
        let socket = self.socket_mut(fd)?;
        let (lock, size) = match direction {
            Direction::Send => (
                &mut socket.locked.0,
                socket.sizes.as_mut().map(|s| &mut s.0),
            ),
            Direction::Receive => (
                &mut socket.locked.1,
                socket.sizes.as_mut().map(|s| &mut s.1),
            ),
        };
        let first = lock.replace(bytes).is_none();
        if let Some(size) = size {
            *size = bytes;
        }
        match direction {
            Direction::Send => self.shim.send_locks += u64::from(first),
            Direction::Receive => self.shim.receive_locks += u64::from(first),
        }
        Ok(0)
    }

    /// getsockopt(SOL_SOCKET, SO_SNDBUF or SO_RCVBUF): the live size of the
    /// socket's connection or listener (an unconnected socket's: what it
    /// locked, else what a connection opens with), or the last one read
    /// once ntcp no longer has it, as Linux's socket memory
    /// (memory_from_size): unlocked too, the live size autotuning gave.
    pub fn buffer_of(&mut self, fd: i32, direction: Direction) -> Result<i32> {
        let initial = self.buffers.initial;
        let (fd, socket) = self.socket(fd)?;
        let (state, locked, last) = (socket.state, socket.locked, socket.sizes);
        let live = match state {
            State::Fresh => Ok((locked.0.unwrap_or(initial.0), locked.1.unwrap_or(initial.1))),
            State::Listening(l) => self.net.listener_buffer_capacities(l),
            State::Connecting(id) | State::Connected(id) => self.net.buffer_capacities(id),
            State::Failed => Err(Error::InvalidHandle),
        };
        let sizes = match live {
            Ok(sizes) if state == State::Fresh => sizes,
            Ok(sizes) => {
                self.socket_mut(fd)?.sizes = Some(sizes);
                sizes
            }
            Err(Error::InvalidHandle) => {
                last.expect("a connected socket's sizes were read at connect or accept")
            }
            Err(e) => return Err(errno::of(&e)),
        };
        Ok(SocketBuffers::reported(direction, direction.pick(sizes)))
    }

    /// ntcp's set_nodelay of connection `id`, counted.
    fn set_nodelay(&mut self, id: ConnId, on: bool) -> ntcp_native::Result<()> {
        self.shim.nodelay_calls += 1;
        let applied = self.net.set_nodelay(id, on);
        self.shim.nodelay_failures += u64::from(applied.is_err());
        applied
    }

    pub fn setsockopt(
        &mut self,
        fd: i32,
        level: i32,
        name: i32,
        value: Option<i32>,
    ) -> Result<i32> {
        let (fd, socket) = self.socket(fd)?;
        let value = || value.ok_or(libc::EINVAL);
        match (level, name) {
            (libc::SOL_SOCKET, libc::SO_REUSEADDR) => socket.reuseaddr = value()? != 0,
            (libc::SOL_SOCKET, libc::SO_REUSEPORT) => socket.reuseport = value()? != 0,
            (libc::IPPROTO_TCP, libc::TCP_NODELAY) => {
                let on = value()? != 0;
                socket.nodelay = on;
                let state = socket.state;
                if let State::Connected(id) | State::Connecting(id) = state {
                    match self.set_nodelay(id, on) {
                        // Linux's do_tcp_setsockopt pushes what Nagle held
                        // (tcp_push_pending_frames). A connecting socket
                        // has written nothing; the establishment and an
                        // accept apply an inherited option before any write
                        // and push nothing either.
                        Ok(()) if on && state == State::Connected(id) => self.push(id),
                        Ok(()) => {}
                        // An ended connection keeps the option.
                        Err(Error::ConnectionClosed(_) | Error::InvalidHandle) => {}
                        Err(e) => return Err(self.errno_of(fd, "setsockopt", &e)),
                    }
                }
            }
            _ => return Err(libc::ENOPROTOOPT),
        }
        Ok(0)
    }

    pub fn getsockopt(&mut self, fd: i32, level: i32, name: i32) -> Result<i32> {
        let (_, socket) = self.socket(fd)?;
        let value = match (level, name) {
            (libc::SOL_SOCKET, libc::SO_ERROR) => socket.take_error(),
            (libc::SOL_SOCKET, libc::SO_REUSEADDR) => socket.reuseaddr.into(),
            (libc::SOL_SOCKET, libc::SO_REUSEPORT) => socket.reuseport.into(),
            (libc::SOL_SOCKET, libc::SO_TYPE) => libc::SOCK_STREAM,
            (libc::IPPROTO_TCP, libc::TCP_NODELAY) => socket.nodelay.into(),
            _ => return Err(libc::ENOPROTOOPT),
        };
        Ok(value)
    }

    pub fn sockname(&mut self, fd: i32) -> Result<SocketAddrV4> {
        let (_, socket) = self.socket(fd)?;
        Ok(socket
            .local
            .unwrap_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
    }

    pub fn peername(&mut self, fd: i32) -> Result<SocketAddrV4> {
        let (_, socket) = self.socket(fd)?;
        match socket.state {
            State::Connected(_) => socket.peer.ok_or(libc::ENOTCONN),
            _ => Err(libc::ENOTCONN),
        }
    }

    pub fn nonblocking(&mut self, fd: i32) -> Result<i32> {
        Ok(self.socket(fd)?.1.nonblocking.into())
    }

    pub fn set_nonblocking(&mut self, fd: i32, on: bool) -> Result<i32> {
        self.socket(fd)?.1.nonblocking = on;
        Ok(0)
    }

    // =========================================================================
    // epoll
    // =========================================================================

    pub fn epoll_create(&mut self) -> Result<i32> {
        let epfd = self.allocate(Descriptor::Epoll(Epoll::default()))?;
        if epfd >= self.ready_lists.len() {
            self.ready_lists.resize_with(epfd + 1, VecDeque::new);
        }
        Ok(epfd as i32)
    }

    pub fn epoll_ctl(
        &mut self,
        epfd: i32,
        op: i32,
        fd: i32,
        event: Option<(u32, u64)>,
    ) -> Result<i32> {
        let epfd = Self::index(epfd)?;
        let fd = Self::index(fd)?;
        self.epoll_mut(epfd)?;
        match self.descriptors.get(fd) {
            Some(Some(Descriptor::Socket(_))) => {}
            // Nested epoll instances are not supported.
            Some(Some(Descriptor::Epoll(_))) => return Err(libc::EINVAL),
            _ => return Err(libc::EBADF),
        }
        if epfd == fd {
            return Err(libc::EINVAL);
        }
        if op != libc::EPOLL_CTL_DEL
            && event.is_some_and(|(events, _)| events & EPOLLEXCLUSIVE != 0)
        {
            return Err(libc::EINVAL);
        }
        match op {
            libc::EPOLL_CTL_ADD | libc::EPOLL_CTL_MOD => {
                let (events, data) = event.ok_or(libc::EFAULT)?;
                let exists = Self::registered(self.socket_mut(fd)?, epfd).is_some();
                if op == libc::EPOLL_CTL_ADD && exists {
                    return Err(libc::EEXIST);
                }
                if op == libc::EPOLL_CTL_MOD && !exists {
                    return Err(libc::ENOENT);
                }
                // Readiness the socket has now is reported, as Linux polls a
                // new registration.
                let ready = self.readiness(fd) & (events | EPOLLERR | EPOLLHUP) != 0;
                let drain = self.drains + 1;
                let socket = Self::socket_in(&mut self.descriptors, fd)?;
                let old = Self::registered(socket, epfd);
                let queued = old.is_some_and(|i| socket.registrations[i].queued);
                let was_edge = old.is_some_and(|i| socket.registrations[i].events & EPOLLET != 0);
                let mut registration = Registration {
                    epfd,
                    events,
                    data,
                    queued,
                    disabled: false,
                };
                if ready && !queued {
                    registration.queued = true;
                    self.ready_lists[epfd].push_back(fd);
                }
                match old {
                    Some(i) => socket.registrations[i] = registration,
                    None => socket.registrations.push(registration),
                }
                socket.edge_watchers -= usize::from(was_edge);
                socket.edge_watchers += usize::from(events & EPOLLET != 0);
                // A read that skipped its drain (level_only) since the last:
                // an EPOLLET registration tells its own Readable from an
                // arrival.
                if events & EPOLLET != 0 && socket.read_drain == drain {
                    self.read_left = true;
                }
                if !exists {
                    self.epoll_mut(epfd)?.sockets.push(fd);
                }
            }
            libc::EPOLL_CTL_DEL => {
                let socket = self.socket_mut(fd)?;
                let Some(i) = Self::registered(socket, epfd) else {
                    return Err(libc::ENOENT);
                };
                let old = socket.registrations.remove(i);
                socket.edge_watchers -= usize::from(old.events & EPOLLET != 0);
                self.ready_lists[epfd].retain(|&f| f != fd);
                self.epoll_mut(epfd)?.sockets.retain(|&s| s != fd);
            }
            _ => return Err(libc::EINVAL),
        }
        Ok(0)
    }

    /// The index of `socket`'s registration with epoll `epfd`, if any.
    fn registered(socket: &Socket, epfd: Fd) -> Option<usize> {
        socket.registrations.iter().position(|r| r.epfd == epfd)
    }

    /// The ready registrations of `epfd`, at most `max`: each listed one
    /// polled again, dropped if it is not ready.
    fn collect(&mut self, epfd: Fd, out: &mut Vec<(u32, u64)>, max: usize) {
        if self.epoll_mut(epfd).is_err() {
            return;
        }
        let ready = &mut self.ready_lists[epfd];
        for _ in 0..ready.len() {
            if out.len() == max {
                break;
            }
            let Some(fd) = ready.pop_front() else {
                break;
            };
            // Close and EPOLL_CTL_DEL take a descriptor off the lists it is
            // on: a listed one is a registered socket. One its socket holds
            // no registration of (a descriptor given again without close's
            // unregistering it) is a bug of the shim.
            let Some(Some(Descriptor::Socket(socket))) = self.descriptors.get_mut(fd) else {
                unreachable!("epoll {epfd} lists descriptor {fd}, which is no socket");
            };
            let Some(i) = Self::registered(socket, epfd) else {
                panic!("an epoll registration of descriptor {fd} outlived its socket");
            };
            let registration = &mut socket.registrations[i];
            registration.queued = false;
            if registration.disabled {
                continue;
            }
            let events = registration.events;
            let mask = match Self::known(socket, events) {
                Some(mask) => mask,
                None => Self::poll(&mut *self.net, socket) & (events | EPOLLERR | EPOLLHUP),
            };
            if mask != 0 {
                let registration = &mut socket.registrations[i];
                out.push((mask, registration.data));
                if events & EPOLLONESHOT != 0 {
                    registration.disabled = true;
                } else if events & EPOLLET == 0 {
                    // Level-triggered: polled again on the next wait.
                    registration.queued = true;
                    ready.push_back(fd);
                }
            }
            // Otherwise not listed: the poll (or a draining read) armed what
            // it waits for, and its next event lists it.
        }
    }

    /// Whether only level-triggered registrations watch `socket` and the
    /// owner has no probe (`no_probe`): whether its arrivals' Readables and its reads'
    /// own may be taken for each other.
    fn level_only(socket: &Socket, no_probe: bool) -> bool {
        no_probe && socket.edge_watchers == 0
    }

    /// What a registration wanting `events` of `socket` reports, if the
    /// socket's ReadState tells it without a poll.
    fn known(socket: &Socket, events: u32) -> Option<u32> {
        match socket.read {
            // A level-triggered listing of a socket its last read drained is
            // dropped unpolled: its next Readable or Closed lists it again.
            // One that wants EPOLLOUT is polled.
            ReadState::Drained if events & (EPOLLET | EPOLLOUT) == 0 => Some(0),
            // Level-triggered EPOLLIN alone (EPOLLERR and EPOLLHUP are always
            // reported): readable, as readiness reports it. EPOLLERR and
            // EPOLLHUP need an error, the end of the connection or the end
            // of both directions, which a Readable may follow (a reset's,
            // the peer's FIN after shutdown(SHUT_WR)): those are polled.
            ReadState::Readable
                if events & !(EPOLLONESHOT | EPOLLERR | EPOLLHUP) == EPOLLIN
                    && matches!(socket.state, State::Connected(_))
                    && socket.error == 0
                    && !socket.closed
                    && !socket.write_shut =>
            {
                Some(EPOLLIN)
            }
            _ => None,
        }
    }

    /// The events ready on `epfd`, at most `max`, as Linux's epoll_wait;
    /// they stay valid until the owner's next call.
    pub fn epoll_wait(&mut self, epfd: i32, max: usize, timeout_ms: i32) -> Result<&[(u32, u64)]> {
        let epfd = Self::index(epfd)?;
        self.epoll_mut(epfd)?;
        if max == 0 {
            return Err(libc::EINVAL);
        }
        let mut out = std::mem::take(&mut self.ready);
        out.clear();
        // The tick of the first service drive, which sends what the pushes
        // since the last left: the base of the timeout, which so starts no
        // earlier than the call, and of the spin; nothing was ready from
        // there until a drive finds events (its own tick) or the timeout.
        // The tick a pass's last drive read and gave ntcp (neither drain nor
        // collect reads the clock).
        let (mut report, mut more) = self.service();
        let first = self.last_tick;
        self.collect(epfd, &mut out, max);
        if !out.is_empty() {
            // Found by the first pass: no spin, no timeout to start.
            self.shim.events_per_wait[event_bucket(out.len())] += 1;
            self.ready = out;
            return Ok(&self.ready);
        }
        let deadline = u64::try_from(timeout_ms)
            .ok()
            .map(|ms| first.saturating_add(ms.saturating_mul(1_000_000)));
        let mut tick = first;
        loop {
            if deadline.is_some_and(|d| tick >= d) {
                self.shim.empty_epoll_waits += 1;
                self.waited(first, tick);
                self.ready = out;
                return Ok(&self.ready);
            }
            if !more && !report.is_some_and(|r| r.more_work) {
                self.idle(report, deadline);
            }
            (report, more) = self.service();
            tick = self.last_tick;
            self.collect(epfd, &mut out, max);
            if !out.is_empty() {
                self.shim.events_per_wait[event_bucket(out.len())] += 1;
                self.waited(first, tick);
                self.ready = out;
                return Ok(&self.ready);
            }
        }
    }

    /// Count an epoll_wait that spun from `first`, its first drive's tick, to
    /// `last`, the tick of the drive that ended it: no clock read marks its
    /// entry, so its time is its spin.
    fn waited(&mut self, first: u64, last: u64) {
        self.shim.wait_ns += last.saturating_sub(first);
        self.shim.spin_ns += last.saturating_sub(first);
    }

    pub fn sync(&mut self) -> Result<i32> {
        self.service();
        if self.stopped && self.net.is_stopped() {
            return Err(libc::ENETDOWN);
        }
        Ok(0)
    }
}

/// What the crate's tests of real Networks look at and break.
#[cfg(test)]
impl Owner {
    /// Whether a push since the last drive left work.
    pub(crate) fn push_pending(&self) -> bool {
        self.push_work
    }

    /// The connection socket `fd` holds.
    pub(crate) fn connection_of(&mut self, fd: i32) -> ConnId {
        match self.socket(fd).expect("socket").1.state {
            State::Connecting(id) | State::Connected(id) => id,
            state => panic!("descriptor {fd} holds no connection ({state:?})"),
        }
    }

    /// What ntcp reports of connection `id` now (Network::readiness, which
    /// the read path does not ask).
    pub(crate) fn net_readable(&mut self, id: ConnId) -> bool {
        self.net.readiness(id).is_ok_and(|r| r.readable)
    }

    /// Drain as before the next full drive: whether it handed out a
    /// Readable of socket `fd` read since the last drain (the read's own).
    pub(crate) fn drain_takes_own_readable(&mut self, fd: i32) -> bool {
        let drained = self.socket(fd).unwrap().1.read == ReadState::Drained;
        assert!(self.read_left || drained, "no read since the last drain");
        assert_ne!(self.socket(fd).unwrap().1.read_drain, 0, "not read");
        self.drain();
        self.socket(fd).unwrap().1.read_drain == 0
    }

    /// The record socket `fd`'s connection is bound to: its index and
    /// generation now.
    pub(crate) fn record_of(&self, fd: i32) -> RecordKey {
        let index = fd as usize;
        RecordKey {
            index,
            generation: self.generations[index],
        }
    }

    /// Take `event` as if a drain handed it out.
    pub(crate) fn raise(&mut self, event: Event<RecordTarget>) {
        self.apply(event);
    }

    /// A bug of the shim: socket `fd` forgets its connection, which stays
    /// bound to it.
    pub(crate) fn forget(&mut self, fd: i32) {
        self.socket(fd).expect("socket").1.state = State::Fresh;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status;
    use ntcp_native::{ConnectionInfo, Counters, DrainReport, Readiness};
    use std::cell::RefCell;
    use std::rc::Rc;

    /// What a Busy engine saw: its drives by budget, and each one's tick
    /// and kind (flush budget or not).
    #[derive(Default)]
    struct Drives {
        full: u64,
        flush: u64,
        ticks: Vec<(u64, bool)>,
        /// Its drain_record_events calls.
        drains: u64,
        /// What its full drives report of events_pending; None: every drive
        /// fails, with `error` (None: Stopped).
        pending: Option<bool>,
        error: Option<fn() -> Error>,
        /// What is_stopped tells.
        stopped: bool,
        /// Each push's tick, and the reports the next pushes give (then
        /// the default: nothing sent, nothing left).
        pushes: Vec<u64>,
        push_report: VecDeque<ntcp_native::PushReport>,
        /// What wait_fd tells (None: busy-polled, as DPDK).
        wait: Option<std::os::fd::RawFd>,
        /// What next_deadline tells, and how often it was asked.
        deadline: Option<u64>,
        deadline_asks: u64,
        poll_window: Option<ntcp_io::RxPollWindow>,
        /// What stack_counters tells.
        stack_counters: Counters,
        /// What tx_external tells (None: no DPDK queue, as loopback).
        tx: Option<crate::engine::TxExternal>,
        /// Frames queued on the RX ring, which full drives take, up to
        /// their budget each, once `arrivals` ran out.
        ring: usize,
        /// Frames the next full drive transmits.
        to_send: usize,
        /// The receive budgets passed to full drives.
        receive_budgets: Vec<usize>,
        /// Explicit `more_work` for the next full drives; when empty, a drive
        /// reports `more_work` iff it received its whole budget.
        more_work: VecDeque<bool>,
    }

    /// An engine without connections that is busy-polled as DPDK is (no
    /// descriptor): its full drives receive `arrivals`' packets, one entry
    /// each, then none; its first `full_flushes` flush drives transmit their
    /// whole budget, the later ones nothing; its listen finds the port in
    /// use.
    struct Busy {
        drives: Rc<RefCell<Drives>>,
        arrivals: VecDeque<usize>,
        full_flushes: usize,
    }

    impl Engine for Busy {
        fn connect_with(
            &mut self,
            _: SocketAddr,
            _: ConnectOptions,
        ) -> ntcp_native::Result<ConnId> {
            unimplemented!()
        }
        fn listen(&mut self, _: u16, _: usize) -> ntcp_native::Result<ListenerId> {
            Err(Error::Tcp(ntcp::EndpointError::AddressInUse))
        }
        fn accept(&mut self, _: ListenerId) -> ntcp_native::Result<ConnId> {
            unimplemented!()
        }
        fn close_listener(&mut self, _: ListenerId) -> ntcp_native::Result<()> {
            unimplemented!()
        }
        fn try_read(&mut self, _: ConnId, _: &mut [u8]) -> ntcp_native::Result<ReadOutcome> {
            unimplemented!()
        }
        fn try_write(&mut self, _: ConnId, _: &[u8]) -> ntcp_native::Result<usize> {
            unimplemented!()
        }
        fn try_write_vectored(
            &mut self,
            _: ConnId,
            _: &[std::io::IoSlice<'_>],
        ) -> ntcp_native::Result<ntcp_native::WriteReceipt> {
            unimplemented!()
        }
        fn shutdown_write(&mut self, _: ConnId) -> ntcp_native::Result<()> {
            unimplemented!()
        }
        fn close(&mut self, _: ConnId) -> ntcp_native::Result<()> {
            unimplemented!()
        }
        fn abort(&mut self, _: ConnId) -> ntcp_native::Result<()> {
            unimplemented!()
        }
        fn set_nodelay(&mut self, _: ConnId, _: bool) -> ntcp_native::Result<()> {
            unimplemented!()
        }
        fn set_send_buffer(&mut self, _: ConnId, _: usize) -> ntcp_native::Result<()> {
            unimplemented!()
        }
        fn set_receive_buffer(&mut self, _: ConnId, _: usize) -> ntcp_native::Result<()> {
            unimplemented!()
        }
        fn set_listener_send_buffer(&mut self, _: ListenerId, _: usize) -> ntcp_native::Result<()> {
            unimplemented!()
        }
        fn set_listener_receive_buffer(
            &mut self,
            _: ListenerId,
            _: usize,
        ) -> ntcp_native::Result<()> {
            unimplemented!()
        }
        fn buffer_capacities(&self, _: ConnId) -> ntcp_native::Result<(usize, usize)> {
            unimplemented!()
        }
        fn listener_buffer_capacities(&self, _: ListenerId) -> ntcp_native::Result<(usize, usize)> {
            unimplemented!()
        }
        fn transport_info(&self, _: ConnId) -> ntcp_native::Result<ntcp::TransportInfo> {
            unimplemented!()
        }
        fn connection_info(&self, _: ConnId) -> ntcp_native::Result<ConnectionInfo> {
            unimplemented!()
        }
        fn readiness(&mut self, _: ConnId) -> ntcp_native::Result<Readiness> {
            unimplemented!()
        }
        fn acceptable(&self, _: ListenerId) -> ntcp_native::Result<bool> {
            unimplemented!()
        }
        fn drive(&mut self, now: u64, budget: WorkBudget) -> ntcp_native::Result<DriveReport> {
            let mut drives = self.drives.borrow_mut();
            drives.ticks.push((now, budget.receive == 0));
            if budget.receive == 0 {
                assert_eq!(budget.transmit, FLUSH_BUDGET.transmit);
                drives.flush += 1;
                if drives.pending.is_none() {
                    return Err(drives.error.map_or(Error::Stopped, |error| error()));
                }
                let full = self.full_flushes > 0;
                self.full_flushes -= usize::from(full);
                let transmitted = if full { FLUSH_BUDGET.transmit } else { 0 };
                drives.stack_counters.transmitted += transmitted as u64;
                return Ok(DriveReport {
                    transmitted,
                    ..Default::default()
                });
            }
            drives.full += 1;
            drives.receive_budgets.push(budget.receive);
            let Some(pending) = drives.pending else {
                return Err(drives.error.map_or(Error::Stopped, |error| error()));
            };
            let received = self.arrivals.pop_front().unwrap_or_else(|| {
                let taken = drives.ring.min(budget.receive);
                drives.ring -= taken;
                taken
            });
            let transmitted = std::mem::take(&mut drives.to_send);
            let more_work = drives
                .more_work
                .pop_front()
                .unwrap_or(received == budget.receive);
            drives.stack_counters.received += received as u64;
            drives.stack_counters.transmitted += transmitted as u64;
            Ok(DriveReport {
                received,
                transmitted,
                events_pending: pending,
                // Unless the test gave `more_work` itself, report more work
                // when the drive received its whole budget (as ntcp's
                // driver.rs:1129 at 98d747ed).
                more_work,
                ..Default::default()
            })
        }
        /// A push the test set up: its report, or a failure (`error`, None:
        /// Stopped) where `pending` is None.
        fn push(&mut self, _: ConnId, now: u64) -> ntcp_native::Result<ntcp_native::PushReport> {
            let mut drives = self.drives.borrow_mut();
            drives.pushes.push(now);
            if drives.pending.is_none() {
                return Err(drives.error.map_or(Error::Stopped, |error| error()));
            }
            Ok(drives.push_report.pop_front().unwrap_or_default())
        }
        fn next_deadline(&self) -> Option<u64> {
            let mut drives = self.drives.borrow_mut();
            drives.deadline_asks += 1;
            drives.deadline
        }
        fn bind_record(&mut self, _: ConnId, _: RecordKey) -> ntcp_native::Result<()> {
            unimplemented!()
        }
        fn drain_record_events(&mut self, _: &mut [Event<RecordTarget>]) -> DrainReport {
            self.drives.borrow_mut().drains += 1;
            DrainReport {
                written: 0,
                more: false,
            }
        }
        fn is_stopped(&self) -> bool {
            self.drives.borrow().stopped
        }
        fn failure(&self) -> Option<String> {
            let drives = self.drives.borrow();
            drives
                .stopped
                .then(|| "the fake engine stopped".to_string())
        }
        fn wait_fd(&self) -> Option<std::os::fd::RawFd> {
            self.drives.borrow().wait
        }
        fn take_rx_poll_window(&self) -> Option<ntcp_io::RxPollWindow> {
            self.drives.borrow_mut().poll_window.take()
        }
        fn stack_counters(&self) -> Counters {
            self.drives.borrow().stack_counters.clone()
        }
        fn icmp_counters(&self) -> ntcp_native::IcmpOutputCounters {
            ntcp_native::IcmpOutputCounters::default()
        }
        fn tx_external(&self) -> Option<crate::engine::TxExternal> {
            self.drives.borrow().tx
        }
        fn set_wake_fd(&mut self, _: OwnedFd) -> ntcp_native::Result<()> {
            unimplemented!()
        }
        // Only a probe asks for these: an owner without one never does.
        fn try_write_with(
            &mut self,
            _: ConnId,
            _: &[u8],
            _: ntcp_native::WriteOptions,
        ) -> ntcp_native::Result<ntcp_native::WriteReceipt> {
            unimplemented!("a write with options without a probe")
        }
        fn drain_timestamps(&mut self, _: &mut [ntcp_native::TimestampEvent]) -> DrainReport {
            unimplemented!("a timestamp drain without a probe")
        }
        fn read_device_clock(&self) -> Option<std::io::Result<u64>> {
            unimplemented!("a device clock read without a probe")
        }
        fn rx_timestamps(&self) -> Option<std::io::Result<crate::engine::RxTimestamps>> {
            unimplemented!("an RX timestamp status without a probe")
        }
    }

    /// What a Recording probe was told of: each drive's tick and kind
    /// (flush budget or not).
    #[derive(Default)]
    struct Told {
        drives: Vec<(u64, bool)>,
        snapshots: u64,
    }

    struct Recording(Rc<RefCell<Told>>);

    impl Probe for Recording {
        fn arrived(&mut self, _: ConnId, _: u64) {
            unimplemented!()
        }
        fn read(&mut self, _: ConnId, _: Option<RxReadTimestamps>) {
            unimplemented!()
        }
        fn write(&mut self, _: &mut dyn Engine, _: ConnId, _: &[u8]) -> ntcp_native::Result<usize> {
            unimplemented!()
        }
        fn written(&mut self, _: ConnId) {
            unimplemented!()
        }
        fn closed(&mut self, _: ConnId) {
            unimplemented!()
        }
        fn drove(&mut self, _: &mut dyn Engine, now: u64, flush: bool, _: Option<&DriveReport>) {
            self.0.borrow_mut().drives.push((now, flush));
        }
        fn status(&self) -> serde_json::Value {
            serde_json::json!({"drives": self.0.borrow().drives.len()})
        }
        fn snapshot(&mut self) -> serde_json::Value {
            self.0.borrow_mut().snapshots += 1;
            self.status()
        }
    }

    #[test]
    fn a_probe_is_told_of_every_drive_and_its_kind_and_shows_in_the_shim_section() {
        let (mut owner, drives) = busy(2, &[1, 0]);
        // Without one, the shim section is its counts and connections.
        let default_work = crate::config::DEFAULT_WORK_BUDGET_RECEIVE;
        let mut plain = crate::status::shim(owner.shim(), default_work, 7);
        plain["connections"] = serde_json::json!({"open": 0, "nagle": 0, "listed": []});
        assert_eq!(owner.shim_status(7), plain);
        let told = Rc::new(RefCell::new(Told::default()));
        owner.set_probe(Box::new(Recording(told.clone())));
        for _ in 0..2 {
            assert_eq!(owner.sync(), Ok(0));
        }
        // listen on a port ntcp holds: three drives with the flush budget.
        let fd = owner
            .socket_create(libc::AF_INET, libc::SOCK_STREAM, 0)
            .unwrap();
        assert_eq!(
            owner.bind(fd, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 7000)),
            Ok(0)
        );
        assert_eq!(owner.listen(fd, 1), Err(libc::EADDRINUSE));
        let kinds: Vec<bool> = told.borrow().drives.iter().map(|&(_, f)| f).collect();
        assert_eq!(kinds, [false, false, true, true, true]);
        assert_eq!((drives.borrow().full, drives.borrow().flush), (2, 3));
        // Each drive's own tick, never going back.
        let ticks: Vec<u64> = told.borrow().drives.iter().map(|&(t, _)| t).collect();
        assert!(ticks.windows(2).all(|w| w[0] <= w[1]), "{ticks:?}");
        let shim = owner.shim_status(7);
        assert_eq!(shim["residence"], serde_json::json!({"drives": 5}));
        let mut without = shim.clone();
        without.as_object_mut().unwrap().remove("residence");
        plain = crate::status::shim(owner.shim(), default_work, 7);
        plain["connections"] = serde_json::json!({"open": 0, "nagle": 0, "listed": []});
        assert_eq!(without, plain);
    }

    /// The guest's net.core.rmem_max and wmem_max, ntcp's initial sizes.
    const BUFFERS: SocketBuffers = SocketBuffers {
        rmem_max: 212_992,
        wmem_max: 212_992,
        initial: (65536, 65536),
    };

    /// An owner of `max_connections` on a Busy engine whose full drives
    /// receive `arrivals`, and what the engine saw.
    fn busy(max_connections: usize, arrivals: &[usize]) -> (Owner, Rc<RefCell<Drives>>) {
        busy_with(
            max_connections,
            arrivals,
            crate::config::Settings::default(),
        )
    }

    /// `busy` with explicit tuning `settings`.
    fn busy_with(
        max_connections: usize,
        arrivals: &[usize],
        settings: crate::config::Settings,
    ) -> (Owner, Rc<RefCell<Drives>>) {
        let drives = Rc::new(RefCell::new(Drives {
            pending: Some(true),
            ..Default::default()
        }));
        let net = Busy {
            drives: drives.clone(),
            arrivals: arrivals.iter().copied().collect(),
            full_flushes: 0,
        };
        let owner = Owner::new(
            Ipv4Addr::new(198, 18, 0, 1),
            max_connections,
            BUFFERS,
            settings,
            Box::new(net),
            monotonic_ns(),
            None,
            None,
            #[cfg(feature = "poll-record")]
            Default::default(),
        );
        (owner, drives)
    }

    #[test]
    fn live_snapshots_count_the_answering_drive_once() {
        let (mut owner, drives) = busy_counted(1);
        drives.borrow_mut().ring = 3;
        drives.borrow_mut().to_send = 1;
        let path = std::env::temp_dir().join(format!("ntcp-drives-{}.json", std::process::id()));
        let (status, mut writer) = status::Status::unstarted(
            path.clone(),
            Default::default(),
            &[Ipv4Addr::LOCALHOST],
            None,
        )
        .unwrap();
        let request = status.request_path();
        owner.answerer = Some(status.answerer(0).unwrap());
        let mut snapshot = |token: &str, drive: fn(&mut Owner)| {
            std::fs::write(&request, token).unwrap();
            writer.step(true, 0).unwrap();
            drive(&mut owner);
            assert!(writer.step(false, 0).unwrap());
            let value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let snapshot = &value["members"][0]["snapshot"];
            assert_eq!(snapshot["token"], token);
            snapshot.clone()
        };
        let sync = |owner: &mut Owner| {
            owner.sync().unwrap();
        };
        let service = snapshot("service", sync);
        assert_eq!(service["counters"]["received"], 3);
        assert_eq!(service["counters"]["transmitted"], 1);
        let shim = &service["shim"];
        assert_eq!(shim["drives_service"], 1);
        assert_eq!(shim["received_per_drive"]["2-3"], 1);
        assert_eq!(shim["transmitted_per_service_drive"]["1"], 1);

        // The first flush drive answers. Its full budget causes a second,
        // empty flush drive that belongs only in the next snapshot.
        let flush = snapshot("flush", Owner::flush_now);
        assert_eq!(flush["counters"]["transmitted"], 65);
        let shim = &flush["shim"];
        assert_eq!(shim["drives_flush"], 1);
        assert_eq!(shim["transmitted_per_flush_drive"]["33-64"], 1);
        assert_eq!(shim["transmitted_per_flush_drive"]["0"], 0);
        assert_eq!(shim["polls_empty"], 0);

        let empty = snapshot("empty", sync);
        let shim = &empty["shim"];
        assert_eq!(shim["drives_service"], 2);
        assert_eq!(shim["drives_flush"], 2);
        assert_eq!(shim["polls_empty"], 1);
        assert_eq!(shim["received_per_drive"]["0"], 1);
        assert_eq!(shim["transmitted_per_service_drive"]["0"], 1);
        assert_eq!(shim["transmitted_per_flush_drive"]["0"], 1);
        let counts = owner.shim();
        assert_eq!(counts.received_per_drive.iter().sum::<u64>(), 2);
        assert_eq!(counts.transmitted_per_service_drive.iter().sum::<u64>(), 2);
        assert_eq!(counts.transmitted_per_flush_drive.iter().sum::<u64>(), 2);
        std::fs::remove_file(request).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn snapshot_tokens_close_rx_poll_windows() {
        let (mut owner, drives) = busy(1, &[]);
        let path = std::env::temp_dir().join(format!("ntcp-rx-window-{}.json", std::process::id()));
        let (status, mut writer) = status::Status::unstarted(
            path.clone(),
            Default::default(),
            &[Ipv4Addr::LOCALHOST],
            None,
        )
        .unwrap();
        let request = status.request_path();
        owner.answerer = Some(status.answerer(0).unwrap());
        let window = |gap, full| ntcp_io::RxPollWindow {
            max_gap_ns: gap,
            full_bursts: full,
        };
        for (token, sample) in [
            ("start", window(Some(900), 4)),
            ("end", window(Some(11), 7)),
        ] {
            drives.borrow_mut().poll_window = Some(sample);
            std::fs::write(&request, token).unwrap();
            writer.step(true, 0).unwrap();
            owner.sync().unwrap();
            assert!(writer.step(false, 0).unwrap());
            assert!(drives.borrow().poll_window.is_none());
            let value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let snapshot = &value["members"][0]["snapshot"];
            assert_eq!(snapshot["token"], token);
            assert_eq!(
                snapshot["counters"]["rx_max_poll_gap_ns"].as_u64(),
                sample.max_gap_ns
            );
            assert_eq!(snapshot["counters"]["rx_full_bursts"], sample.full_bursts);
        }
        std::fs::remove_file(request).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    /// The owner's answer copies its stack counters and never asks for the
    /// device's; the writer puts the port's shortages in the port's
    /// "snapshot", read once per write, never in the answer, which keeps the
    /// owner's own tx_nombuf.
    #[test]
    fn a_snapshot_answer_takes_the_stack_counters_and_the_writer_the_ports_shortages() {
        let (mut owner, drives) = busy(1, &[]);
        drives.borrow_mut().stack_counters = Counters {
            tx_nombuf: 3,
            out_segments: 11,
            ..Counters::default()
        };
        let path = std::env::temp_dir().join(format!("ntcp-device-{}.json", std::process::id()));
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let counted = reads.clone();
        let device: status::DeviceReader = Box::new(move || {
            let n = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            Ok(ntcp_io::DeviceCounters {
                rx_nombuf: 5 * n,
                rx_missed: ntcp_io::Measurement::Measured(7 * n),
                tx_nombuf: 99,
            })
        });
        let (status, mut writer) = status::Status::unstarted(
            path.clone(),
            Default::default(),
            &[Ipv4Addr::LOCALHOST],
            Some(device),
        )
        .unwrap();
        let request = status.request_path();
        owner.answerer = Some(status.answerer(0).unwrap());
        for (token, n) in [("start", 1), ("end", 2)] {
            std::fs::write(&request, token).unwrap();
            writer.step(true, 0).unwrap();
            owner.sync().unwrap();
            assert!(writer.step(false, 0).unwrap());
            let value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let snapshot = &value["members"][0]["snapshot"];
            assert_eq!(snapshot["token"], token);
            let counters = &snapshot["counters"];
            assert_eq!(
                ["tx_nombuf", "out_segments"].map(|name| counters[name].as_u64().unwrap()),
                [3, 11]
            );
            for name in ["rx_nombuf", "rx_missed"] {
                assert_eq!(counters.get(name), None, "{name}");
            }
            assert_eq!(
                value["port"]["since_start"]["snapshot"],
                serde_json::json!({"token": token, "rx_nombuf": 5 * n, "rx_missed": 7 * n})
            );
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), n);
        }
        std::fs::remove_file(request).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    /// The queue's copy refusals reach the status where its external count
    /// does: in each snapshot answer, read when it is answered, and in the
    /// finish's shim counts; an owner without a DPDK queue has neither.
    #[test]
    fn the_snapshots_and_the_finish_carry_the_queues_copy_refusals() {
        let (mut owner, drives) = busy(1, &[]);
        let queue = |external, copied| crate::engine::TxExternal {
            port: 0,
            queue: 0,
            packets: external,
            zero_copy: true,
            copied,
            bursts: crate::engine::TxBursts {
                bursts: 0,
                packets: 0,
                nonempty_flushes: 0,
                empty_flushes: 0,
                partial_bursts: 0,
                unaccepted_packets: 0,
                cleanup_polls: 0,
                descriptor_status_polls: 0,
                accepted_per_burst: [0; crate::engine::TX_BURST_BINS],
            },
        };
        let copied = |packets, payload| crate::engine::TxCopied {
            packets,
            bytes: packets * payload,
        };
        // The window's start: 64 packets sent by extbuf, none copied. Its
        // end: 7 more, and 4 copied for want of head room (1448 bytes
        // each), 1 over the segment limit (9 chunk ranges of 1000) and 6
        // heap payloads of 300. The finish: 2 more heap payloads.
        let refusals = |head_room, segment_limit, not_dma_backed| crate::engine::TxCopyRefusals {
            head_room: copied(head_room, 1448),
            segment_limit: copied(segment_limit, 9 * 1000),
            not_dma_backed: copied(not_dma_backed, 300),
        };
        let start = queue(64, refusals(0, 0, 0));
        let end = queue(71, refusals(4, 1, 6));
        let finish = queue(71, refusals(4, 1, 8));
        let read = |tx: &serde_json::Value| {
            ["head_room", "segment_limit", "not_dma_backed"]
                .map(|r| ["packets", "bytes"].map(|n| tx["copied"][r][n].as_u64().unwrap()))
        };
        let path = std::env::temp_dir().join(format!("ntcp-tx-copied-{}.json", std::process::id()));
        let (status, mut writer) = status::Status::unstarted(
            path.clone(),
            Default::default(),
            &[Ipv4Addr::LOCALHOST],
            None,
        )
        .unwrap();
        let request = status.request_path();
        owner.answerer = Some(status.answerer(0).unwrap());
        for (token, tx, external, expected) in [
            ("start", start, 64, [[0, 0], [0, 0], [0, 0]]),
            ("end", end, 71, [[4, 5792], [1, 9000], [6, 1800]]),
        ] {
            drives.borrow_mut().tx = Some(tx);
            std::fs::write(&request, token).unwrap();
            writer.step(true, 0).unwrap();
            owner.sync().unwrap();
            assert!(writer.step(false, 0).unwrap());
            let value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let snapshot = &value["members"][0]["snapshot"];
            assert_eq!(snapshot["token"], token);
            let tx = &snapshot["shim"]["tx"];
            assert_eq!(
                (tx["external"].as_u64(), read(tx)),
                (Some(external), expected),
                "{token}"
            );
        }
        drives.borrow_mut().tx = Some(finish);
        let shim = owner.shim_status(0);
        assert_eq!(read(&shim["tx"]), [[4, 5792], [1, 9000], [8, 2400]]);
        // No DPDK queue: no "tx", so no "copied", rather than zeros.
        drives.borrow_mut().tx = None;
        assert_eq!(owner.shim_status(0).get("tx"), None);
        std::fs::remove_file(request).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    /// A window's gaps decoded from its start's and end's "poll_gap" as
    /// status.rs tells a reader to: its gaps, their sum, and the lower
    /// bounds of the buckets of its max and of its p99.
    fn poll_gap_window(start: &serde_json::Value, end: &serde_json::Value) -> [u64; 4] {
        let grown = |name: &str| end[name].as_u64().unwrap() - start[name].as_u64().unwrap();
        let mut buckets: Vec<(u64, u64)> = end["buckets"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(lower, count)| {
                let before = start["buckets"]
                    .get(lower)
                    .map_or(0, |c| c.as_u64().unwrap());
                (lower.parse().unwrap(), count.as_u64().unwrap() - before)
            })
            .filter(|&(_, count)| count > 0)
            .collect();
        buckets.sort_unstable();
        let count = grown("count");
        let rank = (count * 99).div_ceil(100);
        let mut below = 0;
        let (p99, _) = *buckets
            .iter()
            .find(|&&(_, n)| {
                below += n;
                below >= rank
            })
            .unwrap();
        [count, grown("sum"), buckets.last().unwrap().0, p99]
    }

    #[test]
    fn the_poll_gap_buckets_each_gap_and_a_window_decodes_from_two_reads() {
        use crate::residence::{bucket, lower_bound};
        // Exact below 16, then 8 buckets per power of two; 1 s and 10 s at
        // 3 GHz far below the last bucket.
        for (gap, index, lower) in [
            (0, 0, 0),
            (15, 15, 15),
            (16, 16, 16),
            (17, 16, 16),
            (100, 36, 96),
            (200, 44, 192),
            (1000, 63, 960),
            (5000, 81, 4608),
            (3_000_000_000, 235, 2_952_790_016),
            (30_000_000_000, 261, 27_917_287_424),
            (u64::MAX, 495, 15 << 60),
        ] {
            assert_eq!(
                (bucket(gap), lower_bound(bucket(gap))),
                (index, lower),
                "{gap}"
            );
        }
        let mut gaps = PollGap::new(3_000_000_000);
        let mut tsc = 1 << 40;
        // The first service has no gap.
        gaps.record(tsc);
        let mut serve = |gaps: &mut PollGap, gap: u64, times: u64| {
            for _ in 0..times {
                tsc += gap;
                gaps.record(tsc);
            }
        };
        assert_eq!(
            gaps.take(),
            serde_json::json!({"unit": "tsc_cycles", "tsc_hz": 3_000_000_000_u64,
                               "bucket_scheme": POLL_GAP_SCHEME, "count": 0, "sum": 0,
                               "buckets": {}, "max_since_read": null,
                               "snapshot_copy_count": 0, "snapshot_copy_sum": 0,
                               "snapshot_copy_max_since_read": null})
        );
        // Warm-up, then a second idle: the window's start.
        serve(&mut gaps, 100, 1000);
        serve(&mut gaps, 3_000_000_000, 1);
        let start = gaps.take();
        assert_eq!(
            (&start["count"], &start["sum"], &start["max_since_read"]),
            (
                &1001.into(),
                &3_000_100_000_u64.into(),
                &3_000_000_000_u64.into()
            )
        );
        assert_eq!(
            start["buckets"],
            serde_json::json!({"96": 1000, "2952790016": 1})
        );
        // The window: 989 gaps of 200 cycles, 10 of 1000, one of 5000. The
        // 990th of 1000 is the first of 1000 cycles: the p99 is in 960's
        // bucket, the max in 4608's; the idle second is not the window's.
        serve(&mut gaps, 200, 989);
        serve(&mut gaps, 1000, 10);
        serve(&mut gaps, 5000, 1);
        let end = gaps.take();
        assert_eq!(end["max_since_read"], 5000);
        assert_eq!(
            end["buckets"],
            serde_json::json!({"96": 1000, "192": 989, "960": 10, "4608": 1,
                               "2952790016": 1})
        );
        assert_eq!(
            poll_gap_window(&start, &end),
            [1000, 989 * 200 + 10 * 1000 + 5000, 4608, 960]
        );
        // No gap since: max_since_read is null, the counts stay.
        let idle = gaps.take();
        assert_eq!(
            (&idle["count"], &idle["max_since_read"]),
            (&2001.into(), &serde_json::Value::Null)
        );
        // A TSC behind the last is a gap of 0.
        gaps.record(tsc - 10);
        let behind = gaps.take();
        assert_eq!(
            (&behind["buckets"]["0"], &behind["max_since_read"]),
            (&1.into(), &0.into())
        );
    }

    #[test]
    fn a_snapshot_copy_is_taken_out_of_its_gap_and_counted_apart() {
        let mut gaps = PollGap::new(3_000_000_000);
        // A copy before the first service moves no clock; it is counted.
        gaps.copied(40);
        gaps.record(1_000);
        // A copy of 300 cycles in a gap of 1000: a gap of 700.
        gaps.copied(300);
        gaps.record(2_000);
        let read = gaps.take();
        assert_eq!(
            (
                &read["count"],
                &read["sum"],
                &read["max_since_read"],
                &read["buckets"]
            ),
            (
                &1.into(),
                &700.into(),
                &700.into(),
                &serde_json::json!({"640": 1})
            )
        );
        assert_eq!(
            (
                &read["snapshot_copy_count"],
                &read["snapshot_copy_sum"],
                &read["snapshot_copy_max_since_read"]
            ),
            (&2.into(), &340.into(), &300.into())
        );
        // No copy since the read: its max is null, the counts stay.
        let idle = gaps.take();
        assert_eq!(
            (
                &idle["snapshot_copy_count"],
                &idle["snapshot_copy_sum"],
                &idle["snapshot_copy_max_since_read"]
            ),
            (&2.into(), &340.into(), &serde_json::Value::Null)
        );
        // Two copies in one gap of 1000: a gap of 870, the max the longer.
        gaps.copied(50);
        gaps.copied(80);
        gaps.record(3_000);
        let next = gaps.take();
        assert_eq!(
            (&next["count"], &next["sum"], &next["max_since_read"]),
            (&2.into(), &1570.into(), &870.into())
        );
        assert_eq!(
            (
                &next["snapshot_copy_count"],
                &next["snapshot_copy_sum"],
                &next["snapshot_copy_max_since_read"]
            ),
            (&4.into(), &470.into(), &80.into())
        );
    }

    #[test]
    fn every_service_after_the_first_counts_a_poll_gap_and_each_answer_reads_its_max() {
        let (mut owner, _drives) = busy(1, &[]);
        let path = std::env::temp_dir().join(format!("ntcp-poll-gap-{}.json", std::process::id()));
        let (status, mut writer) = status::Status::unstarted(
            path.clone(),
            Default::default(),
            &[Ipv4Addr::LOCALHOST],
            None,
        )
        .unwrap();
        let request = status.request_path();
        owner.answerer = Some(status.answerer(0).unwrap());
        let snapshot = |token: &str| {
            let value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let snapshot = &value["members"][0]["snapshot"];
            assert_eq!(snapshot["token"], token);
            snapshot["poll_gap"].clone()
        };
        // Each sync is one service, its drive answering a new token after
        // the service's TSC read: the first answer sees no gap.
        std::fs::write(&request, "start").unwrap();
        writer.step(true, 0).unwrap();
        owner.sync().unwrap();
        assert!(writer.step(false, 0).unwrap());
        let start = snapshot("start");
        let mut keys: Vec<&str> = start
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "bucket_scheme",
                "buckets",
                "count",
                "max_since_read",
                "snapshot_copy_count",
                "snapshot_copy_max_since_read",
                "snapshot_copy_sum",
                "sum",
                "tsc_hz",
                "unit"
            ]
        );
        assert_eq!(
            (&start["count"], &start["max_since_read"], &start["tsc_hz"]),
            (&0.into(), &serde_json::Value::Null, &tsc_hz().into())
        );
        // No copy before the first answer's own.
        assert_eq!(
            (
                &start["snapshot_copy_count"],
                &start["snapshot_copy_sum"],
                &start["snapshot_copy_max_since_read"]
            ),
            (&0.into(), &0.into(), &serde_json::Value::Null)
        );
        owner.sync().unwrap();
        owner.sync().unwrap();
        std::fs::write(&request, "end").unwrap();
        writer.step(true, 0).unwrap();
        owner.sync().unwrap();
        assert!(writer.step(false, 0).unwrap());
        let end = snapshot("end");
        assert_eq!(end["count"], 3);
        let buckets = end["buckets"].as_object().unwrap();
        assert_eq!(
            buckets.values().map(|c| c.as_u64().unwrap()).sum::<u64>(),
            3
        );
        let max = end["max_since_read"].as_u64().unwrap();
        assert!(end["sum"].as_u64().unwrap() >= max);
        // The end's read holds the start's copy, whose cycles are its whole
        // sum and its max since the start's read.
        assert_eq!(end["snapshot_copy_count"], 1);
        assert_eq!(
            end["snapshot_copy_sum"],
            end["snapshot_copy_max_since_read"]
        );
        // The finish reads it too: no service since the answer, and the
        // end's copy since its read.
        let finish = owner.take_poll_gap();
        assert_eq!(
            (&finish["count"], &finish["max_since_read"]),
            (&3.into(), &serde_json::Value::Null)
        );
        assert_eq!(finish["snapshot_copy_count"], 2);
        assert_eq!(
            finish["snapshot_copy_sum"].as_u64().unwrap(),
            end["snapshot_copy_sum"].as_u64().unwrap()
                + finish["snapshot_copy_max_since_read"].as_u64().unwrap()
        );
        std::fs::remove_file(request).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    thread_local! {
        /// The test clock's last reading on this thread.
        static TEST_CLOCK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    /// How far the test clock moves between readings.
    const STEP: u64 = 1000;

    /// A clock that moves STEP per reading, so that no two readings are
    /// alike and a tick tells which reading it was.
    fn test_clock() -> u64 {
        TEST_CLOCK.with(|clock| {
            clock.set(clock.get() + STEP);
            clock.get()
        })
    }

    /// `busy` on the test clock, its first `full_flushes` flush drives
    /// transmitting their whole budget.
    fn busy_counted(full_flushes: usize) -> (Owner, Rc<RefCell<Drives>>) {
        TEST_CLOCK.with(|clock| clock.set(0));
        let drives = Rc::new(RefCell::new(Drives {
            pending: Some(true),
            ..Default::default()
        }));
        let net = Busy {
            drives: drives.clone(),
            arrivals: VecDeque::new(),
            full_flushes,
        };
        let mut owner = Owner::new(
            Ipv4Addr::new(198, 18, 0, 1),
            8,
            BUFFERS,
            crate::config::Settings::default(),
            Box::new(net),
            0,
            None,
            None,
            #[cfg(feature = "poll-record")]
            Default::default(),
        );
        owner.clock = test_clock;
        (owner, drives)
    }

    /// The test clock's readings so far.
    fn readings() -> u64 {
        TEST_CLOCK.with(|clock| clock.get()) / STEP
    }

    #[test]
    fn an_empty_pass_reads_the_clock_once_and_its_drives_tick_ends_the_timeout() {
        let (mut owner, drives) = busy_counted(0);
        let epfd = owner.epoll_create().unwrap();
        assert!(owner.epoll_wait(epfd, 8, 1).unwrap().is_empty());
        // One reading per pass, its drive's, the first's the timeout's
        // base (no reading on entry), until a drive's tick reaches the 1 ms
        // timeout.
        let passes = 1 + 1_000_000 / STEP;
        let ticks: Vec<(u64, bool)> = (1..=passes).map(|i| (i * STEP, false)).collect();
        assert_eq!(drives.borrow().ticks, ticks);
        let shim = owner.shim();
        assert_eq!(shim.clock_reads, passes);
        assert_eq!(readings(), shim.clock_reads);
        assert_eq!(shim.empty_epoll_waits, 1);
        // The wait and its spin, from the first drive's tick to that of the
        // first drive at its deadline.
        assert_eq!((shim.wait_ns, shim.spin_ns), (1_000_000, 1_000_000));
        // A zero timeout: one pass, whatever the tick.
        assert!(owner.epoll_wait(epfd, 8, 0).unwrap().is_empty());
        let shim = owner.shim();
        assert_eq!(shim.clock_reads, passes + 1);
        assert_eq!(shim.drives_service, passes + 1);
        assert_eq!((shim.wait_ns, shim.spin_ns), (1_000_000, 1_000_000));
    }

    #[test]
    fn every_drive_reads_the_clock_afresh_and_an_epoll_wait_drives_what_pushes_left_first() {
        let (mut owner, drives) = busy_counted(2);
        let epfd = owner.epoll_create().unwrap();
        let fd = owner
            .socket_create(libc::AF_INET, libc::SOCK_STREAM, 0)
            .unwrap();
        assert_eq!(
            owner.epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, Some((EPOLLOUT, 7))),
            Ok(0)
        );
        // Output a push left (it reported more work): the final flush
        // drives until one transmits less than its budget, three drives,
        // and the first drive takes the push's work.
        owner.push_work = true;
        owner.flush();
        assert!(!owner.push_work);
        // Without such work it drives nothing.
        owner.flush();
        assert_eq!(drives.borrow().flush, 3);
        // An epoll_wait with a push's work pending flushes nothing first:
        // its first service drive sends it.
        owner.push_work = true;
        let ready = owner.epoll_wait(epfd, 8, 1000).unwrap();
        assert_eq!(ready, [(EPOLLOUT | EPOLLHUP, 7)]);
        assert!(!owner.push_work);
        // Readings 1-3 the flush drives', 4 the service drive's (no reading
        // on entry): each drive its own, none a tick another drive took.
        assert_eq!(
            drives.borrow().ticks,
            [
                (STEP, true),
                (2 * STEP, true),
                (3 * STEP, true),
                (4 * STEP, false)
            ]
        );
        let shim = owner.shim();
        assert_eq!((shim.clock_reads, readings()), (4, 4));
        assert_eq!((shim.drives_flush, shim.drives_service), (3, 1));
        // The first drive found the events: no time from its tick.
        assert_eq!((shim.wait_ns, shim.spin_ns), (0, 0));
        // sync: one service drive and its reading.
        assert_eq!(owner.sync(), Ok(0));
        assert_eq!(drives.borrow().ticks.last(), Some(&(5 * STEP, false)));
        assert_eq!(owner.shim().clock_reads, 5);
        // The status file names the count.
        assert_eq!(owner.shim_status(0)["clock_reads"], 5);
    }

    #[test]
    fn idle_sleeps_until_the_networks_next_deadline_asked_once_and_never_while_a_push_left_work() {
        let (mut owner, drives) = busy(8, &[]);
        // A descriptor nothing makes readable: idle sleeps on it.
        let (quiet, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        drives.borrow_mut().wait = Some(quiet.as_raw_fd());
        let ms = std::time::Duration::from_millis;
        let asks = || drives.borrow().deadline_asks;
        // No timer, no deadline, no push: the longest sleep, the network
        // asked once.
        let start = std::time::Instant::now();
        owner.idle(None, None);
        assert!(start.elapsed() >= ms(9), "{:?}", start.elapsed());
        assert_eq!(asks(), 1);
        // The network's next deadline 2 ms ahead (a timer a drive or push
        // armed) ends the sleep there.
        drives.borrow_mut().deadline = Some(monotonic_ns() + 2_000_000);
        let start = std::time::Instant::now();
        owner.idle(None, None);
        let slept = start.elapsed();
        assert!(slept >= ms(1) && slept < ms(9), "{slept:?}");
        assert_eq!(asks(), 2);
        // The caller's deadline, earlier than the network's, ends it first.
        drives.borrow_mut().deadline = Some(monotonic_ns() + 1_000_000_000);
        let start = std::time::Instant::now();
        owner.idle(None, Some(monotonic_ns() + 2_000_000));
        let slept = start.elapsed();
        assert!(slept >= ms(1) && slept < ms(9), "{slept:?}");
        assert_eq!(asks(), 3);
        // Work due now (the network's current tick, or one past): no sleep.
        drives.borrow_mut().deadline = Some(0);
        let start = std::time::Instant::now();
        owner.idle(None, None);
        assert!(start.elapsed() < ms(5), "{:?}", start.elapsed());
        assert_eq!(asks(), 4);
        // A push that left work: no sleep, not even a clock read or an ask,
        // whatever the deadlines; the caller drives first.
        drives.borrow_mut().deadline = None;
        owner.push_work = true;
        let reads = owner.shim().clock_reads;
        let start = std::time::Instant::now();
        owner.idle(None, Some(monotonic_ns() + 1_000_000_000));
        assert!(start.elapsed() < ms(5), "{:?}", start.elapsed());
        assert_eq!((owner.shim().clock_reads, asks()), (reads, 4));
        // The drive that sends it clears it.
        assert_eq!(owner.sync(), Ok(0));
        assert!(!owner.push_pending());
        // Busy-polled (DPDK: no descriptor): no sleep and no ask, whatever
        // the network's deadline.
        drives.borrow_mut().wait = None;
        drives.borrow_mut().deadline = Some(monotonic_ns() + 1_000_000_000);
        let reads = owner.shim().clock_reads;
        let start = std::time::Instant::now();
        for _ in 0..100 {
            owner.idle(None, None);
        }
        assert!(start.elapsed() < ms(5), "{:?}", start.elapsed());
        assert_eq!((owner.shim().clock_reads, asks()), (reads, 4));
    }

    #[test]
    fn a_service_drive_drains_only_when_ntcp_reports_events_pending() {
        let (mut owner, drives) = busy(8, &[]);
        let set = |pending| drives.borrow_mut().pending = pending;
        let counts = || (drives.borrow().full, drives.borrow().drains);
        // Pending: each service drive drains.
        for _ in 0..3 {
            assert_eq!(owner.sync(), Ok(0));
        }
        assert_eq!(counts(), (3, 3));
        // Nothing pending: no drain, however many passes.
        set(Some(false));
        let epfd = owner.epoll_create().unwrap();
        assert!(owner.epoll_wait(epfd, 8, 0).unwrap().is_empty());
        for _ in 0..3 {
            assert_eq!(owner.sync(), Ok(0));
        }
        assert_eq!(counts(), (7, 3));
        // A read that left something to read drains before the drive.
        owner.read_left = true;
        assert_eq!(owner.sync(), Ok(0));
        assert_eq!(counts(), (8, 4));
        // A drive of a stopped network reports nothing: its events are
        // drained.
        set(None);
        drives.borrow_mut().stopped = true;
        let _ = owner.sync();
        assert_eq!(counts(), (9, 5));
    }

    /// A failing Busy engine: every drive fails with `error`, and
    /// is_stopped tells `stopped`.
    fn failing(error: fn() -> Error, stopped: bool) -> (Owner, Rc<RefCell<Drives>>) {
        let (owner, drives) = busy(8, &[]);
        let mut d = drives.borrow_mut();
        (d.pending, d.error, d.stopped) = (None, Some(error), stopped);
        drop(d);
        (owner, drives)
    }

    /// A close ntcp's maintenance refused (driver.rs, close_listener's arm),
    /// which it returns without stopping the network.
    fn invalid_state() -> Error {
        Error::Tcp(ntcp::EndpointError::Connection(ntcp::Error::InvalidState))
    }

    #[test]
    fn a_stopped_networks_drives_report_nothing_and_their_events_are_drained() {
        // Since ntcp 911b4d7 any error but Stopped and TimeWentBackwards
        // stops the network first: an invariant error and an ambiguous time
        // jump as much as a backend's.
        let backend = || Error::Backend(std::io::Error::other("the port went away"));
        let jump = || {
            Error::Tcp(ntcp::EndpointError::Connection(
                ntcp::Error::AmbiguousTimeJump,
            ))
        };
        let errors: [fn() -> Error; 4] = [|| Error::Stopped, backend, jump, invalid_state];
        for error in errors {
            let (mut owner, drives) = failing(error, true);
            assert!(!owner.stop_logged);
            // A service drive's events are drained.
            assert_eq!(owner.sync(), Ok(0));
            assert_eq!((drives.borrow().full, drives.borrow().drains), (1, 1));
            assert!(owner.stop_logged);
            // A flush stops at the first drive.
            owner.push_work = true;
            owner.flush();
            assert_eq!(drives.borrow().flush, 1);
        }
    }

    #[test]
    #[should_panic(
        expected = "the service drive failed and left the network running: native network has stopped"
    )]
    fn a_stopped_error_from_a_running_network_panics() {
        let (mut owner, _) = failing(|| Error::Stopped, false);
        let _ = owner.sync();
    }

    #[test]
    #[should_panic(
        expected = "the flush drive failed and left the network running: network time went backwards"
    )]
    fn time_that_went_backwards_panics() {
        let (mut owner, _) = failing(|| Error::TimeWentBackwards, false);
        owner.push_work = true;
        owner.flush();
    }

    #[test]
    #[should_panic(
        expected = "the service drive failed and left the network running: TCP: Connection(InvalidState)"
    )]
    fn a_service_drive_that_fails_and_leaves_the_network_running_panics() {
        let (mut owner, _) = failing(invalid_state, false);
        let _ = owner.sync();
    }

    #[test]
    #[should_panic(
        expected = "the flush drive failed and left the network running: TCP: Connection(InvalidState)"
    )]
    fn a_flush_drive_that_fails_and_leaves_the_network_running_panics() {
        let (mut owner, _) = failing(invalid_state, false);
        owner.push_work = true;
        owner.flush();
    }

    #[test]
    #[should_panic(
        expected = "the service drive failed and left the network running: packet backend: lost"
    )]
    fn a_backend_error_that_leaves_the_network_running_panics() {
        let (mut owner, _) = failing(|| Error::Backend(std::io::Error::other("lost")), false);
        let _ = owner.sync();
    }

    #[test]
    fn a_probe_changes_none_of_the_owners_clock_reads() {
        // The residence diagnostic reads the clock itself (monotonic_ns),
        // never through Owner::now: clock_reads, the readings and every
        // drive's tick are the same with a probe as without.
        let run = |probe: bool| {
            let (mut owner, drives) = busy_counted(2);
            if probe {
                owner.set_probe(Box::new(Recording(Rc::new(RefCell::new(Told::default())))));
            }
            let epfd = owner.epoll_create().unwrap();
            owner.push_work = true;
            owner.flush();
            assert!(owner.epoll_wait(epfd, 8, 1).unwrap().is_empty());
            assert_eq!(owner.sync(), Ok(0));
            let ticks = drives.borrow().ticks.clone();
            (owner.shim().clock_reads, readings(), ticks)
        };
        let without = run(false);
        assert!(without.0 > 1000, "{}", without.0);
        assert_eq!(run(true), without);
    }

    #[test]
    fn with_a_probe_between_drive_and_drain_every_service_drive_drains() {
        // The residence diagnostic's probe drains timestamps after the drive,
        // which may queue events the drive's report does not show.
        let (mut owner, drives) = busy(8, &[]);
        drives.borrow_mut().pending = Some(false);
        owner.set_probe(Box::new(Recording(Rc::new(RefCell::new(Told::default())))));
        for _ in 0..3 {
            assert_eq!(owner.sync(), Ok(0));
        }
        assert_eq!((drives.borrow().full, drives.borrow().drains), (3, 3));
    }

    #[test]
    fn a_reused_descriptor_starts_unregistered() {
        let (mut owner, _) = busy(8, &[]);
        let epfd = owner.epoll_create().unwrap();
        let fd = owner
            .socket_create(libc::AF_INET, libc::SOCK_STREAM, 0)
            .unwrap();
        assert_eq!(
            owner.epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, Some((EPOLLOUT, 1))),
            Ok(0)
        );
        assert_eq!(owner.close(fd), Ok(0));
        // Linux's lowest free descriptor: the same one, a new socket.
        let again = owner
            .socket_create(libc::AF_INET, libc::SOCK_STREAM, 0)
            .unwrap();
        assert_eq!(again, fd);
        assert!(owner.epoll_wait(epfd, 8, 0).unwrap().is_empty());
        assert_eq!(
            owner.epoll_ctl(epfd, libc::EPOLL_CTL_MOD, again, Some((EPOLLOUT, 2))),
            Err(libc::ENOENT)
        );
        assert_eq!(
            owner.epoll_ctl(epfd, libc::EPOLL_CTL_ADD, again, Some((EPOLLOUT, 2))),
            Ok(0)
        );
        assert_eq!(
            owner.epoll_wait(epfd, 8, 0).unwrap(),
            [(EPOLLOUT | EPOLLHUP, 2)]
        );
    }

    #[test]
    #[should_panic(expected = "an epoll registration of descriptor 1 outlived its socket")]
    fn a_registration_left_for_a_reused_descriptor_panics() {
        let (mut owner, _) = busy(8, &[]);
        let epfd = owner.epoll_create().unwrap();
        let fd = owner
            .socket_create(libc::AF_INET, libc::SOCK_STREAM, 0)
            .unwrap();
        assert_eq!(
            owner.epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, Some((EPOLLOUT, 1))),
            Ok(0)
        );
        // A bug of the shim: the descriptor is given again, to a new socket,
        // without close's unregistering it.
        owner.descriptors[fd as usize] = Some(Descriptor::Socket(Socket::new(false)));
        owner.generations[fd as usize] += 1;
        let _ = owner.epoll_wait(epfd, 8, 0);
    }

    /// A handle of ntcp's identity: an instance, a slot and a generation.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Id {
        instance: u64,
        slot: usize,
        generation: u64,
    }

    impl Handle for Id {
        fn slot(&self) -> usize {
            self.slot
        }
    }

    #[test]
    fn an_id_finds_its_descriptor_only_while_its_slot_holds_it() {
        let id = |slot, generation| Id {
            instance: 3,
            slot,
            generation,
        };
        let mut slots = Slots::new();
        slots.insert(id(5, 1), 40);
        slots.insert(id(0, 1), 41);
        assert_eq!(
            (slots.get(id(5, 1)), slots.get(id(0, 1))),
            (Some(40), Some(41))
        );
        // Another generation or instance of the slot finds nothing.
        assert_eq!(slots.get(id(5, 2)), None);
        assert_eq!(
            slots.get(Id {
                instance: 4,
                ..id(5, 1)
            }),
            None
        );
        assert_eq!(slots.get(id(7, 1)), None);
        assert_eq!(slots.remove(id(5, 2)), None);
        assert_eq!(slots.remove(id(5, 1)), Some(40));
        // The slot given again: the old id finds nothing, the new one its own.
        slots.insert(id(5, 2), 40);
        assert_eq!((slots.get(id(5, 1)), slots.get(id(5, 2))), (None, Some(40)));
        let mut held: Vec<Fd> = slots.descriptors().collect();
        held.sort();
        assert_eq!(held, [40, 41]);
    }

    #[test]
    #[should_panic(expected = "which the shim still holds")]
    fn an_id_given_a_slot_the_shim_holds_panics() {
        let mut slots = Slots::new();
        let first = Id {
            instance: 3,
            slot: 2,
            generation: 1,
        };
        slots.insert(first, 10);
        slots.insert(
            Id {
                generation: 2,
                ..first
            },
            11,
        );
    }

    #[test]
    fn a_timed_epoll_wait_with_nothing_ready_spins_until_its_timeout() {
        let (mut owner, drives) = busy(8, &[]);
        let epfd = owner.epoll_create().unwrap();
        let start = std::time::Instant::now();
        assert!(owner.epoll_wait(epfd, 8, 20).unwrap().is_empty());
        let elapsed = start.elapsed().as_nanos() as u64;
        let shim = owner.shim();
        assert_eq!(shim.empty_epoll_waits, 1);
        assert!(
            shim.wait_ns >= 20_000_000 && shim.wait_ns <= elapsed,
            "{shim:?}, {elapsed} ns"
        );
        // From the first drive on: all but the flush (none) and that drive's
        // start.
        assert!(
            shim.spin_ns >= 19_000_000 && shim.spin_ns <= shim.wait_ns,
            "{shim:?}"
        );
        // Busy-polled: a full drive per pass, each an empty poll.
        let drives = drives.borrow();
        assert!(drives.full >= 2, "{} drives", drives.full);
        assert_eq!(shim.drives_service, drives.full);
        assert_eq!(shim.polls_empty(), drives.full);
        assert_eq!(shim.received_per_drive.iter().sum::<u64>(), drives.full);
        assert_eq!((shim.drives_flush, drives.flush), (0, 0));
    }

    #[test]
    fn every_epoll_wait_returns_only_its_own_events_in_the_same_storage() {
        let (mut owner, _) = busy(8, &[]);
        let epfd = owner.epoll_create().unwrap();
        let fds: Vec<i32> = (0..3)
            .map(|data| {
                let fd = owner
                    .socket_create(libc::AF_INET, libc::SOCK_STREAM, 0)
                    .unwrap();
                assert_eq!(
                    owner.epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, Some((EPOLLOUT, data))),
                    Ok(0)
                );
                fd
            })
            .collect();
        let ready = owner.epoll_wait(epfd, 8, 0).unwrap();
        assert_eq!(ready, [0u64, 1, 2].map(|data| (EPOLLOUT | EPOLLHUP, data)));
        let storage = ready.as_ptr();
        for &fd in &fds[..2] {
            assert_eq!(owner.epoll_ctl(epfd, libc::EPOLL_CTL_DEL, fd, None), Ok(0));
        }
        // Fewer events than the last wait's, none of them left over.
        let ready = owner.epoll_wait(epfd, 8, 0).unwrap();
        assert_eq!(ready, [(EPOLLOUT | EPOLLHUP, 2)]);
        assert_eq!(ready.as_ptr(), storage);
        // At most max, the rest on the next wait.
        assert_eq!(
            owner.epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fds[0], Some((EPOLLOUT, 0))),
            Ok(0)
        );
        assert_eq!(owner.epoll_wait(epfd, 1, 0).unwrap().len(), 1);
        assert_eq!(owner.epoll_wait(epfd, 8, 0).unwrap().len(), 2);
        assert!(owner.epoll_wait(epfd, 8, 0).unwrap().as_ptr() == storage);
        let shim = owner.shim();
        assert_eq!(shim.epoll_waits(), 5);
        assert_eq!(shim.events_per_wait[..3], [2, 2, 1]);
    }

    #[test]
    fn an_epoll_wait_whose_first_drive_finds_events_does_not_spin() {
        let (mut owner, drives) = busy(8, &[]);
        let epfd = owner.epoll_create().unwrap();
        // A fresh socket is EPOLLOUT at once, and level-triggered stays so.
        let fd = owner
            .socket_create(libc::AF_INET, libc::SOCK_STREAM, 0)
            .unwrap();
        assert_eq!(
            owner.epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, Some((EPOLLOUT, 7))),
            Ok(0)
        );
        for _ in 0..100 {
            let ready = owner.epoll_wait(epfd, 8, 1000).unwrap();
            assert_eq!(ready, [(EPOLLOUT | EPOLLHUP, 7)]);
        }
        let shim = owner.shim();
        assert_eq!(shim.epoll_waits(), 100);
        assert_eq!(shim.spin_ns, 0, "{shim:?}");
        // A wait runs from its first drive's tick (no reading on entry),
        // which ends it here: no time either.
        assert_eq!(shim.wait_ns, 0, "{shim:?}");
        // One full drive a wait, no flush.
        assert_eq!((shim.drives_service, drives.borrow().full), (100, 100));
        assert_eq!((shim.drives_flush, drives.borrow().flush), (0, 0));
        // Idle time outside the waits is neither waiting nor spinning.
        let waited = shim.wait_ns;
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(owner.epoll_wait(epfd, 8, 0).unwrap().len(), 1);
        let shim = owner.shim();
        assert_eq!(shim.spin_ns, 0, "{shim:?}");
        assert!(shim.wait_ns - waited < 10_000_000, "{shim:?}");
    }

    #[test]
    fn drives_are_counted_by_kind_and_empty_polls_apart() {
        let (mut owner, drives) = busy(2, &[3, 0, 1]);
        // Three full drives (syncs), the first and third receive packets.
        for _ in 0..3 {
            assert_eq!(owner.sync(), Ok(0));
        }
        let shim = owner.shim();
        assert_eq!(
            (shim.drives_service, shim.polls_empty()),
            (3, 1),
            "{shim:?}"
        );
        // Not epoll_waits: no time waited.
        assert_eq!((shim.wait_ns, shim.spin_ns), (0, 0));
        // listen on a named port ntcp holds drives with the flush budget
        // once per connection it may release, plus one, then gives up.
        let fd = owner
            .socket_create(libc::AF_INET, libc::SOCK_STREAM, 0)
            .unwrap();
        assert_eq!(
            owner.bind(fd, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 7000)),
            Ok(0)
        );
        assert_eq!(owner.listen(fd, 1), Err(libc::EADDRINUSE));
        let shim = owner.shim();
        assert_eq!(
            (shim.drives_flush, drives.borrow().flush),
            (3, 3),
            "{shim:?}"
        );
        assert_eq!((shim.drives_service, drives.borrow().full), (3, 3));
    }

    #[test]
    fn received_counts_fall_in_their_buckets() {
        let named = |received: usize| RECEIVE_BUCKETS[usize::from(RECEIVE_BUCKET[received])].1;
        for (received, bucket) in [
            (0, "0"),
            (1, "1"),
            (2, "2-3"),
            (3, "2-3"),
            (4, "4-7"),
            (7, "4-7"),
            (8, "8-15"),
            (15, "8-15"),
            (16, "16-31"),
            (31, "16-31"),
            (32, "32-64"),
            (64, "32-64"),
            (65, "65-128"),
            (MAX_WORK_BUDGET_RECEIVE, "65-128"),
        ] {
            assert_eq!(named(received), bucket, "{received}");
        }
        assert_eq!(receive_bucket_count(32), 7);
        assert_eq!(receive_bucket_count(64), 7);
        assert_eq!(receive_bucket_count(65), 8);
        assert_eq!(receive_bucket_count(128), 8);
        // Every count from none to the maximum budget lies in its bucket, and
        // the buckets follow on from each other; above the maximum there is
        // none.
        let mut first = 0;
        for (index, &(most, name)) in RECEIVE_BUCKETS.iter().enumerate() {
            for received in first..=most {
                assert_eq!(
                    usize::from(RECEIVE_BUCKET[received]),
                    index,
                    "{received} in {name}"
                );
            }
            first = most + 1;
        }
        assert_eq!(first, RECEIVE_BUCKET.len());
        assert_eq!(RECEIVE_BUCKET.get(MAX_WORK_BUDGET_RECEIVE + 1), None);
    }

    #[test]
    fn full_drives_are_counted_by_the_frames_they_received() {
        let (mut owner, drives) = busy(2, &[0, 1, 3, 64, 5, 0, 32, 31, 8]);
        // The fourth sync's drive receives its whole budget and drives
        // again (5): ten drives, the ninth sync's the tenth, which receives
        // nothing.
        for _ in 0..9 {
            assert_eq!(owner.sync(), Ok(0));
        }
        let shim = owner.shim();
        assert_eq!(
            shim.received_per_drive,
            [3, 1, 1, 1, 1, 1, 2, 0],
            "{shim:?}"
        );
        assert_eq!(
            (shim.drives_service, shim.polls_empty()),
            (10, 3),
            "{shim:?}"
        );
        // Drives with the flush budget receive nothing and count in no
        // bucket (listen on a port ntcp holds: three of them).
        let fd = owner
            .socket_create(libc::AF_INET, libc::SOCK_STREAM, 0)
            .unwrap();
        assert_eq!(
            owner.bind(fd, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 7000)),
            Ok(0)
        );
        assert_eq!(owner.listen(fd, 1), Err(libc::EADDRINUSE));
        assert_eq!(drives.borrow().flush, 3);
        assert_eq!(owner.shim().received_per_drive, shim.received_per_drive);
        assert_eq!(owner.shim().transmitted_per_flush_drive[0], 3);
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn a_drive_that_received_more_than_its_budget_is_refused_loudly() {
        let (mut owner, _) = busy(2, &[crate::config::DEFAULT_WORK_BUDGET_RECEIVE + 1]);
        let _ = owner.sync();
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn a_drive_above_work_budget_receive_32_is_refused_loudly() {
        let settings = crate::config::Settings {
            work_budget_receive: 32,
            ..Default::default()
        };
        let (mut owner, _) = busy_with(2, &[33], settings);
        let _ = owner.sync();
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn a_drive_above_work_budget_receive_128_is_refused_loudly() {
        let settings = crate::config::Settings {
            work_budget_receive: 128,
            ..Default::default()
        };
        let (mut owner, _) = busy_with(2, &[129], settings);
        let _ = owner.sync();
    }

    thread_local! {
        /// The TSC an owner's `test_tsc` reads, which a test sets.
        static TEST_TSC: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    fn test_tsc() -> u64 {
        TEST_TSC.with(std::cell::Cell::get)
    }

    #[test]
    fn a_busy_polled_owners_calls_serve_from_200_us_after_a_service_and_others_never() {
        let default = crate::config::DEFAULT_RECEIVE_GAP_NS;
        // 200 µs of a 3 GHz TSC, and the configured trial bounds.
        assert_eq!(Owner::receive_gap(false, 3_000_000_000, default), 600_000);
        assert_eq!(Owner::receive_gap(false, 2_100_000_000, default), 420_000);
        assert_eq!(Owner::receive_gap(false, 3_000_000_000, 100_000), 300_000);
        assert_eq!(Owner::receive_gap(false, 3_000_000_000, 400_000), 1_200_000);
        assert_eq!(Owner::receive_gap(true, 3_000_000_000, default), u64::MAX);
        // From the gap on, never before it; a TSC behind the last is no
        // time, and a gap of u64::MAX never passes.
        assert!(!receive_due(1_599_999, 1_000_000, 600_000));
        assert!(receive_due(1_600_000, 1_000_000, 600_000));
        assert!(!receive_due(999_999, 1_000_000, 1));
        assert!(!receive_due(u64::MAX - 1, 0, u64::MAX));
    }

    #[test]
    fn reads_and_writes_without_a_wait_serve_each_time_200_us_passed_never_more_often() {
        const GAP: u64 = 600_000;
        // 70 frames on the ring at each call: a call that serves takes them
        // in two drives (64 and 6), one that does not leaves them queued.
        const QUEUED: usize = 70;
        // The pass's service receives nothing.
        let (mut owner, drives) = busy(2, &[0]);
        owner.cycles = test_tsc;
        owner.receive_gap = Owner::receive_gap(false, 3_000_000_000, owner.receive_gap_ns);
        assert_eq!(owner.receive_gap, GAP);
        let fd = owner
            .socket_create(libc::AF_INET, libc::SOCK_STREAM, 0)
            .unwrap();
        let mut buffer = [0u8; 8];
        let mut call = |owner: &mut Owner, write: bool| {
            if write {
                assert_eq!(owner.write(fd, &[b"x"]), Err(libc::ENOTCONN));
            } else {
                assert_eq!(owner.read_one(fd, &mut buffer), Err(libc::ENOTCONN));
            }
        };
        // Before the first service no gap runs: no drive.
        TEST_TSC.with(|tsc| tsc.set(5 * GAP));
        drives.borrow_mut().ring = QUEUED;
        call(&mut owner, true);
        call(&mut owner, false);
        assert_eq!((drives.borrow().full, owner.poll_gap.count), (0, 0));
        assert_eq!(drives.borrow().ring, QUEUED);
        drives.borrow_mut().ring = 0;
        // The pass's service, then the app's calls at these TSCs since it,
        // with no epoll_wait: (TSC, a write or a read, serves).
        let start = 1 << 40;
        TEST_TSC.with(|tsc| tsc.set(start));
        assert_eq!(owner.sync(), Ok(0));
        assert_eq!((drives.borrow().full, drives.borrow().drains), (1, 1));
        let script = [
            (1, true, false),
            (GAP - 1, false, false),
            (GAP - 1, true, false),
            (GAP, true, true),
            (GAP + 1, false, false),
            (2 * GAP - 1, true, false),
            (2 * GAP, false, true),
            (2 * GAP, true, false),
            (5 * GAP + 7, true, true),
            // A TSC behind the last service's (another CPU's): no time.
            (5 * GAP + 6, false, false),
            (6 * GAP + 6, true, false),
            (6 * GAP + 7, false, true),
            (6 * GAP + 8, true, false),
        ];
        let (mut served, mut last) = (0, start);
        for (since, write, serves) in script {
            let now = start + since;
            TEST_TSC.with(|tsc| tsc.set(now));
            drives.borrow_mut().ring = QUEUED;
            call(&mut owner, write);
            served += u64::from(serves);
            if serves {
                last = now;
            }
            // Two drives per serving call, which empty the ring, their events
            // drained into the ready lists for the next wait, and a poll gap
            // ended there; none otherwise.
            let seen = drives.borrow();
            let left = if serves { 0 } else { QUEUED };
            assert_eq!(seen.ring, left, "{since} {write}");
            assert_eq!(
                (seen.full, seen.flush, seen.drains),
                (1 + 2 * served, 0, 1 + served),
                "{since} {write}"
            );
            assert_eq!(owner.poll_gap.last, Some(last), "{since} {write}");
            assert_eq!(owner.poll_gap.count, served, "{since} {write}");
        }
        assert_eq!(served, 4);
        // The gaps the calls ended: from the service to the first, and
        // between theirs.
        assert_eq!(owner.poll_gap.sum, 6 * GAP + 7);
        assert_eq!(owner.poll_gap.max_since_read, 3 * GAP + 7);
        // Counted as full drives: the service's empty one, and four calls'
        // full one and 6-frame one each.
        let shim = owner.shim();
        assert_eq!(shim.drives_service, 9);
        assert_eq!(
            shim.received_per_drive,
            [1, 0, 0, 4, 0, 0, 4, 0],
            "{shim:?}"
        );
        // The next wait drives as before: its service's gap starts anew.
        drives.borrow_mut().ring = 0;
        let epfd = owner.epoll_create().unwrap();
        TEST_TSC.with(|tsc| tsc.set(start + 7 * GAP));
        assert!(owner.epoll_wait(epfd, 8, 0).unwrap().is_empty());
        assert_eq!(owner.poll_gap.last, Some(start + 7 * GAP));
        assert_eq!(drives.borrow().full, 10);
    }

    #[test]
    fn a_calls_service_drives_until_the_ring_is_empty_up_to_the_service_budget() {
        const GAP: u64 = 600_000;
        let full = crate::config::DEFAULT_WORK_BUDGET_RECEIVE;
        let (mut owner, drives) = busy(2, &[0]);
        owner.cycles = test_tsc;
        owner.receive_gap = Owner::receive_gap(false, 3_000_000_000, owner.receive_gap_ns);
        let fd = owner
            .socket_create(libc::AF_INET, libc::SOCK_STREAM, 0)
            .unwrap();
        let mut buffer = [0u8; 8];
        let start = 1 << 40;
        TEST_TSC.with(|tsc| tsc.set(start));
        assert_eq!(owner.sync(), Ok(0));
        assert_eq!(drives.borrow().full, 1);
        // 200 frames queued, short of the gap: none received.
        drives.borrow_mut().ring = 200;
        TEST_TSC.with(|tsc| tsc.set(start + GAP - 1));
        assert_eq!(owner.read_one(fd, &mut buffer), Err(libc::ENOTCONN));
        assert_eq!(owner.write(fd, &[b"x"]), Err(libc::ENOTCONN));
        assert_eq!((drives.borrow().full, drives.borrow().ring), (1, 200));
        // At the gap a read takes all 200 in four drives (64, 64, 64, 8):
        // the fourth received less than its budget, and the ring is empty.
        TEST_TSC.with(|tsc| tsc.set(start + GAP));
        assert_eq!(owner.read_one(fd, &mut buffer), Err(libc::ENOTCONN));
        assert_eq!(3 * full + 8, 200);
        assert_eq!((drives.borrow().full, drives.borrow().ring), (5, 0));
        assert_eq!(drives.borrow().drains, 2);
        assert_eq!(owner.shim().received_per_drive, [1, 0, 0, 0, 1, 0, 3, 0]);
        // 400 queued: a write a gap later stops at receive_budget,
        // after the fifth full drive brings it to 320, past 300; the fifth
        // reported more work and 80 frames stay on the ring.
        drives.borrow_mut().ring = 400;
        TEST_TSC.with(|tsc| tsc.set(start + 2 * GAP));
        assert_eq!(owner.write(fd, &[b"x"]), Err(libc::ENOTCONN));
        assert_eq!(5 * full, 320);
        assert_eq!((drives.borrow().full, drives.borrow().ring), (10, 80));
        assert_eq!(drives.borrow().drains, 3);
        assert_eq!(owner.shim().received_per_drive, [1, 0, 0, 0, 1, 0, 8, 0]);
        assert_eq!(owner.shim().drives_service, 10);
        assert_eq!(owner.poll_gap.count, 2);
        // The next wait takes the rest: 64, then 16.
        let epfd = owner.epoll_create().unwrap();
        assert!(owner.epoll_wait(epfd, 8, 0).unwrap().is_empty());
        assert_eq!((drives.borrow().full, drives.borrow().ring), (12, 0));
    }

    #[test]
    fn a_wait_drives_again_while_the_ring_fills_the_budget_up_to_the_service_budget() {
        let full = crate::config::DEFAULT_WORK_BUDGET_RECEIVE;
        let (mut owner, drives) = busy(2, &[full, full, full, full, full, full, 3]);
        let epfd = owner.epoll_create().unwrap();
        // The first wait's drives receive their whole budget each, until
        // the fifth brings the service to 320 frames, past 300: five drives,
        // and the sixth full ring waits for the next wait.
        assert!(owner.epoll_wait(epfd, 8, 0).unwrap().is_empty());
        assert_eq!(5 * full, 320);
        assert_eq!(drives.borrow().full, 5);
        // The next wait drains the sixth and stops at the seventh, which
        // received less than its budget (no more work).
        assert!(owner.epoll_wait(epfd, 8, 0).unwrap().is_empty());
        assert_eq!(drives.borrow().full, 7);
        // An empty ring: one drive.
        assert!(owner.epoll_wait(epfd, 8, 0).unwrap().is_empty());
        assert_eq!(drives.borrow().full, 8);
        let shim = owner.shim();
        assert_eq!(
            shim.received_per_drive,
            [1, 0, 1, 0, 0, 0, 6, 0],
            "{shim:?}"
        );
        assert_eq!((shim.drives_service, shim.empty_epoll_waits), (8, 3));
    }

    #[test]
    fn work_budget_receive_above_rx_burst_max_continues_on_full_burst_with_more_work() {
        // With work_budget_receive = 128, a fast-path drive with unread data
        // returns after one RX_BURST_MAX (64) burst with more_work = true;
        // serve() must continue until receive_budget (300 and 600) is reached.
        for (receive_budget, want_drives) in [(300, 5), (600, 10)] {
            let settings = crate::config::Settings {
                receive_budget,
                work_budget_receive: 128,
                ..Default::default()
            };
            let arrivals = vec![ntcp_io::RX_BURST_MAX; want_drives + 2];
            let (mut owner, drives) = busy_with(2, &arrivals, settings);
            drives.borrow_mut().more_work = vec![true; arrivals.len()].into();
            assert_eq!(owner.sync(), Ok(0));
            assert_eq!(drives.borrow().full, want_drives as u64);
            assert_eq!(drives.borrow().receive_budgets, vec![128; want_drives]);
            assert_eq!(drives.borrow().more_work.len(), 2);
        }

        // A 64-frame drive with more_work = false ends the service at once.
        let settings = crate::config::Settings {
            receive_budget: 300,
            work_budget_receive: 128,
            ..Default::default()
        };
        let (mut owner, drives) = busy_with(2, &[64, 64], settings);
        drives.borrow_mut().more_work = vec![false, true].into();
        assert_eq!(owner.sync(), Ok(0));
        assert_eq!(drives.borrow().full, 1);
        assert_eq!(drives.borrow().more_work.len(), 1);

        // The default (work_budget_receive = 64, receive_budget = 300) still
        // takes five 64-frame drives (320 >= 300) and stops on more_work = false
        // or on fewer than 64 frames.
        let (mut owner, drives) = busy(2, &[64, 64, 64, 64, 64, 64, 64]);
        assert_eq!(owner.sync(), Ok(0));
        assert_eq!(drives.borrow().full, 5);
        drives.borrow_mut().more_work = vec![false, true].into();
        assert_eq!(owner.sync(), Ok(0));
        assert_eq!(drives.borrow().full, 6);
        let (mut owner, drives) = busy(2, &[63, 64]);
        drives.borrow_mut().more_work = vec![true, true].into();
        assert_eq!(owner.sync(), Ok(0));
        assert_eq!(drives.borrow().full, 1);
    }

    #[test]
    fn configured_settings_drive_the_owners_budgets_gap_and_receive_buckets() {
        // work_budget_receive = 32, receive_budget = 150, receive_gap_ns = 100_000:
        // 200 frames on the ring stops after 5 drives (160 >= 150), leaving 40.
        let low = crate::config::Settings {
            receive_gap_ns: 100_000,
            receive_budget: 150,
            work_budget_receive: 32,
            tx_flush_threshold: Some(4),
        };
        let (mut owner, drives) = busy_with(2, &[], low);
        owner.cycles = test_tsc;
        owner.receive_gap = Owner::receive_gap(false, 3_000_000_000, owner.receive_gap_ns);
        assert_eq!(owner.receive_gap, 300_000);
        assert_eq!(
            owner.settings_status(4),
            serde_json::json!({
                "receive_gap_ns": 100_000,
                "receive_budget": 150,
                "work_budget_receive": 32,
                "tx_flush_threshold": 4,
            })
        );
        drives.borrow_mut().ring = 200;
        let start = 1 << 40;
        TEST_TSC.with(|tsc| tsc.set(start));
        assert_eq!(owner.sync(), Ok(0));
        assert_eq!((drives.borrow().full, drives.borrow().ring), (5, 40));
        assert_eq!(drives.borrow().receive_budgets, [32; 5]);
        let received = owner.shim_status(0)["received_per_drive"].clone();
        assert_eq!(
            received,
            serde_json::json!({"0": 0, "1": 0, "2-3": 0, "4-7": 0, "8-15": 0,
                               "16-31": 0, "32-64": 5})
        );
        assert_eq!(received.get("65-128"), None);
        // A call serves at the configured 100 us gap (300_000 cycles at 3 GHz).
        let fd = owner
            .socket_create(libc::AF_INET, libc::SOCK_STREAM, 0)
            .unwrap();
        TEST_TSC.with(|tsc| tsc.set(start + 299_999));
        assert_eq!(owner.write(fd, &[b"x"]), Err(libc::ENOTCONN));
        assert_eq!(drives.borrow().ring, 40);
        TEST_TSC.with(|tsc| tsc.set(start + 300_000));
        assert_eq!(owner.write(fd, &[b"x"]), Err(libc::ENOTCONN));
        assert_eq!((drives.borrow().full, drives.borrow().ring), (7, 0));

        // work_budget_receive = 128, receive_budget = 600: 700 frames takes
        // 5 full drives (640 >= 600), leaving 60; the eighth bucket "65-128"
        // appears in both final status and snapshots.
        let high = crate::config::Settings {
            receive_gap_ns: 400_000,
            receive_budget: 600,
            work_budget_receive: 128,
            tx_flush_threshold: Some(16),
        };
        let (mut owner, drives) = busy_with(2, &[], high);
        let path = std::env::temp_dir().join(format!(
            "ntcp-owner-settings-128-{}.json",
            std::process::id()
        ));
        let (status, mut writer) = status::Status::unstarted(
            path.clone(),
            Default::default(),
            &[Ipv4Addr::LOCALHOST],
            None,
        )
        .unwrap();
        let request = status.request_path();
        owner.answerer = Some(status.answerer(0).unwrap());
        drives.borrow_mut().ring = 700;
        std::fs::write(&request, "snap").unwrap();
        writer.step(true, 0).unwrap();
        assert_eq!(owner.sync(), Ok(0));
        assert!(writer.step(false, 0).unwrap());
        assert_eq!((drives.borrow().full, drives.borrow().ring), (5, 60));
        assert_eq!(drives.borrow().receive_budgets, [128; 5]);
        let expected = serde_json::json!({"0": 0, "1": 0, "2-3": 0, "4-7": 0, "8-15": 0,
                                          "16-31": 0, "32-64": 0, "65-128": 5});
        assert_eq!(owner.shim_status(0)["received_per_drive"], expected);
        let file: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        // The snapshot answered on the first drive of the service.
        assert_eq!(
            file["members"][0]["snapshot"]["shim"]["received_per_drive"],
            serde_json::json!({"0": 0, "1": 0, "2-3": 0, "4-7": 0, "8-15": 0,
                               "16-31": 0, "32-64": 0, "65-128": 1})
        );
        std::fs::remove_file(request).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn event_counts_fall_in_their_buckets() {
        let named = |events: usize| EVENT_BUCKETS[event_bucket(events)].1;
        for (events, bucket) in [
            (1, "1"),
            (2, "2"),
            (3, "3"),
            (4, "4"),
            (5, "5-8"),
            (8, "5-8"),
            (9, "9-16"),
            (16, "9-16"),
            (17, "17+"),
            (EVENT_BATCH, "17+"),
            (usize::MAX, "17+"),
        ] {
            assert_eq!(named(events), bucket, "{events}");
        }
        let shim = Shim {
            events_per_wait: [1, 2, 3, 4, 5, 6, 7],
            ..Default::default()
        };
        assert_eq!(shim.epoll_waits(), 28);
    }

    #[test]
    fn linger_keeps_its_time_when_cleared_and_a_negative_time_is_unbounded() {
        let linger = Linger::DEFAULT;
        assert_eq!(linger.get(), [0, 0]);
        assert!(!linger.aborts());
        assert_eq!(linger.wait_ns(), None);
        let linger = linger.set(1, 0);
        assert_eq!(linger.get(), [1, 0]);
        assert!(linger.aborts());
        assert_eq!(linger.wait_ns(), None);
        // Any nonzero l_onoff turns it on.
        let linger = linger.set(7, 5);
        assert_eq!(linger.get(), [1, 5]);
        assert!(!linger.aborts());
        assert_eq!(linger.wait_ns(), Some(Some(5_000_000_000)));
        let linger = linger.set(0, 9);
        assert_eq!(linger.get(), [0, 5]);
        assert!(!linger.aborts());
        assert_eq!(linger.wait_ns(), None);
        assert_eq!(linger.set(1, i32::MAX).get(), [1, i32::MAX]);
        let unbounded = linger.set(1, -1);
        assert_eq!(unbounded.seconds, None);
        assert_eq!(unbounded.wait_ns(), Some(None));
        // 9223372036854775 = 0x0020_C49B_A5E3_53F7, truncated to an int.
        assert_eq!(unbounded.get(), [1, 0xA5E3_53F7u32 as i32]);
        assert_eq!(unbounded.set(0, 3).get(), [0, 0xA5E3_53F7u32 as i32]);
        assert!(!unbounded.aborts());
    }

    #[test]
    fn buffer_requests_are_clamped_floored_and_doubled_as_linux_does() {
        use Direction::{Receive, Send};
        // What Linux 6.12 x86-64 gives with rmem_max = wmem_max = 212992
        // (getsockopt after setsockopt, run in a network namespace).
        for (value, rcvbuf, sndbuf) in [
            (0, 2304, 4608),
            (1, 2304, 4608),
            (1000, 2304, 4608),
            (1152, 2304, 4608),
            (2304, 4608, 4608),
            (65536, 131072, 131072),
            (212992, 425984, 425984),
            (2 << 20, 425984, 425984),
            (i32::MAX, 425984, 425984),
            (-1, 425984, 425984),
            (i32::MIN, 425984, 425984),
        ] {
            assert_eq!(BUFFERS.memory(Receive, value), rcvbuf, "SO_RCVBUF {value}");
            assert_eq!(BUFFERS.memory(Send, value), sndbuf, "SO_SNDBUF {value}");
            // ntcp's receive window is half the memory (the clamped request,
            // undoubled), its send limit all of it; getsockopt reports the
            // memory again.
            let (receive, send) = (BUFFERS.size(Receive, value), BUFFERS.size(Send, value));
            assert_eq!((receive, send), (rcvbuf as usize / 2, sndbuf as usize));
            assert_eq!(SocketBuffers::reported(Receive, receive), rcvbuf as i32);
            assert_eq!(SocketBuffers::reported(Send, send), sndbuf as i32);
        }
        // 212992 is a 212992-byte window (scale 2) and 425984 bytes to send.
        assert_eq!(BUFFERS.size(Receive, 2 << 20), 212992);
        assert_eq!(BUFFERS.size(Send, 2 << 20), 425984);
        assert_eq!(status::window_scale(BUFFERS.size(Receive, 212992)), 2);
        // Negative control: a doubled receive size would offer scale 3.
        assert_eq!(status::window_scale(425984), 3);
        // Unlocked, the live sizes go back the same way: ntcp's 64 KiB
        // initial window is 128 KiB of memory, its 64 KiB send limit 64 KiB.
        assert_eq!(SocketBuffers::reported(Receive, 65536), 131072);
        assert_eq!(SocketBuffers::reported(Send, 65536), 65536);
        // Each direction has its own maximum (and floor).
        let apart = SocketBuffers {
            rmem_max: 1 << 20,
            wmem_max: 4096,
            ..BUFFERS
        };
        assert_eq!(apart.memory(Receive, 4 << 20), 2 << 20);
        assert_eq!(apart.memory(Send, 4 << 20), 8192);
        // A maximum past INT_MAX / 2 stops there, so that the double is an
        // int (sock.c:1326, :964).
        let huge = SocketBuffers {
            rmem_max: i32::MAX as u32,
            wmem_max: i32::MAX as u32,
            ..BUFFERS
        };
        assert_eq!(huge.memory(Receive, -1), (i32::MAX as u32 / 2) * 2);
        assert_eq!(huge.memory(Send, i32::MAX), (i32::MAX as u32 / 2) * 2);
        // Memory past INT_MAX is reported as INT_MAX.
        assert_eq!(SocketBuffers::reported(Receive, 65535 << 14), 2_147_450_880);
        assert_eq!(SocketBuffers::reported(Receive, 1 << 30), i32::MAX);
        assert_eq!(SocketBuffers::reported(Send, usize::MAX), i32::MAX);
        assert_eq!(Direction::of(libc::SO_SNDBUF), Some(Send));
        assert_eq!(Direction::of(libc::SO_RCVBUF), Some(Receive));
        assert_eq!(Direction::of(libc::SO_RCVBUFFORCE), None);
    }
}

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
//! EPOLLET one is reported once per event. Every read re-arms Readable,
//! so a read that leaves something to read has ntcp raise Readable for
//! its own sake: that event wakes no EPOLLET registration, which Linux
//! wakes for arrivals only. ntcp raises Readable on every arrival of data
//! or the peer's FIN, also while earlier data is unread, but at most once
//! per connection per drain: a read's own is drained before the next
//! drive, so that an arrival is never taken for it.
//!
//! Hybrid flush. A write that ntcp accepts is driven onto the wire at once
//! only if it is the first since the last flush; later writes only mark
//! the owner dirty, and epoll_wait, sync, shutdown and close flush a dirty
//! owner first. A round of writes to many connections thus costs two
//! transmit passes, not one per write. The owner counts how that goes
//! (`Shim`): the writes it deferred, the drives that took deferred writes
//! out, and how many events each epoll_wait returned. With "flush":
//! "immediate" in the configuration (a diagnostic) every accepted write is
//! driven at once and none is deferred.
//!
//! Shared flows. Every owner on the address is a member of its flows: a
//! packet a member receives for another member's flow is handed to that
//! member, and an owner that sleeps on its backend's descriptor also wakes
//! for handoffs (its wake eventfd).

use crate::config::Flush;
use crate::engine::Engine;
use crate::errno;
use ntcp_native::{
    BlockReason, ConnId, DriveReport, Error, Event, ListenerId, ReadOutcome, WorkBudget,
};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::ops::RangeInclusive;
use std::os::fd::{AsRawFd, OwnedFd};

/// Work per category in one drive of epoll_wait, sync and blocking calls.
const WORK_BUDGET: WorkBudget = WorkBudget::new(64, 64, 64, 64);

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
    /// Pending SO_ERROR (positive errno), 0 for none.
    error: i32,
    /// The last read left something to read: ntcp's next Readable is that
    /// read's own.
    read_left: bool,
    /// A read returned the end of the stream.
    eof: bool,
    /// shutdown(SHUT_RD): reads return 0.
    read_shut: bool,
    /// shutdown(SHUT_WR): writes fail with EPIPE.
    write_shut: bool,
    /// The connection ended (both FINs, a reset, a timeout, the network
    /// stopped).
    closed: bool,
    /// The epoll instances this socket is registered with.
    watchers: Vec<Fd>,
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
            error: 0,
            read_left: false,
            eof: false,
            read_shut: false,
            write_shut: false,
            closed: false,
            watchers: Vec::new(),
        }
    }

    fn take_error(&mut self) -> i32 {
        std::mem::take(&mut self.error)
    }
}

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

struct Registration {
    events: u32,
    data: u64,
    /// On the instance's ready list.
    queued: bool,
    /// EPOLLONESHOT reported; disabled until EPOLL_CTL_MOD.
    disabled: bool,
}

#[derive(Default)]
struct Epoll {
    registrations: HashMap<Fd, Registration>,
    /// Registered sockets that may be ready, each at most once (`queued`),
    /// in the order they were listed.
    ready: VecDeque<Fd>,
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

/// The shim's own counts of its hybrid flush, its epoll_waits and its
/// aborting closes, each only growing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Shim {
    /// The epoll_waits that returned events, by EVENT_BUCKETS of how many.
    pub events_per_wait: [u64; EVENT_BUCKETS.len()],
    /// The epoll_waits that returned none (their timeout passed).
    pub empty_epoll_waits: u64,
    /// Writes ntcp accepted that were not driven at once: not the first
    /// since the last flush, they marked the owner dirty (none with
    /// Flush::Immediate).
    pub deferred_writes: u64,
    /// Drives that found deferred writes pending and took them out: a
    /// flush (epoll_wait, sync, shutdown, close), or another drive that
    /// came first (a blocking call's, connect's, listen's).
    pub deferred_flushes: u64,
    /// Closes with SO_LINGER on and a zero time that aborted their
    /// connection (a reset, not a FIN).
    pub aborts: u64,
}

impl Shim {
    /// The epoll_waits that returned events.
    pub fn epoll_waits(&self) -> u64 {
        self.events_per_wait.iter().sum()
    }
}

/// The calls the shim failed for want of room: EMFILE (a connection,
/// listener or descriptor table full, no free port) and ENOMEM (ntcp's
/// buffer budget spent).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Refusals {
    pub emfile: u64,
    pub enomem: u64,
}

pub struct Owner {
    address: Ipv4Addr,
    /// ntcp's connection limit, which also bounds a listener's backlog.
    max_connections: usize,
    net: Box<dyn Engine>,
    /// The last tick given to ntcp, which rejects time going backwards.
    last_tick: u64,
    descriptors: Vec<Option<Descriptor>>,
    connections: HashMap<ConnId, Fd>,
    listeners: HashMap<ListenerId, Fd>,
    events: Vec<Event>,
    /// A read left something to read since the last drain.
    read_left: bool,
    /// Writes were accepted that no drive has transmitted yet.
    dirty: bool,
    /// No write since the last flush: the next one is driven at once.
    fresh: bool,
    flush: Flush,
    next_bind_port: u16,
    stopped: bool,
    /// Signalled by the members that hand this owner packets; polled with
    /// the backend's descriptor.
    wake: Option<OwnedFd>,
    refusals: Refusals,
    shim: Shim,
    /// A listener opened or closed since `take_listeners_changed`.
    listeners_changed: bool,
    /// Snapshot requests of the status file, looked for from the drives.
    watch: Option<crate::status::Watch>,
}

fn ipv4(address: SocketAddr) -> SocketAddrV4 {
    match address {
        SocketAddr::V4(a) => a,
        // The Network owns one IPv4 address.
        SocketAddr::V6(_) => unreachable!("an IPv4 Network has IPv4 tuples"),
    }
}

impl Owner {
    pub fn new(
        address: Ipv4Addr,
        max_connections: usize,
        flush: Flush,
        net: Box<dyn Engine>,
        now: u64,
        wake: Option<OwnedFd>,
        watch: Option<crate::status::Watch>,
    ) -> Self {
        Self {
            address,
            max_connections,
            net,
            last_tick: now,
            descriptors: Vec::new(),
            connections: HashMap::new(),
            listeners: HashMap::new(),
            events: vec![Event::NetworkStopped; EVENT_BATCH],
            read_left: false,
            dirty: false,
            fresh: true,
            flush,
            next_bind_port: *BIND_PORTS.start(),
            stopped: false,
            wake,
            refusals: Refusals::default(),
            shim: Shim::default(),
            listeners_changed: false,
            watch,
        }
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

    pub fn counters(&self) -> ntcp_native::Counters {
        self.net.counters()
    }

    /// Whether a listener opened or closed since the last call.
    pub fn take_listeners_changed(&mut self) -> bool {
        std::mem::take(&mut self.listeners_changed)
    }

    /// The local port and backlog of each listener of this owner.
    pub fn listening(&self) -> Vec<(u16, usize)> {
        self.listeners
            .values()
            .filter_map(|&fd| match &self.descriptors[fd] {
                Some(Descriptor::Socket(s)) => s.local.map(|a| (a.port(), s.backlog)),
                _ => None,
            })
            .collect()
    }

    // =========================================================================
    // Driving
    // =========================================================================

    /// The tick to give ntcp: the monotonic clock, never below the last.
    fn now(&mut self) -> u64 {
        self.last_tick = self.last_tick.max(monotonic_ns());
        self.last_tick
    }

    fn drive(&mut self, budget: WorkBudget) -> Option<DriveReport> {
        let now = self.now();
        let report = self.net.drive(now, budget);
        // Whatever was written is on its way; a drive that ran out of
        // transmit budget reports more work.
        self.shim.deferred_flushes += u64::from(self.dirty);
        self.dirty = false;
        if let Some(watch) = &mut self.watch
            && watch.due(now)
        {
            let (net, refusals, shim) = (&self.net, self.refusals, self.shim);
            let take = || {
                (
                    crate::status::counters(&net.counters()),
                    crate::status::refusals(refusals),
                    crate::status::shim(shim),
                )
            };
            if let Err(e) = watch.poll(now, take) {
                crate::diagnose("counter snapshot (answering no more)", e);
                self.watch = None;
            }
        }
        report.ok()
    }

    /// Drive with the flush budget until the pending output is out or the
    /// backend pushes back.
    fn flush_now(&mut self) {
        while let Some(report) = self.drive(FLUSH_BUDGET) {
            if report.transmitted < FLUSH_BUDGET.transmit || report.tx_blocked {
                break;
            }
        }
    }

    /// Flush a dirty owner; the next write is driven at once.
    pub fn flush(&mut self) {
        if self.dirty {
            self.flush_now();
        }
        self.fresh = true;
    }

    /// A write was accepted.
    fn wrote(&mut self) {
        if self.fresh || self.flush == Flush::Immediate {
            self.flush_now();
            self.fresh = false;
        } else {
            self.shim.deferred_writes += 1;
            self.dirty = true;
        }
    }

    /// One full drive and the events it raised; whether events remain.
    fn service(&mut self) -> (Option<DriveReport>, bool) {
        // The Readables of reads that left something to read, before an
        // arrival the drive receives joins them.
        if self.read_left {
            self.drain();
        }
        let report = self.drive(WORK_BUDGET);
        self.fresh = true;
        let more = self.drain();
        (report, more)
    }

    fn drain(&mut self) -> bool {
        self.read_left = false;
        // A drain hands out at most one event per connection: a few rounds
        // take them all; the bound only guards a livelock.
        for _ in 0..1024 {
            let report = self.net.drain_events(&mut self.events);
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
    /// first; a backend without a descriptor (DPDK) is busy-polled.
    fn idle(&mut self, report: Option<DriveReport>, deadline: Option<u64>) {
        let Some(fd) = self.net.wait_fd() else {
            std::hint::spin_loop();
            return;
        };
        let now = self.now();
        let mut until = now.saturating_add(MAX_IDLE_NS);
        for limit in [deadline, report.and_then(|r| r.next_deadline)]
            .into_iter()
            .flatten()
        {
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
    fn block(&mut self) {
        let (report, more) = self.service();
        if !more && !report.is_some_and(|r| r.more_work) {
            self.idle(report, None);
        }
    }

    fn apply(&mut self, event: Event) {
        match event {
            Event::Connected(id) => {
                let Some(&fd) = self.connections.get(&id) else {
                    return;
                };
                let socket = self.socket_mut(fd).expect("mapped connection");
                let established = socket.state == State::Connecting(id);
                let nodelay = socket.nodelay;
                if established {
                    socket.state = State::Connected(id);
                    if nodelay {
                        let _ = self.net.set_nodelay(id, true);
                    }
                }
                self.notify(fd, ANY, true);
            }
            Event::Readable(id) => {
                if let Some(&fd) = self.connections.get(&id) {
                    let socket = self.socket_mut(fd).expect("mapped connection");
                    let arrival = !std::mem::take(&mut socket.read_left);
                    self.notify(fd, EPOLLIN | EPOLLRDHUP, arrival);
                }
            }
            Event::Writable(id) => {
                if let Some(&fd) = self.connections.get(&id) {
                    self.notify(fd, EPOLLOUT, true);
                }
            }
            Event::Closed { connection, reason } => {
                let Some(&fd) = self.connections.get(&connection) else {
                    return;
                };
                let socket = self.socket_mut(fd).expect("mapped connection");
                match socket.state {
                    State::Connecting(_) => {
                        socket.state = State::Failed;
                        socket.error = errno::refused(reason);
                        self.connections.remove(&connection);
                        let _ = self.net.close(connection);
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
                if let Some(&fd) = self.listeners.get(&listener) {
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
            return Ok(fd);
        }
        if self.descriptors.len() >= MAX_DESCRIPTORS {
            return Err(libc::EMFILE);
        }
        self.descriptors.push(Some(descriptor));
        Ok(self.descriptors.len() - 1)
    }

    fn index(fd: i32) -> Result<Fd> {
        usize::try_from(fd).map_err(|_| libc::EBADF)
    }

    fn socket_mut(&mut self, fd: Fd) -> Result<&mut Socket> {
        match self.descriptors.get_mut(fd) {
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
            State::Listening(listener) => match self.net.acceptable(listener) {
                Ok(true) => EPOLLIN,
                _ => 0,
            },
            // Connected tells of its writability.
            State::Connecting(_) => 0,
            State::Connected(id) => match self.net.readiness(id) {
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

    /// Note an event of socket `fd` that may change the conditions `key`:
    /// list its registrations interested in them, the EPOLLET ones only
    /// if `edge`.
    fn notify(&mut self, fd: Fd, key: u32, edge: bool) {
        let Ok(socket) = self.socket_mut(fd) else {
            return;
        };
        if socket.watchers.is_empty() {
            return;
        }
        let watchers = std::mem::take(&mut socket.watchers);
        for &epfd in &watchers {
            if let Ok(epoll) = self.epoll_mut(epfd)
                && let Some(registration) = epoll.registrations.get_mut(&fd)
                && !registration.queued
                && !registration.disabled
                && key & (registration.events | EPOLLERR | EPOLLHUP) != 0
                && (edge || registration.events & EPOLLET == 0)
            {
                registration.queued = true;
                epoll.ready.push_back(fd);
            }
        }
        self.socket_mut(fd).expect("socket").watchers = watchers;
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
                    self.drive(FLUSH_BUDGET);
                }
                Err(e) => return Err(errno::of(&e)),
            }
        };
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
        // here, when it is accepted.
        let (nodelay, linger) = {
            let listener = self.socket_mut(fd)?;
            (listener.nodelay, listener.linger)
        };
        let info = match self.net.connection_info(id) {
            Ok(info) => info,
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
        let peer = ipv4(info.peer);
        let new = match self.allocate(Descriptor::Socket(socket)) {
            Ok(new) => new,
            Err(e) => {
                let _ = self.net.close(id);
                return Err(e);
            }
        };
        if nodelay {
            let _ = self.net.set_nodelay(id, true);
        }
        self.connections.insert(id, new);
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
        let port = socket.local.map(|a| a.port());
        let id = self
            .net
            .connect_from(SocketAddr::V4(peer), port)
            .map_err(|e| errno::of(&e))?;
        let info = self.net.connection_info(id);
        let socket = self.socket_mut(fd)?;
        socket.state = State::Connecting(id);
        socket.peer = Some(peer);
        if let Ok(info) = info {
            socket.local = Some(ipv4(info.local));
        }
        let nonblocking = socket.nonblocking;
        self.connections.insert(id, fd);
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
        let fd = Self::index(fd)?;
        if buffers.iter().all(|b| b.is_empty()) {
            self.socket_mut(fd)?;
            return Ok(0);
        }
        loop {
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
            if socket.read_shut || socket.eof {
                return Ok(0);
            }
            let nonblocking = socket.nonblocking;
            let mut total = 0usize;
            let mut empty = false;
            let mut failure = None;
            for buffer in buffers.iter_mut().filter(|b| !b.is_empty()) {
                match self.net.try_read(id, buffer) {
                    Ok(ReadOutcome::Data { len, .. }) => total += len,
                    Ok(ReadOutcome::Eof) => {
                        self.socket_mut(fd)?.eof = true;
                        break;
                    }
                    Ok(ReadOutcome::EmptyBuffer) => {}
                    Err(Error::WouldBlock(BlockReason::Receive | BlockReason::Connecting)) => {
                        empty = true;
                        break;
                    }
                    Err(e) => {
                        failure = Some(e);
                        break;
                    }
                }
            }
            // The read re-armed Readable: ntcp raises it at once if the
            // read left something to read.
            let left = !empty && self.net.readiness(id).is_ok_and(|r| r.readable);
            self.socket_mut(fd)?.read_left = left;
            self.read_left |= left;
            if total > 0 {
                return Ok(total as isize);
            }
            match failure {
                // A connection that ended reports its error once, then the
                // end of the stream.
                Some(Error::ConnectionClosed(reason)) => {
                    let socket = self.socket_mut(fd)?;
                    socket.eof = true;
                    let error = socket.take_error();
                    return match (error, reason) {
                        (0, Some(ntcp_native::CloseReason::Normal)) => Ok(0),
                        (0, reason) => Err(errno::closed(reason)),
                        (error, _) => Err(error),
                    };
                }
                Some(e) => return Err(errno::of(&e)),
                None => {}
            }
            if self.socket_mut(fd)?.eof {
                return Ok(0);
            }
            if nonblocking {
                return Err(libc::EAGAIN);
            }
            self.block();
        }
    }

    pub fn write(&mut self, fd: i32, buffers: &[&[u8]]) -> Result<isize> {
        let fd = Self::index(fd)?;
        let wanted: usize = buffers.iter().map(|b| b.len()).sum();
        if wanted == 0 {
            self.socket_mut(fd)?;
            return Ok(0);
        }
        let mut total = 0usize;
        loop {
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
                return if total > 0 {
                    Ok(total as isize)
                } else {
                    Err(libc::EPIPE)
                };
            }
            let nonblocking = socket.nonblocking;
            let mut failure = None;
            let mut skip = total;
            'buffers: for buffer in buffers {
                if skip >= buffer.len() {
                    skip -= buffer.len();
                    continue;
                }
                let mut offset = std::mem::take(&mut skip);
                while offset < buffer.len() {
                    match self.net.try_write(id, &buffer[offset..]) {
                        Ok(0) | Err(Error::WouldBlock(_)) => break 'buffers,
                        Ok(n) => {
                            offset += n;
                            total += n;
                        }
                        Err(e) => {
                            failure = Some(e);
                            break 'buffers;
                        }
                    }
                }
            }
            if let Some(e) = failure {
                if total > 0 {
                    self.wrote();
                    return Ok(total as isize);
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
                    e => errno::of(&e),
                });
            }
            if total == wanted || (nonblocking && total > 0) {
                self.wrote();
                return Ok(total as isize);
            }
            if nonblocking {
                return Err(libc::EAGAIN);
            }
            self.block();
        }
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
        // The FIN follows the data written before it.
        self.flush();
        let socket = self.socket_mut(fd)?;
        if write && !socket.write_shut && !socket.closed {
            self.net.shutdown_write(id).map_err(|e| errno::of(&e))?;
        }
        let socket = self.socket_mut(fd)?;
        socket.read_shut |= read;
        socket.write_shut |= write;
        self.notify(fd, ANY, true);
        // The FIN leaves at once.
        self.flush_now();
        Ok(0)
    }

    pub fn close(&mut self, fd: i32) -> Result<i32> {
        let fd = Self::index(fd)?;
        if !matches!(self.descriptors.get(fd), Some(Some(_))) {
            return Err(libc::EBADF);
        }
        self.flush();
        match self.descriptors[fd].take().expect("checked") {
            Descriptor::Socket(socket) => {
                let mut lingering = None;
                match socket.state {
                    State::Connecting(id) | State::Connected(id) => {
                        self.connections.remove(&id);
                        lingering = self
                            .close_connection(id, socket.linger)
                            .map(|wait| (id, wait));
                    }
                    State::Listening(listener) => {
                        self.listeners.remove(&listener);
                        self.listeners_changed = true;
                        let _ = self.net.close_listener(listener);
                    }
                    State::Fresh | State::Failed => {}
                }
                for epfd in socket.watchers {
                    if let Ok(epoll) = self.epoll_mut(epfd) {
                        epoll.registrations.remove(&fd);
                        epoll.ready.retain(|&f| f != fd);
                    }
                }
                if let Some((id, wait)) = lingering {
                    self.linger(id, wait);
                }
            }
            Descriptor::Epoll(epoll) => {
                for socket in epoll.registrations.keys() {
                    if let Ok(socket) = self.socket_mut(*socket) {
                        socket.watchers.retain(|&e| e != fd);
                    }
                }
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

    pub fn setsockopt(
        &mut self,
        fd: i32,
        level: i32,
        name: i32,
        value: Option<i32>,
    ) -> Result<i32> {
        let (_, socket) = self.socket(fd)?;
        let value = || value.ok_or(libc::EINVAL);
        match (level, name) {
            (libc::SOL_SOCKET, libc::SO_REUSEADDR) => socket.reuseaddr = value()? != 0,
            (libc::SOL_SOCKET, libc::SO_REUSEPORT) => socket.reuseport = value()? != 0,
            (libc::IPPROTO_TCP, libc::TCP_NODELAY) => {
                let on = value()? != 0;
                socket.nodelay = on;
                let state = socket.state;
                if let State::Connected(id) | State::Connecting(id) = state {
                    match self.net.set_nodelay(id, on) {
                        Ok(()) => {}
                        // An ended connection keeps the option.
                        Err(Error::ConnectionClosed(_) | Error::InvalidHandle) => {}
                        Err(e) => return Err(errno::of(&e)),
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
        Ok(self.allocate(Descriptor::Epoll(Epoll::default()))? as i32)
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
                let exists = self.epoll_mut(epfd)?.registrations.contains_key(&fd);
                if op == libc::EPOLL_CTL_ADD && exists {
                    return Err(libc::EEXIST);
                }
                if op == libc::EPOLL_CTL_MOD && !exists {
                    return Err(libc::ENOENT);
                }
                // Readiness the socket has now is reported, as Linux polls a
                // new registration.
                let ready = self.readiness(fd) & (events | EPOLLERR | EPOLLHUP) != 0;
                let epoll = self.epoll_mut(epfd)?;
                let old = epoll.registrations.get(&fd);
                let queued = old.is_some_and(|r| r.queued);
                let mut registration = Registration {
                    events,
                    data,
                    queued,
                    disabled: false,
                };
                if ready && !queued {
                    registration.queued = true;
                    epoll.ready.push_back(fd);
                }
                epoll.registrations.insert(fd, registration);
                if !exists {
                    self.socket_mut(fd)?.watchers.push(epfd);
                }
            }
            libc::EPOLL_CTL_DEL => {
                let epoll = self.epoll_mut(epfd)?;
                if epoll.registrations.remove(&fd).is_none() {
                    return Err(libc::ENOENT);
                }
                epoll.ready.retain(|&f| f != fd);
                self.socket_mut(fd)?.watchers.retain(|&e| e != epfd);
            }
            _ => return Err(libc::EINVAL),
        }
        Ok(0)
    }

    /// The ready registrations of `epfd`, at most `max`: each listed one
    /// polled again, dropped if it is not ready.
    fn collect(&mut self, epfd: Fd, out: &mut Vec<(u32, u64)>, max: usize) {
        let pending = self.epoll_mut(epfd).map_or(0, |e| e.ready.len());
        for _ in 0..pending {
            if out.len() == max {
                break;
            }
            let epoll = self.epoll_mut(epfd).expect("epoll");
            let Some(fd) = epoll.ready.pop_front() else {
                break;
            };
            let Some(registration) = epoll.registrations.get_mut(&fd) else {
                continue;
            };
            registration.queued = false;
            if registration.disabled {
                continue;
            }
            let events = registration.events;
            let mask = self.readiness(fd) & (events | EPOLLERR | EPOLLHUP);
            let epoll = self.epoll_mut(epfd).expect("epoll");
            let registration = epoll.registrations.get_mut(&fd).expect("registration");
            if mask != 0 {
                out.push((mask, registration.data));
                if events & EPOLLONESHOT != 0 {
                    registration.disabled = true;
                } else if events & EPOLLET == 0 {
                    // Level-triggered: polled again on the next wait.
                    registration.queued = true;
                    epoll.ready.push_back(fd);
                }
            }
            // Otherwise not listed: the poll armed what it waits for, and
            // its next event lists it.
        }
    }

    pub fn epoll_wait(
        &mut self,
        epfd: i32,
        max: usize,
        timeout_ms: i32,
    ) -> Result<Vec<(u32, u64)>> {
        let epfd = Self::index(epfd)?;
        self.epoll_mut(epfd)?;
        if max == 0 {
            return Err(libc::EINVAL);
        }
        self.flush();
        let deadline = u64::try_from(timeout_ms)
            .ok()
            .map(|ms| self.now().saturating_add(ms.saturating_mul(1_000_000)));
        let mut out = Vec::new();
        loop {
            let (report, more) = self.service();
            self.collect(epfd, &mut out, max);
            if !out.is_empty() {
                self.shim.events_per_wait[event_bucket(out.len())] += 1;
                return Ok(out);
            }
            if deadline.is_some_and(|d| self.now() >= d) {
                self.shim.empty_epoll_waits += 1;
                return Ok(out);
            }
            if !more && !report.is_some_and(|r| r.more_work) {
                self.idle(report, deadline);
            }
        }
    }

    pub fn sync(&mut self) -> Result<i32> {
        self.flush();
        self.service();
        if self.stopped && self.net.is_stopped() {
            return Err(libc::ENETDOWN);
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}

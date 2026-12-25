// Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT

//! One worker's descriptors over its engine context.
//!
//! The engine reports readiness by level, so none is cached here: a
//! registration's interest is kept as the engine's watch switches, and what
//! nobody asked for is switched off. A connection outside epoll is muted
//! altogether, or each wait would return at once for it. The one readiness of
//! our own is a listener's, its queue of connections not accepted yet.
//!
//! EPOLLET is made of the same switches: a condition is switched off once it was
//! reported. A read, whatever it returned, switches EPOLLIN on again, so a
//! caller that reads no more than it needs isn't left without an event; one
//! that leaves bytes unread gets an event more than Linux gives it. The engine
//! switches EPOLLOUT on when it refuses a write; it is switched off only by the
//! wait after the one that reported it, so that a write in between finds the
//! room it was told of.
//!
//! The peer's end is watched only where epoll reports it: as EPOLLRDHUP to who
//! asked for it, and as EPOLLHUP to everybody once this side has ended as well.
//! The engine repeats it in every wait, so watched for anybody else it would
//! end each of them at once with nothing to report.

use crate::config::Config;
use crate::tell::tell;
use std::collections::VecDeque;
use std::io::{IoSlice, IoSliceMut};
use std::net::{SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};
use xylem_rdma::{
    Cause, ConnId, Context, ContextError, Event, Failure, Listener, ListenerId, ReadError,
    Received, WriteError,
};

/// The error is an errno.
pub type Result<T> = std::result::Result<T, i32>;

/// What epoll can be asked for. EPOLLERR and EPOLLHUP are always reported.
const INTERESTS: u32 = (libc::EPOLLIN
    | libc::EPOLLOUT
    | libc::EPOLLRDHUP
    | libc::EPOLLERR
    | libc::EPOLLHUP
    | libc::EPOLLET) as u32;
const IN: u32 = libc::EPOLLIN as u32;
const OUT: u32 = libc::EPOLLOUT as u32;
const RDHUP: u32 = libc::EPOLLRDHUP as u32;
const EDGE: u32 = libc::EPOLLET as u32;

/// Tags of listeners, apart from those of connections, their descriptors. A
/// listener's is never used again: a handshake under way when it is closed
/// ends under the old tag, when its descriptor may be another socket's.
const LISTENER: u64 = 1 << 32;

/// The engine's own limits end every close: close_timeout, then 1 s for the
/// device. This much more means that they don't.
const FINISH_MARGIN: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug)]
struct Interest {
    events: u32,
    data: u64,
    /// EPOLLOUT hasn't been reported since epoll_ctl or since a write was
    /// refused: an edge-triggered caller is owed it, whatever is taken until
    /// then
    out_owed: bool,
}

impl Interest {
    fn has(&self, bits: u32) -> bool {
        self.events & bits == bits
    }

    /// Whether the peer's end is an event, this side having ended or not
    fn peer_end(&self, write_shut: bool) -> bool {
        write_shut || self.has(RDHUP)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub reuse_address: bool,
    pub reuse_port: bool,
    pub linger: (bool, i32),
}

#[derive(Debug)]
enum State {
    New {
        bound: Option<SocketAddrV4>,
    },
    Listening {
        id: ListenerId,
        tag: u64,
        local: SocketAddrV4,
        queue: VecDeque<ConnId>,
        /// Reported, if edge-triggered, with no arrival or accept since
        reported: bool,
    },
    Connected {
        conn: ConnId,
        error_taken: bool,
        write_shut: bool,
    },
}

#[derive(Debug)]
struct Socket {
    state: State,
    nonblocking: bool,
    options: Options,
    interest: Option<Interest>,
}

impl Socket {
    /// A listener that epoll has to report
    fn has_arrivals(&self) -> bool {
        let State::Listening {
            queue, reported, ..
        } = &self.state
        else {
            return false;
        };
        !queue.is_empty() && !reported && self.interest.is_some_and(|i| i.has(IN))
    }
}

#[derive(Debug)]
enum Entry {
    Free,
    Epoll,
    Socket(Socket),
}

#[derive(Debug)]
pub struct Worker {
    context: Context,
    config: Config,
    /// By descriptor
    entries: Vec<Entry>,
    /// Descriptors of the listeners
    listeners: Vec<usize>,
    listeners_made: u64,
    /// Listeners left the last place of an epoll_wait to connections, and have
    /// it the next time
    left_place: bool,
    /// It was told that every place is taken
    full_told: bool,
    has_epoll: bool,
    events: Vec<Event>,
    context_failed: bool,
}

fn v4(address: SocketAddr) -> SocketAddrV4 {
    match address {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(address) => panic!("an IPv4 context has the address {address}"),
    }
}

/// The errno of a broken connection. Everything but the peer's disconnect,
/// which is a TCP reset's counterpart, is told on stderr as well.
fn errno_of(conn: ConnId, failure: &Failure) -> i32 {
    if failure.cause != Cause::Disconnected {
        tell!("rdma_mux: connection {}: {}", conn.index(), failure.detail);
    }
    match failure.cause {
        Cause::Disconnected => libc::ECONNRESET,
        Cause::NotAnswering | Cause::ConnectTimeout => libc::ETIMEDOUT,
        Cause::NoBuffer => libc::ENOBUFS,
        Cause::Violation(_) | Cause::BadHello | Cause::HelloRefused => libc::EPROTO,
        _ => libc::EIO,
    }
}

impl Worker {
    pub fn open(config: Config) -> std::result::Result<Self, xylem_rdma::OpenError> {
        let context = Context::open(&config.engine())?;
        Ok(Self {
            context,
            config,
            entries: Vec::new(),
            listeners: Vec::new(),
            listeners_made: 0,
            left_place: false,
            full_told: false,
            has_epoll: false,
            events: Vec::new(),
            context_failed: false,
        })
    }

    // ---- Descriptors ----

    fn insert(&mut self, entry: Entry) -> usize {
        // The lowest free one, as POSIX; only accept, socket and epoll_create
        // come here
        match self
            .entries
            .iter()
            .position(|entry| matches!(entry, Entry::Free))
        {
            Some(fd) => {
                self.entries[fd] = entry;
                fd
            }
            None => {
                self.entries.push(entry);
                self.entries.len() - 1
            }
        }
    }

    fn socket_at(&mut self, fd: i32) -> Result<&mut Socket> {
        let fd = usize::try_from(fd).map_err(|_| libc::EBADF)?;
        match self.entries.get_mut(fd) {
            Some(Entry::Socket(socket)) => Ok(socket),
            Some(Entry::Epoll) => Err(libc::ENOTSOCK),
            Some(Entry::Free) | None => Err(libc::EBADF),
        }
    }

    fn epoll_at(&self, fd: i32) -> Result<()> {
        let fd = usize::try_from(fd).map_err(|_| libc::EBADF)?;
        match self.entries.get(fd) {
            Some(Entry::Epoll) => Ok(()),
            Some(Entry::Socket(_)) => Err(libc::EINVAL),
            Some(Entry::Free) | None => Err(libc::EBADF),
        }
    }

    /// The connection of `fd`, and whether its calls may wait
    fn connection(&mut self, fd: i32) -> Result<(ConnId, bool)> {
        let socket = self.socket_at(fd)?;
        match socket.state {
            State::Connected { conn, .. } => Ok((conn, socket.nonblocking)),
            _ => Err(libc::ENOTCONN),
        }
    }

    // ---- The engine ----

    fn context_error(&mut self, error: ContextError) -> i32 {
        if !self.context_failed {
            self.context_failed = true;
            tell!("rdma_mux: every connection is lost: {}", error.0);
        }
        libc::ENETDOWN
    }

    /// One round of the engine's work. What there is to report stays there.
    pub fn drive(&mut self) -> Result<()> {
        let done = self.context.wait(&mut self.events, 0, Some(Duration::ZERO));
        done.map_err(|error| self.context_error(error))
    }

    /// Give the engine the interest of a connection, which has ended its own
    /// side or not
    fn watch(&mut self, conn: ConnId, interest: Option<Interest>, write_shut: bool) {
        let wants = |bits| interest.is_some_and(|interest| interest.events & bits != 0);
        let peer_end = interest.is_some_and(|interest| interest.peer_end(write_shut));
        let own = "the connection is ours until close";
        self.context.watch_readable(conn, wants(IN)).expect(own);
        self.context.watch_writable(conn, wants(OUT)).expect(own);
        self.context
            .watch_broken(conn, interest.is_some())
            .expect(own);
        self.context.watch_peer_end(conn, peer_end).expect(own);
    }

    // ---- Sockets ----

    pub fn socket(&mut self, nonblocking: bool) -> usize {
        self.insert(Entry::Socket(Socket {
            state: State::New { bound: None },
            nonblocking,
            options: Options::default(),
            interest: None,
        }))
    }

    pub fn bind(&mut self, fd: i32, mut address: SocketAddrV4) -> Result<()> {
        if address.ip().is_unspecified() {
            address.set_ip(self.config.address);
        } else if *address.ip() != self.config.address {
            return Err(libc::EADDRNOTAVAIL);
        }
        match &mut self.socket_at(fd)?.state {
            State::New {
                bound: bound @ None,
            } => *bound = Some(address),
            _ => return Err(libc::EINVAL),
        }
        Ok(())
    }

    pub fn listen(&mut self, fd: i32, backlog: i32) -> Result<()> {
        let any = SocketAddrV4::new(self.config.address, 0);
        let address = match &self.socket_at(fd)?.state {
            State::New { bound } => bound.unwrap_or(any),
            State::Listening { .. } => return Err(libc::EOPNOTSUPP),
            State::Connected { .. } => return Err(libc::EINVAL),
        };
        // The engine's 0 asks for the system's limit, as a negative one does
        // on Linux; Linux's 0 leaves room for one
        let asked = u32::try_from(backlog).map_or(0, |backlog| backlog.max(1));
        let listener = Listener::bind(SocketAddr::V4(address), asked).map_err(|error| {
            tell!(
                "rdma_mux: cannot listen on {address}: {}: {}",
                error.call,
                error.error
            );
            error.error.raw_os_error().unwrap_or(libc::EIO)
        })?;
        let local = v4(listener.local_addr());
        match listener.backlog() {
            Some(got) if asked > got => tell!(
                "rdma_mux: {local}: backlog {got}, not {asked} (net.rdma_ucm.max_backlog); \
                 a client beyond it connects only after 4 s"
            ),
            _ => {}
        }
        self.listeners_made += 1;
        let tag = LISTENER + self.listeners_made;
        let id = self.context.attach(listener, tag).map_err(|error| {
            // A ContextError by its type, but the context goes on without it
            tell!("rdma_mux: cannot listen on {local}: {}", error.0);
            libc::EIO
        })?;
        self.socket_at(fd)?.state = State::Listening {
            id,
            tag,
            local,
            queue: VecDeque::new(),
            reported: false,
        };
        self.listeners.push(fd as usize);
        Ok(())
    }

    /// Say once that new clients are refused. The engine only counts them, in
    /// totals too dear for every wait, so it is told as the last place is taken
    fn tell_if_full(&mut self) {
        let (totals, places) = (self.context.totals(), self.context.config().max_connections);
        let taken = totals.open + totals.closing;
        if taken == places || totals.refused_full > 0 {
            self.full_told = true;
            tell!(
                "rdma_mux: {taken} of {places} places (max_connections) are taken, {} clients \
                 were refused so far; while none is free, every new client is refused (told once)",
                totals.refused_full
            );
        }
    }

    /// The engine has completed a handshake
    fn arrived(&mut self, conn: ConnId, tag: u64) {
        if !self.full_told {
            self.tell_if_full();
        }
        for &fd in &self.listeners {
            let Entry::Socket(Socket {
                state:
                    State::Listening {
                        tag: own,
                        queue,
                        reported,
                        ..
                    },
                ..
            }) = &mut self.entries[fd]
            else {
                panic!("descriptor {fd} is on the list of listeners");
            };
            if *own == tag {
                queue.push_back(conn);
                *reported = false;
                return self.watch(conn, None, false);
            }
        }
        // Its listener was closed meanwhile: as on Linux, nobody can accept it
        self.context.abort(conn).expect("it was reported just now");
    }

    /// The new connection's descriptor and the peer's address
    pub fn accept(&mut self, fd: i32, nonblocking: bool) -> Result<(usize, SocketAddrV4)> {
        loop {
            let socket = self.socket_at(fd)?;
            let State::Listening {
                queue, reported, ..
            } = &mut socket.state
            else {
                return Err(libc::EINVAL);
            };
            *reported = false;
            if let Some(conn) = queue.pop_front() {
                let entry = Entry::Socket(Socket {
                    state: State::Connected {
                        conn,
                        error_taken: false,
                        write_shut: false,
                    },
                    nonblocking,
                    options: socket.options,
                    interest: None,
                });
                let accepted = self.insert(entry);
                let own = "the connection waited in the queue";
                self.context.set_tag(conn, accepted as u64).expect(own);
                let peer = self
                    .context
                    .peer_addr(conn)
                    .expect("an accepted one has a peer");
                return Ok((accepted, v4(peer)));
            }
            if socket.nonblocking {
                return Err(libc::EAGAIN);
            }
            self.take_arrivals()?;
        }
    }

    /// Work and take new connections, for a worker that waits outside epoll
    fn take_arrivals(&mut self) -> Result<()> {
        // Others may be reported too; by level, so nothing is lost
        let mut events = std::mem::take(&mut self.events);
        let done = self
            .context
            .wait(&mut events, usize::MAX, Some(Duration::ZERO));
        for event in events.iter().filter(|event| event.accepted) {
            self.arrived(event.conn, event.tag);
        }
        self.events = events;
        done.map_err(|error| self.context_error(error))
    }

    /// A call met the failure: its errno the first time, `after` from then on,
    /// as Linux clears sk_err
    fn broken(&mut self, fd: i32, failure: &Failure, after: Result<usize>) -> Result<usize> {
        let State::Connected {
            conn, error_taken, ..
        } = &mut self.socket_at(fd)?.state
        else {
            panic!("descriptor {fd} is a connection");
        };
        if std::mem::replace(error_taken, true) {
            return after;
        }
        Err(errno_of(*conn, failure))
    }

    pub fn read(&mut self, fd: i32, buffer: &mut [u8]) -> Result<usize> {
        self.read_vectored(fd, &mut [IoSliceMut::new(buffer)])
    }

    pub fn read_vectored(&mut self, fd: i32, buffers: &mut [IoSliceMut<'_>]) -> Result<usize> {
        let (conn, nonblocking) = self.connection(fd)?;
        let edge = self
            .socket_at(fd)?
            .interest
            .is_some_and(|interest| interest.has(EDGE | IN));
        loop {
            let read = self.context.read_vectored(conn, buffers);
            if edge {
                // Nothing follows the end or the failure
                let more = matches!(read, Ok(Received::Bytes(_)) | Err(ReadError::Empty));
                self.context
                    .watch_readable(conn, more)
                    .expect("it was read just now");
            }
            match read {
                Ok(Received::Bytes(bytes)) => return Ok(bytes),
                Ok(Received::End) => return Ok(0),
                Err(ReadError::Empty) if nonblocking => return Err(libc::EAGAIN),
                Err(ReadError::Empty) => self.drive()?,
                Err(ReadError::Broken(failure)) => return self.broken(fd, &failure, Ok(0)),
                Err(error @ (ReadError::Connecting | ReadError::Unknown)) => {
                    panic!("connection {conn:?} of descriptor {fd}: {error:?}")
                }
            }
        }
    }

    /// Takes the first bytes of `data`, at least one: a call that may wait
    /// does so only while it has taken none.
    pub fn write(&mut self, fd: i32, data: &[IoSlice<'_>]) -> Result<usize> {
        let (conn, nonblocking) = self.connection(fd)?;
        let total: usize = data.iter().map(|slice| slice.len()).sum();
        let mut refused = false;
        loop {
            match self.context.write_vectored(conn, data) {
                Ok(taken) => {
                    self.after_write(fd, conn, taken == total);
                    return Ok(taken);
                }
                Err(WriteError::NoSlot | WriteError::QueueFull | WriteError::NoSendBuffer) => {
                    // A caller may repeat a refused write without a wait in
                    // between (mtd's kvflush does): only this call can bring
                    // the peer's credits in then
                    if refused && nonblocking {
                        self.after_write(fd, conn, false);
                        return Err(libc::EAGAIN);
                    }
                    refused = true;
                    self.drive()?;
                }
                Err(WriteError::Ended) => return Err(libc::EPIPE),
                Err(WriteError::Broken(failure)) => {
                    return self.broken(fd, &failure, Err(libc::EPIPE));
                }
                Err(error @ (WriteError::Connecting | WriteError::Unknown)) => {
                    panic!("connection {conn:?} of descriptor {fd}: {error:?}")
                }
            }
        }
    }

    /// The engine watches for room after a refused write, and doesn't after
    /// one it took whole: put it back to what epoll was asked for
    fn after_write(&mut self, fd: i32, conn: ConnId, whole: bool) {
        let Ok(Socket { interest, .. }) = self.socket_at(fd) else {
            panic!("descriptor {fd} is a connection");
        };
        let watch = match interest {
            Some(interest) if interest.has(OUT) => {
                interest.out_owed |= !whole;
                // Edge-triggered, a write that was taken whole causes no event
                (whole && (!interest.has(EDGE) || interest.out_owed)).then_some(true)
            }
            _ => (!whole).then_some(false),
        };
        if let Some(watch) = watch {
            self.context
                .watch_writable(conn, watch)
                .expect("it was written to just now");
        }
    }

    pub fn shutdown_write(&mut self, fd: i32) -> Result<()> {
        let (conn, _) = self.connection(fd)?;
        self.context
            .shutdown(conn)
            .expect("the connection is ours until close");
        let socket = self.socket_at(fd)?;
        if let State::Connected { write_shut, .. } = &mut socket.state {
            *write_shut = true;
        }
        if socket.interest.is_some() {
            // The peer's end is EPOLLHUP now, also one that was reported before
            self.context
                .watch_peer_end(conn, true)
                .expect("it was shut down just now");
        }
        Ok(())
    }

    pub fn close(&mut self, fd: i32) -> Result<()> {
        let index = usize::try_from(fd).map_err(|_| libc::EBADF)?;
        let entry = self.entries.get_mut(index).ok_or(libc::EBADF)?;
        match std::mem::replace(entry, Entry::Free) {
            Entry::Free => return Err(libc::EBADF),
            Entry::Epoll => {
                self.has_epoll = false;
                for fd in 0..self.entries.len() {
                    if let Entry::Socket(socket) = &mut self.entries[fd]
                        && socket.interest.take().is_some()
                        && let State::Connected { conn, .. } = socket.state
                    {
                        self.watch(conn, None, false);
                    }
                }
            }
            Entry::Socket(Socket { state, options, .. }) => match state {
                State::New { .. } => {}
                State::Listening { id, queue, .. } => {
                    self.listeners.retain(|listener| *listener != index);
                    drop(self.context.detach(id).expect("the listener is attached"));
                    for conn in queue {
                        self.context.abort(conn).expect("nobody has accepted it");
                    }
                }
                State::Connected {
                    conn, error_taken, ..
                } => {
                    if !error_taken
                        && let Some(failure) = self.context.info(conn).and_then(|i| i.failure)
                    {
                        errno_of(conn, &failure);
                    }
                    let done = if options.linger == (true, 0) {
                        self.context.abort(conn)
                    } else {
                        self.context.close(conn)
                    };
                    done.expect("the connection is ours until now");
                }
            },
        }
        Ok(())
    }

    // ---- What a socket tells ----

    pub fn nonblocking(&mut self, fd: i32) -> Result<bool> {
        Ok(self.socket_at(fd)?.nonblocking)
    }

    pub fn set_nonblocking(&mut self, fd: i32, on: bool) -> Result<()> {
        self.socket_at(fd)?.nonblocking = on;
        Ok(())
    }

    pub fn options(&mut self, fd: i32) -> Result<&mut Options> {
        Ok(&mut self.socket_at(fd)?.options)
    }

    /// SO_ERROR: the failure's errno, once
    pub fn take_error(&mut self, fd: i32) -> Result<i32> {
        let State::Connected { conn, .. } = self.socket_at(fd)?.state else {
            return Ok(0);
        };
        let info = self
            .context
            .info(conn)
            .expect("the connection is ours until close");
        let Some(failure) = info.failure else {
            return Ok(0);
        };
        Ok(self.broken(fd, &failure, Ok(0)).err().unwrap_or(0))
    }

    pub fn local_address(&mut self, fd: i32) -> Result<SocketAddrV4> {
        let any = SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0);
        Ok(match self.socket_at(fd)?.state {
            State::New { bound } => bound.unwrap_or(any),
            State::Listening { local, .. } => local,
            State::Connected { conn, .. } => v4(self
                .context
                .local_addr(conn)
                .expect("an accepted one has an address")),
        })
    }

    pub fn peer_address(&mut self, fd: i32) -> Result<SocketAddrV4> {
        let (conn, _) = self.connection(fd)?;
        Ok(v4(self
            .context
            .peer_addr(conn)
            .expect("an accepted one has a peer")))
    }

    // ---- epoll ----

    pub fn epoll_create(&mut self) -> Result<usize> {
        // The engine reports to one place. A second instance would need its
        // events kept apart
        if std::mem::replace(&mut self.has_epoll, true) {
            tell!("rdma_mux: a worker has one epoll instance, a second is not supported");
            return Err(libc::EMFILE);
        }
        Ok(self.insert(Entry::Epoll))
    }

    pub fn epoll_ctl(
        &mut self,
        epoll: i32,
        op: i32,
        fd: i32,
        event: Option<(u32, u64)>,
    ) -> Result<()> {
        self.epoll_at(epoll)?;
        let socket = self.socket_at(fd).map_err(|errno| match errno {
            libc::ENOTSOCK => libc::EINVAL,
            errno => errno,
        })?;
        let interest = match (op, socket.interest) {
            (libc::EPOLL_CTL_ADD, Some(_)) => return Err(libc::EEXIST),
            (libc::EPOLL_CTL_MOD | libc::EPOLL_CTL_DEL, None) => return Err(libc::ENOENT),
            (libc::EPOLL_CTL_DEL, Some(_)) => None,
            (libc::EPOLL_CTL_ADD | libc::EPOLL_CTL_MOD, _) => {
                let (events, data) = event.ok_or(libc::EFAULT)?;
                // EPOLLONESHOT and EPOLLEXCLUSIVE among them
                if events & !INTERESTS != 0 {
                    tell!("rdma_mux: epoll events {events:#x} are not supported");
                    return Err(libc::EINVAL);
                }
                Some(Interest {
                    events,
                    data,
                    out_owed: true,
                })
            }
            _ => return Err(libc::EINVAL),
        };
        socket.interest = interest;
        match &mut socket.state {
            State::New { .. } => {}
            State::Listening { reported, .. } => *reported = false,
            State::Connected {
                conn, write_shut, ..
            } => {
                let (conn, write_shut) = (*conn, *write_shut);
                self.watch(conn, interest, write_shut);
            }
        }
        Ok(())
    }

    /// Fills `out`, and returns how many are ready. `None` waits for ever. New
    /// connections that nobody asked epoll about start the time again, and so
    /// does room that an edge-triggered caller was told of and didn't use.
    pub fn epoll_wait(
        &mut self,
        epoll: i32,
        out: &mut [libc::epoll_event],
        timeout: Option<Duration>,
    ) -> Result<usize> {
        self.epoll_at(epoll)?;
        let mut events = std::mem::take(&mut self.events);
        let ready = loop {
            let (mut ready, mut limit) = (0, timeout);
            if self.has_arrivals() {
                // Listeners nobody accepts from may fill `out` each time, and
                // connections as well: the last place is each side's in turn
                self.left_place = !self.left_place;
                let places = out.len() - usize::from(self.left_place);
                ready = self.listeners_ready(&mut out[..places]);
                limit = Some(Duration::ZERO);
            }
            // Without room it still does the engine's work
            if let Err(error) = self.context.wait(&mut events, out.len() - ready, limit) {
                break Err(self.context_error(error));
            }
            for event in &events {
                if let Some(event) = self.translate(event) {
                    out[ready] = event;
                    ready += 1;
                }
            }
            if ready == 0 {
                ready = self.listeners_ready(out);
            }
            if ready > 0 || events.is_empty() {
                break Ok(ready);
            }
        };
        self.events = events;
        ready
    }

    fn has_arrivals(&self) -> bool {
        let mut entries = self.listeners.iter().map(|&fd| &self.entries[fd]);
        entries.any(|entry| matches!(entry, Entry::Socket(socket) if socket.has_arrivals()))
    }

    fn listeners_ready(&mut self, out: &mut [libc::epoll_event]) -> usize {
        let mut ready = 0;
        for &fd in &self.listeners {
            if let Entry::Socket(socket) = &mut self.entries[fd]
                && socket.has_arrivals()
                && ready < out.len()
                && let State::Listening { reported, .. } = &mut socket.state
                && let Some(interest) = socket.interest
            {
                *reported = interest.has(EDGE);
                out[ready] = libc::epoll_event {
                    events: IN,
                    u64: interest.data,
                };
                ready += 1;
            }
        }
        ready
    }

    fn translate(&mut self, event: &Event) -> Option<libc::epoll_event> {
        if event.accepted {
            self.arrived(event.conn, event.tag);
            return None;
        }
        let Some(Entry::Socket(Socket {
            state:
                State::Connected {
                    conn,
                    error_taken,
                    write_shut,
                },
            interest: Some(interest),
            ..
        })) = self.entries.get_mut(event.tag as usize)
        else {
            panic!(
                "an event for descriptor {}, which asked for none",
                event.tag
            );
        };
        assert_eq!(
            *conn, event.conn,
            "descriptor {} is another connection",
            event.tag
        );
        let mut mask = 0;
        if event.readable {
            mask |= IN;
        }
        if event.writable {
            mask |= OUT;
        }
        if event.broken {
            mask |= libc::EPOLLHUP as u32 | interest.events & (IN | OUT | RDHUP);
            if !*error_taken {
                mask |= libc::EPOLLERR as u32;
            }
        }
        if event.peer_ended {
            // EPOLLIN as well, as on Linux: an edge-triggered caller may not
            // have read since the last one
            mask |= interest.events & (IN | RDHUP);
            if *write_shut {
                mask |= libc::EPOLLHUP as u32;
            }
        }
        if interest.has(EDGE) {
            let own = "it was reported just now";
            if event.readable {
                self.context.watch_readable(*conn, false).expect(own);
            }
            if event.writable && !std::mem::take(&mut interest.out_owed) {
                // Reported before, and nothing was written since. Not switched
                // off when it was: the engine then gives the send buffer it
                // promised to the next in line, and the write is refused again
                mask &= !OUT;
                self.context.watch_writable(*conn, false).expect(own);
            }
            if event.broken {
                self.context.watch_broken(*conn, false).expect(own);
            }
            if event.peer_ended {
                self.context.watch_peer_end(*conn, false).expect(own);
            }
            if mask == 0 {
                return None;
            }
        }
        Some(libc::epoll_event {
            events: mask,
            u64: interest.data,
        })
    }

    // ---- The end ----

    /// Close what is still open, let the engine complete every close, and say
    /// how it went. Nobody calls `wait` after this.
    pub fn finish(mut self) -> Result<()> {
        for fd in 0..self.entries.len() {
            if !matches!(self.entries[fd], Entry::Free) {
                self.close(fd as i32)?;
            }
        }
        let limit = Instant::now() + self.context.config().close_timeout + FINISH_MARGIN;
        let mut done = Ok(());
        while self.context.totals().closing > 0 {
            if Instant::now() > limit {
                tell!(
                    "rdma_mux: gave up on {} closes",
                    self.context.totals().closing
                );
                done = Err(libc::ETIMEDOUT);
                break;
            }
            let round = self
                .context
                .wait(&mut self.events, 0, Some(Duration::from_micros(100)));
            if let Err(error) = round {
                done = Err(self.context_error(error));
                break;
            }
        }
        let totals = self.context.totals();
        let counters = totals.counters;
        tell!(
            "rdma_mux: {} accepted, {} broken, {} refused for want of a place, {} for their hello, \
             {} handshakes failed; {} closes cut off; bytes: {} received, {} sent, {} never sent, \
             {} unconfirmed, {} not read; messages: {} received, {} sent; {} of {} writes refused",
            totals.accepted,
            totals.broken,
            totals.refused_full,
            totals.refused_hello,
            totals.handshakes_failed,
            totals.closes_cut,
            counters.bytes_received,
            counters.bytes_sent,
            totals.bytes_unsent,
            totals.bytes_unconfirmed,
            totals.bytes_discarded,
            counters.data_received,
            counters.data_sent,
            counters.writes_refused,
            counters.writes,
        );
        for (what, last) in [
            ("handshake that failed", &totals.last_handshake_failure),
            ("close that was cut off", &totals.last_cut),
        ] {
            if let Some(why) = last {
                tell!("rdma_mux: the last {what}: {why}");
            }
        }
        done
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_peers_end_is_watched_only_where_epoll_reports_it() {
        let peer_end = |events, write_shut| {
            let interest = Interest {
                events,
                data: 0,
                out_owed: true,
            };
            interest.peer_end(write_shut)
        };
        // masstree's: by level, bytes alone, and it never shuts down
        assert!(!peer_end(IN, false));
        for events in [0, IN | OUT, IN | EDGE, IN | OUT | EDGE] {
            assert!(!peer_end(events, false), "{events:#x}");
        }
        for events in [RDHUP, IN | RDHUP, RDHUP | EDGE] {
            assert!(peer_end(events, false), "{events:#x}");
        }
        for events in [0, IN, EDGE, RDHUP] {
            assert!(peer_end(events, true), "{events:#x}");
        }
    }
}

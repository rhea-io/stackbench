// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//==============================================================================
// Imports
//==============================================================================

use super::{
    active_open::ActiveOpenSocket,
    established::EstablishedSocket,
    isn_generator::IsnGenerator,
    passive_open::PassiveSocket,
    queue::TcpQueue,
};
use crate::{
    inetstack::protocols::{
        arp::ArpPeer,
        ethernet2::{
            EtherType2,
            Ethernet2Header,
        },
        ip::{
            EphemeralPorts,
            IpProtocol,
        },
        ipv4::Ipv4Header,
        queue::InetQueue,
        tcp::{
            established::{
                ControlBlock,
                State,
            },
            operations::{
                AcceptFuture,
                ConnectFuture,
                PopFuture,
                PushFuture,
            },
            segment::{
                TcpHeader,
                TcpSegment,
            },
            SeqNumber,
        },
    },
    runtime::{
        fail::Fail,
        memory::DemiBuffer,
        network::{
            config::TcpConfig,
            types::MacAddress,
            NetworkRuntime,
        },
        queue::{
            BackgroundTask,
            IoQueueTable,
        },
        timer::TimerRc,
        QDesc,
    },
    scheduler::{
        scheduler::Scheduler,
        SchedulerHandle,
    },
};
use ::futures::{
    channel::mpsc,
    FutureExt,
};
use ::rand::{
    prelude::SmallRng,
    Rng,
    SeedableRng,
};

use ::std::{
    cell::{
        Ref,
        RefCell,
        RefMut,
    },
    collections::HashMap,
    net::{
        Ipv4Addr,
        SocketAddrV4,
    },
    rc::{
        Rc,
        Weak,
    },
    task::{
        Context,
        Poll,
    },
    time::{
        Duration,
        Instant,
    },
};

#[cfg(feature = "profiler")]
use crate::timer;

//==============================================================================
// Enumerations
//==============================================================================

pub enum Socket {
    Inactive(Option<SocketAddrV4>),
    Listening(PassiveSocket),
    Connecting(ActiveOpenSocket),
    Established(EstablishedSocket),
}

#[derive(PartialEq, Eq, Hash)]
enum SocketId {
    Active(SocketAddrV4, SocketAddrV4),
    Passive(SocketAddrV4),
}

//==============================================================================
// Constants
//==============================================================================

/// Bound on a connection the application has closed (an orphan): TIME-WAIT and FIN-WAIT-2 end silently after this
/// long, any other state ends with a reset after this long without progress (SND.UNA advancing or a state change).
const ORPHAN_TIMEOUT: Duration = Duration::from_secs(60);

//==============================================================================
// Structures
//==============================================================================

/// A connection whose descriptor the application closed.  It drains (sends its data and FIN, takes the peer's FIN)
/// without a descriptor until it closes or its reaper's bound expires.
struct Orphan {
    socket: EstablishedSocket,
    /// Ephemeral port the closed socket allocated, freed when the orphan is reclaimed.
    port: Option<u16>,
    #[allow(unused)]
    reaper: SchedulerHandle,
}

pub struct Inner {
    isn_generator: IsnGenerator,
    ephemeral_ports: EphemeralPorts,
    // queue descriptor -> per queue metadata
    qtable: Rc<RefCell<IoQueueTable<InetQueue>>>,
    // Connection or socket identifier for mapping incoming packets to the Demikernel queue
    addresses: HashMap<SocketId, QDesc>,
    // Closed connections that are still draining, by (local, remote) endpoints.
    orphans: HashMap<(SocketAddrV4, SocketAddrV4), Orphan>,
    rt: Rc<dyn NetworkRuntime>,
    scheduler: Scheduler,
    clock: TimerRc,
    local_link_addr: MacAddress,
    local_ipv4_addr: Ipv4Addr,
    tcp_config: TcpConfig,
    arp: ArpPeer,
    rng: Rc<RefCell<SmallRng>>,
    dead_socket_tx: mpsc::UnboundedSender<QDesc>,
}

pub struct TcpPeer {
    pub(super) inner: Rc<RefCell<Inner>>,
}

//==============================================================================
// Associated Functions
//==============================================================================

impl TcpPeer {
    pub fn new(
        rt: Rc<dyn NetworkRuntime>,
        scheduler: Scheduler,
        qtable: Rc<RefCell<IoQueueTable<InetQueue>>>,
        clock: TimerRc,
        local_link_addr: MacAddress,
        local_ipv4_addr: Ipv4Addr,
        tcp_config: TcpConfig,
        arp: ArpPeer,
        rng_seed: [u8; 32],
    ) -> Result<Self, Fail> {
        let (tx, rx) = mpsc::unbounded();
        let inner = Rc::new(RefCell::new(Inner::new(
            rt.clone(),
            scheduler,
            qtable.clone(),
            clock,
            local_link_addr,
            local_ipv4_addr,
            tcp_config,
            arp,
            rng_seed,
            tx,
            rx,
        )));
        Ok(Self { inner })
    }

    /// Opens a TCP socket.
    pub fn do_socket(&self) -> Result<QDesc, Fail> {
        #[cfg(feature = "profiler")]
        timer!("tcp::socket");
        let inner: Ref<Inner> = self.inner.borrow();
        let mut qtable: RefMut<IoQueueTable<InetQueue>> = inner.qtable.borrow_mut();
        let new_qd: QDesc = qtable.alloc(InetQueue::Tcp(TcpQueue::new()));
        Ok(new_qd)
    }

    pub fn bind(&self, qd: QDesc, mut addr: SocketAddrV4) -> Result<(), Fail> {
        let mut inner: RefMut<Inner> = self.inner.borrow_mut();

        // Check if address is already bound.
        for (socket_id, _) in &inner.addresses {
            match socket_id {
                SocketId::Passive(local) | SocketId::Active(local, _)
                    if local.port() == addr.port()
                        && (local.ip() == addr.ip() || local.ip().is_unspecified() || addr.ip().is_unspecified()) =>
                {
                    return Err(Fail::new(libc::EADDRINUSE, "address already in use"))
                },
                _ => (),
            }
        }

        // Check if this is an ephemeral port.
        if EphemeralPorts::is_private(addr.port()) {
            // Allocate ephemeral port from the pool, to leave  ephemeral port allocator in a consistent state.
            inner.ephemeral_ports.alloc_port(addr.port())?
        }

        // Check if we have to handle wildcard port binding.
        if addr.port() == 0 {
            // Allocate ephemeral port.
            let new_port: u16 = inner.ephemeral_ports.alloc_any()?;
            addr.set_port(new_port);
        }

        // Issue operation.
        let ret: Result<(), Fail> = match inner.qtable.borrow_mut().get_mut(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_socket() {
                Socket::Inactive(None) => {
                    queue.set_socket(Socket::Inactive(Some(addr)));
                    // Private ports were allocated from the ephemeral pool above; the socket returns them.
                    if EphemeralPorts::is_private(addr.port()) {
                        queue.set_port(addr.port());
                    }
                    Ok(())
                },
                Socket::Inactive(_) => Err(Fail::new(libc::EINVAL, "socket is already bound to an address")),
                Socket::Listening(_) => Err(Fail::new(libc::EINVAL, "socket is already listening")),
                Socket::Connecting(_) => Err(Fail::new(libc::EINVAL, "socket is connecting")),
                Socket::Established(_) => Err(Fail::new(libc::EINVAL, "socket is connected")),
            },
            _ => Err(Fail::new(libc::EBADF, "invalid queue descriptor")),
        };

        // Handle return value.
        match ret {
            Ok(x) => {
                inner.addresses.insert(SocketId::Passive(addr), qd);
                Ok(x)
            },
            Err(e) => {
                // Rollback ephemeral port allocation.
                if EphemeralPorts::is_private(addr.port()) {
                    inner.ephemeral_ports.free(addr.port());
                }
                Err(e)
            },
        }
    }

    pub fn receive(&self, ip_header: &Ipv4Header, buf: DemiBuffer) -> Result<(), Fail> {
        self.inner.borrow_mut().receive(ip_header, buf)
    }

    // Marks the target socket as passive.
    pub fn listen(&self, qd: QDesc, backlog: usize) -> Result<(), Fail> {
        // This code borrows a reference to inner, instead of the entire self structure,
        // so we can still borrow self later.
        let mut inner_: RefMut<Inner> = self.inner.borrow_mut();
        let inner: &mut Inner = &mut *inner_;
        let mut qtable: RefMut<IoQueueTable<InetQueue>> = inner.qtable.borrow_mut();
        // Get bound address while checking for several issues.
        match qtable.get_mut(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_mut_socket() {
                Socket::Inactive(Some(local)) => {
                    // Check if there isn't a socket listening on this address/port pair.
                    if inner.addresses.contains_key(&SocketId::Passive(*local)) {
                        if *inner.addresses.get(&SocketId::Passive(*local)).unwrap() != qd {
                            return Err(Fail::new(
                                libc::EADDRINUSE,
                                "another socket is already listening on the same address/port pair",
                            ));
                        }
                    }

                    let nonce: u32 = inner.rng.borrow_mut().gen();
                    let socket = PassiveSocket::new(
                        *local,
                        backlog,
                        inner.rt.clone(),
                        inner.scheduler.clone(),
                        inner.clock.clone(),
                        inner.tcp_config.clone(),
                        inner.local_link_addr,
                        inner.arp.clone(),
                        nonce,
                    );
                    inner.addresses.insert(SocketId::Passive(local.clone()), qd);
                    queue.set_socket(Socket::Listening(socket));
                    Ok(())
                },
                Socket::Inactive(None) => {
                    return Err(Fail::new(libc::EDESTADDRREQ, "socket is not bound to a local address"))
                },
                Socket::Listening(_) => return Err(Fail::new(libc::EINVAL, "socket is already listening")),
                Socket::Connecting(_) => return Err(Fail::new(libc::EINVAL, "socket is connecting")),
                Socket::Established(_) => return Err(Fail::new(libc::EINVAL, "socket is connected")),
            },
            _ => Err(Fail::new(libc::EBADF, "invalid queue descriptor")),
        }
    }

    /// Accepts an incoming connection.
    pub fn do_accept(&self, qd: QDesc) -> (QDesc, AcceptFuture) {
        let mut inner_: RefMut<Inner> = self.inner.borrow_mut();
        let inner: &mut Inner = &mut *inner_;

        let new_qd: QDesc = inner.qtable.borrow_mut().alloc(InetQueue::Tcp(TcpQueue::new()));
        (new_qd, AcceptFuture::new(qd, new_qd, self.inner.clone()))
    }

    /// Handles an incoming connection.
    pub fn poll_accept(
        &self,
        qd: QDesc,
        new_qd: QDesc,
        ctx: &mut Context,
    ) -> Poll<Result<(QDesc, SocketAddrV4), Fail>> {
        let mut inner: RefMut<Inner> = self.inner.borrow_mut();

        let accept_result = {
            let mut qtable: RefMut<IoQueueTable<InetQueue>> = inner.qtable.borrow_mut();
            match qtable.get_mut(&qd) {
                Some(InetQueue::Tcp(queue)) => match queue.get_mut_socket() {
                    Socket::Listening(socket) => socket.poll_accept(ctx),
                    _ => return Poll::Ready(Err(Fail::new(libc::EOPNOTSUPP, "socket not listening"))),
                },
                _ => return Poll::Ready(Err(Fail::new(libc::EBADF, "invalid queue descriptor"))),
            }
        };
        let cb: ControlBlock = match accept_result {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(cb)) => cb,
            Poll::Ready(Err(err)) => {
                inner.qtable.borrow_mut().free(&new_qd);
                return Poll::Ready(Err(err));
            },
        };

        let established: EstablishedSocket = EstablishedSocket::new(cb, new_qd, inner.dead_socket_tx.clone());
        let local: SocketAddrV4 = established.cb.get_local();
        let remote: SocketAddrV4 = established.cb.get_remote();
        match inner.qtable.borrow_mut().get_mut(&new_qd) {
            Some(InetQueue::Tcp(queue)) => queue.set_socket(Socket::Established(established)),
            _ => panic!("Should have been pre-allocated!"),
        };
        if inner
            .addresses
            .insert(SocketId::Active(local, remote), new_qd)
            .is_some()
        {
            panic!("duplicate queue descriptor in established sockets table");
        }
        // TODO: Reset the connection if the following following check fails, instead of panicking.
        Poll::Ready(Ok((new_qd, remote)))
    }

    pub fn connect(&self, qd: QDesc, remote: SocketAddrV4) -> Result<ConnectFuture, Fail> {
        let mut inner_: RefMut<Inner> = self.inner.borrow_mut();
        let inner: &mut Inner = &mut *inner_;
        let mut qtable: RefMut<IoQueueTable<InetQueue>> = inner.qtable.borrow_mut();

        // Get local address bound to socket.
        match qtable.get_mut(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_socket() {
                Socket::Inactive(local_socket) => {
                    let (local, port): (SocketAddrV4, Option<u16>) = match local_socket {
                        Some(local) => (local.clone(), None),
                        None => {
                            let local_port: u16 = inner.ephemeral_ports.alloc_any()?;
                            (SocketAddrV4::new(inner.local_ipv4_addr, local_port), Some(local_port))
                        },
                    };
                    // A closed connection may still hold this 4-tuple (only possible after an explicit bind).
                    if inner.orphans.contains_key(&(local, remote)) {
                        if let Some(port) = port {
                            inner.ephemeral_ports.free(port);
                        }
                        return Err(Fail::new(libc::EADDRINUSE, "connection is still closing"));
                    }

                    // Create active socket.
                    let local_isn: SeqNumber = inner.isn_generator.generate(&local, &remote);
                    let socket: ActiveOpenSocket = ActiveOpenSocket::new(
                        inner.scheduler.clone(),
                        local_isn,
                        local,
                        remote,
                        inner.rt.clone(),
                        inner.tcp_config.clone(),
                        inner.local_link_addr,
                        inner.clock.clone(),
                        inner.arp.clone(),
                    );

                    // Update socket state.
                    queue.set_socket(Socket::Connecting(socket));
                    if let Some(port) = port {
                        queue.set_port(port);
                    }
                    inner.addresses.insert(SocketId::Active(local, remote.clone()), qd)
                },
                Socket::Listening(_) => return Err(Fail::new(libc::EOPNOTSUPP, "socket is listening")),
                Socket::Connecting(_) => return Err(Fail::new(libc::EALREADY, "socket is connecting")),
                Socket::Established(_) => return Err(Fail::new(libc::EISCONN, "socket is connected")),
            },
            _ => return Err(Fail::new(libc::EBADF, "invalid queue descriptor"))?,
        };
        Ok(ConnectFuture {
            qd: qd,
            inner: self.inner.clone(),
        })
    }

    /// TODO: Should probably check for valid queue descriptor before we schedule the future
    pub fn push(&self, qd: QDesc, buf: DemiBuffer) -> PushFuture {
        let err: Option<Fail> = match self.send(qd, buf) {
            Ok(()) => None,
            Err(e) => Some(e),
        };
        PushFuture { qd, err }
    }

    /// Creates a receive operation bound to the connection the descriptor refers to now, so that it can never consume
    /// data of a later socket reusing the descriptor.  After the descriptor is closed, it ends with ECANCELED.
    pub fn pop(&self, qd: QDesc, size: Option<usize>) -> PopFuture {
        let inner: Ref<Inner> = self.inner.borrow();
        let qtable: Ref<IoQueueTable<InetQueue>> = inner.qtable.borrow();
        let cb: Result<Rc<ControlBlock>, Fail> = match qtable.get(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_socket() {
                Socket::Established(socket) => Ok(socket.cb.clone()),
                Socket::Connecting(_) => Err(Fail::new(libc::EINPROGRESS, "socket connecting")),
                Socket::Inactive(_) => Err(Fail::new(libc::EBADF, "socket inactive")),
                Socket::Listening(_) => Err(Fail::new(libc::ENOTCONN, "socket listening")),
            },
            _ => Err(Fail::new(libc::EBADF, "bad queue descriptor")),
        };
        PopFuture::new(qd, size, cb)
    }

    fn send(&self, qd: QDesc, buf: DemiBuffer) -> Result<(), Fail> {
        let inner = self.inner.borrow();
        let qtable = inner.qtable.borrow();
        match qtable.get(&qd) {
            Some(InetQueue::Tcp(ref queue)) => match queue.get_socket() {
                Socket::Established(ref socket) => socket.send(buf),
                _ => Err(Fail::new(libc::ENOTCONN, "connection not established")),
            },
            _ => Err(Fail::new(libc::EBADF, "bad queue descriptor")),
        }
    }

    /// Shuts down the sending direction of a connected socket.  Repeated calls succeed.
    pub fn shutdown_write(&self, qd: QDesc) -> Result<(), Fail> {
        let inner = self.inner.borrow();
        let qtable = inner.qtable.borrow();
        match qtable.get(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_socket() {
                Socket::Established(socket) => socket.shutdown_write(),
                _ => Err(Fail::new(libc::ENOTCONN, "socket is not connected")),
            },
            _ => Err(Fail::new(libc::EBADF, "bad queue descriptor")),
        }
    }

    /// Sets whether closing the socket aborts its connection with a reset (SO_LINGER with a zero timeout).
    pub fn set_linger_abort(&self, qd: QDesc, abort: bool) -> Result<(), Fail> {
        let inner = self.inner.borrow();
        let mut qtable = inner.qtable.borrow_mut();
        match qtable.get_mut(&qd) {
            Some(InetQueue::Tcp(queue)) => {
                queue.set_linger_abort(abort);
                Ok(())
            },
            _ => Err(Fail::new(libc::EBADF, "bad queue descriptor")),
        }
    }

    /// Closes a TCP socket and releases its descriptor.  A connection keeps draining without the descriptor.
    pub fn do_close(&self, qd: QDesc) -> Result<(), Fail> {
        let owner: Weak<RefCell<Inner>> = Rc::downgrade(&self.inner);
        self.inner.borrow_mut().close(qd, owner)
    }

    pub fn local_endpoint(&self, qd: QDesc) -> Result<SocketAddrV4, Fail> {
        let inner = self.inner.borrow();
        let qtable = inner.qtable.borrow();
        match qtable.get(&qd) {
            Some(InetQueue::Tcp(queue)) => Ok(match queue.get_socket() {
                Socket::Inactive(local) => local.unwrap_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                Socket::Listening(socket) => socket.endpoint(),
                Socket::Connecting(socket) => socket.endpoints().0,
                Socket::Established(socket) => socket.endpoints().0,
            }),
            Some(_) => Err(Fail::new(libc::ENOTSUP, "only TCP sockets are supported")),
            None => Err(Fail::new(libc::EBADF, "bad queue descriptor")),
        }
    }

    pub fn remote_mss(&self, qd: QDesc) -> Result<usize, Fail> {
        let inner = self.inner.borrow();
        let qtable: Ref<IoQueueTable<InetQueue>> = inner.qtable.borrow();
        match qtable.get(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_socket() {
                Socket::Established(socket) => Ok(socket.remote_mss()),
                _ => Err(Fail::new(libc::ENOTCONN, "connection not established")),
            },
            _ => Err(Fail::new(libc::EBADF, "bad queue descriptor")),
        }
    }

    /// Returns how many more bytes pushes are sure to add now, 0 without a configured send buffer size.
    pub fn send_room(&self, qd: QDesc) -> Result<usize, Fail> {
        let inner = self.inner.borrow();
        let qtable: Ref<IoQueueTable<InetQueue>> = inner.qtable.borrow();
        match qtable.get(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_socket() {
                Socket::Established(socket) => Ok(socket.send_room()),
                _ => Err(Fail::new(libc::ENOTCONN, "connection not established")),
            },
            _ => Err(Fail::new(libc::EBADF, "bad queue descriptor")),
        }
    }

    pub fn current_rto(&self, qd: QDesc) -> Result<Duration, Fail> {
        let inner = self.inner.borrow();
        let qtable: Ref<IoQueueTable<InetQueue>> = inner.qtable.borrow();
        match qtable.get(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_socket() {
                Socket::Established(socket) => Ok(socket.current_rto()),
                _ => return Err(Fail::new(libc::ENOTCONN, "connection not established")),
            },
            _ => return Err(Fail::new(libc::EBADF, "bad queue descriptor")),
        }
    }

    pub fn endpoints(&self, qd: QDesc) -> Result<(SocketAddrV4, SocketAddrV4), Fail> {
        let inner = self.inner.borrow();
        let qtable: Ref<IoQueueTable<InetQueue>> = inner.qtable.borrow();
        match qtable.get(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_socket() {
                Socket::Established(socket) => Ok(socket.endpoints()),
                _ => Err(Fail::new(libc::ENOTCONN, "connection not established")),
            },
            _ => Err(Fail::new(libc::EBADF, "bad queue descriptor")),
        }
    }
}

#[cfg(test)]
impl TcpPeer {
    pub fn state(&self, qd: QDesc) -> Option<State> {
        let inner = self.inner.borrow();
        let qtable = inner.qtable.borrow();
        match qtable.get(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_socket() {
                Socket::Established(socket) => Some(socket.cb.state()),
                _ => None,
            },
            _ => None,
        }
    }

    /// Panics unless `qd` is an established socket.
    pub fn retransmit_deadline(&self, qd: QDesc) -> Option<Instant> {
        let inner = self.inner.borrow();
        let qtable = inner.qtable.borrow();
        match qtable.get(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_socket() {
                Socket::Established(socket) => socket.cb.get_retransmit_deadline(),
                _ => panic!("connection not established"),
            },
            _ => panic!("bad queue descriptor"),
        }
    }

    pub fn orphan_state(&self, local: SocketAddrV4, remote: SocketAddrV4) -> Option<State> {
        self.inner.borrow().orphans.get(&(local, remote)).map(|orphan| orphan.socket.cb.state())
    }

    pub fn orphan_count(&self) -> usize {
        self.inner.borrow().orphans.len()
    }

    pub fn has_route(&self, local: SocketAddrV4, remote: Option<SocketAddrV4>) -> bool {
        let id: SocketId = match remote {
            Some(remote) => SocketId::Active(local, remote),
            None => SocketId::Passive(local),
        };
        self.inner.borrow().addresses.contains_key(&id)
    }

    pub fn free_port_count(&self, port: u16) -> usize {
        self.inner.borrow().ephemeral_ports.count_free(port)
    }
}

impl Inner {
    fn new(
        rt: Rc<dyn NetworkRuntime>,
        scheduler: Scheduler,
        qtable: Rc<RefCell<IoQueueTable<InetQueue>>>,
        clock: TimerRc,
        local_link_addr: MacAddress,
        local_ipv4_addr: Ipv4Addr,
        tcp_config: TcpConfig,
        arp: ArpPeer,
        rng_seed: [u8; 32],
        dead_socket_tx: mpsc::UnboundedSender<QDesc>,
        _dead_socket_rx: mpsc::UnboundedReceiver<QDesc>,
    ) -> Self {
        let mut rng: SmallRng = SmallRng::from_seed(rng_seed);
        let ephemeral_ports: EphemeralPorts = EphemeralPorts::new(&mut rng);
        let nonce: u32 = rng.gen();
        Self {
            isn_generator: IsnGenerator::new(nonce),
            ephemeral_ports,
            rt: rt,
            scheduler,
            qtable: qtable.clone(),
            addresses: HashMap::<SocketId, QDesc>::new(),
            orphans: HashMap::new(),
            clock: clock,
            local_link_addr: local_link_addr,
            local_ipv4_addr: local_ipv4_addr,
            tcp_config: tcp_config,
            arp: arp,
            rng: Rc::new(RefCell::new(rng)),
            dead_socket_tx: dead_socket_tx,
        }
    }

    fn receive(&mut self, ip_hdr: &Ipv4Header, buf: DemiBuffer) -> Result<(), Fail> {
        let (mut tcp_hdr, data) = TcpHeader::parse(ip_hdr, buf, self.tcp_config.get_rx_checksum_offload())?;
        debug!("TCP received {:?}", tcp_hdr);
        let local = SocketAddrV4::new(ip_hdr.get_dest_addr(), tcp_hdr.dst_port);
        let remote = SocketAddrV4::new(ip_hdr.get_src_addr(), tcp_hdr.src_port);
        let data_len: usize = data.len();

        if remote.ip().is_broadcast() || remote.ip().is_multicast() || remote.ip().is_unspecified() {
            return Err(Fail::new(libc::EINVAL, "invalid address type"));
        }

        // grab the queue descriptor based on the incoming.  Live connections come first, then closed connections that
        // are still draining, then listeners.
        let qd: Option<QDesc> = match self.addresses.get(&SocketId::Active(local, remote)) {
            Some(&qdesc) => Some(qdesc),
            None => {
                if let Some(orphan) = self.orphans.get(&(local, remote)) {
                    let cb: Rc<ControlBlock> = orphan.socket.cb.clone();
                    if !(tcp_hdr.syn && !tcp_hdr.ack && cb.state() == State::TimeWait) {
                        debug!("Routing to closed connection: {:?}", (local, remote));
                        cb.receive(&mut tcp_hdr, data);
                        if cb.state() == State::Closed {
                            self.reclaim_orphan(&cb);
                        }
                        return Ok(());
                    }
                    // A new connection request ends TIME-WAIT for its 4-tuple; the listener takes the SYN.
                    self.reclaim_orphan(&cb);
                }
                self.addresses
                    .get(&SocketId::Passive(local))
                    .or_else(|| {
                        self.addresses
                            .get(&SocketId::Passive(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, local.port())))
                    })
                    .copied()
            },
        };
        let qd: QDesc = match qd {
            Some(qd) => qd,
            None => {
                // No socket: answer with a reset (CLOSED state).
                debug!("Sending RST for {:?}, {:?}", local, remote);
                self.send_rst(&local, &remote, &tcp_hdr, data_len);
                return Ok(());
            },
        };
        // look up the queue metadata based on queue descriptor.
        let mut qtable = self.qtable.borrow_mut();
        match qtable.get_mut(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_mut_socket() {
                Socket::Established(socket) => {
                    debug!("Routing to established connection: {:?}", socket.endpoints());
                    socket.receive(&mut tcp_hdr, data);
                    return Ok(());
                },
                Socket::Connecting(socket) => {
                    debug!("Routing to connecting connection: {:?}", socket.endpoints());
                    socket.receive(&tcp_hdr);
                    return Ok(());
                },
                Socket::Listening(socket) => {
                    debug!("Routing to passive connection: {:?}", local);
                    match socket.receive(ip_hdr, &tcp_hdr) {
                        // An acknowledgment the listener rejects belongs to no connection, e.g. one already reclaimed:
                        // answer it with a reset (RFC 9293 section 3.10.7.2) and still report the rejection.
                        Err(e) if e.errno == libc::EBADMSG && tcp_hdr.ack => {
                            drop(qtable);
                            self.send_rst(&local, &remote, &tcp_hdr, data_len);
                            return Err(e);
                        },
                        result => return result,
                    }
                },
                Socket::Inactive(_) => (),
            },
            _ => panic!("No queue descriptor"),
        };
        drop(qtable);

        // The packet isn't for an open port; send a RST segment.
        debug!("Sending RST for {:?}, {:?}", local, remote);
        self.send_rst(&local, &remote, &tcp_hdr, data_len);
        Ok(())
    }

    /// Answers a segment no connection accepts with the RFC 9293 section 3.10.7.1 reset.  Resets are never answered.
    fn send_rst(&self, local: &SocketAddrV4, remote: &SocketAddrV4, header: &TcpHeader, payload_len: usize) {
        let tcp_hdr: TcpHeader = match header.reset_reply(payload_len) {
            Some(tcp_hdr) => tcp_hdr,
            None => return,
        };
        // TODO: Make this work pending on ARP resolution if needed.
        let remote_link_addr: MacAddress = match self.arp.try_query(remote.ip().clone()) {
            Some(remote_link_addr) => remote_link_addr,
            None => {
                warn!("send_rst(): destination {:?} not in ARP cache", remote.ip());
                return;
            },
        };
        let segment = TcpSegment {
            ethernet2_hdr: Ethernet2Header::new(remote_link_addr, self.local_link_addr, EtherType2::Ipv4),
            ipv4_hdr: Ipv4Header::new(local.ip().clone(), remote.ip().clone(), IpProtocol::TCP),
            tcp_hdr,
            data: None,
            tx_checksum_offload: self.tcp_config.get_tx_checksum_offload(),
        };
        self.rt.transmit(Box::new(segment));
    }

    // Removes a route if this descriptor owns it.
    fn remove_route(&mut self, id: &SocketId, qd: QDesc) {
        if self.addresses.get(id) == Some(&qd) {
            self.addresses.remove(id);
        }
    }

    fn free_port(&mut self, port: Option<u16>) {
        if let Some(port) = port {
            self.ephemeral_ports.free(port);
        }
    }

    fn close(&mut self, qd: QDesc, owner: Weak<RefCell<Inner>>) -> Result<(), Fail> {
        // Listening and connecting sockets keep their descriptors.
        let listener: Option<SocketAddrV4> = match self.qtable.borrow().get(&qd) {
            Some(InetQueue::Tcp(queue)) => match queue.get_socket() {
                // Outstanding accept operations still refer to the listener by descriptor; only its address is
                // released.
                Socket::Listening(socket) => Some(socket.endpoint()),
                Socket::Connecting(_) => {
                    let cause: String = format!("cannot close a connecting socket (qd={:?})", qd);
                    error!("do_close(): {}", &cause);
                    return Err(Fail::new(libc::ENOTSUP, &cause));
                },
                Socket::Inactive(_) | Socket::Established(_) => None,
            },
            _ => return Err(Fail::new(libc::EBADF, "bad queue descriptor")),
        };
        if let Some(endpoint) = listener {
            self.remove_route(&SocketId::Passive(endpoint), qd);
            return Ok(());
        }

        // Release the descriptor.  Receive operations are bound to their connection, not to the descriptor.
        let queue: TcpQueue = match self.qtable.borrow_mut().free(&qd) {
            Some(InetQueue::Tcp(queue)) => queue,
            _ => unreachable!("TCP queue checked above"),
        };
        let linger_abort: bool = queue.linger_abort();
        let (socket, port): (Socket, Option<u16>) = queue.into_parts();
        match socket {
            Socket::Inactive(addr) => {
                if let Some(addr) = addr {
                    self.remove_route(&SocketId::Passive(addr), qd);
                }
                self.free_port(port);
            },
            Socket::Established(socket) => {
                let (local, remote): (SocketAddrV4, SocketAddrV4) = socket.endpoints();
                self.remove_route(&SocketId::Active(local, remote), qd);
                // An address bound before connecting.
                self.remove_route(&SocketId::Passive(local), qd);
                if linger_abort {
                    socket.cb.abort();
                } else if let Err(e) = socket.cb.shutdown_write() {
                    // A reset connection has already closed and is reclaimed below.
                    debug!("do_close(): write shutdown failed: {:?}", e);
                }
                socket.cb.close_reads();
                self.orphan(socket, port, owner);
            },
            Socket::Listening(_) | Socket::Connecting(_) => unreachable!("not released above"),
        }
        Ok(())
    }

    // Keeps a closed connection until it drains, under a reaper task bounding its lifetime.
    fn orphan(&mut self, socket: EstablishedSocket, port: Option<u16>, owner: Weak<RefCell<Inner>>) {
        let cb: Rc<ControlBlock> = socket.cb.clone();
        if cb.state() == State::Closed {
            self.free_port(port);
            return;
        }
        let task: BackgroundTask = BackgroundTask::new(
            String::from("Inetstack::TCP::orphan::reaper"),
            Box::pin(reap_orphan(cb.clone(), owner, self.clock.now() + ORPHAN_TIMEOUT)),
        );
        match self.scheduler.insert(task) {
            Some(reaper) => {
                let id: (SocketAddrV4, SocketAddrV4) = (cb.get_local(), cb.get_remote());
                if let Some(old) = self.orphans.insert(id, Orphan { socket, port, reaper }) {
                    old.socket.cb.enter_closed(None);
                    self.free_port(old.port);
                }
            },
            None => {
                warn!("orphan(): cannot schedule a reaper, aborting the connection");
                cb.abort();
                self.free_port(port);
            },
        }
    }

    // Releases a closed connection's 4-tuple and port, and its tasks with it.
    fn reclaim_orphan(&mut self, cb: &Rc<ControlBlock>) {
        let id: (SocketAddrV4, SocketAddrV4) = (cb.get_local(), cb.get_remote());
        if !self.orphans.get(&id).map_or(false, |orphan| Rc::ptr_eq(&orphan.socket.cb, cb)) {
            return;
        }
        if let Some(orphan) = self.orphans.remove(&id) {
            if orphan.socket.cb.state() != State::Closed {
                orphan.socket.cb.enter_closed(None);
            }
            self.free_port(orphan.port);
        }
    }

    pub(super) fn poll_connect_finished(&mut self, qd: QDesc, context: &mut Context) -> Poll<Result<(), Fail>> {
        let mut qtable: RefMut<IoQueueTable<InetQueue>> = self.qtable.borrow_mut();
        match qtable.get_mut(&qd) {
            Some(InetQueue::Tcp(queue)) => {
                let (result, (local, remote)): (Result<ControlBlock, Fail>, (SocketAddrV4, SocketAddrV4)) =
                    match queue.get_mut_socket() {
                        Socket::Connecting(socket) => match socket.poll_result(context) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(r) => (r, socket.endpoints()),
                        },
                        _ => return Poll::Ready(Err(Fail::new(libc::EAGAIN, "socket not connecting"))),
                    };
                match result {
                    Ok(cb) => {
                        let new_socket = Socket::Established(EstablishedSocket::new(cb, qd, self.dead_socket_tx.clone()));
                        queue.set_socket(new_socket);
                        Poll::Ready(Ok(()))
                    },
                    Err(fail) => {
                        // A failed connect releases its connection route.  A socket bound before connecting keeps its
                        // address; otherwise it frees the port connect allocated.  Either way it can connect again.
                        let active: SocketId = SocketId::Active(local, remote);
                        if self.addresses.get(&active) == Some(&qd) {
                            self.addresses.remove(&active);
                        }
                        if self.addresses.get(&SocketId::Passive(local)) == Some(&qd) {
                            queue.set_socket(Socket::Inactive(Some(local)));
                        } else {
                            queue.set_socket(Socket::Inactive(None));
                            if let Some(port) = queue.take_port() {
                                self.ephemeral_ports.free(port);
                            }
                        }
                        Poll::Ready(Err(fail))
                    },
                }
            },
            _ => Poll::Ready(Err(Fail::new(libc::EBADF, "bad queue descriptor"))),
        }
    }
}

/// Bounds the lifetime of a closed connection, then reclaims it.  The bound starts at `deadline`, set on close.
async fn reap_orphan(cb: Rc<ControlBlock>, owner: Weak<RefCell<Inner>>, mut deadline: Instant) {
    loop {
        let (state, state_changed) = cb.watch_state();
        futures::pin_mut!(state_changed);
        if state == State::Closed {
            break;
        }
        let (_, send_unacked_changed) = cb.get_send_unacked();
        futures::pin_mut!(send_unacked_changed);
        let timeout = cb.clock.wait_until(cb.clock.clone(), deadline).fuse();
        futures::pin_mut!(timeout);
        let expired: bool = futures::select_biased! {
            _ = state_changed => false,
            _ = send_unacked_changed => false,
            _ = timeout => true,
        };
        if !expired {
            // Progress restarts the bound.
            deadline = cb.clock.now() + ORPHAN_TIMEOUT;
            continue;
        }
        match state {
            State::TimeWait | State::FinWait2 => cb.enter_closed(None),
            _ => {
                // No progress: give up with a reset, resolving the peer's link address if the cache lost it.
                match cb.arp().query(cb.get_remote().ip().clone()).await {
                    Ok(remote_link_addr) if cb.state() != State::Closed => cb.emit_rst(remote_link_addr),
                    Ok(_) => (),
                    Err(e) => warn!("reap_orphan(): cannot resolve the peer for a reset: {:?}", e),
                }
                cb.enter_closed(None);
            },
        }
        break;
    }
    if let Some(owner) = owner.upgrade() {
        owner.borrow_mut().reclaim_orphan(&cb);
    }
}

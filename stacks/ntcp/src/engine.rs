//! The owner's ntcp Network behind one object-safe interface, so that the
//! descriptor layer is the same for every packet backend.

use ntcp_io::PacketIo;
#[cfg(any(test, loopback))]
use ntcp_io::{PacketLayer, TxOutcome};
#[cfg(feature = "latency-record")]
use ntcp_native::{ArrivalBase, ArrivalCounts, ArrivalWriter};
use ntcp_native::{
    ConnId, ConnectOptions, ConnectionInfo, Counters, DrainReport, DriveReport, Error, Event,
    FastPathStats, IcmpOutputCounters, Instant, ListenerId, Network, PushReport, ReadOutcome,
    Readiness, RecordKey, RecordTarget, Result, TimestampEvent, WorkBudget, WriteOptions,
    WriteReceipt,
};
use std::io;
use std::net::SocketAddr;
#[cfg(any(test, loopback))]
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::fd::{OwnedFd, RawFd};
#[cfg(any(test, loopback))]
use std::os::unix::net::UnixDatagram;

/// A packet backend of an owner's Network.
pub trait Backend: PacketIo + 'static {
    /// A descriptor that becomes readable when packets arrive, for an idle
    /// owner to sleep on; None busy-polls the backend.
    fn wait_fd(&self) -> Option<RawFd>;

    /// The device clock its packets' hardware RX timestamps count, read
    /// now; None for a backend that stamps none.
    fn read_device_clock(&self) -> Option<io::Result<u64>> {
        None
    }

    /// Whether its queue's hardware RX timestamps are supported, and enabled
    /// (None: unknown); None for a backend that stamps none.
    fn rx_timestamps(&self) -> Option<io::Result<RxTimestamps>> {
        None
    }

    /// The packets its queue sent with payload attached as external
    /// buffers, not copied; None for a backend with no such queue.
    fn tx_external(&self) -> Option<TxExternal> {
        None
    }

    /// The transmit attempts that found its queue's pool empty
    /// (DeviceCounters::tx_nombuf), read from memory alone; 0 for a backend
    /// with no such pool.
    fn tx_nombuf(&self) -> u64 {
        0
    }

    /// Counts at words 0, 1 and 8: bursts to the driver, packets it accepted
    /// and bursts it refused whole. They stay there as long as the backend.
    /// Zeroes for a backend that stages no frames.
    #[cfg(feature = "latency-record")]
    fn tx_bursts(&self) -> *const u64 {
        static NONE: [u64; 9] = [0; 9];
        NONE.as_ptr()
    }
}

/// A queue's hardware RX timestamps (ntcp-io-dpdk's RxTimestampStatus).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RxTimestamps {
    pub supported: bool,
    pub queue_enabled: Option<bool>,
}

/// A DPDK queue's packets sent by extbuf (HostedQueue::tx_external), and
/// whether it sends so (HostedQueue::zero_copy_error is none), with the
/// packets it copied instead and its TX bursts and flushes. Read for the
/// status alone, never on a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxExternal {
    pub port: u16,
    pub queue: u16,
    pub packets: u64,
    pub zero_copy: bool,
    pub copied: TxCopyRefusals,
    pub bursts: TxBursts,
}

/// A DPDK queue's packets with payload above its tx_copybreak that it
/// copied while zero-copy TX was on, because the payload could not go as
/// external buffers (ntcp-io-dpdk's TxCopyRefusals, since ntcp 5b1e44f0),
/// each under the first reason that refused it, each only growing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxCopyRefusals {
    /// The header did not fit the head mbuf.
    pub head_room: TxCopied,
    /// The descriptors exceeded the queue's segment or TSO limit.
    pub segment_limit: TxCopied,
    /// A payload part was in memory the device cannot address.
    pub not_dma_backed: TxCopied,
}

/// The copied packets of one TxCopyRefusals reason and their payload
/// octets, the header not included (ntcp-io-dpdk's TxCopied).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxCopied {
    pub packets: u64,
    pub bytes: u64,
}

#[cfg(feature = "dpdk")]
impl From<ntcp_io_dpdk::TxCopyRefusals> for TxCopyRefusals {
    fn from(refusals: ntcp_io_dpdk::TxCopyRefusals) -> Self {
        let copied = |c: ntcp_io_dpdk::TxCopied| TxCopied {
            packets: c.packets,
            bytes: c.bytes,
        };
        Self {
            head_room: copied(refusals.head_room),
            segment_limit: copied(refusals.segment_limit),
            not_dma_backed: copied(refusals.not_dma_backed),
        }
    }
}

/// The bins of TxBursts::accepted_per_burst: ntcp-io-dpdk's TX stage (32
/// packets) and none.
pub const TX_BURST_BINS: usize = 33;

/// A DPDK queue's TX bursts and flushes (ntcp-io-dpdk's TxQueueStats, since
/// ntcp 366b12c8), each only growing from the adapter's creation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxBursts {
    /// Calls to rte_eth_tx_burst with a nonempty offer.
    pub bursts: u64,
    /// The packets (mbuf chains, a TSO chain one) they accepted.
    pub packets: u64,
    /// flush_transmit calls entering with packets staged, and with none.
    pub nonempty_flushes: u64,
    pub empty_flushes: u64,
    /// Bursts that accepted some of their offer, not all.
    pub partial_bursts: u64,
    /// The packets bursts offered and did not accept, each retry again.
    pub unaccepted_packets: u64,
    /// Completion-only polls by rte_eth_tx_done_cleanup, and by
    /// rte_eth_tx_descriptor_status.
    pub cleanup_polls: u64,
    pub descriptor_status_polls: u64,
    /// Bin n: the bursts that accepted exactly n packets.
    pub accepted_per_burst: [u64; TX_BURST_BINS],
}

/// The owner's clock as a whole-turn write reads it for its push
/// (`Owner::now`): CLOCK_MONOTONIC (a unit test's clock in its place), never
/// below `floor`, the last tick the owner gave ntcp.
#[derive(Clone, Copy)]
pub struct Clock {
    pub floor: Instant,
    #[cfg(test)]
    pub read: fn() -> u64,
}

impl Clock {
    #[inline(always)]
    pub fn now(self) -> Instant {
        #[cfg(not(test))]
        let read = crate::owner::monotonic_ns();
        #[cfg(test)]
        let read = (self.read)();
        self.floor.max(read)
    }
}

/// What a whole-turn write did (`Engine::write_turn`, of slices
/// `Engine::write_turn_vectored`), written in place by the engine; its
/// TurnStatus tells which fields hold it. Flat, so that no nested
/// Option<Result<..>> is moved across the vtable; the error alone, written
/// only on a failure's cold path, is no plain value.
#[repr(C)]
#[derive(Debug, Default)]
pub struct WriteTurn {
    /// The bytes the write took (Written, Pushed, PushFailed).
    pub accepted: usize,
    /// The tick the push read (Pushed, PushFailed).
    pub tick: Instant,
    /// The push's report (Pushed).
    pub push: PushReport,
    /// The push's error (PushFailed) or the write's (WriteFailed), until
    /// the owner takes it.
    pub error: Option<Error>,
}

/// Which of a whole-turn write's outcomes WriteTurn holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TurnStatus {
    /// The write took `accepted` bytes and pushed nothing.
    Written,
    /// The write took `accepted` bytes, and the push at `tick` reported
    /// `push`.
    Pushed,
    /// The write took `accepted` bytes, and the push at `tick` failed with
    /// `error`.
    PushFailed,
    /// The write took nothing for want of room (Error::WouldBlock).
    WouldBlock,
    /// The write failed with `error`.
    WriteFailed,
}

impl WriteTurn {
    #[cold]
    #[inline(never)]
    fn write_failed(&mut self, error: Error) -> TurnStatus {
        if error.is_would_block() {
            return TurnStatus::WouldBlock;
        }
        self.error = Some(error);
        TurnStatus::WriteFailed
    }

    #[cold]
    #[inline(never)]
    fn push_failed(&mut self, error: Error) -> TurnStatus {
        self.error = Some(error);
        TurnStatus::PushFailed
    }
}

pub trait Engine {
    fn connect_with(&mut self, peer: SocketAddr, options: ConnectOptions) -> Result<ConnId>;
    fn listen(&mut self, port: u16, backlog: usize) -> Result<ListenerId>;
    fn accept(&mut self, listener: ListenerId) -> Result<ConnId>;
    fn close_listener(&mut self, listener: ListenerId) -> Result<()>;
    fn try_read(&mut self, id: ConnId, out: &mut [u8]) -> Result<ReadOutcome>;
    /// Network::try_read_len (ntcp 072d30ac): a try_read's bytes alone,
    /// zero at the end of the stream (or for an empty `out`).
    fn try_read_len(&mut self, id: ConnId, out: &mut [u8]) -> Result<usize> {
        Ok(match self.try_read(id, out)? {
            ReadOutcome::Data { len, .. } => len,
            ReadOutcome::Eof | ReadOutcome::EmptyBuffer => 0,
        })
    }
    fn try_write(&mut self, id: ConnId, data: &[u8]) -> Result<usize>;
    /// Network::write_turn: try_write of `data` and, where it took all of
    /// it or, with `push_short`, some, the push of `id` at `clock`'s tick,
    /// read once after the write, into `turn`, which the status names the
    /// fields of. The push's error comes with the bytes taken. The default
    /// makes it of try_write and push, so that a wrapper's hooks of either
    /// stay effective.
    fn write_turn(
        &mut self,
        id: ConnId,
        data: &[u8],
        push_short: bool,
        clock: Clock,
        turn: &mut WriteTurn,
    ) -> TurnStatus {
        let accepted = match self.try_write(id, data) {
            Ok(accepted) => accepted,
            Err(e) => return turn.write_failed(e),
        };
        turn.accepted = accepted;
        if accepted == 0 || (accepted < data.len() && !push_short) {
            return TurnStatus::Written;
        }
        turn.tick = clock.now();
        match self.push(id, turn.tick) {
            Ok(report) => {
                turn.push = report;
                TurnStatus::Pushed
            }
            Err(e) => turn.push_failed(e),
        }
    }
    /// Network::try_write_vectored: `bufs` as one send, PUSH only on the
    /// last byte taken; partial at the first slice it cannot take whole.
    fn try_write_vectored(&mut self, id: ConnId, bufs: &[io::IoSlice<'_>]) -> Result<WriteReceipt>;
    /// Network::write_turn_vectored (ntcp 30e50a08): `write_turn` of `bufs`
    /// as one send, PUSH only on the last byte taken. In ntcp, slices that
    /// together fit a segment take the path of a write of one buffer, more
    /// that of try_write_vectored and push. The default makes it of those
    /// two, so that a wrapper's hooks of either stay effective.
    fn write_turn_vectored(
        &mut self,
        id: ConnId,
        bufs: &[io::IoSlice<'_>],
        push_short: bool,
        clock: Clock,
        turn: &mut WriteTurn,
    ) -> TurnStatus {
        let accepted = match self.try_write_vectored(id, bufs) {
            Ok(receipt) => receipt.accepted,
            Err(e) => return turn.write_failed(e),
        };
        turn.accepted = accepted;
        let offered: usize = bufs.iter().map(|b| b.len()).sum();
        if accepted == 0 || (accepted < offered && !push_short) {
            return TurnStatus::Written;
        }
        turn.tick = clock.now();
        match self.push(id, turn.tick) {
            Ok(report) => {
                turn.push = report;
                TurnStatus::Pushed
            }
            Err(e) => turn.push_failed(e),
        }
    }
    /// A write with `options` (the residence diagnostic's timestamped ones).
    fn try_write_with(
        &mut self,
        id: ConnId,
        data: &[u8],
        options: WriteOptions,
    ) -> Result<WriteReceipt>;
    fn drain_timestamps(&mut self, out: &mut [TimestampEvent]) -> DrainReport;
    /// Backend::read_device_clock of the Network's backend.
    fn read_device_clock(&self) -> Option<io::Result<u64>>;
    /// Backend::rx_timestamps of the Network's backend.
    fn rx_timestamps(&self) -> Option<io::Result<RxTimestamps>>;
    /// Backend::tx_external of the Network's backend.
    fn tx_external(&self) -> Option<TxExternal>;
    fn shutdown_write(&mut self, id: ConnId) -> Result<()>;
    fn close(&mut self, id: ConnId) -> Result<()>;
    fn abort(&mut self, id: ConnId) -> Result<()>;
    fn set_nodelay(&mut self, id: ConnId, enabled: bool) -> Result<()>;
    fn set_send_buffer(&mut self, id: ConnId, bytes: usize) -> Result<()>;
    fn set_receive_buffer(&mut self, id: ConnId, bytes: usize) -> Result<()>;
    fn set_listener_send_buffer(&mut self, listener: ListenerId, bytes: usize) -> Result<()>;
    fn set_listener_receive_buffer(&mut self, listener: ListenerId, bytes: usize) -> Result<()>;
    /// The live (send, receive) sizes of a connection, in ntcp's bytes of
    /// payload and window.
    fn buffer_capacities(&self, id: ConnId) -> Result<(usize, usize)>;
    fn listener_buffer_capacities(&self, listener: ListenerId) -> Result<(usize, usize)>;
    fn connection_info(&self, id: ConnId) -> Result<ConnectionInfo>;
    /// Network::transport_info: the connection's TCP state now (TCP_INFO).
    fn transport_info(&self, id: ConnId) -> Result<ntcp::TransportInfo>;
    fn readiness(&mut self, id: ConnId) -> Result<Readiness>;
    fn acceptable(&self, listener: ListenerId) -> Result<bool>;
    fn drive(&mut self, now: Instant, budget: WorkBudget) -> Result<DriveReport>;
    /// Network::push (ntcp aa41627): Linux's tcp_push of connection `id`
    /// alone, at `now`, where a write call, setsockopt(TCP_NODELAY, 1) or
    /// shutdown(SHUT_WR) ends.
    fn push(&mut self, id: ConnId, now: Instant) -> Result<PushReport>;
    /// Network::next_deadline (ntcp 208759a0): the tick by which the
    /// network next has work for a drive (its current tick when a drive now
    /// would), for an owner about to sleep, asked after its last drive and
    /// pushes; None: only input or a call gives it work. Ticks are the
    /// owner's CLOCK_MONOTONIC nanoseconds, as every Instant it passes.
    fn next_deadline(&self) -> Option<Instant>;
    /// Network::bind_record: from the next drain on, connection `id`'s
    /// events name `key`, the descriptor that holds it.
    fn bind_record(&mut self, id: ConnId, key: RecordKey) -> Result<()>;
    /// Network::drain_record_events: drain_events, a bound connection's
    /// events naming its key (`Bound`), any other's its id (`Unbound`).
    fn drain_record_events(&mut self, out: &mut [Event<RecordTarget>]) -> DrainReport;
    fn is_stopped(&self) -> bool;
    /// Network::failure, as text: why the network stopped, where an error
    /// (a drive's, since ntcp 911b4d7) stopped it.
    fn failure(&self) -> Option<String>;
    fn wait_fd(&self) -> Option<RawFd>;
    /// Network::stack_counters (ntcp 37ac46a3) with the backend's own
    /// tx_nombuf (Backend::tx_nombuf): read from memory alone, no lock or
    /// system call, leaving the port's rx_nombuf 0 and its rx_missed
    /// unmeasured (ntcp 6ca0f79a).
    fn stack_counters(&self) -> Counters;
    fn take_rx_poll_window(&self) -> Option<ntcp_io::RxPollWindow> {
        None
    }
    /// Network::icmp_counters (ntcp 401e56c4): the ICMP messages the
    /// Network originated, dropped, left unsent or rate limited.
    fn icmp_counters(&self) -> IcmpOutputCounters;
    /// The eventfd other members of the shared flows signal when they hand
    /// this Network a packet.
    fn set_wake_fd(&mut self, fd: OwnedFd) -> Result<()>;
    /// Read-only fast-path status and diagnostic counters for status JSON
    /// (ntcp 5d36da54: always on where the Network supports it).
    fn fast_path_supported(&self) -> bool {
        false
    }
    /// The connections on the fast path now (ntcp 8033cd72; not the sticky
    /// Network::fast_path_active, which stays true once a flow graduated).
    fn fast_path_active_flows(&self) -> usize {
        0
    }
    fn fast_path_stats(&self) -> FastPathStats {
        FastPathStats::default()
    }
    /// Backend::tx_bursts, and the Network's calls of the same names: what
    /// the latency recorder asks (record.rs).
    #[cfg(feature = "latency-record")]
    fn tx_bursts(&self) -> *const u64 {
        unimplemented!()
    }
    #[cfg(feature = "latency-record")]
    fn set_arrival_log(&mut self, _: Option<ArrivalWriter>) -> Result<Option<ArrivalWriter>> {
        unimplemented!()
    }
    #[cfg(feature = "latency-record")]
    fn arrival_position(&self) -> u64 {
        unimplemented!()
    }
    #[cfg(feature = "latency-record")]
    fn arrival_counts(&self) -> ArrivalCounts {
        unimplemented!()
    }
    #[cfg(feature = "latency-record")]
    fn arrival_base(&self, _: ConnId) -> Result<ArrivalBase> {
        unimplemented!()
    }
}

impl<P: Backend> Engine for Network<P> {
    fn connect_with(&mut self, peer: SocketAddr, options: ConnectOptions) -> Result<ConnId> {
        Network::connect_with(self, peer, options)
    }
    fn listen(&mut self, port: u16, backlog: usize) -> Result<ListenerId> {
        Network::listen(self, port, backlog)
    }
    fn accept(&mut self, listener: ListenerId) -> Result<ConnId> {
        Network::accept(self, listener)
    }
    fn close_listener(&mut self, listener: ListenerId) -> Result<()> {
        Network::close_listener(self, listener)
    }
    fn try_read(&mut self, id: ConnId, out: &mut [u8]) -> Result<ReadOutcome> {
        Network::try_read(self, id, out)
    }
    fn try_read_len(&mut self, id: ConnId, out: &mut [u8]) -> Result<usize> {
        Network::try_read_len(self, id, out)
    }
    fn try_write(&mut self, id: ConnId, data: &[u8]) -> Result<usize> {
        Network::try_write(self, id, data, WriteOptions::default()).map(|r| r.accepted)
    }
    fn write_turn(
        &mut self,
        id: ConnId,
        data: &[u8],
        push_short: bool,
        clock: Clock,
        turn: &mut WriteTurn,
    ) -> TurnStatus {
        // Network::write_turn gives back the tick its push read, a failed
        // push's too (ntcp 366b12c8).
        match Network::write_turn(self, id, data, push_short, || clock.now()) {
            Ok((accepted, None)) => {
                turn.accepted = accepted;
                TurnStatus::Written
            }
            Ok((accepted, Some((tick, Ok(report))))) => {
                turn.accepted = accepted;
                turn.tick = tick;
                turn.push = report;
                TurnStatus::Pushed
            }
            Ok((accepted, Some((tick, Err(e))))) => {
                turn.accepted = accepted;
                turn.tick = tick;
                turn.push_failed(e)
            }
            Err(e) => turn.write_failed(e),
        }
    }
    fn try_write_with(
        &mut self,
        id: ConnId,
        data: &[u8],
        options: WriteOptions,
    ) -> Result<WriteReceipt> {
        Network::try_write(self, id, data, options)
    }
    fn try_write_vectored(&mut self, id: ConnId, bufs: &[io::IoSlice<'_>]) -> Result<WriteReceipt> {
        Network::try_write_vectored(self, id, bufs)
    }
    fn write_turn_vectored(
        &mut self,
        id: ConnId,
        bufs: &[io::IoSlice<'_>],
        push_short: bool,
        clock: Clock,
        turn: &mut WriteTurn,
    ) -> TurnStatus {
        match Network::write_turn_vectored(self, id, bufs, push_short, || clock.now()) {
            Ok((accepted, None)) => {
                turn.accepted = accepted;
                TurnStatus::Written
            }
            Ok((accepted, Some((tick, Ok(report))))) => {
                turn.accepted = accepted;
                turn.tick = tick;
                turn.push = report;
                TurnStatus::Pushed
            }
            Ok((accepted, Some((tick, Err(e))))) => {
                turn.accepted = accepted;
                turn.tick = tick;
                turn.push_failed(e)
            }
            Err(e) => turn.write_failed(e),
        }
    }
    fn drain_timestamps(&mut self, out: &mut [TimestampEvent]) -> DrainReport {
        Network::drain_timestamps(self, out)
    }
    fn read_device_clock(&self) -> Option<io::Result<u64>> {
        self.backend().read_device_clock()
    }
    fn rx_timestamps(&self) -> Option<io::Result<RxTimestamps>> {
        self.backend().rx_timestamps()
    }
    fn tx_external(&self) -> Option<TxExternal> {
        self.backend().tx_external()
    }
    fn shutdown_write(&mut self, id: ConnId) -> Result<()> {
        Network::shutdown_write(self, id)
    }
    fn close(&mut self, id: ConnId) -> Result<()> {
        Network::close(self, id)
    }
    fn abort(&mut self, id: ConnId) -> Result<()> {
        Network::abort(self, id)
    }
    fn set_nodelay(&mut self, id: ConnId, enabled: bool) -> Result<()> {
        Network::set_nodelay(self, id, enabled)
    }
    fn set_send_buffer(&mut self, id: ConnId, bytes: usize) -> Result<()> {
        Network::set_send_buffer(self, id, bytes)
    }
    fn set_receive_buffer(&mut self, id: ConnId, bytes: usize) -> Result<()> {
        Network::set_receive_buffer(self, id, bytes)
    }
    fn set_listener_send_buffer(&mut self, listener: ListenerId, bytes: usize) -> Result<()> {
        Network::set_listener_send_buffer(self, listener, bytes)
    }
    fn set_listener_receive_buffer(&mut self, listener: ListenerId, bytes: usize) -> Result<()> {
        Network::set_listener_receive_buffer(self, listener, bytes)
    }
    fn buffer_capacities(&self, id: ConnId) -> Result<(usize, usize)> {
        Network::buffer_capacities(self, id)
    }
    fn listener_buffer_capacities(&self, listener: ListenerId) -> Result<(usize, usize)> {
        Network::listener_buffer_capacities(self, listener)
    }
    fn transport_info(&self, id: ConnId) -> Result<ntcp::TransportInfo> {
        Network::transport_info(self, id)
    }
    fn connection_info(&self, id: ConnId) -> Result<ConnectionInfo> {
        Network::connection_info(self, id)
    }
    fn readiness(&mut self, id: ConnId) -> Result<Readiness> {
        Network::readiness(self, id)
    }
    fn acceptable(&self, listener: ListenerId) -> Result<bool> {
        Network::acceptable(self, listener)
    }
    fn drive(&mut self, now: Instant, budget: WorkBudget) -> Result<DriveReport> {
        Network::drive(self, now, budget)
    }
    fn push(&mut self, id: ConnId, now: Instant) -> Result<PushReport> {
        Network::push(self, id, now)
    }
    fn next_deadline(&self) -> Option<Instant> {
        Network::next_deadline(self)
    }
    fn bind_record(&mut self, id: ConnId, key: RecordKey) -> Result<()> {
        Network::bind_record(self, id, key)
    }
    fn drain_record_events(&mut self, out: &mut [Event<RecordTarget>]) -> DrainReport {
        Network::drain_record_events(self, out)
    }
    fn is_stopped(&self) -> bool {
        Network::is_stopped(self)
    }
    fn failure(&self) -> Option<String> {
        Network::failure(self).map(|e| e.to_string())
    }
    fn wait_fd(&self) -> Option<RawFd> {
        self.backend().wait_fd()
    }
    fn stack_counters(&self) -> Counters {
        Counters {
            tx_nombuf: self.backend().tx_nombuf(),
            ..Network::stack_counters(self)
        }
    }
    fn take_rx_poll_window(&self) -> Option<ntcp_io::RxPollWindow> {
        self.backend().take_rx_poll_window()
    }
    fn icmp_counters(&self) -> IcmpOutputCounters {
        Network::icmp_counters(self)
    }
    fn set_wake_fd(&mut self, fd: OwnedFd) -> Result<()> {
        Network::set_neighbor_wake_fd(self, fd)
    }
    fn fast_path_supported(&self) -> bool {
        Network::fast_path_supported(self)
    }
    fn fast_path_active_flows(&self) -> usize {
        Network::fast_path_active_flows(self)
    }
    fn fast_path_stats(&self) -> FastPathStats {
        Network::fast_path_stats(self)
    }
    #[cfg(feature = "latency-record")]
    fn tx_bursts(&self) -> *const u64 {
        self.backend().tx_bursts()
    }
    #[cfg(feature = "latency-record")]
    fn set_arrival_log(&mut self, log: Option<ArrivalWriter>) -> Result<Option<ArrivalWriter>> {
        Network::set_arrival_log(self, log)
    }
    #[cfg(feature = "latency-record")]
    fn arrival_position(&self) -> u64 {
        Network::arrival_position(self)
    }
    #[cfg(feature = "latency-record")]
    fn arrival_counts(&self) -> ArrivalCounts {
        Network::arrival_counts(self)
    }
    #[cfg(feature = "latency-record")]
    fn arrival_base(&self, id: ConnId) -> Result<ArrivalBase> {
        Network::arrival_base(self, id)
    }
}

/// An owner's end of the loopback link: a nonblocking AF_UNIX datagram
/// socket whose datagrams are raw IPv4 packets.
#[cfg(any(test, loopback))]
pub struct Wire(pub UnixDatagram);

#[cfg(any(test, loopback))]
impl PacketIo for Wire {
    fn layer(&self) -> PacketLayer {
        PacketLayer::Ip
    }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        match self.0.recv(out) {
            Ok(len) => Ok(Some(len)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        match self.0.send(packet) {
            Ok(_) => Ok(TxOutcome::Submitted),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(TxOutcome::WouldBlock),
            Err(e) => Err(e),
        }
    }
}

#[cfg(any(test, loopback))]
impl Backend for Wire {
    fn wait_fd(&self) -> Option<RawFd> {
        Some(self.0.as_raw_fd())
    }
}

/// The loopback peer's end of every owner's link, as a port without
/// steering: it receives from all of them and sends everything to owner 0,
/// which hands each flow it does not own to its owner.
#[cfg(any(test, loopback))]
pub struct Hub {
    links: Vec<UnixDatagram>,
    next: usize,
    /// Readable while a link is.
    epoll: OwnedFd,
}

#[cfg(any(test, loopback))]
impl Hub {
    pub fn new(links: Vec<UnixDatagram>) -> io::Result<Self> {
        // SAFETY: plain system call; the descriptor is owned below.
        let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epfd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new descriptor of this process alone.
        let epoll = unsafe { OwnedFd::from_raw_fd(epfd) };
        for link in &links {
            let mut event = libc::epoll_event {
                events: libc::EPOLLIN as u32,
                u64: 0,
            };
            // SAFETY: valid descriptors and event.
            if unsafe {
                libc::epoll_ctl(
                    epoll.as_raw_fd(),
                    libc::EPOLL_CTL_ADD,
                    link.as_raw_fd(),
                    &mut event,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self {
            links,
            next: 0,
            epoll,
        })
    }
}

#[cfg(any(test, loopback))]
impl PacketIo for Hub {
    fn layer(&self) -> PacketLayer {
        PacketLayer::Ip
    }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        for _ in 0..self.links.len() {
            let link = &self.links[self.next];
            self.next = (self.next + 1) % self.links.len();
            match link.recv(out) {
                Ok(len) => return Ok(Some(len)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        match self.links[0].send(packet) {
            Ok(_) => Ok(TxOutcome::Submitted),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(TxOutcome::WouldBlock),
            Err(e) => Err(e),
        }
    }
}

#[cfg(any(test, loopback))]
impl Backend for Hub {
    fn wait_fd(&self) -> Option<RawFd> {
        Some(self.epoll.as_raw_fd())
    }
}

#[cfg(feature = "dpdk")]
impl Backend for ntcp_io_dpdk::HostedQueue {
    fn wait_fd(&self) -> Option<RawFd> {
        None
    }
    fn read_device_clock(&self) -> Option<io::Result<u64>> {
        // Only with the port's rx_timestamps (the residence diagnostic).
        self.clock().map(|_| self.read_clock())
    }
    fn rx_timestamps(&self) -> Option<io::Result<RxTimestamps>> {
        self.clock().map(|_| {
            self.dpdk()
                .rx_timestamp_status()
                .map(|status| RxTimestamps {
                    supported: status.supported,
                    queue_enabled: status.queue_enabled,
                })
        })
    }
    fn tx_external(&self) -> Option<TxExternal> {
        Some(TxExternal {
            port: self.port_id(),
            queue: self.queue(),
            packets: ntcp_io_dpdk::HostedQueue::tx_external(self),
            zero_copy: self.zero_copy_error().is_none(),
            copied: ntcp_io_dpdk::HostedQueue::tx_copy_refusals(self).into(),
            bursts: {
                let s = self.dpdk().tx_queue_stats();
                TxBursts {
                    bursts: s.bursts,
                    packets: s.packets,
                    nonempty_flushes: s.nonempty_flushes,
                    empty_flushes: s.empty_flushes,
                    partial_bursts: s.partial_bursts,
                    unaccepted_packets: s.unaccepted_packets,
                    cleanup_polls: s.cleanup_polls,
                    descriptor_status_polls: s.descriptor_status_polls,
                    accepted_per_burst: s.accepted_per_burst,
                }
            },
        })
    }
    fn tx_nombuf(&self) -> u64 {
        ntcp_io_dpdk::HostedQueue::tx_nombuf(self)
    }
    #[cfg(feature = "latency-record")]
    fn tx_bursts(&self) -> *const u64 {
        use std::mem::offset_of;
        type Stats = ntcp_io_dpdk::TxQueueStats;
        const { assert!(offset_of!(Stats, bursts) == 0) };
        const { assert!(offset_of!(Stats, packets) == 8) };
        const { assert!(offset_of!(Stats, accepted_per_burst) == 64) };
        std::ptr::from_ref(self.dpdk().tx_queue_stats()).cast()
    }
}

/// A loopback backend whose received packets carry hardware RX timestamps
/// of a synthetic device clock, a linear function of CLOCK_MONOTONIC that
/// `read_device_clock` reads, as a device's would: the residence
/// diagnostic on the loopback link, whose own packets have no timestamps.
#[cfg(all(feature = "dpdk", any(test, loopback)))]
pub struct Stamped<P>(pub P);

#[cfg(all(feature = "dpdk", any(test, loopback)))]
impl<P> Stamped<P> {
    /// Device ticks of 0.8 ns (5 per 4 ns) from an origin of their own.
    pub fn ticks(monotonic_ns: u64) -> u64 {
        monotonic_ns + monotonic_ns / 4 + 1_000_000_007
    }

    const CLOCK: ntcp_io::ClockDescriptor = ntcp_io::ClockDescriptor {
        domain: ntcp_io::ClockDomain::Device(0),
        unit: ntcp_io::TimestampUnit::RawTicks { identity: 0 },
    };
}

#[cfg(all(feature = "dpdk", any(test, loopback)))]
impl<P: PacketIo> PacketIo for Stamped<P> {
    fn layer(&self) -> PacketLayer {
        self.0.layer()
    }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        self.0.receive(out)
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        self.0.transmit(packet)
    }
    fn device_counters(&self) -> io::Result<ntcp_io::DeviceCounters> {
        self.0.device_counters()
    }
    // Its device's completion, which autocorking asks (ntcp aa41627): a
    // wrapper that answered the default (Synchronous) would never hold.
    fn tx_completion(&self) -> ntcp_io::TxCompletion {
        self.0.tx_completion()
    }
    fn tx_submissions_completed(&self) -> u64 {
        self.0.tx_submissions_completed()
    }
    // Its device's stage, which every egress pass flushes (ntcp 61caf29a):
    // a wrapper that answered the default (nothing staged) would leave
    // staged frames until the stage filled.
    fn flush_transmit(&mut self) -> io::Result<usize> {
        self.0.flush_transmit()
    }
    fn timestamp_capabilities(&self) -> ntcp_io::TimestampCapabilities {
        ntcp_io::TimestampCapabilities {
            rx_hardware: true,
            ..self.0.timestamp_capabilities()
        }
    }
    fn receive_with_metadata(
        &mut self,
        out: &mut [u8],
    ) -> io::Result<Option<ntcp_io::ReceivedPacket>> {
        let Some(mut packet) = self.0.receive_with_metadata(out)? else {
            return Ok(None);
        };
        packet.timestamps.hardware = Some(ntcp_io::PacketTimestamp {
            value: Self::ticks(crate::owner::monotonic_ns()),
            source: ntcp_io::TimestampSource::Hardware,
            point: ntcp_io::TimestampPoint::DeviceReceive,
            clock: Self::CLOCK,
        });
        Ok(Some(packet))
    }
}

#[cfg(all(feature = "dpdk", any(test, loopback)))]
impl<P: Backend> Backend for Stamped<P> {
    fn wait_fd(&self) -> Option<RawFd> {
        self.0.wait_fd()
    }
    fn read_device_clock(&self) -> Option<io::Result<u64>> {
        Some(Ok(Self::ticks(crate::owner::monotonic_ns())))
    }
    fn rx_timestamps(&self) -> Option<io::Result<RxTimestamps>> {
        Some(Ok(RxTimestamps {
            supported: true,
            queue_enabled: Some(true),
        }))
    }
    fn tx_nombuf(&self) -> u64 {
        self.0.tx_nombuf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ntcp_io::{Measurement, TxCompletion};

    /// A device that completes what it transmits as `completion` says:
    /// NextPoll as DPDK's PMD, Counter as an AF_XDP completion ring.
    struct Device {
        completion: TxCompletion,
        completed: u64,
        /// Frames transmit staged and no flush handed over yet.
        staged: usize,
    }

    impl PacketIo for Device {
        fn layer(&self) -> PacketLayer {
            PacketLayer::Ip
        }
        fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(None)
        }
        fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> {
            self.staged += 1;
            Ok(TxOutcome::Submitted)
        }
        fn flush_transmit(&mut self) -> io::Result<usize> {
            self.staged = 0;
            Ok(0)
        }
        fn tx_completion(&self) -> TxCompletion {
            self.completion
        }
        fn tx_submissions_completed(&self) -> u64 {
            self.completed
        }
    }

    #[cfg(feature = "dpdk")]
    #[test]
    fn stamped_reports_its_inner_devices_tx_completion() {
        for completion in [
            TxCompletion::NextPoll,
            TxCompletion::Counter,
            TxCompletion::Synchronous,
        ] {
            let stamped = Stamped(Device {
                completion,
                completed: 7,
                staged: 0,
            });
            assert_eq!(stamped.tx_completion(), completion);
            assert_eq!(stamped.tx_submissions_completed(), 7);
        }
        // Over the loopback link (the diagnostic's own use) it stays
        // synchronous.
        let (a, _b) = UnixDatagram::pair().unwrap();
        assert_eq!(Stamped(Wire(a)).tx_completion(), TxCompletion::Synchronous);
    }

    #[cfg(feature = "dpdk")]
    #[test]
    fn stamped_flushes_its_inner_devices_stage() {
        let mut stamped = Stamped(Device {
            completion: TxCompletion::NextPoll,
            completed: 0,
            staged: 0,
        });
        assert_eq!(stamped.transmit(&[1]).unwrap(), TxOutcome::Submitted);
        assert_eq!(stamped.transmit(&[2]).unwrap(), TxOutcome::Submitted);
        assert_eq!(stamped.0.staged, 2);
        assert_eq!(stamped.flush_transmit().unwrap(), 0);
        assert_eq!(stamped.0.staged, 0);
    }

    /// A device whose counter reads fail with EIO.
    #[cfg(feature = "dpdk")]
    struct Unreadable;

    #[cfg(feature = "dpdk")]
    impl PacketIo for Unreadable {
        fn layer(&self) -> PacketLayer {
            PacketLayer::Ip
        }
        fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(None)
        }
        fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> {
            Ok(TxOutcome::Submitted)
        }
        fn device_counters(&self) -> io::Result<ntcp_io::DeviceCounters> {
            Err(io::Error::from_raw_os_error(libc::EIO))
        }
    }

    /// Stamped answers its inner device's counter read as it is: the
    /// counters, its error, or ntcp's default for a device without them.
    #[cfg(feature = "dpdk")]
    #[test]
    fn stamped_reads_its_inner_devices_counters() {
        let short = Stamped(Short {
            device_reads: Default::default(),
        });
        assert_eq!(
            short.device_counters().ok(),
            Some(ntcp_io::DeviceCounters {
                rx_nombuf: 5,
                rx_missed: Measurement::Measured(7),
                tx_nombuf: 9,
            })
        );
        assert_eq!(short.0.device_reads.get(), 1);
        let e = Stamped(Unreadable).device_counters().unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EIO));
        let device = || Device {
            completion: TxCompletion::Synchronous,
            completed: 0,
            staged: 0,
        };
        assert_eq!(
            format!("{:?}", Stamped(device()).device_counters()),
            format!("{:?}", device().device_counters())
        );
    }

    /// A queue that ran short of buffers: its port's device counters, read
    /// under a count, and its own transmit shortages.
    struct Short {
        device_reads: std::cell::Cell<u32>,
    }

    impl PacketIo for Short {
        fn layer(&self) -> PacketLayer {
            PacketLayer::Ip
        }
        fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(None)
        }
        fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> {
            Ok(TxOutcome::Submitted)
        }
        fn device_counters(&self) -> io::Result<ntcp_io::DeviceCounters> {
            self.device_reads.set(self.device_reads.get() + 1);
            Ok(ntcp_io::DeviceCounters {
                rx_nombuf: 5,
                rx_missed: Measurement::Measured(7),
                tx_nombuf: 9,
            })
        }
    }

    impl Backend for Short {
        fn wait_fd(&self) -> Option<RawFd> {
            None
        }
        fn tx_nombuf(&self) -> u64 {
            9
        }
    }

    /// stack_counters reads no device counter: the port's rx_nombuf is 0
    /// and its rx_missed unmeasured, never 0, the queue's own transmit
    /// shortages its backend's; ntcp's Network::counters reads the
    /// device's, once.
    #[test]
    fn stack_counters_keep_the_queues_tx_nombuf_and_leave_the_ports_shortages() {
        let mut config = ntcp_native::NetworkConfig::new("198.18.0.1".parse().unwrap(), 1500, 0);
        let short = Short {
            device_reads: Default::default(),
        };
        config.tcp.max_buffer_bytes = config.buffer_budget(1, &short).unwrap();
        let net = Network::new(config, short, [7; 32], 0).unwrap();
        let stack = Engine::stack_counters(&net);
        assert_eq!((stack.rx_nombuf, stack.tx_nombuf), (0, 9));
        assert_eq!(stack.rx_missed.value(), None);
        assert!(stack.rx_missed.unmeasured_reason().is_some());
        assert_eq!(net.backend().device_reads.get(), 0);
        let all = match Network::counters(&net) {
            Ok(all) => all,
            Err(e) => panic!("Short's device counters: {e}"),
        };
        assert_eq!(
            (all.rx_nombuf, &all.rx_missed, all.tx_nombuf),
            (5, &Measurement::Measured(7), 9)
        );
        assert_eq!(net.backend().device_reads.get(), 1);
        // The rest is the same reading.
        assert_eq!(
            Counters {
                rx_nombuf: 0,
                rx_missed: stack.rx_missed.clone(),
                ..all
            },
            stack
        );
    }

    /// The loopback link's ends copy each packet into the kernel's socket
    /// at send: done when transmit returns, so autocorking never holds on
    /// them.
    #[test]
    fn the_loopback_links_ends_complete_synchronously() {
        let (a, b) = UnixDatagram::pair().unwrap();
        assert_eq!(Wire(a).tx_completion(), TxCompletion::Synchronous);
        let hub = Hub::new(vec![b]).unwrap();
        assert_eq!(hub.tx_completion(), TxCompletion::Synchronous);
    }

    /// ntcp-io-dpdk's copy refusals, each reason and count its own value,
    /// arrive under the same names.
    #[cfg(feature = "dpdk")]
    #[test]
    fn the_copy_refusals_keep_their_reasons() {
        let copied = |packets, bytes| ntcp_io_dpdk::TxCopied { packets, bytes };
        let refusals = TxCopyRefusals::from(ntcp_io_dpdk::TxCopyRefusals {
            head_room: copied(2, 3),
            segment_limit: copied(5, 7),
            not_dma_backed: copied(11, 13),
        });
        let copied = |packets, bytes| TxCopied { packets, bytes };
        assert_eq!(
            refusals,
            TxCopyRefusals {
                head_room: copied(2, 3),
                segment_limit: copied(5, 7),
                not_dma_backed: copied(11, 13),
            }
        );
        assert_eq!(
            TxCopyRefusals::from(ntcp_io_dpdk::TxCopyRefusals::default()),
            TxCopyRefusals::default()
        );
    }
}

//! The owner's ntcp Network behind one object-safe interface, so that the
//! descriptor layer is the same for every packet backend.

use ntcp_io::{PacketIo, PacketLayer, TxOutcome};
use ntcp_native::{
    ConnId, ConnectionInfo, DrainReport, DriveReport, Event, Instant, ListenerId, Network,
    ReadOutcome, Readiness, Result, WorkBudget, WriteOptions,
};
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixDatagram;

/// A packet backend of an owner's Network.
pub trait Backend: PacketIo + 'static {
    /// A descriptor that becomes readable when packets arrive, for an idle
    /// owner to sleep on; None busy-polls the backend.
    fn wait_fd(&self) -> Option<RawFd>;
}

pub trait Engine {
    fn connect_from(&mut self, peer: SocketAddr, local_port: Option<u16>) -> Result<ConnId>;
    fn listen(&mut self, port: u16, backlog: usize) -> Result<ListenerId>;
    fn accept(&mut self, listener: ListenerId) -> Result<ConnId>;
    fn close_listener(&mut self, listener: ListenerId) -> Result<()>;
    fn try_read(&mut self, id: ConnId, out: &mut [u8]) -> Result<ReadOutcome>;
    fn try_write(&mut self, id: ConnId, data: &[u8]) -> Result<usize>;
    fn shutdown_write(&mut self, id: ConnId) -> Result<()>;
    fn close(&mut self, id: ConnId) -> Result<()>;
    fn set_nodelay(&mut self, id: ConnId, enabled: bool) -> Result<()>;
    fn connection_info(&self, id: ConnId) -> Result<ConnectionInfo>;
    fn readiness(&mut self, id: ConnId) -> Result<Readiness>;
    fn acceptable(&self, listener: ListenerId) -> Result<bool>;
    fn drive(&mut self, now: Instant, budget: WorkBudget) -> Result<DriveReport>;
    fn drain_events(&mut self, out: &mut [Event]) -> DrainReport;
    fn is_stopped(&self) -> bool;
    fn wait_fd(&self) -> Option<RawFd>;
}

impl<P: Backend> Engine for Network<P> {
    fn connect_from(&mut self, peer: SocketAddr, local_port: Option<u16>) -> Result<ConnId> {
        Network::connect_from(self, peer, local_port)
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
    fn try_write(&mut self, id: ConnId, data: &[u8]) -> Result<usize> {
        Network::try_write(self, id, data, WriteOptions::default()).map(|r| r.accepted)
    }
    fn shutdown_write(&mut self, id: ConnId) -> Result<()> {
        Network::shutdown_write(self, id)
    }
    fn close(&mut self, id: ConnId) -> Result<()> {
        Network::close(self, id)
    }
    fn set_nodelay(&mut self, id: ConnId, enabled: bool) -> Result<()> {
        Network::set_nodelay(self, id, enabled)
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
    fn drain_events(&mut self, out: &mut [Event]) -> DrainReport {
        Network::drain_events(self, out)
    }
    fn is_stopped(&self) -> bool {
        Network::is_stopped(self)
    }
    fn wait_fd(&self) -> Option<RawFd> {
        self.backend().wait_fd()
    }
}

/// One end of the loopback pair: a nonblocking AF_UNIX datagram socket
/// whose datagrams are raw IPv4 packets.
pub struct Wire(pub UnixDatagram);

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

impl Backend for Wire {
    fn wait_fd(&self) -> Option<RawFd> {
        Some(self.0.as_raw_fd())
    }
}

#[cfg(feature = "dpdk")]
impl Backend for ntcp_io_dpdk::HostedQueue {
    fn wait_fd(&self) -> Option<RawFd> {
        None
    }
}

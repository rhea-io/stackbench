//! ntcp's errors and close reasons as errno values (positive; the C ABI
//! returns their negation). include/ntcp_mux.h documents the same table.

use ntcp::{EndpointError, Error as TcpError};
use ntcp_native::{CloseReason, Error};

/// Restores the calling thread's errno when dropped: the backends' system
/// calls (a loopback recv finding no packet, sched_setaffinity, ...) set
/// it, and no exported function may.
pub struct KeepErrno(libc::c_int);

impl KeepErrno {
    pub fn new() -> Self {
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

/// The errno of an ended connection's operation: a read or write after
/// the connection closed, and SO_ERROR once it was established.
pub fn closed(reason: Option<CloseReason>) -> i32 {
    match reason {
        // Both FINs exchanged, or the local write side already shut: no
        // more data can be sent.
        Some(CloseReason::Normal) => libc::EPIPE,
        // No reason: the Network stopped.
        None => libc::EIO,
        Some(CloseReason::Reset) => libc::ECONNRESET,
        Some(CloseReason::Aborted) => libc::ECONNABORTED,
        Some(CloseReason::TimedOut) => libc::ETIMEDOUT,
        Some(CloseReason::NetworkError) => libc::EHOSTUNREACH,
    }
}

/// SO_ERROR of a connection that ended before it was established.
pub fn refused(reason: Option<CloseReason>) -> i32 {
    match reason {
        // A RST answering the SYN.
        Some(CloseReason::Reset) | Some(CloseReason::Normal) | None => libc::ECONNREFUSED,
        Some(CloseReason::Aborted) => libc::ECONNABORTED,
        Some(CloseReason::TimedOut) => libc::ETIMEDOUT,
        Some(CloseReason::NetworkError) => libc::EHOSTUNREACH,
    }
}

fn tcp(error: &EndpointError) -> i32 {
    match error {
        EndpointError::Connection(TcpError::WouldBlock) => libc::EAGAIN,
        EndpointError::Connection(TcpError::InvalidState) => libc::ENOTCONN,
        EndpointError::Connection(TcpError::NoMemory) => libc::ENOMEM,
        EndpointError::Connection(_) => libc::EINVAL,
        EndpointError::InvalidHandle => libc::EBADF,
        EndpointError::OutputReserved => libc::EAGAIN,
        // The connection leaves the fast path and its handover waits (for
        // memory). ntcp-native answers this itself, with a WouldBlock whose
        // event it owes or with NoMemory: no event follows this one, so
        // after EAGAIN a caller would wait for good. A bug in ntcp, which
        // the owner tells on stderr (Owner::errno_of).
        EndpointError::FastPathPending => libc::EIO,
        EndpointError::ReservationMtuTooSmall => libc::EMSGSIZE,
        EndpointError::LimitReached => libc::EMFILE,
        EndpointError::AddressInUse => libc::EADDRINUSE,
        EndpointError::InvalidAddress => libc::EADDRNOTAVAIL,
        EndpointError::Ipv4Options(_) | EndpointError::Registration(_) => libc::EINVAL,
    }
}

/// The errno of a failed ntcp-native operation.
pub fn of(error: &Error) -> i32 {
    match error {
        Error::InvalidConfig(_) => libc::EINVAL,
        Error::InvalidHandle => libc::EBADF,
        // The fixed connection or listener table, or another fixed-size
        // table, is full.
        Error::Capacity => libc::EMFILE,
        // No ephemeral port is free to the peer (ports are shared across
        // peers), as Linux's __inet_hash_connect.
        Error::AddressNotAvailable => libc::EADDRNOTAVAIL,
        // The buffer budget (tcp.max_buffer_bytes) or the allocator refused
        // an open or a setter. A write refused memory takes a prefix or
        // would block instead.
        Error::NoMemory => libc::ENOMEM,
        // The limit for buffer memory has no room for the network's own
        // buffers: the configuration's fault, before anything is allocated.
        Error::LimitTooSmall { .. } => libc::EINVAL,
        Error::TimeWentBackwards => libc::EINVAL,
        Error::WouldBlock(_) => libc::EAGAIN,
        Error::Unsupported(_) => libc::EOPNOTSUPP,
        Error::Tcp(e) => tcp(e),
        // No route or neighbor for the destination.
        Error::Host(_) => libc::ENETUNREACH,
        Error::Backend(e) => e.raw_os_error().unwrap_or(libc::EIO),
        Error::Stopped => libc::ENETDOWN,
        Error::ConnectionClosed(reason) => closed(*reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_for_memory_ports_and_slots_are_told_apart() {
        assert_eq!(of(&Error::NoMemory), libc::ENOMEM);
        assert_eq!(of(&Error::AddressNotAvailable), libc::EADDRNOTAVAIL);
        assert_eq!(of(&Error::Capacity), libc::EMFILE);
        // ntcp-native maps the core's refusal for memory to its own.
        let core = Error::from(EndpointError::Connection(TcpError::NoMemory));
        assert!(matches!(core, Error::NoMemory));
        assert_eq!(of(&core), libc::ENOMEM);
        // A limit too small for the network's own buffers is no shortage.
        let small = Error::LimitTooSmall {
            limit: 1,
            needed: 2,
        };
        assert_eq!(of(&small), libc::EINVAL);
    }

    #[test]
    fn a_call_refused_while_the_fast_paths_handover_waits_is_a_hard_error() {
        let core = Error::from(EndpointError::FastPathPending);
        assert_eq!(of(&core), libc::EIO);
    }
}

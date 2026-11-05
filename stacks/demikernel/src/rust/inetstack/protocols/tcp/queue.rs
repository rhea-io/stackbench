// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//======================================================================================================================
// Imports
//======================================================================================================================

use super::peer::Socket;
use crate::runtime::{
    queue::IoQueue,
    QType,
};

//======================================================================================================================
// Structures
//======================================================================================================================

/// Per-queue metadata for the TCP socket.
pub struct TcpQueue {
    socket: Socket,
    /// Ephemeral port this socket allocated (by bind or connect), freed exactly once when the socket is released.
    port: Option<u16>,
    /// SO_LINGER with a zero timeout: close aborts the connection with a reset.
    linger_abort: bool,
}

//======================================================================================================================
// Associated Functions
//======================================================================================================================

impl TcpQueue {
    pub fn new() -> Self {
        Self {
            socket: Socket::Inactive(None),
            port: None,
            linger_abort: false,
        }
    }

    /// Get/borrow reference to underlying TCP socket data structure.
    pub fn get_socket(&self) -> &Socket {
        &self.socket
    }

    /// Get/borrow mutable reference to underlying TCP socket data structure.
    pub fn get_mut_socket(&mut self) -> &mut Socket {
        &mut self.socket
    }

    /// Set underlying TCP socket data structure.
    pub fn set_socket(&mut self, s: Socket) {
        self.socket = s;
    }

    /// Records the ephemeral port this socket allocated.
    pub fn set_port(&mut self, port: u16) {
        debug_assert!(self.port.is_none());
        self.port = Some(port);
    }

    /// Takes the ephemeral port this socket allocated, so the caller frees it.
    pub fn take_port(&mut self) -> Option<u16> {
        self.port.take()
    }

    pub fn linger_abort(&self) -> bool {
        self.linger_abort
    }

    pub fn set_linger_abort(&mut self, abort: bool) {
        self.linger_abort = abort;
    }

    /// Consumes a released queue, returning its socket and the ephemeral port it allocated.
    pub fn into_parts(self) -> (Socket, Option<u16>) {
        (self.socket, self.port)
    }
}

//======================================================================================================================
// Trait implementation
//======================================================================================================================

impl IoQueue for TcpQueue {
    fn get_qtype(&self) -> QType {
        QType::TcpSocket
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::{
    established::ControlBlock,
    peer::{
        Inner,
        TcpPeer,
    },
};
use crate::runtime::{
    fail::Fail,
    memory::DemiBuffer,
    QDesc,
};
use ::std::{
    cell::RefCell,
    fmt,
    future::Future,
    net::SocketAddrV4,
    pin::Pin,
    rc::Rc,
    task::{
        Context,
        Poll,
    },
};

pub struct ConnectFuture {
    pub qd: QDesc,
    pub inner: Rc<RefCell<Inner>>,
}

impl fmt::Debug for ConnectFuture {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "ConnectFuture({:?})", self.qd)
    }
}

impl Future for ConnectFuture {
    type Output = Result<(), Fail>;

    fn poll(self: Pin<&mut Self>, context: &mut Context) -> Poll<Self::Output> {
        let self_ = self.get_mut();
        self_.inner.borrow_mut().poll_connect_finished(self_.qd, context)
    }
}

/// Accept Operation Descriptor
pub struct AcceptFuture {
    /// Queue descriptor of listening socket.
    qd: QDesc,
    // Pre-booked queue descriptor for incoming connection.
    new_qd: QDesc,
    // Reference to associated inner TCP peer.
    inner: Rc<RefCell<Inner>>,
}

/// Associated Functions for Accept Operation Descriptors
impl AcceptFuture {
    /// Creates a descriptor for an accept operation.
    pub fn new(qd: QDesc, new_qd: QDesc, inner: Rc<RefCell<Inner>>) -> Self {
        Self { qd, new_qd, inner }
    }
}

/// Debug Trait Implementation for Accept Operation Descriptors
impl fmt::Debug for AcceptFuture {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "AcceptFuture({:?})", self.qd)
    }
}

/// Future Trait Implementation for Accept Operation Descriptors
impl Future for AcceptFuture {
    type Output = Result<(QDesc, SocketAddrV4), Fail>;

    /// Polls the underlying accept operation.
    fn poll(self: Pin<&mut Self>, context: &mut Context) -> Poll<Self::Output> {
        let self_: &mut AcceptFuture = self.get_mut();
        // TODO: The following design pattern looks ugly. We should move poll_accept to the inner structure.
        let peer: TcpPeer = TcpPeer {
            inner: self_.inner.clone(),
        };
        peer.poll_accept(self_.qd, self_.new_qd, context)
    }
}

pub struct PushFuture {
    pub qd: QDesc,
    pub err: Option<Fail>,
}

impl fmt::Debug for PushFuture {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "PushFuture({:?})", self.qd)
    }
}

impl Future for PushFuture {
    type Output = Result<(), Fail>;

    fn poll(self: Pin<&mut Self>, _context: &mut Context) -> Poll<Self::Output> {
        match self.get_mut().err.take() {
            None => Poll::Ready(Ok(())),
            Some(e) => Poll::Ready(Err(e)),
        }
    }
}

/// Receive operation, bound to the connection its descriptor referred to when it was created.
pub struct PopFuture {
    qd: QDesc,
    size: Option<usize>,
    cb: Result<Rc<ControlBlock>, Option<Fail>>,
}

impl PopFuture {
    pub fn new(qd: QDesc, size: Option<usize>, cb: Result<Rc<ControlBlock>, Fail>) -> Self {
        Self {
            qd,
            size,
            cb: cb.map_err(Some),
        }
    }
}

impl fmt::Debug for PopFuture {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "PopFuture({:?})", self.qd)
    }
}

impl Future for PopFuture {
    type Output = Result<DemiBuffer, Fail>;

    fn poll(self: Pin<&mut Self>, ctx: &mut Context) -> Poll<Self::Output> {
        let self_ = self.get_mut();
        let size: Option<usize> = self_.size;
        match &mut self_.cb {
            Ok(cb) => cb.poll_recv(ctx, size),
            Err(e) => Poll::Ready(Err(e.take().expect("polled after completion"))),
        }
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//==============================================================================
// Imports
//==============================================================================

use super::DPDKRuntime;
use crate::{
    inetstack::protocols::ethernet2::MIN_PAYLOAD_SIZE,
    runtime::{
        libdpdk::{
            rte_eth_rx_burst,
            rte_eth_tx_burst,
            rte_mbuf,
            rte_pktmbuf_chain,
        },
        memory::DemiBuffer,
        network::{
            consts::RECEIVE_BATCH_SIZE,
            NetworkRuntime,
            PacketBuf,
        },
    },
};
use ::arrayvec::ArrayVec;
use ::std::{
    collections::VecDeque,
    mem,
};

#[cfg(feature = "profiler")]
use crate::timer;

//==============================================================================
// Structures
//==============================================================================

/// Packets that a full TX ring has not taken yet, oldest first.
///
/// The ring takes them again once the card has sent others.  Nothing waits for that: the oldest packet is offered again
/// with every later packet and on every poll for received ones.  Only that one is held as a frame, as built for the ring;
/// the others stay packets, so that a long backlog can't exhaust the header pool.
pub struct TxBacklog<P, F> {
    refused: Option<F>,
    waiting: VecDeque<P>,
}

//==============================================================================
// Associate Functions
//==============================================================================

/// Associate Functions for TX Backlogs
impl<P, F> TxBacklog<P, F> {
    pub fn new() -> Self {
        Self {
            refused: None,
            waiting: VecDeque::new(),
        }
    }

    /// Sends `packet` behind those that wait already.  `build` makes the packet's frame and `offer` gives it to the ring,
    /// which returns the frame if it is full.
    pub fn send(&mut self, packet: P, build: impl Fn(P) -> F, offer: impl Fn(F) -> Result<(), F>) {
        self.retry(&build, &offer);
        if self.refused.is_some() {
            self.waiting.push_back(packet);
        } else {
            self.refused = offer(build(packet)).err();
        }
    }

    /// Offers the waiting packets again, in order, until the ring is full.
    pub fn retry(&mut self, build: impl Fn(P) -> F, offer: impl Fn(F) -> Result<(), F>) {
        while let Some(frame) = self.refused.take() {
            self.refused = offer(frame).err();
            if self.refused.is_some() {
                break;
            }
            self.refused = self.waiting.pop_front().map(&build);
        }
    }
}

/// Associate Functions for DPDK Runtime
impl DPDKRuntime {
    /// Gives a frame to the TX ring, or returns it if the ring is full.
    fn offer_frame(&self, frame: DemiBuffer) -> Result<(), DemiBuffer> {
        let mut mbuf_ptr: *mut rte_mbuf = frame.into_mbuf().expect("a frame should be DPDK-allocated");
        match unsafe { rte_eth_tx_burst(self.port_id, 0, &mut mbuf_ptr, 1) } {
            // Safety: the ring took nothing, so the mbuf is still ours.
            0 => Err(unsafe { DemiBuffer::from_mbuf(mbuf_ptr) }),
            _ => Ok(()),
        }
    }

    /// Builds the frame of a packet.
    fn build_frame(&self, buf: Box<dyn PacketBuf>) -> DemiBuffer {
        // TODO: Consider an important optimization here: If there is data in this packet (i.e. not just headers), and
        // that data is in a DPDK-owned mbuf, and there is "headroom" in that mbuf to hold the packet headers, just
        // prepend the headers into that mbuf and save the extra header mbuf allocation that we currently always do.

        // TODO: cleanup unwrap() and expect() from this code when this function returns a Result.

        // Alloc header mbuf, check header size.
        // Serialize header.
        // Decide if we can inline the data --
        //   1) How much space is left?
        //   2) Is the body small enough?
        // If we can inline, copy and return.
        // If we can't inline...
        //   1) See if the body is managed => take
        //   2) Not managed => alloc body
        // Chain body buffer.

        // First, allocate a header mbuf and write the header into it.
        let mut header_mbuf: DemiBuffer = match self.mm.alloc_header_mbuf() {
            Ok(mbuf) => mbuf,
            Err(e) => panic!("failed to allocate header mbuf: {:?}", e.cause),
        };
        let header_size = buf.header_size();
        assert!(header_size <= header_mbuf.len());
        buf.write_header(&mut header_mbuf[..header_size]);

        if let Some(body) = buf.take_body() {
            // Next, see how much space we have remaining and inline the body if we have room.
            let inline_space = header_mbuf.len() - header_size;

            // Chain a buffer.
            if body.len() > inline_space {
                assert!(header_size + body.len() >= MIN_PAYLOAD_SIZE);

                // We're only using the header_mbuf for, well, the header.
                header_mbuf.trim(header_mbuf.len() - header_size).unwrap();

                // Get the body mbuf.
                let body_mbuf: *mut rte_mbuf = if body.is_dpdk_allocated() {
                    // The body is already stored in an MBuf, just extract it from the DemiBuffer.
                    body.into_mbuf().expect("'body' should be DPDK-allocated")
                } else {
                    // The body is not dpdk-allocated, allocate a DPDKBuffer and copy the body into it.
                    let mut mbuf: DemiBuffer = match self.mm.alloc_body_mbuf() {
                        Ok(mbuf) => mbuf,
                        Err(e) => panic!("failed to allocate body mbuf: {:?}", e.cause),
                    };
                    assert!(mbuf.len() >= body.len());
                    mbuf[..body.len()].copy_from_slice(&body[..]);
                    mbuf.trim(mbuf.len() - body.len()).unwrap();
                    mbuf.into_mbuf().expect("mbuf should not be empty")
                };

                let header_mbuf_ptr: *mut rte_mbuf = header_mbuf.into_mbuf().expect("mbuf should not be empty");
                // Safety: rte_pktmbuf_chain is a FFI that is safe to call as both of its args are valid MBuf pointers.
                unsafe {
                    // Attach the body MBuf onto the header MBuf's buffer chain.
                    assert_eq!(rte_pktmbuf_chain(header_mbuf_ptr, body_mbuf), 0);
                    DemiBuffer::from_mbuf(header_mbuf_ptr)
                }
            }
            // Otherwise, write in the inline space.
            else {
                let body_buf = &mut header_mbuf[header_size..(header_size + body.len())];
                body_buf.copy_from_slice(&body[..]);

                if header_size + body.len() < MIN_PAYLOAD_SIZE {
                    let padding_bytes = MIN_PAYLOAD_SIZE - (header_size + body.len());
                    let padding_buf = &mut header_mbuf[(header_size + body.len())..][..padding_bytes];
                    for byte in padding_buf {
                        *byte = 0;
                    }
                }

                let frame_size = std::cmp::max(header_size + body.len(), MIN_PAYLOAD_SIZE);
                header_mbuf.trim(header_mbuf.len() - frame_size).unwrap();
                header_mbuf
            }
        }
        // No body on our packet, just send the headers.
        else {
            if header_size < MIN_PAYLOAD_SIZE {
                let padding_bytes = MIN_PAYLOAD_SIZE - header_size;
                let padding_buf = &mut header_mbuf[header_size..][..padding_bytes];
                for byte in padding_buf {
                    *byte = 0;
                }
            }
            let frame_size = std::cmp::max(header_size, MIN_PAYLOAD_SIZE);
            header_mbuf.trim(header_mbuf.len() - frame_size).unwrap();
            header_mbuf
        }
    }
}

//==============================================================================
// Trait Implementations
//==============================================================================

/// Network Runtime Trait Implementation for DPDK Runtime
impl NetworkRuntime for DPDKRuntime {
    fn transmit(&self, buf: Box<dyn PacketBuf>) {
        self.tx_backlog
            .borrow_mut()
            .send(buf, |buf| self.build_frame(buf), |frame| self.offer_frame(frame));
    }

    fn receive(&self) -> ArrayVec<DemiBuffer, RECEIVE_BATCH_SIZE> {
        self.tx_backlog
            .borrow_mut()
            .retry(|buf| self.build_frame(buf), |frame| self.offer_frame(frame));

        let mut out = ArrayVec::new();

        let mut packets: [*mut rte_mbuf; RECEIVE_BATCH_SIZE] = unsafe { mem::zeroed() };
        let nb_rx = unsafe {
            #[cfg(feature = "profiler")]
            timer!("catnip_libos::receive::rte_eth_rx_burst");

            rte_eth_rx_burst(self.port_id, 0, packets.as_mut_ptr(), RECEIVE_BATCH_SIZE as u16)
        };
        assert!(nb_rx as usize <= RECEIVE_BATCH_SIZE);

        {
            #[cfg(feature = "profiler")]
            timer!("catnip_libos:receive::for");
            for &packet in &packets[..nb_rx as usize] {
                // Safety: `packet` is a valid pointer to a properly initialized `rte_mbuf` struct.
                let buf: DemiBuffer = unsafe { DemiBuffer::from_mbuf(packet) };
                out.push(buf);
            }
        }

        out
    }
}

//==============================================================================
// Unit Tests
//==============================================================================

#[cfg(test)]
mod tests {
    use super::TxBacklog;
    use ::std::cell::{
        Cell,
        RefCell,
    };

    /// A TX ring of `free` places, whose frames count how often each was freed.
    struct Ring<'a> {
        free: Cell<usize>,
        sent: RefCell<Vec<Frame<'a>>>,
        built: Cell<usize>,
        freed: &'a RefCell<Vec<usize>>,
    }

    struct Frame<'a> {
        number: usize,
        freed: &'a RefCell<Vec<usize>>,
    }

    impl Drop for Frame<'_> {
        fn drop(&mut self) {
            self.freed.borrow_mut()[self.number] += 1;
        }
    }

    impl<'a> Ring<'a> {
        fn new(free: usize, freed: &'a RefCell<Vec<usize>>) -> Self {
            Self {
                free: Cell::new(free),
                sent: RefCell::new(Vec::new()),
                built: Cell::new(0),
                freed,
            }
        }

        fn build(&self, number: usize) -> Frame<'a> {
            self.built.set(self.built.get() + 1);
            Frame {
                number,
                freed: self.freed,
            }
        }

        fn offer(&self, frame: Frame<'a>) -> Result<(), Frame<'a>> {
            if self.free.get() == 0 {
                return Err(frame);
            }
            self.free.set(self.free.get() - 1);
            self.sent.borrow_mut().push(frame);
            Ok(())
        }

        fn send(&self, backlog: &mut TxBacklog<usize, Frame<'a>>, number: usize) {
            backlog.send(number, |number| self.build(number), |frame| self.offer(frame));
        }

        fn retry(&self, backlog: &mut TxBacklog<usize, Frame<'a>>) {
            backlog.retry(|number| self.build(number), |frame| self.offer(frame));
        }

        fn sent(&self) -> Vec<usize> {
            self.sent.borrow().iter().map(|frame| frame.number).collect()
        }
    }

    /// A full ring keeps the packets in order, loses none and frees none early or twice.
    #[test]
    fn test_full_tx_ring() {
        let freed: RefCell<Vec<usize>> = RefCell::new(vec![0; 10]);
        let ring: Ring = Ring::new(3, &freed);
        let mut backlog: TxBacklog<usize, Frame> = TxBacklog::new();

        // Every call returns at once.  Of the packets that wait, only the oldest is built.
        for number in 0..8 {
            ring.send(&mut backlog, number);
        }
        assert_eq!((ring.sent(), ring.built.get()), (vec![0, 1, 2], 4));
        ring.retry(&mut backlog);
        assert_eq!((ring.sent(), ring.built.get()), (vec![0, 1, 2], 4));

        // A poll sends as many as the ring takes.
        ring.free.set(2);
        ring.retry(&mut backlog);
        assert_eq!((ring.sent(), ring.built.get()), (vec![0, 1, 2, 3, 4], 6));

        // A new packet stays behind those that wait, with less room than they need and with more.
        ring.free.set(1);
        ring.send(&mut backlog, 8);
        assert_eq!(ring.sent(), vec![0, 1, 2, 3, 4, 5]);
        ring.free.set(10);
        ring.send(&mut backlog, 9);
        assert_eq!((ring.sent(), ring.built.get()), ((0..10).collect(), 10));
        assert_eq!(*freed.borrow(), vec![0; 10]);

        // The card frees what it has sent.
        ring.sent.borrow_mut().clear();
        ring.retry(&mut backlog);
        assert_eq!(*freed.borrow(), vec![1; 10]);
        drop(backlog);
        assert_eq!(*freed.borrow(), vec![1; 10]);
    }

    /// What still waits when the runtime ends is freed once as well.
    #[test]
    fn test_tx_backlog_frees_what_waits() {
        let freed: RefCell<Vec<usize>> = RefCell::new(vec![0; 3]);
        let ring: Ring = Ring::new(0, &freed);
        let mut backlog: TxBacklog<usize, Frame> = TxBacklog::new();
        for number in 0..3 {
            ring.send(&mut backlog, number);
        }
        assert_eq!(*freed.borrow(), vec![0; 3]);
        drop(backlog);
        // Packets 1 and 2 were never built.
        assert_eq!(*freed.borrow(), vec![1, 0, 0]);
    }
}

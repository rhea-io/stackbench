// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// SIMULATED tests of native TCP write half-close, resets and close.  Two real Catnip inet stacks exchange Ethernet
// frames through the in-memory TestRuntime: no DPDK, no NIC and no kernel sockets, so they are not evidence for a real
// backend.  The tests drive the schedulers and a shared virtual clock directly and never call poll_bg_work, whose
// periodic advance to real time would make them nondeterministic.

use super::*;
use crate::inetstack::{
    protocols::{
        ip::IpProtocol,
        ipv4::Ipv4Header,
        tcp::{
            segment::{
                TcpHeader,
                TcpOptions2,
                TcpSegment,
            },
            SeqNumber,
            State,
        },
    },
    test_helpers::{
        TestRuntime,
        ALICE_IPV4,
        ALICE_MAC,
        BOB_IPV4,
        BOB_MAC,
    },
};
use ::futures::task::noop_waker_ref;
use ::std::{
    collections::{
        HashMap,
        HashSet,
    },
    future::Future,
    task::Context,
};

const PORT: u16 = 2117;
const MSS: usize = 1000;
// Initial retransmission timeout and persist interval.
const RTO: Duration = Duration::from_secs(1);
// Bound on a closed connection (peer.rs).
const ORPHAN_TIMEOUT: Duration = Duration::from_secs(60);

fn simulated(name: &str) {
    println!("SIMULATED (in-memory TestRuntime, no DPDK, no NIC): {}", name);
}

//======================================================================================================================
// Simulated network
//======================================================================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Client,
    Server,
}

impl Side {
    fn peer(self) -> Side {
        match self {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        }
    }
}

/// A TCP segment seen on the simulated wire (recorded before any filter drops it).
#[derive(Clone, Debug)]
struct Wire {
    from: Side,
    seq: SeqNumber,
    ack: Option<SeqNumber>,
    fin: bool,
    rst: bool,
    window: u16,
    len: usize,
}

/// Returns false to drop a TCP segment.  Other frames (ARP) always pass.
type Filter = Box<dyn FnMut(&Wire) -> bool>;

/// Drops the first segment matching `pred`.
fn drop_once(pred: impl Fn(&Wire) -> bool + 'static) -> Filter {
    let mut dropped: bool = false;
    Box::new(move |w| {
        if !dropped && pred(w) {
            dropped = true;
            false
        } else {
            true
        }
    })
}

/// Drops every segment matching `pred`.
fn drop_all(pred: impl Fn(&Wire) -> bool + 'static) -> Filter {
    Box::new(move |w| !pred(w))
}

fn host(ip: Ipv4Addr, mac: MacAddress, now: Instant, window: u16, scale: u8) -> (InetStack, Rc<TestRuntime>) {
    let arp = ArpConfig::new(
        None,
        None,
        None,
        Some(HashMap::from([(ALICE_IPV4, ALICE_MAC), (BOB_IPV4, BOB_MAC)])),
        Some(false),
    );
    let tcp = TcpConfig::new(Some(MSS), None, None, Some(window), Some(scale), None, None, None, None);
    let rt = Rc::new(TestRuntime::new(now, arp.clone(), UdpConfig::default(), tcp.clone(), mac, ip));
    let stack = InetStack::new(
        rt.clone(),
        rt.scheduler.clone(),
        rt.clock.clone(),
        mac,
        ip,
        UdpConfig::default(),
        tcp,
        [0; 32],
        arp,
    )
    .unwrap();
    (stack, rt)
}

struct Net {
    client: InetStack,
    client_rt: Rc<TestRuntime>,
    server: InetStack,
    server_rt: Rc<TestRuntime>,
    filter: Option<Filter>,
    log: Vec<Wire>,
    arp_frames: HashMap<&'static str, usize>,
}

impl Net {
    fn new() -> Self {
        Self::with(0xffff, 0xffff, 0)
    }

    /// Receive windows (unscaled) of client and server, and the server's window scale.
    fn with(client_window: u16, server_window: u16, server_scale: u8) -> Self {
        let now: Instant = Instant::now();
        let (client, client_rt) = host(ALICE_IPV4, ALICE_MAC, now, client_window, 0);
        let (server, server_rt) = host(BOB_IPV4, BOB_MAC, now, server_window, server_scale);
        Self {
            client,
            client_rt,
            server,
            server_rt,
            filter: None,
            log: Vec::new(),
            arp_frames: HashMap::new(),
        }
    }

    fn stack(&mut self, side: Side) -> &mut InetStack {
        match side {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        }
    }

    fn rt(&self, side: Side) -> Rc<TestRuntime> {
        match side {
            Side::Client => self.client_rt.clone(),
            Side::Server => self.server_rt.clone(),
        }
    }

    fn poll(&mut self) {
        self.client.scheduler.poll();
        self.server.scheduler.poll();
    }

    // Records a frame; returns the TCP segment, if it is one.
    fn record(&mut self, from: Side, frame: &DemiBuffer) -> Option<Wire> {
        let (ethernet, payload) = Ethernet2Header::parse(frame.clone()).unwrap();
        if ethernet.ether_type() != EtherType2::Ipv4 {
            let name: &'static str = match from {
                Side::Client => "client",
                Side::Server => "server",
            };
            *self.arp_frames.entry(name).or_insert(0) += 1;
            return None;
        }
        let (ip, payload) = Ipv4Header::parse(payload).unwrap();
        let (tcp, data) = TcpHeader::parse(&ip, payload, false).unwrap();
        let wire = Wire {
            from,
            seq: tcp.seq_num,
            ack: if tcp.ack { Some(tcp.ack_num) } else { None },
            fin: tcp.fin,
            rst: tcp.rst,
            window: tcp.window_size,
            len: data.len(),
        };
        self.log.push(wire.clone());
        Some(wire)
    }

    fn deliver(&mut self, to: Side, frame: DemiBuffer) {
        let stack: &mut InetStack = self.stack(to);
        let _ = stack.do_receive(frame);
        stack.scheduler.poll();
    }

    /// Takes the frames a side has sent, without delivering them.
    fn capture(&mut self, from: Side) -> Vec<DemiBuffer> {
        self.poll();
        let rt: Rc<TestRuntime> = self.rt(from);
        let mut frames: Vec<DemiBuffer> = Vec::new();
        while let Some(frame) = rt.pop_frame_unchecked() {
            self.record(from, &frame);
            frames.push(frame);
        }
        frames
    }

    /// Exchanges frames until neither side sends anything, without advancing the clock.
    fn run(&mut self) {
        for _ in 0..100_000 {
            self.poll();
            let mut moved: bool = false;
            for from in [Side::Client, Side::Server] {
                let rt: Rc<TestRuntime> = self.rt(from);
                while let Some(frame) = rt.pop_frame_unchecked() {
                    moved = true;
                    let pass: bool = match self.record(from, &frame) {
                        Some(wire) => self.filter.as_mut().map_or(true, |filter| filter(&wire)),
                        None => true,
                    };
                    if pass {
                        self.deliver(from.peer(), frame);
                    }
                }
            }
            if !moved {
                return;
            }
        }
        panic!("simulated network did not settle");
    }

    /// Advances both virtual clocks, then exchanges frames.
    fn advance(&mut self, by: Duration) {
        let now: Instant = self.client_rt.clock.now() + by;
        self.client_rt.clock.advance_clock(now);
        self.server_rt.clock.advance_clock(now);
        self.run();
    }

    fn sent(&self, from: Side) -> impl Iterator<Item = &Wire> + '_ {
        self.log.iter().filter(move |w| w.from == from)
    }

    fn arp_sent(&self, from: Side) -> usize {
        let name: &'static str = match from {
            Side::Client => "client",
            Side::Server => "server",
        };
        self.arp_frames.get(name).copied().unwrap_or(0)
    }

    /// Takes the result of a completed operation.
    fn result(&mut self, side: Side, qt: QToken) -> Option<OperationResult> {
        let stack: &mut InetStack = self.stack(side);
        let mut handle: SchedulerHandle = stack.scheduler.from_raw_handle(qt.into()).expect("unknown token");
        if handle.has_completed() {
            Some(stack.take_operation(handle).1)
        } else {
            handle.take_key();
            None
        }
    }

    fn push(&mut self, side: Side, qd: QDesc, bytes: &[u8]) -> Option<OperationResult> {
        let qt: QToken = self.stack(side).push2(qd, bytes).unwrap();
        self.poll();
        self.result(side, qt)
    }

    fn push_ok(&mut self, side: Side, qd: QDesc, bytes: &[u8]) {
        match self.push(side, qd, bytes) {
            Some(OperationResult::Push) => (),
            result => panic!("push failed: {:?}", result),
        }
    }

    fn push_err(&mut self, side: Side, qd: QDesc, bytes: &[u8]) -> i32 {
        match self.push(side, qd, bytes) {
            Some(OperationResult::Failed(e)) => e.errno,
            result => panic!("push did not fail: {:?}", result),
        }
    }

    fn listen(&mut self) -> QDesc {
        let listener: QDesc = self.server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
        self.server.bind(listener, server_addr()).unwrap();
        self.server.listen(listener, 8).unwrap();
        listener
    }

    /// Connects an existing client socket to the listener; returns the accepted server socket.
    fn accept_connect(&mut self, listener: QDesc, client: QDesc) -> QDesc {
        let accept: QToken = self.server.accept(listener).unwrap();
        let connect: QToken = self.client.connect(client, server_addr()).unwrap();
        self.run();
        match self.result(Side::Client, connect) {
            Some(OperationResult::Connect) => (),
            result => panic!("connect failed: {:?}", result),
        }
        match self.result(Side::Server, accept) {
            Some(OperationResult::Accept((qd, _))) => qd,
            result => panic!("accept failed: {:?}", result),
        }
    }

    /// Returns (listener, client, server).
    fn connect(&mut self) -> (QDesc, QDesc, QDesc) {
        let listener: QDesc = self.listen();
        let client: QDesc = self.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
        let server: QDesc = self.accept_connect(listener, client);
        (listener, client, server)
    }

    fn state(&self, side: Side, qd: QDesc) -> Option<State> {
        match side {
            Side::Client => self.client.ipv4.tcp.state(qd),
            Side::Server => self.server.ipv4.tcp.state(qd),
        }
    }
}

fn server_addr() -> SocketAddrV4 {
    SocketAddrV4::new(BOB_IPV4, PORT)
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| ((i % 251) as u8) ^ seed).collect()
}

/// Serializes a segment through a scratch runtime, computing its checksums.
fn serialize(segment: TcpSegment) -> DemiBuffer {
    let rt: TestRuntime = TestRuntime::new(
        Instant::now(),
        ArpConfig::default(),
        UdpConfig::default(),
        TcpConfig::default(),
        ALICE_MAC,
        ALICE_IPV4,
    );
    rt.transmit(Box::new(segment));
    rt.pop_frame()
}

/// Builds a data segment from the server to the client.
fn server_segment(client_port: u16, seq: SeqNumber, data: &[u8]) -> DemiBuffer {
    let mut tcp_hdr: TcpHeader = TcpHeader::new(PORT, client_port);
    tcp_hdr.seq_num = seq;
    tcp_hdr.ack = true;
    tcp_hdr.ack_num = SeqNumber::from(1);
    tcp_hdr.window_size = 0xffff;
    serialize(TcpSegment {
        ethernet2_hdr: Ethernet2Header::new(ALICE_MAC, BOB_MAC, EtherType2::Ipv4),
        ipv4_hdr: Ipv4Header::new(BOB_IPV4, ALICE_IPV4, IpProtocol::TCP),
        tcp_hdr,
        data: Some(DemiBuffer::from_slice(data).unwrap()),
        tx_checksum_offload: false,
    })
}

/// Rewrites the MSS option of a SYN or SYN-ACK a side sent.
fn set_syn_mss(frame: DemiBuffer, from: Side, mss: u16) -> DemiBuffer {
    let (_, payload) = Ethernet2Header::parse(frame).unwrap();
    let (ip, payload) = Ipv4Header::parse(payload).unwrap();
    let (mut tcp_hdr, _) = TcpHeader::parse(&ip, payload, false).unwrap();
    // The client sends the SYN, the server the SYN-ACK.
    assert!(tcp_hdr.syn && tcp_hdr.ack == (from == Side::Server));
    let options: usize = tcp_hdr.num_options;
    for option in tcp_hdr.option_list[..options].iter_mut() {
        if let TcpOptions2::MaximumSegmentSize(m) = option {
            *m = mss;
        }
    }
    let (src_mac, src_ip, dst_mac, dst_ip) = match from {
        Side::Client => (ALICE_MAC, ALICE_IPV4, BOB_MAC, BOB_IPV4),
        Side::Server => (BOB_MAC, BOB_IPV4, ALICE_MAC, ALICE_IPV4),
    };
    serialize(TcpSegment {
        ethernet2_hdr: Ethernet2Header::new(dst_mac, src_mac, EtherType2::Ipv4),
        ipv4_hdr: Ipv4Header::new(src_ip, dst_ip, IpProtocol::TCP),
        tcp_hdr,
        data: None,
        tx_checksum_offload: false,
    })
}

/// Receives on one socket, keeping at most one receive operation outstanding.
struct Reader {
    side: Side,
    qd: QDesc,
    qt: Option<QToken>,
    data: Vec<u8>,
    eof: bool,
    error: Option<i32>,
}

impl Reader {
    fn new(side: Side, qd: QDesc) -> Self {
        Self {
            side,
            qd,
            qt: None,
            data: Vec::new(),
            eof: false,
            error: None,
        }
    }

    fn done(&self) -> bool {
        self.eof || self.error.is_some()
    }

    /// Receives what has arrived, without advancing the clock.  Returns whether a receive completed.
    fn poll(&mut self, net: &mut Net) -> bool {
        let mut progress: bool = false;
        net.run();
        while !self.done() {
            let qt: QToken = match self.qt {
                Some(qt) => qt,
                None => {
                    let qt: QToken = net.stack(self.side).pop(self.qd, None).unwrap();
                    self.qt = Some(qt);
                    net.run();
                    qt
                },
            };
            let result: OperationResult = match net.result(self.side, qt) {
                Some(result) => result,
                None => break,
            };
            self.qt = None;
            progress = true;
            match result {
                OperationResult::Pop(None, buf) if buf.is_empty() => self.eof = true,
                OperationResult::Pop(None, buf) => self.data.extend_from_slice(&buf[..]),
                OperationResult::Failed(e) => self.error = Some(e.errno),
                result => panic!("unexpected receive result: {:?}", result),
            }
        }
        progress
    }

    /// Receives until `until` holds, advancing the clock (delayed ACKs, retransmissions) only while stalled.
    fn wait(&mut self, net: &mut Net, until: impl Fn(&Reader) -> bool) {
        let mut idle: usize = 0;
        while !until(self) {
            if self.poll(net) {
                idle = 0;
                continue;
            }
            idle += 1;
            assert!(idle <= 20, "receive stalled after {} bytes", self.data.len());
            net.advance(Duration::from_millis(100));
        }
    }

    /// Receives until the peer's FIN or an error.
    fn finish(&mut self, net: &mut Net) {
        self.wait(net, |reader| reader.done());
    }
}

//======================================================================================================================
// FIN ordering and window handling
//======================================================================================================================

/// The FIN follows data still queued behind the peer's window and is sent exactly once.
#[test]
fn native_half_close_simulated_fin_after_queued_data() {
    simulated("FIN after queued data");
    // The server's 3500-byte window admits three segments; the other seven queue in the sender.
    let mut net: Net = Net::with(0xffff, 3500, 0);
    let (_, c, s) = net.connect();
    let data: Vec<u8> = pattern(10 * MSS, 1);
    for chunk in data.chunks(MSS) {
        net.push_ok(Side::Client, c, chunk);
    }
    net.client.shutdown(c, SHUT_WR).unwrap();
    assert!(net.client_rt.pop_frame_unchecked().map_or(true, |frame| {
        let (_, payload) = Ethernet2Header::parse(frame).unwrap();
        let (ip, payload) = Ipv4Header::parse(payload).unwrap();
        !TcpHeader::parse(&ip, payload, false).unwrap().0.fin
    }));

    let mut reader: Reader = Reader::new(Side::Server, s);
    reader.finish(&mut net);
    assert_eq!(reader.error, None);
    assert!(reader.eof, "no FIN after queued data");
    assert!(reader.data == data, "data before the FIN was lost or reordered");

    // ISN 0 (test builds) + SYN: the FIN occupies the sequence number after all data.
    let fins: Vec<&Wire> = net.sent(Side::Client).filter(|w| w.fin).collect();
    assert_eq!(fins.len(), 1);
    assert_eq!(fins[0].seq, SeqNumber::from(1 + data.len() as u32));
    assert_eq!(fins[0].len, 0);
    assert_eq!(net.state(Side::Client, c), Some(State::FinWait2));
    assert_eq!(net.state(Side::Server, s), Some(State::CloseWait));
}

/// With nothing queued and the window open, the shutdown call itself sends the FIN.
#[test]
fn native_half_close_simulated_fin_sent_at_once() {
    simulated("FIN sent at once");
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    net.push_ok(Side::Client, c, b"request");
    net.run();
    net.client.shutdown(c, SHUT_WR).unwrap();
    let frame: DemiBuffer = net.client_rt.pop_frame_unchecked().expect("shutdown sent nothing");
    let wire: Wire = net.record(Side::Client, &frame).unwrap();
    assert!(wire.fin && wire.len == 0 && wire.seq == SeqNumber::from(8));
    assert!(net.client_rt.pop_frame_unchecked().is_none());
    net.deliver(Side::Server, frame);

    let mut reader: Reader = Reader::new(Side::Server, s);
    reader.finish(&mut net);
    assert!(reader.eof && reader.data == b"request");
    assert_eq!(net.state(Side::Client, c), Some(State::FinWait2));
}

/// After its own FIN, a socket keeps receiving, past its 64 KiB receive window, until the peer's FIN.
#[test]
fn native_half_close_simulated_receive_after_shutdown() {
    simulated("receive after write shutdown");
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    net.client.shutdown(c, SHUT_WR).unwrap();
    let mut request: Reader = Reader::new(Side::Server, s);
    request.finish(&mut net);
    assert!(request.eof && request.data.is_empty());

    // A slow reader: the response is queued before the client reads anything.
    let response: Vec<u8> = pattern(200 * MSS, 2);
    for chunk in response.chunks(MSS) {
        net.push_ok(Side::Server, s, chunk);
    }
    net.run();
    net.server.shutdown(s, SHUT_WR).unwrap();
    let mut reader: Reader = Reader::new(Side::Client, c);
    reader.finish(&mut net);
    assert_eq!(reader.error, None);
    assert_eq!(reader.data.len(), response.len());
    assert!(reader.data == response);
    assert!(reader.eof);
    assert_eq!(net.state(Side::Client, c), Some(State::TimeWait));
    assert_eq!(net.state(Side::Server, s), Some(State::Closed));
}

fn zero_window_fin(lose_update: bool) {
    // The server's 2000-byte window is full after two segments it does not read.
    let mut net: Net = Net::with(0xffff, 2000, 0);
    let (_, c, s) = net.connect();
    let data: Vec<u8> = pattern(2 * MSS, 3);
    for chunk in data.chunks(MSS) {
        net.push_ok(Side::Client, c, chunk);
    }
    net.run();
    assert_eq!(net.sent(Side::Server).last().unwrap().window, 0);

    // The FIN waits behind the zero window.  The client probes with a pure ACK below SND.UNA.
    net.client.shutdown(c, SHUT_WR).unwrap();
    net.run();
    assert!(net.sent(Side::Client).all(|w| !w.fin), "FIN sent into a zero window");
    let probe: &Wire = net.sent(Side::Client).last().unwrap();
    assert!(probe.len == 0 && !probe.rst && probe.seq == SeqNumber::from(2000));

    let mut reader: Reader = Reader::new(Side::Server, s);
    if lose_update {
        net.filter = Some(drop_all(|w| w.from == Side::Server && w.window > 0));
    }
    reader.poll(&mut net);
    assert!(reader.data == data);
    if lose_update {
        // The window update after the read is lost; the next probe draws a fresh one.
        assert!(!reader.eof);
        assert!(net.sent(Side::Client).all(|w| !w.fin));
        net.filter = None;
        net.advance(RTO);
        reader.poll(&mut net);
    }
    assert!(reader.eof, "the FIN did not cross the reopened window");
    let fins: Vec<&Wire> = net.sent(Side::Client).filter(|w| w.fin).collect();
    assert_eq!(fins.len(), 1);
    assert_eq!(fins[0].seq, SeqNumber::from(2001));
    assert_eq!(net.state(Side::Client, c), Some(State::FinWait2));
}

#[test]
fn native_half_close_simulated_zero_window_fin_update_arrives() {
    simulated("zero-window FIN, window update arrives");
    zero_window_fin(false);
}

#[test]
fn native_half_close_simulated_zero_window_fin_update_lost() {
    simulated("zero-window FIN, window update lost");
    zero_window_fin(true);
}

/// The FIN is queued even behind more than 1024 buffers, when data pushes already fail with EBUSY, and follows all
/// accepted data exactly once.
fn fin_behind_full_queue(close: bool) {
    // The server's 3500-byte window admits three segments.  It hears nothing more until the queue is full.
    let mut net: Net = Net::with(0xffff, 3500, 0);
    let (_, c, s) = net.connect();
    let mut data: Vec<u8> = pattern(3 * MSS, 19);
    for chunk in data.chunks(MSS) {
        net.push_ok(Side::Client, c, chunk);
    }
    let mut queued: usize = 0;
    loop {
        let chunk: Vec<u8> = pattern(8, queued as u8);
        match net.push(Side::Client, c, &chunk) {
            Some(OperationResult::Push) => {
                data.extend_from_slice(&chunk);
                queued += 1;
            },
            Some(OperationResult::Failed(e)) if e.errno == libc::EBUSY => break,
            result => panic!("unexpected push result: {:?}", result),
        }
    }
    assert!(queued > 1024, "only {} buffers queued before EBUSY", queued);

    if close {
        net.client.close(c).unwrap();
    } else {
        net.client.shutdown(c, SHUT_WR).unwrap();
        assert_eq!(net.push_err(Side::Client, c, b"late"), libc::EPIPE);
    }
    let mut reader: Reader = Reader::new(Side::Server, s);
    reader.finish(&mut net);
    assert_eq!(reader.error, None);
    assert!(reader.eof, "no FIN behind a full send queue");
    assert_eq!(reader.data.len(), data.len());
    assert!(reader.data == data, "data before the FIN was lost or reordered");
    let fins: Vec<&Wire> = net.sent(Side::Client).filter(|w| w.fin).collect();
    assert_eq!(fins.len(), 1);
    assert_eq!(fins[0].seq, SeqNumber::from(1 + data.len() as u32));
    assert_eq!(fins[0].len, 0);
}

#[test]
fn native_half_close_simulated_shutdown_behind_full_queue() {
    simulated("write shutdown behind a full send queue");
    fin_behind_full_queue(false);
}

#[test]
fn native_half_close_simulated_close_behind_full_queue() {
    simulated("close behind a full send queue");
    fin_behind_full_queue(true);
}

#[test]
fn native_half_close_simulated_lost_fin_and_lost_fin_ack() {
    simulated("lost FIN and lost FIN-ACK");
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();

    // Lost FIN: retransmitted after the RTO.
    net.filter = Some(drop_once(|w| w.from == Side::Client && w.fin));
    net.client.shutdown(c, SHUT_WR).unwrap();
    let mut request: Reader = Reader::new(Side::Server, s);
    request.poll(&mut net);
    assert!(!request.eof);
    assert_eq!(net.state(Side::Client, c), Some(State::FinWait1));
    net.advance(RTO);
    request.poll(&mut net);
    assert!(request.eof);
    assert_eq!(net.sent(Side::Client).filter(|w| w.fin).count(), 2);
    assert_eq!(net.state(Side::Client, c), Some(State::FinWait2));

    // Lost ACK of the server's FIN: the retransmitted FIN is acknowledged again, not delivered twice.
    net.filter = Some(drop_once(|w| w.from == Side::Client && w.len == 0 && !w.fin && !w.rst));
    net.server.shutdown(s, SHUT_WR).unwrap();
    let mut response: Reader = Reader::new(Side::Client, c);
    response.poll(&mut net);
    assert!(response.eof);
    assert_eq!(net.state(Side::Client, c), Some(State::TimeWait));
    assert_eq!(net.state(Side::Server, s), Some(State::LastAck));
    net.advance(RTO);
    assert_eq!(net.sent(Side::Server).filter(|w| w.fin).count(), 2);
    assert_eq!(net.state(Side::Server, s), Some(State::Closed));
    let extra: QToken = net.client.pop(c, None).unwrap();
    net.run();
    assert!(net.result(Side::Client, extra).is_none(), "a retransmitted FIN was delivered again");
}

/// The side that receives the first FIN still sends its response, then closes.
#[test]
fn native_half_close_simulated_passive_close() {
    simulated("passive close");
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    net.client.shutdown(c, SHUT_WR).unwrap();
    let mut request: Reader = Reader::new(Side::Server, s);
    request.finish(&mut net);
    assert!(request.eof);
    assert_eq!(net.state(Side::Server, s), Some(State::CloseWait));

    let response: Vec<u8> = pattern(3 * MSS, 5);
    for chunk in response.chunks(MSS) {
        net.push_ok(Side::Server, s, chunk);
    }
    net.server.shutdown(s, SHUT_WR).unwrap();
    let mut reader: Reader = Reader::new(Side::Client, c);
    reader.finish(&mut net);
    assert!(reader.eof && reader.data == response);
    assert_eq!(net.state(Side::Client, c), Some(State::TimeWait));
    assert_eq!(net.state(Side::Server, s), Some(State::Closed));
}

#[test]
fn native_half_close_simulated_shutdown_errors() {
    simulated("shutdown error codes and send after shutdown");
    let mut net: Net = Net::new();
    let (listener, c, s) = net.connect();

    let unconnected: QDesc = net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    assert_eq!(net.client.shutdown(unconnected, SHUT_WR).unwrap_err().errno, libc::ENOTCONN);
    assert_eq!(net.server.shutdown(listener, SHUT_WR).unwrap_err().errno, libc::ENOTCONN);
    assert_eq!(net.client.shutdown(QDesc::from(4321), SHUT_WR).unwrap_err().errno, libc::EBADF);
    let udp: QDesc = net.client.socket(AF_INET_VALUE, SOCK_DGRAM, 0).unwrap();
    assert_eq!(net.client.shutdown(udp, SHUT_WR).unwrap_err().errno, libc::ENOTSUP);
    let connecting: QDesc = net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let _connect: QToken = net.client.connect(connecting, server_addr()).unwrap();
    assert_eq!(net.client.shutdown(connecting, SHUT_WR).unwrap_err().errno, libc::ENOTCONN);

    // Only the sending direction can be shut down.
    for how in [SHUT_RD, SHUT_RDWR] {
        assert_eq!(net.client.shutdown(c, how).unwrap_err().errno, libc::ENOTSUP);
    }
    for how in [-1, 3, 7] {
        assert_eq!(net.client.shutdown(c, how).unwrap_err().errno, libc::EINVAL);
    }
    net.run();
    assert_eq!(net.state(Side::Client, c), Some(State::Established));
    assert!(net.sent(Side::Client).all(|w| !w.fin));

    // Repeated write shutdowns succeed and send one FIN.
    net.client.shutdown(c, SHUT_WR).unwrap();
    net.client.shutdown(c, SHUT_WR).unwrap();
    net.run();
    net.client.shutdown(c, SHUT_WR).unwrap();
    net.run();
    assert_eq!(net.sent(Side::Client).filter(|w| w.fin).count(), 1);
    assert_eq!(net.push_err(Side::Client, c, b"late"), libc::EPIPE);

    // The peer may still shut down its side after receiving our FIN.
    net.server.shutdown(s, SHUT_WR).unwrap();
    net.server.shutdown(s, SHUT_WR).unwrap();
    net.run();
    assert_eq!(net.sent(Side::Server).filter(|w| w.fin).count(), 1);
    assert_eq!(net.state(Side::Server, s), Some(State::Closed));
    assert_eq!(net.state(Side::Client, c), Some(State::TimeWait));
    net.client.shutdown(c, SHUT_WR).unwrap();
}

//======================================================================================================================
// Resets
//======================================================================================================================

fn reset(after_shutdown: bool) {
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    let local: SocketAddrV4 = net.client.getsockname(c).unwrap();
    // The server never sees the client's data or FIN, so the client has a retransmission pending.
    net.filter = Some(drop_all(|w| w.from == Side::Client && (w.len > 0 || w.fin)));
    let mut reader: Reader = Reader::new(Side::Client, c);
    reader.poll(&mut net);
    net.push_ok(Side::Client, c, b"unanswered");
    if after_shutdown {
        net.client.shutdown(c, SHUT_WR).unwrap();
    }
    net.run();
    assert!(reader.qt.is_some());

    // SO_LINGER {1, 0} and close make the server send a real native reset.
    net.server.set_linger(s, Some(Duration::ZERO)).unwrap();
    net.server.close(s).unwrap();
    reader.poll(&mut net);
    assert_eq!(reader.error, Some(libc::ECONNRESET), "a pending receive missed the reset");
    assert_eq!(net.push_err(Side::Client, c, b"after reset"), libc::ECONNRESET);
    assert_eq!(net.client.shutdown(c, SHUT_WR).unwrap_err().errno, libc::ECONNRESET);
    let mut again: Reader = Reader::new(Side::Client, c);
    again.poll(&mut net);
    assert_eq!(again.error, Some(libc::ECONNRESET));

    // The reset connection sends nothing more, not even retransmissions.
    let sent: usize = net.sent(Side::Client).count();
    for _ in 0..6 {
        net.advance(Duration::from_secs(4));
    }
    assert_eq!(net.sent(Side::Client).count(), sent, "a reset connection kept transmitting");
    net.client.close(c).unwrap();
    net.run();
    assert_eq!(net.sent(Side::Client).count(), sent);
    assert_eq!(net.client.ipv4.tcp.orphan_count(), 0);
    assert_eq!(net.client.ipv4.tcp.free_port_count(local.port()), 1);
}

#[test]
fn native_half_close_simulated_reset_with_pending_receive() {
    simulated("reset with a receive pending");
    reset(false);
}

#[test]
fn native_half_close_simulated_reset_after_shutdown() {
    simulated("reset after write shutdown");
    reset(true);
}

/// A reset while data or only the FIN waits behind a zero window ends window probing: nothing more is sent.
fn reset_behind_zero_window(fin_only: bool) {
    // The server's 2000-byte window is full after two segments it does not read.
    let mut net: Net = Net::with(0xffff, 2000, 0);
    let (_, c, s) = net.connect();
    for chunk in pattern(2 * MSS, 21).chunks(MSS) {
        net.push_ok(Side::Client, c, chunk);
    }
    net.run();
    assert_eq!(net.sent(Side::Server).last().unwrap().window, 0);
    if fin_only {
        net.client.shutdown(c, SHUT_WR).unwrap();
    } else {
        net.push_ok(Side::Client, c, &pattern(MSS, 22));
    }
    net.run();
    let before: usize = net.sent(Side::Client).count();
    net.advance(RTO);
    assert!(net.sent(Side::Client).count() > before, "the client is not probing the zero window");

    net.server.set_linger(s, Some(Duration::ZERO)).unwrap();
    net.server.close(s).unwrap();
    net.run();
    assert_eq!(net.push_err(Side::Client, c, b"after reset"), libc::ECONNRESET);
    let sent: usize = net.sent(Side::Client).count();
    for _ in 0..6 {
        net.advance(Duration::from_secs(4));
    }
    assert_eq!(net.sent(Side::Client).count(), sent, "a reset connection kept probing");
    assert!(net.sent(Side::Client).all(|w| !w.fin));
}

#[test]
fn native_half_close_simulated_reset_behind_zero_window() {
    simulated("reset while data waits behind a zero window");
    reset_behind_zero_window(false);
}

#[test]
fn native_half_close_simulated_reset_fin_behind_zero_window() {
    simulated("reset while the FIN waits behind a zero window");
    reset_behind_zero_window(true);
}

/// A segment for a connection the server no longer has is answered with an RFC 9293 reset the client accepts.
fn unmatched_segment(listener_open: bool) {
    let mut net: Net = Net::new();
    let (listener, c, s) = net.connect();
    // The server forgets the connection: the reset of its abortive close is lost.
    net.filter = Some(drop_all(|w| w.from == Side::Server && w.rst));
    net.server.set_linger(s, Some(Duration::ZERO)).unwrap();
    net.server.close(s).unwrap();
    net.run();
    net.filter = None;
    assert_eq!(net.server.ipv4.tcp.orphan_count(), 0);
    assert_eq!(net.state(Side::Client, c), Some(State::Established));
    if !listener_open {
        net.server.close(listener).unwrap();
    }

    let mut reader: Reader = Reader::new(Side::Client, c);
    reader.poll(&mut net);
    net.push_ok(Side::Client, c, b"anyone there?");
    reader.poll(&mut net);
    assert_eq!(reader.error, Some(libc::ECONNRESET));
    // <SEQ=SEG.ACK><CTL=RST>: the client acknowledged the server's SYN only.
    let reply: &Wire = net.sent(Side::Server).filter(|w| w.rst).last().unwrap();
    assert_eq!(reply.seq, SeqNumber::from(1));
    assert_eq!(reply.ack, None);
}

#[test]
fn native_half_close_simulated_reset_unmatched_segment_listener() {
    simulated("reset for an unmatched segment at a listener");
    unmatched_segment(true);
}

#[test]
fn native_half_close_simulated_reset_unmatched_segment_closed_port() {
    simulated("reset for an unmatched segment at a closed port");
    unmatched_segment(false);
}

#[test]
fn native_half_close_simulated_refused_connect_releases_route_and_port() {
    simulated("refused connect");
    let mut net: Net = Net::new();
    let refused: SocketAddrV4 = SocketAddrV4::new(BOB_IPV4, 9);
    let c: QDesc = net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let connect: QToken = net.client.connect(c, refused).unwrap();
    let local: SocketAddrV4 = net.client.getsockname(c).unwrap();
    assert_eq!(net.client.ipv4.tcp.free_port_count(local.port()), 0);
    net.run();
    match net.result(Side::Client, connect) {
        Some(OperationResult::Failed(e)) => assert_eq!(e.errno, libc::ECONNREFUSED),
        result => panic!("refused connect did not fail: {:?}", result),
    }
    // <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK> for the SYN.
    let reply: &Wire = net.sent(Side::Server).last().unwrap();
    assert!(reply.rst && reply.seq == SeqNumber::from(0) && reply.ack == Some(SeqNumber::from(1)));
    assert!(!net.client.ipv4.tcp.has_route(local, Some(refused)));
    assert_eq!(net.client.ipv4.tcp.free_port_count(local.port()), 1);
    assert_eq!(net.client.getsockname(c).unwrap(), SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

    // The socket can connect again.
    let listener: QDesc = net.listen();
    let s: QDesc = net.accept_connect(listener, c);
    net.push_ok(Side::Client, c, b"second try");
    let mut reader: Reader = Reader::new(Side::Server, s);
    reader.wait(&mut net, |reader| reader.data.len() == 10);
    assert_eq!(reader.data, b"second try");

    // A socket bound before connecting keeps its address after a refusal, until it is closed.
    let fixed: SocketAddrV4 = SocketAddrV4::new(ALICE_IPV4, 1234);
    let b: QDesc = net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    net.client.bind(b, fixed).unwrap();
    let connect: QToken = net.client.connect(b, refused).unwrap();
    net.run();
    assert!(matches!(net.result(Side::Client, connect), Some(OperationResult::Failed(_))));
    assert!(!net.client.ipv4.tcp.has_route(fixed, Some(refused)));
    assert!(net.client.ipv4.tcp.has_route(fixed, None));
    assert_eq!(net.client.getsockname(b).unwrap(), fixed);
    net.client.close(b).unwrap();
    assert!(!net.client.ipv4.tcp.has_route(fixed, None));
}

//======================================================================================================================
// Receive edge cases
//======================================================================================================================

/// A FIN received before the data it follows is recognized once that data arrives, without a retransmission.
#[test]
fn native_half_close_simulated_reordered_fin() {
    simulated("reordered FIN");
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    let data: Vec<u8> = pattern(MSS, 8);
    net.push_ok(Side::Server, s, &data);
    net.server.shutdown(s, SHUT_WR).unwrap();
    let mut frames: Vec<DemiBuffer> = net.capture(Side::Server);
    assert_eq!(frames.len(), 2);
    let fin: DemiBuffer = frames.pop().unwrap();
    let segment: DemiBuffer = frames.pop().unwrap();
    net.deliver(Side::Client, fin);
    net.deliver(Side::Client, segment);
    let mut reader: Reader = Reader::new(Side::Client, c);
    reader.poll(&mut net);
    assert!(reader.data == data);
    assert!(reader.eof, "an out-of-order FIN was lost");
    assert_eq!(net.state(Side::Client, c), Some(State::CloseWait));
}

/// In-order data overlapping stored out-of-order segments drops or trims them, and a stored FIN still follows.
#[test]
fn native_half_close_simulated_overlapping_segments_and_fin() {
    simulated("overlapping segments and FIN");
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    let port: u16 = net.client.getsockname(c).unwrap().port();
    let data: Vec<u8> = pattern(3 * MSS, 9);
    for chunk in data.chunks(MSS) {
        net.push_ok(Side::Server, s, chunk);
    }
    net.server.shutdown(s, SHUT_WR).unwrap();
    // [1, 1001), [1001, 2001), [2001, 3001) and the FIN at 3001.
    let mut frames: Vec<DemiBuffer> = net.capture(Side::Server);
    assert_eq!(frames.len(), 4);
    let fin: DemiBuffer = frames.pop().unwrap();
    let third: DemiBuffer = frames.pop().unwrap();
    let second: DemiBuffer = frames.pop().unwrap();

    net.deliver(Side::Client, second);
    net.deliver(Side::Client, server_segment(port, SeqNumber::from(501), &data[500..1000]));
    // Covers the stored [501, 1001) entirely and [1001, 2001) in part.
    net.deliver(Side::Client, server_segment(port, SeqNumber::from(1), &data[..1500]));
    net.deliver(Side::Client, fin);
    net.deliver(Side::Client, third);
    let mut reader: Reader = Reader::new(Side::Client, c);
    reader.poll(&mut net);
    assert_eq!(reader.data.len(), data.len());
    assert!(reader.data == data);
    assert!(reader.eof);
}

/// A peer advertising an MSS of 1 is clamped, so a 64 KiB push is not split into 64 Ki segments.
#[test]
fn native_half_close_simulated_tiny_peer_mss() {
    simulated("64 KiB push to a peer with MSS 1");
    // A scaled 256 KiB server window holds the whole push.
    let mut net: Net = Net::with(0xffff, 0xffff, 2);
    let listener: QDesc = net.listen();
    let c: QDesc = net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let accept: QToken = net.server.accept(listener).unwrap();
    let connect: QToken = net.client.connect(c, server_addr()).unwrap();
    for frame in net.capture(Side::Client) {
        net.deliver(Side::Server, frame);
    }
    let mut frames: Vec<DemiBuffer> = net.capture(Side::Server);
    assert_eq!(frames.len(), 1);
    net.deliver(Side::Client, set_syn_mss(frames.pop().unwrap(), Side::Server, 1));
    net.run();
    assert!(matches!(net.result(Side::Client, connect), Some(OperationResult::Connect)));
    let s: QDesc = match net.result(Side::Server, accept) {
        Some(OperationResult::Accept((qd, _))) => qd,
        result => panic!("accept failed: {:?}", result),
    };
    assert_eq!(net.client.tcp_mss(c).unwrap(), 88);

    // A first exchange carries the server's scaled window to the client.
    let mut reader: Reader = Reader::new(Side::Server, s);
    net.push_ok(Side::Client, c, b"warm up");
    reader.wait(&mut net, |reader| reader.data.len() == 7);
    net.advance(Duration::from_millis(10));

    // An ARP miss queues the push, so the background sender segments it.  65534 bytes is the largest buffer.
    net.client.arp.forget(BOB_IPV4);
    let data: Vec<u8> = pattern(u16::MAX as usize - 1, 18);
    let first: usize = net.log.len();
    net.push_ok(Side::Client, c, &data);
    reader.wait(&mut net, |reader| reader.data.len() == 7 + data.len());
    assert!(&reader.data[7..] == &data[..]);
    let segments: Vec<&Wire> = net.log[first..]
        .iter()
        .filter(|w| w.from == Side::Client && w.len > 0)
        .collect();
    assert!(segments.iter().all(|w| w.len <= 88));
    assert!(segments.len() >= data.len() / 88);
    assert!(net.arp_sent(Side::Client) > 0);
}

/// A peer advertising a larger MSS than ours (a jumbo-frame peer) is clamped to our MSS in both open paths, so we never
/// send segments our own MTU does not allow.
#[test]
fn native_half_close_simulated_large_peer_mss() {
    simulated("peer MSS larger than ours");
    let mut net: Net = Net::new();
    let listener: QDesc = net.listen();
    let c: QDesc = net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let accept: QToken = net.server.accept(listener).unwrap();
    let connect: QToken = net.client.connect(c, server_addr()).unwrap();
    // The SYN and the SYN-ACK both advertise 9000.
    for from in [Side::Client, Side::Server] {
        let mut frames: Vec<DemiBuffer> = net.capture(from);
        assert_eq!(frames.len(), 1);
        net.deliver(from.peer(), set_syn_mss(frames.pop().unwrap(), from, 9000));
    }
    net.run();
    assert!(matches!(net.result(Side::Client, connect), Some(OperationResult::Connect)));
    let s: QDesc = match net.result(Side::Server, accept) {
        Some(OperationResult::Accept((qd, _))) => qd,
        result => panic!("accept failed: {:?}", result),
    };
    assert_eq!(net.client.tcp_mss(c).unwrap(), MSS);
    assert_eq!(net.server.tcp_mss(s).unwrap(), MSS);

    // An ARP miss queues the push, so the background sender segments it.
    net.client.arp.forget(BOB_IPV4);
    let data: Vec<u8> = pattern(5 * MSS, 20);
    let first: usize = net.log.len();
    net.push_ok(Side::Client, c, &data);
    let mut reader: Reader = Reader::new(Side::Server, s);
    reader.wait(&mut net, |reader| reader.data.len() == data.len());
    assert!(reader.data == data);
    let segments: Vec<&Wire> = net.log[first..]
        .iter()
        .filter(|w| w.from == Side::Client && w.len > 0)
        .collect();
    assert!(segments.iter().all(|w| w.len <= MSS), "a segment exceeded our MSS");
    assert!(segments.len() >= 5);
}

//======================================================================================================================
// Retransmission and abort after an ARP miss
//======================================================================================================================

#[test]
fn native_half_close_simulated_retransmit_after_arp_miss() {
    simulated("retransmission after an ARP miss");
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    net.filter = Some(drop_once(|w| w.from == Side::Client && w.len > 0));
    let data: Vec<u8> = pattern(MSS, 13);
    net.push_ok(Side::Client, c, &data);
    net.run();
    net.client.arp.forget(BOB_IPV4);
    let mut reader: Reader = Reader::new(Side::Server, s);
    reader.poll(&mut net);
    assert!(reader.data.is_empty());
    net.advance(RTO);
    reader.poll(&mut net);
    assert!(reader.data == data, "the retransmission was skipped on an ARP miss");
    assert!(net.arp_sent(Side::Client) > 0);
}

/// A reset that arrives while a retransmission waits for the peer's link address leaves the connection idle once the
/// address resolves: nothing is retransmitted and the retransmission timer stays off.
#[test]
fn native_half_close_simulated_reset_during_retransmit_arp_miss() {
    simulated("reset while a retransmission waits for ARP");
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    net.filter = Some(drop_once(|w| w.from == Side::Client && w.len > 0));
    net.push_ok(Side::Client, c, &pattern(MSS, 23));
    net.run();
    net.client.arp.forget(BOB_IPV4);

    // The retransmission timer expires on an ARP miss.  The server answers the request, but its reply is held back.
    let arp_before: usize = net.arp_sent(Side::Client);
    let now: Instant = net.client_rt.clock.now() + RTO;
    net.client_rt.clock.advance_clock(now);
    net.server_rt.clock.advance_clock(now);
    let requests: Vec<DemiBuffer> = net.capture(Side::Client);
    assert_eq!(requests.len(), 1);
    assert_eq!(net.arp_sent(Side::Client), arp_before + 1);
    for frame in requests {
        net.deliver(Side::Server, frame);
    }
    let replies: Vec<DemiBuffer> = net.capture(Side::Server);
    assert_eq!(replies.len(), 1);
    assert_eq!(net.client.arp.waiter_count(BOB_IPV4), 1, "the retransmitter is not waiting for ARP");

    // The server's reset arrives first.
    net.server.set_linger(s, Some(Duration::ZERO)).unwrap();
    net.server.close(s).unwrap();
    net.run();
    assert_eq!(net.state(Side::Client, c), Some(State::Closed));
    assert!(net.client.arp.try_query(BOB_IPV4).is_none());

    // Then the address resolves.
    for frame in replies {
        net.deliver(Side::Client, frame);
    }
    net.run();
    assert_eq!(net.client.arp.waiter_count(BOB_IPV4), 0);
    assert_eq!(net.client.ipv4.tcp.retransmit_deadline(c), None, "the retransmission timer was re-armed");
    let sent: usize = net.sent(Side::Client).count();
    for _ in 0..6 {
        net.advance(Duration::from_secs(4));
    }
    assert_eq!(net.sent(Side::Client).count(), sent, "a reset connection kept transmitting");
    assert_eq!(net.client.ipv4.tcp.retransmit_deadline(c), None, "the retransmission timer was re-armed");
}

fn idle_abort(arp_miss: bool) {
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    let local: SocketAddrV4 = net.client.getsockname(c).unwrap();
    // The server never acknowledges; only the client's eventual reset gets through.
    net.filter = Some(drop_all(|w| w.from == Side::Client && !w.rst));
    let mut reader: Reader = Reader::new(Side::Server, s);
    reader.poll(&mut net);
    net.push_ok(Side::Client, c, &pattern(MSS, 12));
    net.client.close(c).unwrap();
    net.run();
    assert_eq!(net.client.ipv4.tcp.orphan_state(local, server_addr()), Some(State::FinWait1));

    // Retransmissions are no progress.
    net.advance(ORPHAN_TIMEOUT - Duration::from_secs(1));
    assert_eq!(net.client.ipv4.tcp.orphan_state(local, server_addr()), Some(State::FinWait1));
    let arp_before: usize = net.arp_sent(Side::Client);
    if arp_miss {
        net.client.arp.forget(BOB_IPV4);
    }
    net.advance(Duration::from_secs(1));
    if arp_miss {
        assert!(net.arp_sent(Side::Client) > arp_before, "the reaper did not resolve the peer");
    }
    let resets: Vec<&Wire> = net.sent(Side::Client).filter(|w| w.rst).collect();
    assert_eq!(resets.len(), 1);
    // SND.NXT after the data and the FIN.
    assert_eq!(resets[0].seq, SeqNumber::from(1 + MSS as u32 + 1));
    assert_eq!(net.client.ipv4.tcp.orphan_count(), 0);
    assert!(!net.client.ipv4.tcp.has_route(local, Some(server_addr())));
    assert_eq!(net.client.ipv4.tcp.free_port_count(local.port()), 1);
    reader.poll(&mut net);
    assert_eq!(reader.error, Some(libc::ECONNRESET));
}

#[test]
fn native_half_close_simulated_idle_abort() {
    simulated("idle abort of a closed connection");
    idle_abort(false);
}

#[test]
fn native_half_close_simulated_idle_abort_arp_miss() {
    simulated("idle abort of a closed connection after an ARP miss");
    idle_abort(true);
}

#[test]
fn native_half_close_simulated_arp_prunes_cancelled_waiters() {
    simulated("cancelled ARP waiters are pruned");
    let (stack, _rt) = host(ALICE_IPV4, ALICE_MAC, Instant::now(), 0xffff, 0);
    stack.arp.forget(BOB_IPV4);
    let mut ctx: Context = Context::from_waker(noop_waker_ref());
    let mut cancelled = Box::pin(stack.arp.query(BOB_IPV4));
    assert!(cancelled.as_mut().poll(&mut ctx).is_pending());
    assert_eq!(stack.arp.waiter_count(BOB_IPV4), 1);
    drop(cancelled);
    let mut first = Box::pin(stack.arp.query(BOB_IPV4));
    assert!(first.as_mut().poll(&mut ctx).is_pending());
    assert_eq!(stack.arp.waiter_count(BOB_IPV4), 1, "a cancelled query's waiter was kept");
    // Concurrent live queries all keep their waiters.
    let mut second = Box::pin(stack.arp.query(BOB_IPV4));
    assert!(second.as_mut().poll(&mut ctx).is_pending());
    assert_eq!(stack.arp.waiter_count(BOB_IPV4), 2);
}

//======================================================================================================================
// Close and descriptor lifecycle
//======================================================================================================================

/// Close releases the descriptor at once and ends its pending receive; a later socket reusing the descriptor is not
/// affected by the old receive.
#[test]
fn native_half_close_simulated_close_releases_descriptor() {
    simulated("close releases the descriptor");
    let mut net: Net = Net::new();
    let (listener, c, s) = net.connect();
    let old_pop: QToken = net.client.pop(c, None).unwrap();
    net.client.close(c).unwrap();
    assert_eq!(net.client.getsockname(c).unwrap_err().errno, libc::EBADF);
    assert_eq!(net.client.pop(c, None).unwrap_err().errno, libc::EBADF);
    assert_eq!(net.client.push2(c, b"x").unwrap_err().errno, libc::EBADF);
    assert_eq!(net.client.shutdown(c, SHUT_WR).unwrap_err().errno, libc::EBADF);
    assert_eq!(net.client.close(c).unwrap_err().errno, libc::EBADF);
    // The connection itself still closes gracefully.
    let mut request: Reader = Reader::new(Side::Server, s);
    request.finish(&mut net);
    assert!(request.eof);

    // Released descriptors are reused oldest first, once 16384 have been handed out: c, the first, comes back from the
    // 16385th socket() call.
    for _ in 1..16384 {
        let qd: QDesc = net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
        assert_ne!(qd, c);
        net.client.close(qd).unwrap();
    }
    assert_eq!(net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap(), c);
    let s2: QDesc = net.accept_connect(listener, c);
    net.push_ok(Side::Server, s2, b"fresh");
    let mut reader: Reader = Reader::new(Side::Client, c);
    reader.wait(&mut net, |reader| reader.data.len() == 5);
    assert_eq!(reader.data, b"fresh");
    match net.result(Side::Client, old_pop) {
        Some(OperationResult::Failed(e)) => assert_eq!(e.errno, libc::ECANCELED),
        result => panic!("the closed descriptor's receive did not end: {:?}", result),
    }
}

/// Under socket churn with at most 16384 sockets open, every descriptor stays in 500 to 16883, the range the socket-mux
/// adapter indexes, and no descriptor is handed out while it is still open.
#[test]
fn native_half_close_simulated_descriptor_reuse_stays_in_range() {
    simulated("descriptor reuse under socket churn");
    let mut net: Net = Net::new();
    let (listener, c, s) = net.connect();
    let in_range = |qd: QDesc| (500..16884).contains(&u32::from(qd));
    assert!(in_range(c));
    // 16383 sockets stay open, one of them connected, while 3000 more are opened and closed one at a time; every 100th
    // of those connects first, so its connection outlives its descriptor.
    let mut open: HashSet<QDesc> = HashSet::from([c]);
    while open.len() < 16383 {
        let qd: QDesc = net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
        assert!(in_range(qd), "descriptor {:?} out of range", qd);
        assert!(open.insert(qd), "descriptor {:?} handed out while open", qd);
    }
    for i in 0..3000 {
        let qd: QDesc = net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
        assert!(in_range(qd), "descriptor {:?} out of range", qd);
        assert!(!open.contains(&qd), "descriptor {:?} handed out while open", qd);
        if i % 100 == 0 {
            let accepted: QDesc = net.accept_connect(listener, qd);
            net.client.close(qd).unwrap();
            net.run();
            net.server.close(accepted).unwrap();
            net.run();
        } else {
            net.client.close(qd).unwrap();
        }
    }

    // The connection open throughout is not affected.
    net.push_ok(Side::Server, s, b"still here");
    let mut reader: Reader = Reader::new(Side::Client, c);
    reader.wait(&mut net, |reader| reader.data.len() == 10);
    assert_eq!(reader.data, b"still here");
}

/// A closed connection sends its queued data and FIN, then is reclaimed with its route and port after TIME-WAIT.
#[test]
fn native_half_close_simulated_orphan_drains_and_is_reclaimed() {
    simulated("closed connection drains and is reclaimed");
    let mut net: Net = Net::with(0xffff, 3500, 0);
    let (_, c, s) = net.connect();
    let local: SocketAddrV4 = net.client.getsockname(c).unwrap();
    let data: Vec<u8> = pattern(10 * MSS, 10);
    for chunk in data.chunks(MSS) {
        net.push_ok(Side::Client, c, chunk);
    }
    net.client.close(c).unwrap();
    assert_eq!(net.client.getsockname(c).unwrap_err().errno, libc::EBADF);
    assert_eq!(net.client.ipv4.tcp.orphan_count(), 1);
    assert!(!net.client.ipv4.tcp.has_route(local, Some(server_addr())));

    let mut reader: Reader = Reader::new(Side::Server, s);
    reader.finish(&mut net);
    assert!(reader.eof && reader.data == data, "a closed connection did not drain");
    assert_eq!(net.client.ipv4.tcp.orphan_state(local, server_addr()), Some(State::FinWait2));
    assert_eq!(net.client.ipv4.tcp.free_port_count(local.port()), 0);

    // The server closes too: its connection ends at once, the client's waits in TIME-WAIT.
    net.server.close(s).unwrap();
    net.run();
    assert_eq!(net.server.ipv4.tcp.orphan_count(), 0);
    assert_eq!(net.client.ipv4.tcp.orphan_state(local, server_addr()), Some(State::TimeWait));
    net.advance(ORPHAN_TIMEOUT - Duration::from_secs(1));
    assert_eq!(net.client.ipv4.tcp.orphan_state(local, server_addr()), Some(State::TimeWait));
    net.advance(Duration::from_secs(1));
    assert_eq!(net.client.ipv4.tcp.orphan_count(), 0);
    // The port is freed exactly once and reused last.
    assert_eq!(net.client.ipv4.tcp.free_port_count(local.port()), 1);
    let next: QDesc = net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let _connect: QToken = net.client.connect(next, server_addr()).unwrap();
    assert_ne!(net.client.getsockname(next).unwrap().port(), local.port());
}

/// A closed connection whose peer never closes leaves FIN-WAIT-2 silently after the bound, which restarts when it
/// enters FIN-WAIT-2.
#[test]
fn native_half_close_simulated_fin_wait_2_orphan_bound() {
    simulated("FIN-WAIT-2 bound of a closed connection");
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    let local: SocketAddrV4 = net.client.getsockname(c).unwrap();
    // The server's acknowledgments are lost for a while, so the client enters FIN-WAIT-2 well after its close.
    net.filter = Some(drop_all(|w| w.from == Side::Server));
    net.client.close(c).unwrap();
    net.advance(Duration::from_secs(10));
    assert_eq!(net.client.ipv4.tcp.orphan_state(local, server_addr()), Some(State::FinWait1));
    net.filter = None;
    for _ in 0..60 {
        if net.client.ipv4.tcp.orphan_state(local, server_addr()) == Some(State::FinWait2) {
            break;
        }
        net.advance(Duration::from_secs(1));
    }
    assert_eq!(net.client.ipv4.tcp.orphan_state(local, server_addr()), Some(State::FinWait2));

    // The server stays in CLOSE-WAIT and never closes.
    net.advance(ORPHAN_TIMEOUT - Duration::from_secs(1));
    assert_eq!(
        net.client.ipv4.tcp.orphan_state(local, server_addr()),
        Some(State::FinWait2),
        "the bound did not restart on entering FIN-WAIT-2"
    );
    net.advance(Duration::from_secs(1));
    assert_eq!(net.client.ipv4.tcp.orphan_count(), 0);
    assert!(!net.client.ipv4.tcp.has_route(local, Some(server_addr())));
    assert_eq!(net.client.ipv4.tcp.free_port_count(local.port()), 1);
    assert!(net.sent(Side::Client).all(|w| !w.rst), "FIN-WAIT-2 expiry sent a reset");
    assert_eq!(net.state(Side::Server, s), Some(State::CloseWait));
}

/// A new SYN for a 4-tuple in TIME-WAIT ends TIME-WAIT and reaches the listener.
#[test]
fn native_half_close_simulated_syn_reuses_time_wait() {
    simulated("SYN reusing a TIME-WAIT 4-tuple");
    let mut net: Net = Net::new();
    let listener: QDesc = net.listen();
    let fixed: SocketAddrV4 = SocketAddrV4::new(ALICE_IPV4, 1234);
    let c: QDesc = net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    net.client.bind(c, fixed).unwrap();
    let s: QDesc = net.accept_connect(listener, c);

    // The server closes first and ends in TIME-WAIT.
    net.server.close(s).unwrap();
    let mut reader: Reader = Reader::new(Side::Client, c);
    reader.finish(&mut net);
    assert!(reader.eof);
    net.client.shutdown(c, SHUT_WR).unwrap();
    net.run();
    assert_eq!(net.server.ipv4.tcp.orphan_state(server_addr(), fixed), Some(State::TimeWait));
    assert_eq!(net.state(Side::Client, c), Some(State::Closed));
    net.client.close(c).unwrap();

    let c2: QDesc = net.client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    net.client.bind(c2, fixed).unwrap();
    let s2: QDesc = net.accept_connect(listener, c2);
    assert_eq!(net.server.ipv4.tcp.orphan_count(), 0);
    net.push_ok(Side::Client, c2, b"again");
    let mut reader: Reader = Reader::new(Side::Server, s2);
    reader.wait(&mut net, |reader| reader.data.len() == 5);
    assert_eq!(reader.data, b"again");
}

/// Data arriving after close cannot be delivered: the closed connection answers with a reset and is reclaimed.
#[test]
fn native_half_close_simulated_data_after_close_resets() {
    simulated("data after close");
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    let local: SocketAddrV4 = net.client.getsockname(c).unwrap();
    net.client.close(c).unwrap();
    let mut request: Reader = Reader::new(Side::Server, s);
    request.finish(&mut net);
    assert!(request.eof);
    assert_eq!(net.client.ipv4.tcp.orphan_state(local, server_addr()), Some(State::FinWait2));

    net.push_ok(Side::Server, s, b"too late");
    net.run();
    assert_eq!(net.sent(Side::Client).filter(|w| w.rst).count(), 1);
    assert_eq!(net.client.ipv4.tcp.orphan_count(), 0);
    assert_eq!(net.client.ipv4.tcp.free_port_count(local.port()), 1);
    let mut reader: Reader = Reader::new(Side::Server, s);
    reader.poll(&mut net);
    assert_eq!(reader.error, Some(libc::ECONNRESET));
    assert_eq!(net.push_err(Side::Server, s, b"more"), libc::ECONNRESET);
}

#[test]
fn native_half_close_simulated_linger_abort() {
    simulated("SO_LINGER {1, 0}");
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    let local: SocketAddrV4 = net.client.getsockname(c).unwrap();
    assert_eq!(net.client.set_linger(c, Some(Duration::from_secs(5))).unwrap_err().errno, libc::ENOTSUP);
    assert_eq!(net.client.set_linger(QDesc::from(4321), None).unwrap_err().errno, libc::EBADF);
    let udp: QDesc = net.client.socket(AF_INET_VALUE, SOCK_DGRAM, 0).unwrap();
    assert_eq!(net.client.set_linger(udp, Some(Duration::ZERO)).unwrap_err().errno, libc::ENOTSUP);
    net.client.set_linger(c, Some(Duration::ZERO)).unwrap();
    net.client.set_linger(c, None).unwrap();
    net.client.set_linger(c, Some(Duration::ZERO)).unwrap();

    let mut reader: Reader = Reader::new(Side::Server, s);
    reader.poll(&mut net);
    net.client.close(c).unwrap();
    reader.poll(&mut net);
    assert_eq!(reader.error, Some(libc::ECONNRESET));
    assert!(net.sent(Side::Client).all(|w| !w.fin), "an abortive close sent a FIN");
    assert_eq!(net.sent(Side::Client).filter(|w| w.rst).count(), 1);
    assert_eq!(net.client.ipv4.tcp.orphan_count(), 0);
    assert_eq!(net.client.ipv4.tcp.free_port_count(local.port()), 1);
}

#[test]
fn native_half_close_simulated_async_close() {
    simulated("asynchronous close");
    let mut net: Net = Net::new();
    let (_, c, s) = net.connect();
    let mut reader: Reader = Reader::new(Side::Client, c);
    reader.poll(&mut net);
    let qt: QToken = net.client.async_close(c).unwrap();
    assert_eq!(net.client.getsockname(c).unwrap_err().errno, libc::EBADF);
    assert_eq!(net.client.async_close(c).unwrap_err().errno, libc::EBADF);
    net.run();
    assert!(matches!(net.result(Side::Client, qt), Some(OperationResult::Close)));
    reader.poll(&mut net);
    assert_eq!(reader.error, Some(libc::ECANCELED));
    let mut request: Reader = Reader::new(Side::Server, s);
    request.finish(&mut net);
    assert!(request.eof);

    let udp: QDesc = net.client.socket(AF_INET_VALUE, SOCK_DGRAM, 0).unwrap();
    net.client.bind(udp, SocketAddrV4::new(ALICE_IPV4, 5000)).unwrap();
    let qt: QToken = net.client.async_close(udp).unwrap();
    net.run();
    assert!(matches!(net.result(Side::Client, qt), Some(OperationResult::Close)));
}

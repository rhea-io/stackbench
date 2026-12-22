// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Tests of the window updates a reading application sends.  Two real stacks share one connection over the in-memory
// TestRuntime.  Frames move only where a test moves them and the clock stands still unless a test advances it, so an
// update a test sees after a read is that read's, not the delayed ACK's.

use crate::{
    inetstack::{
        protocols::{
            ethernet2::Ethernet2Header,
            ipv4::Ipv4Header,
            tcp::{
                operations::{
                    PopFuture,
                    PushFuture,
                },
                segment::TcpHeader,
                tests::setup::connection_setup,
                SeqNumber,
                State,
            },
        },
        test_helpers::{
            Engine,
            TestRuntime,
            ALICE_IPV4,
            ALICE_MAC,
            BOB_IPV4,
            BOB_MAC,
        },
    },
    runtime::{
        memory::DemiBuffer,
        network::{
            config::{
                ArpConfig,
                TcpConfig,
                UdpConfig,
            },
            types::MacAddress,
        },
        QDesc,
    },
};
use ::futures::task::noop_waker_ref;
use ::std::{
    collections::HashMap,
    future::Future,
    net::{
        Ipv4Addr,
        SocketAddrV4,
    },
    pin::Pin,
    task::{
        Context,
        Poll,
    },
    time::{
        Duration,
        Instant,
    },
};

//=============================================================================

const MSS: usize = 1450;
const PORT: u16 = 80;
/// The delayed ACK timeout of [TcpConfig]'s defaults.
const ACK_DELAY: Duration = Duration::from_millis(5);

struct Frame {
    bytes: DemiBuffer,
    header: TcpHeader,
    len: usize,
}

struct Connection {
    client: Engine,
    client_qd: QDesc,
    server: Engine,
    server_qd: QDesc,
    now: Instant,
}

fn engine(now: Instant, mac: MacAddress, ip: Ipv4Addr, window: u16, scale: u8) -> Engine {
    let arp: ArpConfig = ArpConfig::new(
        Some(Duration::from_secs(600)),
        Some(Duration::from_secs(1)),
        Some(2),
        Some(HashMap::from([(ALICE_IPV4, ALICE_MAC), (BOB_IPV4, BOB_MAC)])),
        Some(false),
    );
    let tcp: TcpConfig = TcpConfig::new(Some(MSS), None, None, Some(window), Some(scale), None, None, None);
    assert_eq!(tcp.get_ack_delay_timeout(), ACK_DELAY);
    let rt: TestRuntime = TestRuntime::new(now, arp, UdpConfig::default(), tcp, mac, ip);
    let scheduler = rt.scheduler.clone();
    let clock = rt.clock.clone();
    Engine::new(rt, scheduler, clock).unwrap()
}

/// Lets a side's background tasks run and takes the frames it has sent.
fn sent(engine: &Engine) -> Vec<Frame> {
    engine.rt.poll_scheduler();
    let mut frames: Vec<Frame> = Vec::new();
    while let Some(bytes) = engine.rt.pop_frame_unchecked() {
        let (_, payload) = Ethernet2Header::parse(bytes.clone()).unwrap();
        let (ip, payload) = Ipv4Header::parse(payload).unwrap();
        let (header, data) = TcpHeader::parse(&ip, payload, false).unwrap();
        frames.push(Frame {
            bytes,
            header,
            len: data.len(),
        });
    }
    frames
}

impl Connection {
    /// Receive windows of client and server as their headers carry them, and the server's window scale.
    fn new(client_window: u16, server_window: u16, server_scale: u8) -> Self {
        let mut ctx: Context = Context::from_waker(noop_waker_ref());
        let mut now: Instant = Instant::now();
        let mut client: Engine = engine(now, ALICE_MAC, ALICE_IPV4, client_window, 0);
        let mut server: Engine = engine(now, BOB_MAC, BOB_IPV4, server_window, server_scale);
        let address: SocketAddrV4 = SocketAddrV4::new(BOB_IPV4, PORT);
        let ((server_qd, _), client_qd) =
            connection_setup(&mut ctx, &mut now, &mut server, &mut client, PORT, address).unwrap();
        assert!(sent(&client).is_empty() && sent(&server).is_empty());
        Self {
            client,
            client_qd,
            server,
            server_qd,
            now,
        }
    }

    /// Pushes `count` buffers of `len` bytes on the client; returns the segments it sends at once.
    fn client_push(&mut self, count: usize, len: usize) -> Vec<Frame> {
        for _ in 0..count {
            push(&mut self.client, self.client_qd, len);
        }
        sent(&self.client)
    }

    /// Delivers segments to the server and its answers to the client; returns the last answer's window and how many
    /// there were.
    fn to_server(&mut self, segments: &[Frame]) -> (Option<u16>, usize) {
        receive(&mut self.server, segments);
        let answers: Vec<Frame> = sent(&self.server);
        receive(&mut self.client, &answers);
        (answers.last().map(|answer| answer.header.window_size), answers.len())
    }

    /// Reads one segment on the server; returns what the server sends in response.
    fn read(&mut self) -> Vec<Frame> {
        let mut ctx: Context = Context::from_waker(noop_waker_ref());
        let mut pop: PopFuture = self.server.tcp_pop(self.server_qd);
        match Future::poll(Pin::new(&mut pop), &mut ctx) {
            Poll::Ready(Ok(_)) => sent(&self.server),
            _ => panic!("nothing to read"),
        }
    }

    /// Reads `count` segments on the server and expects it to stay silent.
    fn read_silently(&mut self, count: usize) {
        for i in 0..count {
            assert!(self.read().is_empty(), "the server sent an update after read {}", i + 1);
        }
    }

    /// Reads one segment on the server and expects it to announce `window` (as the header carries it).
    fn read_announcing(&mut self, ack_num: u32, window: u16) -> Vec<Frame> {
        let updates: Vec<Frame> = self.read();
        assert_eq!(updates.len(), 1, "no window update after the read");
        let update: &TcpHeader = &updates[0].header;
        assert!(updates[0].len == 0 && update.ack && !update.fin && !update.rst);
        assert_eq!(update.ack_num, SeqNumber::from(ack_num));
        assert_eq!(update.window_size, window);
        updates
    }

    fn advance(&mut self, by: Duration) {
        self.now += by;
        self.client.clock.advance_clock(self.now);
        self.server.clock.advance_clock(self.now);
    }

    fn server_state(&self) -> Option<State> {
        self.server.ipv4.tcp.state(self.server_qd)
    }
}

fn receive(engine: &mut Engine, segments: &[Frame]) {
    for segment in segments {
        engine.receive(segment.bytes.clone()).unwrap();
    }
}

fn push(engine: &mut Engine, qd: QDesc, len: usize) {
    let mut ctx: Context = Context::from_waker(noop_waker_ref());
    let mut push: PushFuture = engine.tcp_push(qd, DemiBuffer::new(len as u16));
    assert!(matches!(
        Future::poll(Pin::new(&mut push), &mut ctx),
        Poll::Ready(Ok(()))
    ));
}

/// The sequence number of the byte after `segments` full segments (the initial sequence number is 0 in tests).
fn after(segments: usize) -> u32 {
    (1 + segments * MSS) as u32
}

/// Fills the server's 64 KiB window up to a lone segment that only starts the delayed ACK timer: 44 segments arrive
/// before the server reads, and their last ACK leaves the client 1,735 bytes; the server reads ten of them; the 45th
/// segment arrives and leaves the client 285 bytes, too few for the 46th it holds.
fn fill_up_to_lone_segment(net: &mut Connection) {
    let segments: Vec<Frame> = net.client_push(46, MSS);
    assert_eq!(segments.len(), 45);
    assert_eq!(net.to_server(&segments[..44]), (Some(1735), 22));
    net.read_silently(10);
    assert_eq!(net.to_server(&segments[44..]), (None, 0));
    assert!(sent(&net.client).is_empty(), "the client sent into 285 bytes");
}

//=============================================================================

/// A read that finds the peer with less than one MSS announces the window once half of the buffer is open, at once
/// rather than with the delayed ACK.
#[test]
fn test_window_update_after_lone_segment() {
    let mut net: Connection = Connection::new(0xffff, 0xffff, 0);
    fill_up_to_lone_segment(&mut net);

    // 35 segments are unread.  With 23 of them left less than half is open, with 22 more than half.
    net.read_silently(12);
    let update: Vec<Frame> = net.read_announcing(after(45), (65535 - 22 * MSS) as u16);
    net.read_silently(22);

    receive(&mut net.client, &update);
    let segments: Vec<Frame> = sent(&net.client);
    assert_eq!(segments.len(), 1, "the client still waits for the window");
    assert_eq!(segments[0].len, MSS);

    // The update took the delayed ACK's place.
    net.advance(ACK_DELAY);
    assert!(sent(&net.server).is_empty());
}

/// The same after our own FIN, before and after the peer has acknowledged it: the peer may still send.
#[test]
fn test_window_update_after_own_fin() {
    for state in [State::FinWait1, State::FinWait2] {
        let mut net: Connection = Connection::new(0xffff, 0xffff, 0);
        net.server.ipv4.tcp.shutdown_write(net.server_qd).unwrap();
        let fin: Vec<Frame> = sent(&net.server);
        assert!(fin.len() == 1 && fin[0].header.fin);
        if state == State::FinWait2 {
            receive(&mut net.client, &fin);
            let ack: Vec<Frame> = sent(&net.client);
            assert_eq!(net.to_server(&ack), (None, 0));
        }
        assert_eq!(net.server_state(), Some(state));

        fill_up_to_lone_segment(&mut net);
        net.read_silently(12);
        net.read_announcing(after(45), (65535 - 22 * MSS) as u16);
        net.read_silently(22);
    }
}

/// After the peer's FIN nothing more can arrive, and no update is sent.
#[test]
fn test_no_window_update_after_peer_fin() {
    let mut net: Connection = Connection::new(0xffff, 0xffff, 0);
    let mut segments: Vec<Frame> = net.client_push(45, MSS);
    net.client.ipv4.tcp.shutdown_write(net.client_qd).unwrap();
    segments.append(&mut sent(&net.client));
    assert!(segments.len() == 46 && segments[45].header.fin);
    // 22 ACKs for the first 44 segments and one for the FIN, which occupies a byte.
    assert_eq!(net.to_server(&segments), (Some(284), 23));
    assert_eq!(net.server_state(), Some(State::CloseWait));
    net.read_silently(46);
}

/// No silly small updates: a peer that is short of window hears nothing before half of the buffer is open.
#[test]
fn test_no_window_update_below_half() {
    let mut net: Connection = Connection::new(0xffff, 0xffff, 0);
    fill_up_to_lone_segment(&mut net);
    net.read_silently(12);

    // The application stops there.  The delayed ACK carries the window it opened.
    net.advance(ACK_DELAY);
    let ack: Vec<Frame> = sent(&net.server);
    assert_eq!(ack.len(), 1);
    assert_eq!(ack[0].header.window_size as usize, 65535 - 23 * MSS);
}

/// No update for a peer that can still send a full segment, however much a read opens.
#[test]
fn test_no_window_update_while_full_segment_fits() {
    let mut net: Connection = Connection::new(0xffff, 0xffff, 0);
    let segments: Vec<Frame> = net.client_push(44, MSS);
    assert_eq!(net.to_server(&segments), (Some(1735), 22));
    net.read_silently(44);
}

/// A closed window is announced at half of the buffer too.  Until then the peer has its window probes, and one that
/// is accepted into the window opened since carries RCV.NXT past the advertised edge.
#[test]
fn test_window_update_of_closed_window() {
    let mut net: Connection = Connection::new(0xffff, (10 * MSS) as u16, 0);
    let segments: Vec<Frame> = net.client_push(11, MSS);
    assert_eq!(segments.len(), 10);
    assert_eq!(net.to_server(&segments), (Some(0), 5));
    let probe: Vec<Frame> = sent(&net.client);
    assert!(probe.len() == 1 && probe[0].len == 1);

    net.read_silently(3);
    assert_eq!(net.to_server(&probe), (None, 0));
    // Seven segments and the probe's byte are unread; five and the byte leave one byte less than half open.
    net.read_silently(2);
    let update: Vec<Frame> = net.read_announcing(after(10) + 1, (6 * MSS - 1) as u16);
    net.read_silently(5);

    receive(&mut net.client, &update);
    let rest: Vec<Frame> = sent(&net.client);
    assert!(rest.len() == 1 && rest[0].len == MSS - 1);
}

/// With a buffer smaller than two MSS, half of the buffer takes the MSS's place: a peer that never has an MSS left
/// hears of a drained buffer, but not after every read.
#[test]
fn test_window_update_of_small_buffer() {
    let mut net: Connection = Connection::new(0xffff, 2000, 0);
    // The client keeps 800 bytes.
    let segment: Vec<Frame> = net.client_push(1, 1200);
    assert_eq!(net.to_server(&segment), (None, 0));
    let update: Vec<Frame> = net.read_announcing(1201, 2000);
    receive(&mut net.client, &update);

    // The client keeps more than half of the buffer: ACKs answer every other segment, and the reads send nothing.
    for i in 0..10 {
        let segment: Vec<Frame> = net.client_push(1, 300);
        assert_eq!(net.to_server(&segment).1, i % 2);
        net.read_silently(1);
    }
}

/// An update moves the window's edge by at least an MSS, also where half of the buffer is open before that.
#[test]
fn test_window_update_of_three_segment_buffer() {
    let mut net: Connection = Connection::new(0xffff, (3 * MSS) as u16, 0);
    let segments: Vec<Frame> = net.client_push(3, 1000);
    // The client keeps 1,350 bytes.
    assert_eq!(net.to_server(&segments), (Some(2350), 1));
    // 2,350 of 4,350 bytes are open after the first read, 1,000 more than advertised.
    net.read_silently(1);
    net.read_announcing(3001, 3350);
    net.read_silently(1);
}

/// The advertised window is the scaled one: rounding has taken 12 bytes from the client here, without which it could
/// send another full segment.
#[test]
fn test_window_update_of_scaled_window() {
    let mut net: Connection = Connection::new(0xffff, 1088, 4);
    let segments: Vec<Frame> = net.client_push(13, MSS);
    assert_eq!(segments.len(), 12);
    // 2,908 bytes are open, 2,896 advertised.
    assert_eq!(net.to_server(&segments[..10]), (Some(181), 5));
    net.read_silently(2);
    // The client has 1,446 bytes left once the eleventh segment has arrived.
    assert_eq!(net.to_server(&segments[10..11]), (None, 0));
    net.read_silently(2);
    // Six unread segments leave 8,708 of 17,408 bytes open, 8,704 of them advertised.
    net.read_announcing(after(11), 544);
    net.read_silently(6);
}

/// The probe for our FIN behind the peer's closed window is an old segment, whose window the peer ignores: it doesn't
/// count as advertised.
#[test]
fn test_window_update_despite_fin_probe() {
    let mut net: Connection = Connection::new(MSS as u16, 0xffff, 0);
    push(&mut net.server, net.server_qd, MSS);
    let segment: Vec<Frame> = sent(&net.server);
    receive(&mut net.client, &segment);
    net.advance(ACK_DELAY);
    let ack: Vec<Frame> = sent(&net.client);
    assert!(ack.len() == 1 && ack[0].header.window_size == 0);
    receive(&mut net.server, &ack);

    // As in fill_up_to_lone_segment(), but the client gets no ACK: a debug assertion in ControlBlock::receive() refuses
    // empty segments while the receiver's own window is closed.
    let segments: Vec<Frame> = net.client_push(46, MSS);
    assert_eq!(segments.len(), 45);
    receive(&mut net.server, &segments[..44]);
    assert_eq!(sent(&net.server).last().unwrap().header.window_size, 1735);
    net.read_silently(10);
    receive(&mut net.server, &segments[44..]);
    assert!(sent(&net.server).is_empty());

    net.server.ipv4.tcp.shutdown_write(net.server_qd).unwrap();
    let probe: Vec<Frame> = sent(&net.server);
    assert!(probe.len() == 1 && probe[0].len == 0 && !probe[0].header.fin);
    assert_eq!(probe[0].header.window_size as usize, 65535 - 35 * MSS);
    receive(&mut net.client, &probe);
    let answer: Vec<Frame> = sent(&net.client);
    assert!(answer.len() == 1 && answer[0].len == 0, "the client read the probe's window");

    net.read_silently(12);
    net.read_announcing(after(45), (65535 - 22 * MSS) as u16);
    net.read_silently(22);
}

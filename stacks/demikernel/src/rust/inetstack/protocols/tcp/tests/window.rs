// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Tests of the window updates a reading application sends, and of windows and buffers beyond 64 KiB.  Two real stacks
// share one connection over the in-memory TestRuntime.  Frames move only where a test moves them and the clock stands
// still unless a test advances it, so an update a test sees after a read is that read's, not the delayed ACK's.

use crate::{
    inetstack::{
        protocols::{
            ethernet2::Ethernet2Header,
            ipv4::Ipv4Header,
            tcp::{
                operations::{
                    AcceptFuture,
                    ConnectFuture,
                    PopFuture,
                    PushFuture,
                },
                segment::{
                    TcpHeader,
                    TcpOptions2,
                    TcpSegment,
                },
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
        fail::Fail,
        memory::DemiBuffer,
        network::{
            config::{
                ArpConfig,
                TcpConfig,
                UdpConfig,
            },
            types::MacAddress,
            PacketBuf,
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
/// A receive window of 32 MiB: as headers carry it, and its scale.
const LARGE: (u16, u8) = (32768, 10);
const LARGE_SIZE: usize = 32 << 20;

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

fn engine(now: Instant, mac: MacAddress, ip: Ipv4Addr, window: (u16, u8), send_buffer: Option<u32>) -> Engine {
    let arp: ArpConfig = ArpConfig::new(
        Some(Duration::from_secs(600)),
        Some(Duration::from_secs(1)),
        Some(2),
        Some(HashMap::from([(ALICE_IPV4, ALICE_MAC), (BOB_IPV4, BOB_MAC)])),
        Some(false),
    );
    let tcp: TcpConfig = TcpConfig::new(
        Some(MSS),
        None,
        None,
        Some(window.0),
        Some(window.1),
        send_buffer,
        None,
        None,
        None,
    );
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
        let segment: TcpSegment = parse(&bytes);
        frames.push(Frame {
            bytes,
            len: segment.body_size(),
            header: segment.tcp_hdr,
        });
    }
    frames
}

fn parse(bytes: &DemiBuffer) -> TcpSegment {
    let (ethernet2_hdr, payload) = Ethernet2Header::parse(bytes.clone()).unwrap();
    let (ipv4_hdr, payload) = Ipv4Header::parse(payload).unwrap();
    let (tcp_hdr, data) = TcpHeader::parse(&ipv4_hdr, payload, false).unwrap();
    TcpSegment {
        ethernet2_hdr,
        ipv4_hdr,
        tcp_hdr,
        data: Some(data),
        tx_checksum_offload: false,
    }
}

fn serialize(segment: TcpSegment) -> DemiBuffer {
    let header_size: usize = segment.header_size();
    let mut bytes: DemiBuffer = DemiBuffer::new((header_size + segment.body_size()) as u16);
    segment.write_header(&mut bytes[..header_size]);
    bytes[header_size..].copy_from_slice(&segment.data.unwrap()[..]);
    bytes
}

/// The window scale a SYN offers.
fn offered_scale(header: &TcpHeader) -> Option<u8> {
    header.iter_options().find_map(|option| match option {
        TcpOptions2::WindowScale(scale) => Some(*scale),
        _ => None,
    })
}

/// The one frame of a handshake that `frames` holds, with another window scale if `scale` names one.
fn handshake_frame(frames: &[Frame], scale: Option<Option<u8>>) -> Frame {
    assert_eq!(frames.len(), 1);
    let mut segment: TcpSegment = parse(&frames[0].bytes);
    if let Some(scale) = scale {
        let mss: TcpOptions2 = TcpOptions2::MaximumSegmentSize(MSS as u16);
        segment.tcp_hdr.num_options = 0;
        segment.tcp_hdr.push_option(mss);
        if let Some(scale) = scale {
            segment.tcp_hdr.push_option(TcpOptions2::WindowScale(scale));
        }
    }
    let bytes: DemiBuffer = serialize(segment);
    Frame {
        header: parse(&bytes).tcp_hdr,
        len: 0,
        bytes,
    }
}

impl Connection {
    /// Receive windows of client and server as their headers carry them, and the server's window scale.
    fn new(client_window: u16, server_window: u16, server_scale: u8) -> Self {
        Self::with((client_window, 0), (server_window, server_scale), None)
    }

    /// Receive windows of client and server with their scales, and the client's send buffer.
    fn with(client_window: (u16, u8), server_window: (u16, u8), send_buffer: Option<u32>) -> Self {
        let mut ctx: Context = Context::from_waker(noop_waker_ref());
        let mut now: Instant = Instant::now();
        let mut client: Engine = engine(now, ALICE_MAC, ALICE_IPV4, client_window, send_buffer);
        let mut server: Engine = engine(now, BOB_MAC, BOB_IPV4, server_window, None);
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

    /// The same between two sides with a large window, the window scales of the client's SYN and of the server's SYN+ACK
    /// changed on the way.  Returns the SYN+ACK as the server sent it, and the client's ACK.
    fn with_scales(
        client_window: (u16, u8),
        syn: Option<Option<u8>>,
        syn_ack: Option<Option<u8>>,
    ) -> (Self, Frame, Frame) {
        let mut ctx: Context = Context::from_waker(noop_waker_ref());
        let now: Instant = Instant::now();
        let mut client: Engine = engine(now, ALICE_MAC, ALICE_IPV4, client_window, None);
        let mut server: Engine = engine(now, BOB_MAC, BOB_IPV4, LARGE, None);
        let address: SocketAddrV4 = SocketAddrV4::new(BOB_IPV4, PORT);
        let listener: QDesc = server.tcp_socket().unwrap();
        server.tcp_bind(listener, address).unwrap();
        server.tcp_listen(listener, 1).unwrap();
        let mut accept: AcceptFuture = server.tcp_accept(listener);
        let client_qd: QDesc = client.tcp_socket().unwrap();
        let mut connect: ConnectFuture = client.tcp_connect(client_qd, address);

        receive(&mut server, &[handshake_frame(&sent(&client), syn)]);
        let mut offers: Vec<Frame> = sent(&server);
        receive(&mut client, &[handshake_frame(&offers, syn_ack)]);
        let mut acks: Vec<Frame> = sent(&client);
        receive(&mut server, &acks);
        assert!(matches!(
            Future::poll(Pin::new(&mut connect), &mut ctx),
            Poll::Ready(Ok(()))
        ));
        let server_qd: QDesc = match Future::poll(Pin::new(&mut accept), &mut ctx) {
            Poll::Ready(Ok((qd, _))) => qd,
            _ => panic!("the server has no connection"),
        };
        let net: Self = Self {
            client,
            client_qd,
            server,
            server_qd,
            now,
        };
        (net, offers.remove(0), acks.remove(0))
    }

    /// Has the server acknowledge two full segments, which it doesn't read: the client then knows the scaled window.
    fn open_window(&mut self) {
        let segments: Vec<Frame> = self.client_push(2, MSS);
        assert_eq!(self.to_server(&segments).1, 1);
    }

    /// Pushes buffers of `len` bytes on the client until it refuses one; returns how many it took.
    fn client_push_all(&mut self, len: usize) -> usize {
        for count in 0.. {
            if let Err(e) = try_push(&mut self.client, self.client_qd, len) {
                assert_eq!(e.errno, libc::EBUSY);
                return count;
            }
        }
        unreachable!()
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
    try_push(engine, qd, len).unwrap();
}

fn try_push(engine: &mut Engine, qd: QDesc, len: usize) -> Result<(), Fail> {
    let mut ctx: Context = Context::from_waker(noop_waker_ref());
    let mut push: PushFuture = engine.tcp_push(qd, DemiBuffer::new(len as u16));
    match Future::poll(Pin::new(&mut push), &mut ctx) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("a push completes at once"),
    }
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
    // The SYN+ACK's window, which has no scale, has room for one segment of 1,000 bytes only.
    let segment: Vec<Frame> = net.client_push(1, 1000);
    assert_eq!(net.to_server(&segment), (None, 0));
    let update: Vec<Frame> = net.read_announcing(1001, 1088);
    receive(&mut net.client, &update);

    let segments: Vec<Frame> = net.client_push(13, MSS);
    assert_eq!(segments.len(), 12);
    // 2,908 bytes are open, 2,896 advertised.
    assert_eq!(net.to_server(&segments[..10]), (Some(181), 5));
    net.read_silently(2);
    // The client has 1,446 bytes left once the eleventh segment has arrived.
    assert_eq!(net.to_server(&segments[10..11]), (None, 0));
    net.read_silently(2);
    // Six unread segments leave 8,708 of 17,408 bytes open, 8,704 of them advertised.
    net.read_announcing(1000 + after(11), 544);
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

//=============================================================================

/// The side that opens a connection takes the SYN+ACK's window as it is, and the scaled one from the first ACK on.  Its
/// own ACK carries the scaled window of 32 MiB, which the other side may fill at once.
#[test]
fn test_scaled_windows_of_handshake() {
    let mut net: Connection = Connection::with(LARGE, LARGE, None);
    // 22 segments are 31,900 of 32,768 bytes.
    let segments: Vec<Frame> = net.client_push(30, MSS);
    assert_eq!(segments.len(), 22);
    let window: u16 = ((LARGE_SIZE - 22 * MSS) >> LARGE.1) as u16;
    assert_eq!(net.to_server(&segments), (Some(window), 11));
    assert_eq!(sent(&net.client).len(), 8);

    let mut net: Connection = Connection::with(LARGE, LARGE, None);
    for _ in 0..100 {
        push(&mut net.server, net.server_qd, MSS);
    }
    let segments: Vec<Frame> = sent(&net.server);
    assert_eq!(segments.len(), 100);
    assert!(segments.iter().all(|segment| segment.header.window_size == LARGE.0));
    receive(&mut net.client, &segments);
    let answers: Vec<Frame> = sent(&net.client);
    assert_eq!(answers.len(), 50);
    let window: u16 = ((LARGE_SIZE - 100 * MSS) >> LARGE.1) as u16;
    assert_eq!(answers[49].header.window_size, window);
}

/// Without the other side's offer neither window is scaled, and the server makes none.
#[test]
fn test_window_scale_needs_both_offers() {
    let unscaled: u16 = LARGE.0 - 2 * MSS as u16;

    let (mut net, offer, _) = Connection::with_scales(LARGE, Some(None), None);
    assert_eq!(offered_scale(&offer.header), None);
    let segments: Vec<Frame> = net.client_push(2, MSS);
    assert_eq!(net.to_server(&segments), (Some(unscaled), 1));

    let (mut net, offer, ack) = Connection::with_scales(LARGE, None, Some(None));
    assert_eq!(offered_scale(&offer.header), Some(LARGE.1));
    assert_eq!(ack.header.window_size, LARGE.0);
    for _ in 0..2 {
        push(&mut net.server, net.server_qd, MSS);
    }
    let segments: Vec<Frame> = sent(&net.server);
    receive(&mut net.client, &segments);
    let answers: Vec<Frame> = sent(&net.client);
    assert!(answers.len() == 1 && answers[0].header.window_size == unscaled);
}

/// A scale above 14 counts as 14.
#[test]
fn test_window_scale_of_peer_is_limited() {
    for scale in [14, 15, 255] {
        // The client's window of 1 << 14 bytes holds 11 segments.
        let (mut net, _, ack) = Connection::with_scales((1, 14), Some(Some(scale)), None);
        assert_eq!(ack.header.window_size, 1);
        for _ in 0..20 {
            push(&mut net.server, net.server_qd, MSS);
        }
        assert_eq!(sent(&net.server).len(), 11);
    }
}

/// A window of 32 MiB fills up to the last full segment, and is announced once half of it is open.
#[test]
fn test_full_scaled_window() {
    let mut net: Connection = Connection::with((0xffff, 0), LARGE, None);
    net.open_window();
    let count: usize = LARGE_SIZE / MSS;
    let segments: Vec<Frame> = net.client_push(count - 1, MSS);
    assert_eq!(segments.len(), count - 2);
    let left: usize = LARGE_SIZE - count * MSS;
    assert_eq!(net.to_server(&segments), (Some((left >> LARGE.1) as u16), count / 2 - 1));
    assert!(sent(&net.client).is_empty());

    let unread: usize = LARGE_SIZE / 2 / MSS;
    net.read_silently(count - unread - 1);
    let window: u16 = ((LARGE_SIZE - unread * MSS) >> LARGE.1) as u16;
    let update: Vec<Frame> = net.read_announcing(after(count), window);
    net.read_silently(unread);
    receive(&mut net.client, &update);
    assert_eq!(sent(&net.client).len(), 1);
}

/// A send buffer counts bytes, sent or not, until the peer acknowledges them.  The FIN needs no room in it.
#[test]
fn test_send_buffer_of_bytes() {
    let mut net: Connection = Connection::with((0xffff, 0), (0xffff, 0), Some(100_000));
    assert_eq!(net.client_push_all(MSS), 68);
    let segments: Vec<Frame> = sent(&net.client);
    assert_eq!(segments.len(), 45);
    // Two segments acknowledged make room for two more, sent or not.
    assert_eq!(net.to_server(&segments[..2]).1, 1);
    assert_eq!(net.client_push_all(MSS), 2);
    assert_eq!(net.client_push_all(1400), 1);
    assert_eq!(net.client_push_all(1), 0);
    net.client.ipv4.tcp.shutdown_write(net.client_qd).unwrap();
}

/// Buffers that fit the room together are all taken, sent or not, and a longer one is refused.  Only an ACK makes room.
#[test]
fn test_send_room() {
    let mut net: Connection = Connection::with((0xffff, 0), (0xffff, 0), Some(100_000));
    let room = |net: &Connection| net.client.ipv4.tcp.send_room(net.client_qd).unwrap();
    assert_eq!(room(&net), 100_000);
    for pushed in 1..=68 {
        push(&mut net.client, net.client_qd, MSS);
        assert_eq!(room(&net), 100_000 - pushed * MSS);
    }
    let segments: Vec<Frame> = sent(&net.client);
    assert_eq!((segments.len(), room(&net)), (45, 1400));
    assert_eq!(try_push(&mut net.client, net.client_qd, 1401).unwrap_err().errno, libc::EBUSY);
    push(&mut net.client, net.client_qd, 1399);
    push(&mut net.client, net.client_qd, 1);
    assert_eq!(room(&net), 0);
    assert_eq!(try_push(&mut net.client, net.client_qd, 1).unwrap_err().errno, libc::EBUSY);

    // The FIN goes beyond the limit and leaves no room, not a negative one.
    net.client.ipv4.tcp.shutdown_write(net.client_qd).unwrap();
    assert_eq!(room(&net), 0);
    assert_eq!(net.to_server(&segments[..2]).1, 1);
    assert_eq!(room(&net), 2 * MSS - 1);
    assert_eq!(net.client.ipv4.tcp.send_room(QDesc::from(0)).unwrap_err().errno, libc::EBADF);
}

/// Without a size in bytes nothing is promised, however little is held.
#[test]
fn test_no_send_room_without_size() {
    let mut net: Connection = Connection::with((0xffff, 0), (0xffff, 0), None);
    assert_eq!(net.client.ipv4.tcp.send_room(net.client_qd).unwrap(), 0);
    push(&mut net.client, net.client_qd, 1);
    assert_eq!(net.client.ipv4.tcp.send_room(net.client_qd).unwrap(), 0);
}

/// 32 MiB for sending hold more than the 1,025 unsent segments that are the limit without a size.
#[test]
fn test_send_buffer_limits() {
    for (send_buffer, count) in [(None, 45 + 1025), (Some(LARGE_SIZE as u32), LARGE_SIZE / MSS)] {
        let mut net: Connection = Connection::with((0xffff, 0), (0xffff, 0), send_buffer);
        assert_eq!(net.client_push_all(MSS), count);
        assert_eq!(sent(&net.client).len(), 45);
    }
}

/// A scaled window keeps all the data behind a hole, 64 KiB only 16 segments of it.
#[test]
fn test_out_of_order_data() {
    for (window, count, kept) in [(LARGE, 5000, 5000), ((0xffff, 0), 43, 17)] {
        let mut net: Connection = Connection::with((0xffff, 0), window, None);
        net.open_window();
        let segments: Vec<Frame> = net.client_push(count, MSS);
        assert_eq!(segments.len(), count);

        // Every segment behind the hole is answered.
        receive(&mut net.server, &segments[1..]);
        let answers: Vec<Frame> = sent(&net.server);
        assert_eq!(answers.len(), count - 1);
        assert!(answers
            .iter()
            .all(|answer| answer.header.ack_num == SeqNumber::from(after(2))));

        receive(&mut net.server, &segments[..1]);
        net.read_silently(2 + kept);
        net.advance(ACK_DELAY);
        let ack: Vec<Frame> = sent(&net.server);
        assert_eq!(ack.len(), 1);
        assert_eq!(ack[0].header.ack_num, SeqNumber::from(after(2 + kept)));
    }
}

/// Segments that arrive in any order, overlap and repeat each other give the bytes that were sent.
#[test]
fn test_out_of_order_overlaps() {
    const TILE: usize = 500;
    const TILES: usize = 120;
    let byte = |at: usize| -> u8 { (at * 31 % 251) as u8 };
    // A linear congruential generator, so that every run is the same.
    let mut state: usize = 1;
    let mut random = |limit: usize| -> usize {
        state = (state * 1103515245 + 12345) % (1 << 31);
        (state >> 8) % limit
    };

    for _ in 0..20 {
        let mut net: Connection = Connection::with((0xffff, 0), LARGE, None);
        let template: Frame = net.client_push(1, 1).remove(0);
        // Every tile but the first once, and as many pieces of any place and length.
        let mut pieces: Vec<(usize, usize)> = (1..TILES).map(|i| (i * TILE, TILE)).collect();
        for _ in 1..TILES {
            let start: usize = 1 + random(TILES * TILE - 1);
            pieces.push((start, 1 + random(MSS.min(TILES * TILE - start))));
        }
        for i in (1..pieces.len()).rev() {
            pieces.swap(i, random(i + 1));
        }
        pieces.push((0, TILE));

        for (start, len) in pieces {
            let mut segment: TcpSegment = parse(&template.bytes);
            segment.tcp_hdr.seq_num = SeqNumber::from(1 + start as u32);
            let data: Vec<u8> = (start..start + len).map(byte).collect();
            segment.data = Some(DemiBuffer::from_slice(&data).unwrap());
            net.server.receive(serialize(segment)).unwrap();
        }

        let mut ctx: Context = Context::from_waker(noop_waker_ref());
        let mut data: Vec<u8> = Vec::new();
        loop {
            let mut pop: PopFuture = net.server.tcp_pop(net.server_qd);
            match Future::poll(Pin::new(&mut pop), &mut ctx) {
                Poll::Ready(Ok(bytes)) => data.extend_from_slice(&bytes),
                Poll::Ready(Err(e)) => panic!("{:?}", e),
                Poll::Pending => break,
            }
        }
        assert!(data == (0..TILES * TILE).map(byte).collect::<Vec<u8>>());
    }
}

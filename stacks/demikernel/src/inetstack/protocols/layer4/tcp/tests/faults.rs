// Copyright (c) 2025-2026 Minhu Wang
// Licensed under the MIT license.

use crate::{
    inetstack::{
        consts::MAX_HEADER_SIZE,
        protocols::{
            layer2::{EtherType2, Ethernet2Header},
            layer3::{IpProtocol, Ipv4Header},
            layer4::tcp::header::{TcpHeader, TcpOptions2},
        },
        test_helpers::{
            SharedEngine, SharedTestPhysicalLayer, ALICE_CONFIG_PATH, ALICE_IPV4, ALICE_MAC, BOB_IPV4, BOB_MAC,
        },
    },
    runtime::{memory::DemiBuffer, OperationResult, QDesc, QToken},
};
use anyhow::{anyhow, bail, ensure, Result};
use rand::{rngs::SmallRng, Rng, SeedableRng};
use std::{
    collections::{BTreeSet, VecDeque},
    net::SocketAddrV4,
    panic::catch_unwind,
    time::{Duration, Instant},
};

const LOCAL: u16 = 12345;
const REMOTE: u16 = 23456;
const FIRST: u32 = LOCAL as u32 + 1; // Test builds use the local port as the initial sequence number.

fn packet(header: TcpHeader, data: &[u8]) -> Result<DemiBuffer> {
    let mut pkt = DemiBuffer::from_slice_with_headroom(data, MAX_HEADER_SIZE)?;
    header.serialize_and_attach(&mut pkt, &BOB_IPV4, &ALICE_IPV4, false);
    Ipv4Header::new(BOB_IPV4, ALICE_IPV4, IpProtocol::TCP).serialize_and_attach(&mut pkt);
    Ethernet2Header::new(ALICE_MAC, BOB_MAC, EtherType2::Ipv4).serialize_and_attach(&mut pkt);
    Ok(pkt)
}

fn syn(scale: u8) -> TcpHeader {
    let mut header = TcpHeader::new(REMOTE, LOCAL);
    header.syn = true;
    header.seq_num = 100.into();
    header.window_size = u16::MAX;
    header.push_option(TcpOptions2::MaximumSegmentSize(1460));
    header.push_option(TcpOptions2::WindowScale(scale));
    header
}

fn ack(credit: u16, next: u32) -> TcpHeader {
    let mut header = TcpHeader::new(REMOTE, LOCAL);
    header.ack = true;
    header.seq_num = 101.into();
    header.ack_num = next.into();
    header.window_size = credit;
    header
}

fn connection(now: Instant) -> Result<(SharedEngine, SharedTestPhysicalLayer, QDesc)> {
    connection_with(now, 0, "")
}

fn connection_with(now: Instant, scale: u8, settings: &str) -> Result<(SharedEngine, SharedTestPhysicalLayer, QDesc)> {
    let config = std::env::temp_dir().join(format!("faults-{}-{now:?}.yaml", std::process::id()));
    let text = std::fs::read_to_string(ALICE_CONFIG_PATH)?.replace("  mtu: 1500", &format!("  mtu: 1500{settings}"));
    std::fs::write(&config, text)?;
    let mut link = SharedTestPhysicalLayer::new(now);
    let engine = SharedEngine::new(config.to_str().unwrap(), link.clone(), now);
    std::fs::remove_file(&config)?;
    let mut engine = engine?;
    let listener = engine.tcp_socket()?;
    engine.tcp_bind(listener, SocketAddrV4::new(ALICE_IPV4, LOCAL))?;
    engine.tcp_listen(listener, 8)?;
    let token = engine.tcp_accept(listener)?;
    engine.push_frame(packet(syn(scale), &[])?);
    ensure!(link.pop_frame()[47] & 0x12 == 0x12, "no SYN+ACK");
    engine.push_frame(packet(ack(u16::MAX, FIRST), &[])?);
    let OperationResult::Accept((child, _)) = engine.wait(token)?.1 else {
        anyhow::bail!("accept failed")
    };
    Ok((engine, link, child))
}

#[test]
fn tcp_fault_write_at_zero_credit() -> Result<()> {
    let now = Instant::now();
    let (mut engine, _, child) = connection(now)?;
    engine.push_frame(packet(ack(0, FIRST), &[])?);
    let push = engine.tcp_push(child, DemiBuffer::from_slice_with_headroom(b"hello", MAX_HEADER_SIZE)?)?;
    engine.push_frame(packet(ack(u16::MAX, FIRST), &[])?);
    for second in 0..=8 {
        engine.advance_clock(now + Duration::from_secs(second));
        for frame in engine.pop_expected_frames(1) {
            let start = 34 + (frame[46] >> 4) as usize * 4;
            if frame.len() > start {
                ensure!(
                    frame[38..42] == FIRST.to_be_bytes() && &frame[start..] == b"hello",
                    "wrong sequence or payload after reopening"
                );
                engine.push_frame(packet(ack(u16::MAX, FIRST + 5), &[])?);
                ensure!(
                    matches!(engine.wait(push)?.1, OperationResult::Push),
                    "write not acknowledged"
                );
                return Ok(());
            }
        }
    }
    anyhow::bail!("missing TCP write after reopening window: sent 0 of 5 bytes after 8 seconds")
}

#[test]
fn tcp_fault_single_byte_probe() -> Result<()> {
    let now = Instant::now();
    let (mut engine, _, child) = connection(now)?;
    engine.push_frame(packet(ack(0, FIRST), &[])?);
    let push = engine.tcp_push(child, DemiBuffer::from_slice_with_headroom(b"x", MAX_HEADER_SIZE)?)?;
    for second in [0, 1] {
        engine.advance_clock(now + Duration::from_secs(second));
        let frames = engine.pop_expected_frames(1);
        ensure!(
            frames
                .iter()
                .any(|frame| frame[38..42] == FIRST.to_be_bytes() && &frame[54..] == b"x"),
            "missing one-byte probe at the original sequence after {second} seconds"
        );
    }
    // The third waits twice as long as the second.
    for (second, due) in [(2, false), (3, true)] {
        engine.advance_clock(now + Duration::from_secs(second));
        let sent = engine.pop_expected_frames(0).iter().any(|frame| &frame[54..] == b"x");
        ensure!(sent == due, "a probe after {second} seconds: {sent}");
    }
    engine.push_frame(packet(ack(1, FIRST), &[])?);
    ensure!(
        engine
            .pop_expected_frames(1)
            .iter()
            .any(|p| p[38..42] == FIRST.to_be_bytes() && &p[54..] == b"x"),
        "unacknowledged probe was not sent again after reopening"
    );
    engine.advance_clock(now + Duration::from_secs(20));
    ensure!(
        engine.pop_expected_frames(1).iter().any(|p| &p[54..] == b"x"),
        "the probe sent again after reopening was lost, and nothing followed within 19 seconds"
    );
    engine.push_frame(packet(ack(1, FIRST + 1), &[])?);
    ensure!(
        matches!(engine.wait(push)?.1, OperationResult::Push),
        "one-byte push never completed"
    );
    Ok(())
}

/// The ACK for a probe sent twice doesn't tell how long the round trip takes.
#[test]
fn tcp_fault_probe_sent_twice_is_no_time_measurement() -> Result<()> {
    let start = Instant::now();
    let (mut engine, _, child) = connection(start)?;
    let byte = || DemiBuffer::from_slice_with_headroom(b"x", MAX_HEADER_SIZE);
    // One round trip of 50 microseconds, then the window closes.
    engine.tcp_push(child, byte()?)?;
    let mut now = start + Duration::from_micros(50);
    engine.advance_clock(now);
    engine.push_frame(packet(ack(0, FIRST + 1), &[])?);
    engine.tcp_push(child, byte()?)?;
    for _ in 0..2 {
        let probes = engine.pop_expected_frames(1);
        ensure!(probes.iter().any(|f| f.len() == 55), "no probe {:?} after the start", now - start);
        now += Duration::from_secs(1);
        engine.advance_clock(now);
    }
    engine.push_frame(packet(ack(u16::MAX, FIRST + 2), &[])?);
    // The next segment is lost once.
    engine.tcp_push(child, byte()?)?;
    engine.pop_expected_frames(1);
    let sent = now;
    while !engine.pop_expected_frames(0).iter().any(|f| f.len() == 55) {
        now += Duration::from_millis(1);
        engine.advance_clock(now);
        ensure!(now - sent < Duration::from_millis(200), "a lost segment waits longer than 200 ms after two probes");
    }
    Ok(())
}

#[test]
fn tcp_fault_zero_window_with_unacked_in_flight() -> Result<()> {
    let now = Instant::now();
    let (mut engine, mut link, child) = connection(now)?;
    // Peer offers 500 bytes; server pushes 1,000 bytes so 500 are in flight and 500 wait in unsent_queue.
    engine.push_frame(packet(ack(500, FIRST), &[])?);
    let payload: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
    let push = engine.tcp_push(child, DemiBuffer::from_slice_with_headroom(&payload, MAX_HEADER_SIZE)?)?;
    let first_frames = link.pop_all_frames();
    ensure!(
        first_frames.len() == 1 && first_frames[0].len() == 54 + 500,
        "expected one 500-byte segment, got {}",
        first_frames.len()
    );
    // Peer drops its advertised window to 0 while the first 500 bytes are still unacknowledged.
    engine.push_frame(packet(ack(0, FIRST), &[])?);
    engine.advance_clock(now + Duration::from_millis(50));
    let mut unexpected = link.pop_all_frames();
    unexpected.extend(engine.pop_expected_frames(0));
    for f in &unexpected {
        let seq = u32::from_be_bytes(f[38..42].try_into().unwrap());
        let len = f.len().saturating_sub(54);
        ensure!(
            len == 0 || seq + len as u32 <= FIRST + 500,
            "probed past unacknowledged data while in-flight bytes remained: seq={seq} len={len} (unacked={FIRST}..{})",
            FIRST + 500
        );
    }
    // 2 seconds later (past initial 1s RTO), peer acknowledges the first 500 bytes and opens 1,000 bytes.
    let t_open = now + Duration::from_secs(2);
    engine.advance_clock(t_open);
    // Drain any RTO retransmit of the first 500 bytes.
    let _ = link.pop_all_frames();
    let _ = engine.pop_expected_frames(0);
    engine.push_frame(packet(ack(1000, FIRST + 500), &[])?);
    let mut tail_frames = link.pop_all_frames();
    tail_frames.extend(engine.pop_expected_frames(0));
    ensure!(
        tail_frames
            .iter()
            .any(|f| u32::from_be_bytes(f[38..42].try_into().unwrap()) == FIRST + 500 && f.len() == 54 + 500),
        "remaining 500 bytes were not sent after reopening"
    );
    // Its timeout of 1 second runs from the time it was sent, not from the time it began to wait.
    engine.advance_clock(t_open + Duration::from_millis(900));
    tail_frames.extend(link.pop_all_frames());
    tail_frames.extend(engine.pop_expected_frames(0));
    let sent = tail_frames.iter().filter(|f| f.len() > 54).count();
    ensure!(
        sent == 1,
        "the waiting 500 bytes were sent {sent} times within 0.9 seconds"
    );
    engine.push_frame(packet(ack(1000, FIRST + 1000), &[])?);
    ensure!(
        matches!(engine.wait(push)?.1, OperationResult::Push),
        "1000-byte push never completed"
    );
    Ok(())
}

#[test]
fn tcp_fault_probe_acked_at_zero_credit() -> Result<()> {
    let now = Instant::now();
    let (mut engine, mut link, child) = connection(now)?;
    engine.push_frame(packet(ack(0, FIRST), &[])?);
    let push = engine.tcp_push(child, DemiBuffer::from_slice_with_headroom(b"z", MAX_HEADER_SIZE)?)?;
    engine.advance_clock(now);
    let frames = engine.pop_expected_frames(1);
    ensure!(
        frames
            .iter()
            .any(|f| f[38..42] == FIRST.to_be_bytes() && &f[54..] == b"z"),
        "missing initial one-byte probe at {FIRST}"
    );
    // Peer acknowledges the probe byte while keeping window=0.
    engine.push_frame(packet(ack(0, FIRST + 1), &[])?);
    ensure!(
        matches!(engine.wait(push)?.1, OperationResult::Push),
        "one-byte push did not complete after probe ACK at zero credit"
    );
    // Persist timer must stop now that the byte was acknowledged: no duplicate probe after 2s.
    engine.advance_clock(now + Duration::from_secs(2));
    let mut extra = link.pop_all_frames();
    extra.extend(engine.pop_expected_frames(0));
    ensure!(
        extra.iter().all(|f| f.len() <= 54),
        "re-sent already-acknowledged probe byte while window stayed zero"
    );
    // The next write that waits is probed for, too.
    engine.tcp_push(child, DemiBuffer::from_slice_with_headroom(b"y", MAX_HEADER_SIZE)?)?;
    let frames = engine.pop_expected_frames(0);
    ensure!(
        frames.iter().any(|f| &f[54..] == b"y"),
        "no probe for the write after an acknowledged one"
    );
    Ok(())
}

fn byte(offset: usize) -> u8 {
    (offset * 31 + offset / 251 * 7 + 5) as u8
}

fn push(engine: &mut SharedEngine, qd: QDesc, from: usize, len: usize) -> Result<QToken> {
    let data: Vec<u8> = (from..from + len).map(byte).collect();
    Ok(engine.tcp_push(qd, DemiBuffer::from_slice_with_headroom(&data, MAX_HEADER_SIZE)?)?)
}

/// The offset behind the last byte of a segment of the server's.
fn end_of(frame: &DemiBuffer) -> usize {
    u32::from_be_bytes(frame[38..42].try_into().unwrap()).wrapping_sub(FIRST) as usize + frame.len() - 54
}

/// The card reads all frames at the end, when every header is written.
fn all_right(frames: impl IntoIterator<Item = DemiBuffer>, lengths: &[usize]) -> Result<()> {
    let frames: Vec<_> = frames.into_iter().filter(|frame| frame.len() > 54).collect();
    let sent: Vec<usize> = frames.iter().map(|frame| frame.len() - 54).collect();
    ensure!(sent == lengths, "segments of {sent:?} bytes instead of {lengths:?}");
    for frame in frames {
        let from = u32::from_be_bytes(frame[38..42].try_into()?) as usize - FIRST as usize;
        let wrong = (0..frame.len() - 54)
            .filter(|i| frame[54 + i] != byte(from + i))
            .count();
        ensure!(wrong == 0, "{wrong} wrong bytes in the segment at {from}");
    }
    Ok(())
}

#[test]
fn tcp_fault_cut_segment_read_late() -> Result<()> {
    let (mut engine, mut link, child) = connection(Instant::now())?;
    engine.push_frame(packet(ack(2_000, FIRST), &[])?);
    push(&mut engine, child, 0, 1_400)?;
    push(&mut engine, child, 1_400, 1_400)?;
    engine.push_frame(packet(ack(2_000, FIRST + 1_400), &[])?);
    all_right(link.pop_all_frames(), &[1_400, 600, 800])
}

#[test]
fn tcp_fault_probe_read_late() -> Result<()> {
    let (mut engine, mut link, child) = connection(Instant::now())?;
    engine.push_frame(packet(ack(0, FIRST), &[])?);
    push(&mut engine, child, 0, 5)?;
    let mut frames = engine.pop_expected_frames(1);
    engine.push_frame(packet(ack(100, FIRST), &[])?);
    frames.append(&mut link.pop_all_frames());
    all_right(frames, &[1, 1, 4])
}

#[test]
fn tcp_fault_write_overtakes_waiting_bytes() -> Result<()> {
    let (mut engine, mut link, child) = connection(Instant::now())?;
    let mss = engine.tcp_sizes(child)?.0;
    push(&mut engine, child, 0, mss + 1_000)?; // Longer than a segment: the rest waits for the next poll.
    push(&mut engine, child, mss + 1_000, 500)?;
    let mut frames = link.pop_all_frames();
    frames.append(&mut engine.pop_expected_frames(0));
    all_right(frames, &[mss, 1_000, 500])
}

/// The ACK is taken, but the sender's task, which holds the waiting bytes, runs only in the next turn.
#[test]
fn tcp_fault_write_between_an_ack_and_the_sender() -> Result<()> {
    let (mut engine, mut link, child) = connection_with(Instant::now(), 0, "\n  send_buffer_size: 65536")?;
    engine.push_frame(packet(ack(100, FIRST), &[])?);
    push(&mut engine, child, 0, 150)?;
    let mut frames = engine.pop_expected_frames(1); // The sender takes the remaining 50 bytes out of the queue.
    ensure!(frames.len() == 1 && frames[0].len() == 54 + 100, "expected the first 100 bytes");
    // Only poll the link. The established socket's sender belongs to the foreground group.
    link.push_frame(packet(ack(1_000, FIRST + 100), &[])?);
    engine.runtime().run_background_tasks();
    ensure!(engine.tcp_sizes(child)?.1 == 65_536 - 50, "the ACK did not release 100 bytes");
    ensure!(link.pop_all_frames().is_empty(), "the sender ran before the second write");
    push(&mut engine, child, 150, 70)?;
    frames.append(&mut link.pop_all_frames());
    frames.append(&mut engine.pop_expected_frames(0));
    all_right(frames, &[100, 50, 70])
}

/// What came of it.
#[derive(Debug, PartialEq)]
enum End {
    Right,
    StandsStill,
    WrongBytes,
}

/// The client offers 64 KiB and the server fills them. Then two of the client's segments arrive, the later one first
/// where a gap is meant. Nothing but a probe may lie beyond the end of the offered window, and nothing stops short of it.
#[test]
fn tcp_fault_ack_brings_its_window() -> Result<()> {
    const ALL: u32 = 65_535;
    for (what, segments, window) in [
        ("behind a gap, nothing read", [(201, 2_800, 62_735), (101, ALL, 0)], 0),
        (
            "behind a gap, half read",
            [(201, 2_800, 62_735), (101, ALL, 32_768)],
            32_768,
        ),
        ("an old ACK comes last", [(101, ALL, 0), (301, 2_800, 62_735)], 0),
        (
            "closed, then opened by the same ACK",
            [(201, ALL, 0), (101, ALL, 65_535)],
            ALL,
        ),
    ] {
        let (mut engine, mut link, child) = connection(Instant::now())?;
        for i in 0..140 {
            push(&mut engine, child, i * 1_400, 1_400)?;
        }
        for (seq, next, credit) in segments {
            let mut header = ack(credit, FIRST + next);
            header.seq_num = seq.into();
            engine.push_frame(packet(header, &[0; 100])?);
        }
        let mut frames = link.pop_all_frames();
        for _ in 0..3 {
            frames.append(&mut engine.pop_expected_frames(0));
        }
        let ends = frames.iter().filter(|frame| frame.len() > 55).map(end_of);
        let (end, edge) = (ends.max().unwrap_or(0) as u32, ALL + window);
        ensure!(
            end == edge,
            "{what}: sent up to byte {end}, the client's window ends at {edge}"
        );
    }
    Ok(())
}

/// The second write waits for the window. The wrong ACKs are for its bytes and for bytes that nobody wrote.
#[test]
fn tcp_fault_ack_for_bytes_never_sent_changes_nothing() -> Result<()> {
    let run = || -> Result<()> {
        let (mut engine, _, child) = connection(Instant::now())?;
        // At idle, send_next and send_unacked coincide. At half the sequence space, both compare less than the ACK.
        engine.push_frame(packet(ack(0, FIRST.wrapping_add(0x8000_0000)), &[])?);
        ensure!(!engine.pop_expected_frames(1).is_empty(), "no answer to a half-range ACK");
        engine.push_frame(packet(ack(1_000, FIRST), &[])?);
        let write = push(&mut engine, child, 0, 1_000)?;
        push(&mut engine, child, 1_000, 1_000)?;
        engine.pop_expected_frames(1);
        for wrong in [1_500, 5_000] {
            engine.push_frame(packet(ack(0, FIRST + wrong), &[])?);
            ensure!(!engine.pop_expected_frames(1).is_empty(), "no answer to a wrong ACK");
        }
        engine.push_frame(packet(ack(u16::MAX, FIRST + 1_000), &[])?);
        let frames = engine.pop_expected_frames(1);
        ensure!(
            engine.wait(write).is_ok(),
            "the right ACK after a wrong one isn't taken"
        );
        all_right(frames, &[1_000])
    };
    catch_unwind(run).unwrap_or_else(|_| bail!("an ACK for bytes that were never sent ends the process"))
}

/// The client takes its window back with the same sequence number and ACK, and says once that it's open again.
#[test]
fn tcp_fault_window_taken_back_by_the_same_ack() -> Result<()> {
    let (mut engine, mut link, child) = connection(Instant::now())?;
    engine.push_frame(packet(ack(0, FIRST), &[])?);
    for i in 0..10 {
        push(&mut engine, child, i * 1_000, 1_000)?;
    }
    let mut frames = link.pop_all_frames();
    frames.append(&mut engine.pop_expected_frames(0));
    let end = frames.iter().map(end_of).max().unwrap_or(0);
    ensure!(end == 1, "sent up to byte {end} at a window of 0, where only a probe of 1 byte may leave");
    engine.push_frame(packet(ack(u16::MAX, FIRST), &[])?);
    let mut frames = link.pop_all_frames();
    for _ in 0..3 {
        frames.append(&mut engine.pop_expected_frames(0));
    }
    let end = frames.iter().map(end_of).max().unwrap_or(0);
    ensure!(end == 10_000, "sent up to byte {end} of 10,000 after the window opened");
    Ok(())
}

/// More writes are open than the scheduler polls in one turn (65), and the client acknowledges them one by one.
#[test]
fn tcp_fault_every_woken_write_completes() -> Result<()> {
    let (mut engine, _, child) = connection(Instant::now())?;
    engine.push_frame(packet(ack(5000, FIRST), &[])?);
    let writes: Vec<_> = (0..128).map(|i| push(&mut engine, child, i * 100, 100)).collect::<Result<_>>()?;
    for i in 1..=128 {
        engine.push_frame(packet(ack(5000, FIRST + i * 100), &[])?);
    }
    let open = writes.into_iter().filter(|write| engine.wait(*write).is_err()).count();
    ensure!(open == 0, "{open} of 128 writes never complete, though all their bytes are acknowledged");
    Ok(())
}

/// The last segment comes behind a gap, and its data are stored already. The original has no fault here.
#[test]
fn a_fin_behind_a_gap_ends_the_connection_once() -> Result<()> {
    for tail in [(5, true), (5, false), (3, false)] {
        let (mut engine, _, child) = connection(Instant::now())?;
        let mut arrive = |from: usize, fin: bool| -> Result<()> {
            let mut header = ack(u16::MAX, FIRST);
            (header.seq_num, header.fin) = ((101 + from as u32).into(), fin);
            engine.push_frame(packet(header, &b"0123456789"[from..if from == 0 { 3 } else { 10 }])?);
            Ok(())
        };
        arrive(3, tail.1)?;
        arrive(tail.0, true)?;
        arrive(0, false)?;
        let (mut bytes, mut ends) = (vec![], 0);
        for _ in 0..3 {
            let pop = engine.tcp_pop(child)?;
            if let Ok((_, OperationResult::Pop(_, buffers))) = engine.wait(pop) {
                ends += buffers.iter().filter(|b| b.is_empty()).count();
                bytes.extend(buffers.iter().flat_map(|b| b.to_vec()));
            }
        }
        ensure!(bytes == b"0123456789" && ends == 1, "{tail:?}: {} bytes and {ends} ends of the connection", bytes.len());
    }
    Ok(())
}

/// What the link loses in "the SPDK case".
#[derive(Clone, Copy, Debug, PartialEq)]
enum Loss {
    Nothing,
    /// The server's data segments with these numbers.
    Segments(usize, usize),
    /// The ACK with this number among those that open the client's window again after it was closed.
    Reopening(usize),
    /// The client's data segment with this number, the first time it is sent.
    Upward(usize),
    /// One frame in a thousand, both ways, drawn from this seed.
    Random(u64),
}

const BLOCK: usize = 128 * 1024;

/// Our client. It offers its window as ntcp does: scale 10, 64 KiB at first, up to 32 MiB, opened further only by a
/// segment or more; an ACK of its own only if a read at least doubles what is left of it. It takes what lies below the
/// highest edge it ever offered, compares every byte, and answers a gap, old data and data beyond its window at once.
struct Client {
    taken: Vec<bool>,
    next: usize,
    read: usize,
    frames: BTreeSet<usize>, // The ends of the frames held, unread or early; each takes FRAME bytes of its buffer.
    edge: usize,
    offered: usize, // The window in the last frame sent.
    capacity: usize,
    limit: usize,
    timed: (usize, Instant), // The edge that ends this round trip, and when it began.
    round_trip: Option<Duration>,
    copied: (usize, usize, Instant), // Bytes read in this round trip and in the one before, and when it began.
    wrong: usize,
    beyond: usize,
    // What it sends: segments not acknowledged, and what is needed to send the first of them again.
    segments: VecDeque<(usize, usize)>,
    written: usize,
    duplicates: usize,
    recover: usize,
    resend: bool,
}

impl Client {
    const FRAME: usize = 1448;

    fn new(now: Instant) -> Self {
        Self {
            taken: vec![],
            next: 0,
            read: 0,
            frames: BTreeSet::new(),
            edge: 65_535,
            offered: 65_535,
            capacity: 65_536,
            limit: 65_536,
            timed: (65_535, now),
            round_trip: None,
            copied: (0, 14_480, now),
            wrong: 0,
            beyond: 0,
            segments: VecDeque::new(),
            written: 0,
            duplicates: 0,
            recover: 0,
            resend: false,
        }
    }

    fn room(&self) -> usize {
        let held = self.frames.len() * Self::FRAME;
        self.capacity.saturating_sub(held).min(self.limit)
    }

    fn frame(&mut self, offset: usize, len: usize) -> Result<DemiBuffer> {
        let (old, new) = (self.edge - self.next, self.room() >> 10);
        let field = if new <= old >> 10 {
            old >> 10
        } else if (new << 10) - old >= Self::FRAME {
            new
        } else {
            old.div_ceil(1024)
        };
        self.offered = field << 10;
        self.edge = self.edge.max(self.next + self.offered);
        let mut header = TcpHeader::new(REMOTE, LOCAL);
        header.ack = true;
        header.seq_num = (101 + offset as u32).into();
        header.ack_num = (FIRST + self.next as u32).into();
        header.window_size = field as u16;
        packet(header, &(offset..offset + len).map(byte).collect::<Vec<_>>())
    }

    /// Returns whether the frame asks for an answer.
    fn receive(&mut self, frame: &[u8], now: Instant) -> Result<bool> {
        let mut data = DemiBuffer::from_slice(&frame[34..])?;
        let Ok(header) = TcpHeader::parse_and_strip(&ALICE_IPV4, &BOB_IPV4, &mut data, false) else {
            return Ok(false); // The card drops it: a wrong checksum.
        };
        let acked = u32::from(header.ack_num).wrapping_sub(101) as usize;
        if self.segments.front().is_some_and(|(offset, _)| acked > *offset) {
            self.segments.retain(|(offset, len)| offset + len > acked);
            self.duplicates = 0;
            self.resend = acked < self.recover;
        } else if data.is_empty() && !self.segments.is_empty() {
            self.duplicates += 1;
            if self.duplicates == 3 {
                (self.resend, self.recover) = (true, self.written);
            }
        }
        if data.is_empty() {
            return Ok(false);
        }
        let start = u32::from(header.seq_num).wrapping_sub(FIRST) as usize;
        let end = (start + data.len()).min(self.edge);
        self.beyond += usize::from(start + data.len() > self.edge && data.len() > 1);
        self.taken.resize(self.taken.len().max(end), false);
        for at in start..end {
            if !std::mem::replace(&mut self.taken[at], true) {
                self.wrong += usize::from(data[at - start] != byte(at));
                self.frames.insert(end);
            }
        }
        let before = self.next;
        self.next += self.taken[before..].iter().take_while(|taken| **taken).count();
        if self.next > before && data.len() >= 128 {
            let used = self.frames.len() * Self::FRAME + self.limit;
            self.limit += self.capacity.saturating_sub(used).min(2 * data.len().max(Self::FRAME));
        }
        if self.next >= self.timed.0 {
            let took = now - self.timed.1;
            self.round_trip = Some(self.round_trip.map_or(took, |least| least.min(took)));
            self.timed = (self.edge, now);
        }
        Ok(true)
    }

    /// Reads as xylem does, at most 64 KiB, and returns whether that is worth an ACK of its own.
    fn read(&mut self, now: Instant) -> bool {
        let bytes = (self.next - self.read).min(65_536);
        self.read += bytes;
        self.frames = self.frames.split_off(&(self.read + 1));
        self.copied.0 += bytes;
        if let Some(round_trip) = self.round_trip.filter(|least| now - self.copied.2 >= *least) {
            let (copied, before, us) = (self.copied.0, self.copied.1, round_trip.as_micros() as usize);
            if copied > before {
                let growth = if us < 1000 {
                    2 * copied * us / 1000
                } else {
                    4 * copied * (copied - before) / before
                };
                self.capacity = self.capacity.max((2 * copied + growth).min(32 << 20));
                self.copied.1 = copied;
            }
            (self.copied.0, self.copied.2) = (0, now);
        }
        let (old, new) = (self.edge - self.next, self.room() >> 10 << 10);
        let gain = if old < 1024 { Self::FRAME } else { old };
        bytes > 0 && old <= (self.capacity.min(self.limit) / 2).max(1023) && new >= old + gain
    }
}

/// The SPDK case: one connection with 4 open requests of 128 KiB, all reads or, with `writes`, every second one a
/// write. The server hands over up to 128 segments, whatever the client's window, and the next ones when those are
/// acknowledged, as socket-mux does. The client reads before it sends its ACK (`reads_first`, ntcp's fast path) or
/// afterwards (its general path). Every byte is compared, both ways, and every segment of the server's with the end of
/// the window that the client's frames have told it so far.
fn spdk_case(requests: usize, writes: bool, loss: Loss, reads_first: bool) -> Result<(End, String)> {
    const HOP: Duration = Duration::from_micros(50);
    let settings = "\n  receive_window_size: 32768\n  window_scale: 10\n  send_buffer_size: 33554432";
    let start = Instant::now();
    let (mut engine, mut link, qd) = connection_with(start, 10, settings)?;
    let mss = engine.tcp_sizes(qd)?.0;
    let block = |request: usize, wanted: bool| {
        if (writes && request % 2 == 1) == wanted {
            BLOCK
        } else {
            0
        }
    };
    let asks = |request| 72 + block(request, true);
    let answers = |request| 24 + block(request, false);
    let mut dice = SmallRng::seed_from_u64(if let Loss::Random(seed) = loss { seed } else { 0 });
    let mut client = Client::new(start);
    let (mut to_server, mut to_client) = (VecDeque::from([client.frame(0, 0)?]), VecDeque::<DemiBuffer>::new());
    let (mut asked, mut answered, mut answered_bytes) = (0, 0, 0);
    let (mut read, mut wrong, mut served, mut served_bytes) = (0, 0, 0, 0);
    let (mut due, mut sent, mut tokens) = (0, 0, VecDeque::new());
    let (mut segments, mut reopenings, mut lost, mut upward) = (0, 0, 0, 0);
    let mut known = client.edge;
    let beyond =
        |frames: &VecDeque<DemiBuffer>, edge| frames.iter().filter(|f| f.len() > 55 && end_of(f) > edge).count();
    let (mut now, mut progress, mut longest) = (start, (0, start), Duration::ZERO);
    let mut pop = engine.tcp_pop(qd)?;

    while answered < requests && now - progress.1 < Duration::from_secs(20) {
        // The server takes all frames that wait, then its application runs.
        let mut frames = VecDeque::new();
        for frame in to_server.drain(..) {
            let next = u32::from_be_bytes(frame[42..46].try_into()?).wrapping_sub(FIRST) as usize;
            known = known.max(next + ((u16::from_be_bytes(frame[48..50].try_into()?) as usize) << 10));
            engine.push_frame(frame);
            let mut sent = link.pop_all_frames();
            client.beyond += beyond(&sent, known);
            frames.append(&mut sent);
        }
        while let Ok((_, result)) = engine.runtime().wait(pop, Duration::ZERO) {
            let OperationResult::Pop(_, buffers) = result else {
                bail!("read failed: {result:?}")
            };
            for value in buffers.iter().flat_map(|buffer| buffer.iter()) {
                wrong += usize::from(*value != byte(read));
                read += 1;
            }
            pop = engine.tcp_pop(qd)?;
        }
        while served < requests && read >= served_bytes + asks(served) {
            served_bytes += asks(served);
            due += answers(served);
            served += 1;
        }
        while let Some(Ok((_, result))) = tokens
            .front()
            .map(|token| engine.runtime().wait(*token, Duration::ZERO))
        {
            ensure!(matches!(result, OperationResult::Push), "push failed: {result:?}");
            tokens.pop_front();
        }
        if tokens.is_empty() && sent < due {
            for _ in 0..128 {
                let len = mss.min(due - sent);
                if len > 0 {
                    tokens.push_back(push(&mut engine, qd, sent, len)?);
                    sent += len;
                }
            }
        }
        let mut sent = link.pop_all_frames();
        sent.append(&mut engine.pop_expected_frames(0));
        client.beyond += beyond(&sent, known);
        frames.append(&mut sent);
        for frame in frames {
            segments += usize::from(frame.len() > 54);
            let dropped = match loss {
                Loss::Segments(a, b) => frame.len() > 54 && (segments == a || segments == b),
                Loss::Random(_) => dice.gen_range(0..1000) == 0,
                _ => false,
            };
            lost += usize::from(dropped);
            if !dropped {
                to_client.push_back(frame);
            }
        }
        now += HOP;
        engine.advance_clock(now);

        // The client takes up to 64 frames at a time and asks again when an answer is complete.
        let idle = to_client.is_empty();
        while !to_client.is_empty() || client.read < client.next {
            let mut answer = false;
            for frame in to_client.drain(..to_client.len().min(64)) {
                answer |= client.receive(&frame, now)?;
            }
            if reads_first {
                answer |= client.read(now);
            }
            for again in [!reads_first, false] {
                if answer {
                    let closed = client.offered == 0;
                    // On its general path ntcp also sends again before it reads, and that segment is the ACK.
                    let early = again && matches!(loss, Loss::Upward(_)) && std::mem::take(&mut client.resend);
                    let (offset, len) = if early { client.segments[0] } else { (client.written, 0) };
                    let ack = client.frame(offset, len)?;
                    reopenings += usize::from(closed && client.offered > 0);
                    if closed && client.offered > 0 && loss == Loss::Reopening(reopenings) {
                        lost += 1;
                    } else {
                        to_server.push_back(ack);
                    }
                }
                answer = again && client.read(now);
            }
        }
        while answered < requests && client.next >= answered_bytes + answers(answered) {
            answered_bytes += answers(answered);
            answered += 1;
        }
        if now - progress.1 > Duration::from_millis(200) && client.recover < client.written {
            (client.resend, client.recover) = (!client.segments.is_empty(), client.written);
        }
        if std::mem::take(&mut client.resend) {
            let (offset, len) = client.segments[0];
            to_server.push_back(client.frame(offset, len)?);
        }
        while asked < requests.min(answered + 4) {
            let end = client.written + asks(asked);
            while client.written < end {
                let (offset, len) = (client.written, Client::FRAME.min(end - client.written));
                let frame = client.frame(offset, len)?;
                upward += 1;
                if loss == Loss::Upward(upward) {
                    lost += 1;
                } else {
                    to_server.push_back(frame);
                }
                client.segments.push_back((offset, len));
                client.written += len;
            }
            asked += 1;
        }
        if let Loss::Random(_) = loss {
            let before = to_server.len();
            to_server.retain(|_| dice.gen_range(0..1000) != 0);
            lost += before - to_server.len();
        }
        if client.next + read > progress.0 {
            longest = longest.max(now - progress.1);
            progress = (client.next + read, now);
        }
        now += if idle && to_server.is_empty() {
            Duration::from_millis(1)
        } else {
            HOP
        };
        engine.advance_clock(now);
    }

    wrong += client.wrong;
    let what = format!(
        "({requests} requests, writes {writes}, {loss:?}, reads first {reads_first}): {answered} answered, \
         {wrong} wrong bytes, {} segments beyond the window, {lost} of {segments} frames lost, longest wait {} ms",
        client.beyond,
        longest.as_millis()
    );
    ensure!(loss == Loss::Nothing || lost > 0, "nothing was lost {what}");
    Ok(if wrong + client.beyond > 0 {
        (End::WrongBytes, format!("WRONG BYTES {what}"))
    } else if answered < requests || (loss == Loss::Nothing && longest >= Duration::from_millis(1)) {
        (End::StandsStill, format!("STANDS STILL {what}"))
    } else {
        (End::Right, format!("RIGHT {what}"))
    })
}

fn spdk_cases(requests: usize, writes: bool, losses: impl IntoIterator<Item = Loss>) -> Result<()> {
    for loss in losses {
        for reads_first in [false, true] {
            // A client that reads first never closes its window.
            if !(reads_first && matches!(loss, Loss::Reopening(_))) {
                let case = || spdk_case(requests, writes, loss, reads_first);
                let (end, what) =
                    catch_unwind(case).map_err(|_| anyhow!("THE SERVER ENDS (writes {writes}, {loss:?})"))??;
                ensure!(end == End::Right, "{what}");
            }
        }
    }
    Ok(())
}

#[test]
fn spdk_case_reads_without_loss() -> Result<()> {
    spdk_cases(16, false, [Loss::Nothing])
}

#[test]
fn tcp_fault_spdk_case_writes_without_loss() -> Result<()> {
    spdk_cases(16, true, [Loss::Nothing])
}

/// The 45th segment is the first one that the end of the client's window cuts.
#[test]
fn tcp_fault_spdk_case_one_segment_lost() -> Result<()> {
    spdk_cases(4, false, (1..=100).step_by(11).map(|n| Loss::Segments(n, n)))
}

#[test]
fn tcp_fault_spdk_case_two_segments_lost() -> Result<()> {
    spdk_cases(
        4,
        false,
        [3, 4, 20, 45, 100, 150].map(|apart| Loss::Segments(45, 45 + apart)),
    )
}

#[test]
fn tcp_fault_spdk_case_reopening_ack_lost() -> Result<()> {
    spdk_cases(4, false, [Loss::Reopening(1)])
}

/// The client's next segments lie beyond a gap, and their ACKs count while the client hasn't read yet.
#[test]
fn tcp_fault_spdk_case_client_segment_lost() -> Result<()> {
    spdk_cases(16, true, [2, 10, 400, 670].map(Loss::Upward))
}

#[test]
fn tcp_fault_spdk_case_random_loss() -> Result<()> {
    spdk_cases(64, true, [Loss::Random(1), Loss::Random(2)])
}

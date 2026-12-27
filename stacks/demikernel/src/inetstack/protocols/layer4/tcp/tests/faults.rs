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
    runtime::{memory::DemiBuffer, OperationResult, QDesc},
};
use anyhow::{ensure, Result};
use std::{
    net::SocketAddrV4,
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

fn syn() -> TcpHeader {
    let mut header = TcpHeader::new(REMOTE, LOCAL);
    header.syn = true;
    header.seq_num = 100.into();
    header.window_size = u16::MAX;
    header.push_option(TcpOptions2::MaximumSegmentSize(1460));
    header.push_option(TcpOptions2::WindowScale(0));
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
    let mut link = SharedTestPhysicalLayer::new(now);
    let mut engine = SharedEngine::new(ALICE_CONFIG_PATH, link.clone(), now)?;
    let listener = engine.tcp_socket()?;
    engine.tcp_bind(listener, SocketAddrV4::new(ALICE_IPV4, LOCAL))?;
    engine.tcp_listen(listener, 8)?;
    let token = engine.tcp_accept(listener)?;
    engine.push_frame(packet(syn(), &[])?);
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

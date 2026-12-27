// Copyright (c) Microsoft Corporation.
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
use anyhow::{bail, ensure, Result};
use std::{
    net::SocketAddrV4,
    time::{Duration, Instant},
};

const LOCAL: u16 = 12345;
const REMOTE: u16 = 23456;
const FIRST: u32 = LOCAL as u32 + 1; // Test builds use the local port as the initial sequence number.
const PEER_MSS: u16 = 1460;
const SEND_BUFFER: usize = 100_000;

fn packet(header: TcpHeader) -> Result<DemiBuffer> {
    let mut pkt = DemiBuffer::from_slice_with_headroom(&[], MAX_HEADER_SIZE)?;
    header.serialize_and_attach(&mut pkt, &BOB_IPV4, &ALICE_IPV4, false);
    Ipv4Header::new(BOB_IPV4, ALICE_IPV4, IpProtocol::TCP).serialize_and_attach(&mut pkt);
    Ethernet2Header::new(ALICE_MAC, BOB_MAC, EtherType2::Ipv4).serialize_and_attach(&mut pkt);
    Ok(pkt)
}

/// The peer has read `next` bytes and opens its window for `window` more.
fn ack(next: usize, window: u16) -> Result<DemiBuffer> {
    let mut header = TcpHeader::new(REMOTE, LOCAL);
    header.ack = true;
    header.seq_num = 101.into();
    header.ack_num = (FIRST + next as u32).into();
    header.window_size = window;
    packet(header)
}

/// A connection whose peer offers 65,535 bytes, unscaled.
fn connection(send_buffer: Option<usize>) -> Result<(SharedEngine, SharedTestPhysicalLayer, QDesc)> {
    let now = Instant::now();
    let config = std::env::temp_dir().join(format!("push-{}-{now:?}.yaml", std::process::id()));
    let size = send_buffer.map_or(String::new(), |size| format!("\n  send_buffer_size: {size}"));
    let text = std::fs::read_to_string(ALICE_CONFIG_PATH)?.replace("  mtu: 1500", &format!("  mtu: 1500{size}"));
    std::fs::write(&config, text)?;
    let mut link = SharedTestPhysicalLayer::new(now);
    let engine = SharedEngine::new(config.to_str().unwrap(), link.clone(), now);
    std::fs::remove_file(&config)?;
    let mut engine = engine?;
    let listener = engine.tcp_socket()?;
    engine.tcp_bind(listener, SocketAddrV4::new(ALICE_IPV4, LOCAL))?;
    engine.tcp_listen(listener, 8)?;
    let token = engine.tcp_accept(listener)?;
    let mut syn = TcpHeader::new(REMOTE, LOCAL);
    syn.syn = true;
    syn.seq_num = 100.into();
    syn.window_size = u16::MAX;
    syn.push_option(TcpOptions2::MaximumSegmentSize(PEER_MSS));
    engine.push_frame(packet(syn)?);
    ensure!(link.pop_frame()[47] & 0x12 == 0x12, "no SYN+ACK");
    engine.push_frame(ack(0, u16::MAX)?);
    let OperationResult::Accept((child, _)) = engine.wait(token)?.1 else {
        bail!("accept failed")
    };
    Ok((engine, link, child))
}

fn push(engine: &mut SharedEngine, qd: QDesc, n: usize) -> Result<QToken> {
    Ok(engine.tcp_push(qd, DemiBuffer::from_slice_with_headroom(&vec![1; n], MAX_HEADER_SIZE)?)?)
}

/// The size that demi_tcp_mss() names goes out as one segment, one byte more as two. demi_tcp_send_room() names what is
/// left of the send buffer, whatever the peer's window is.
#[test]
fn mss_and_send_room() -> Result<()> {
    let (mut engine, mut link, qd) = connection(Some(SEND_BUFFER))?;
    let (mss, room) = engine.tcp_sizes(qd)?;
    ensure!(
        room == SEND_BUFFER,
        "room {room} instead of {SEND_BUFFER} before a push"
    );
    let unconnected = engine.tcp_socket()?;
    ensure!(engine.tcp_sizes(unconnected).unwrap_err().errno == libc::ENOTCONN);
    let (mut lengths, mut pushed) = (vec![], 0);
    for n in [mss, mss + 1] {
        push(&mut engine, qd, n)?;
        pushed += n;
        lengths.push(link.pop_all_frames().iter().map(|f| f.len() - 54).collect::<Vec<_>>());
        let (room, left) = (engine.tcp_sizes(qd)?.1, SEND_BUFFER - pushed);
        ensure!(room == left, "room {room} instead of {left} after pushes, sent or not");
    }
    lengths.push(engine.pop_expected_frames(0).iter().map(|f| f.len() - 54).collect());
    ensure!(
        lengths == [vec![mss], vec![mss], vec![1]],
        "demi_tcp_mss() says {mss}, segments {lengths:?}"
    );
    Ok(())
}

/// Without a send buffer size the queue behind the peer's window counts. No push within the room is refused, one beyond
/// it is, and there is room again once the peer has read.
#[test]
fn room_without_a_send_buffer_size() -> Result<()> {
    let (mut engine, _, qd) = connection(None)?;
    let mss = engine.tcp_sizes(qd)?.0;
    let expected = 65_535 / mss + 1024;
    let mut tokens = vec![];
    while tokens.len() <= expected && engine.tcp_sizes(qd)?.1 >= mss {
        tokens.push(push(&mut engine, qd, mss)?);
    }
    ensure!(
        tokens.len() == expected,
        "{} pushes instead of {expected}",
        tokens.len()
    );
    ensure!(engine.tcp_sizes(qd)?.1 == 0, "a part of a segment is left");
    // Before a poll, in which the sender takes the first waiting buffer out of the queue.
    let beyond = push(&mut engine, qd, mss)?;
    for token in tokens {
        let pending = engine.runtime().wait(token, Duration::ZERO);
        ensure!(
            matches!(&pending, Err(e) if e.errno == libc::ETIMEDOUT),
            "push refused: {pending:?}"
        );
    }
    let refused = engine.runtime().wait(beyond, Duration::ZERO);
    ensure!(
        matches!(&refused, Ok((_, OperationResult::Failed(e))) if e.errno == libc::EBUSY),
        "not refused: {refused:?}"
    );
    engine.push_frame(ack(65_535, 60_000)?);
    ensure!(engine.tcp_sizes(qd)?.1 > 0, "no room after the peer has read");
    Ok(())
}

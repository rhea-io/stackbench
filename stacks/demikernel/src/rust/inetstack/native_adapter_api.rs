use super::*;
use crate::inetstack::test_helpers::{TestRuntime, ALICE_IPV4, ALICE_MAC, BOB_IPV4, BOB_MAC};
use crate::inetstack::protocols::ipv4::Ipv4Header;
use std::collections::HashMap;

fn transfer(from: &TestRuntime, to: &TestRuntime) {
    while let Some(frame) = from.pop_frame_unchecked() {
        let (ethernet, payload) = Ethernet2Header::parse(frame.clone()).unwrap();
        assert_eq!(ethernet.ether_type(), EtherType2::Ipv4);
        let (ip, _) = Ipv4Header::parse(payload).unwrap();
        assert_eq!(ip.get_src_addr(), from.ipv4_addr, "non-concrete source address");
        assert_eq!(ip.get_dest_addr(), to.ipv4_addr);
        to.push_frame(frame);
    }
}

fn exchange(client: &mut InetStack, client_rt: &TestRuntime, server: &mut InetStack, server_rt: &TestRuntime) {
    client.poll_bg_work();
    transfer(client_rt, server_rt);
    server.poll_bg_work();
    transfer(server_rt, client_rt);
}

fn stack(ip: Ipv4Addr, mac: MacAddress, mss: usize) -> (InetStack, Rc<TestRuntime>) {
    let arp = ArpConfig::new(
        None,
        None,
        None,
        Some(HashMap::from([(ALICE_IPV4, ALICE_MAC), (BOB_IPV4, BOB_MAC)])),
        Some(false),
    );
    let tcp = TcpConfig::new(Some(mss), None, None, None, None, None, None, None, None);
    let rt = Rc::new(TestRuntime::new(
        Instant::now(),
        arp.clone(),
        UdpConfig::default(),
        tcp.clone(),
        mac,
        ip,
    ));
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

#[test]
fn native_adapter_api_endpoints_and_mss() {
    endpoints_and_data(SocketAddrV4::new(BOB_IPV4, 0));
}

#[test]
fn native_adapter_api_wildcard_handshake_and_data() {
    endpoints_and_data(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 2117));
}

fn endpoints_and_data(bind_addr: SocketAddrV4) {
    let (mut client, client_rt) = stack(ALICE_IPV4, ALICE_MAC, 1200);
    let (mut server, server_rt) = stack(BOB_IPV4, BOB_MAC, 1000);
    let c = client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let listener = server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let any = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    assert_eq!(client.getsockname(c).unwrap(), any);
    assert_eq!(client.getpeername(c).unwrap_err().errno, libc::ENOTCONN);
    assert_eq!(client.tcp_mss(c).unwrap_err().errno, libc::ENOTCONN);
    for invalid in [-1, 0, 499, i32::MAX] {
        assert_eq!(client.getsockname(invalid.into()).unwrap_err().errno, libc::EBADF);
        assert_eq!(client.getpeername(invalid.into()).unwrap_err().errno, libc::EBADF);
        assert_eq!(client.tcp_mss(invalid.into()).unwrap_err().errno, libc::EBADF);
    }
    let udp = client.socket(AF_INET_VALUE, SOCK_DGRAM, 0).unwrap();
    assert_eq!(client.getsockname(udp).unwrap_err().errno, libc::ENOTSUP);
    assert_eq!(client.getpeername(udp).unwrap_err().errno, libc::ENOTSUP);
    assert_eq!(client.tcp_mss(udp).unwrap_err().errno, libc::ENOTSUP);

    let bound = client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let fixed = SocketAddrV4::new(ALICE_IPV4, 1234);
    client.bind(bound, fixed).unwrap();
    assert_eq!(client.getsockname(bound).unwrap(), fixed);
    let wildcard = client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let wildcard_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1235);
    client.bind(wildcard, wildcard_addr).unwrap();
    client.listen(wildcard, 8).unwrap();
    assert_eq!(client.getsockname(wildcard).unwrap(), wildcard_addr);

    server.bind(listener, bind_addr).unwrap();
    let listener_local = server.getsockname(listener).unwrap();
    assert_eq!(listener_local.ip(), bind_addr.ip());
    assert_ne!(listener_local.port(), 0);
    if bind_addr.port() != 0 {
        assert_eq!(listener_local.port(), bind_addr.port());
    }
    let local = SocketAddrV4::new(BOB_IPV4, listener_local.port());
    server.listen(listener, 8).unwrap();
    assert_eq!(server.getsockname(listener).unwrap(), listener_local);
    assert_eq!(server.getpeername(listener).unwrap_err().errno, libc::ENOTCONN);
    assert_eq!(server.tcp_mss(listener).unwrap_err().errno, libc::ENOTCONN);

    let accept = server.accept(listener).unwrap();
    let connect = client.connect(c, local).unwrap();
    let client_local = client.getsockname(c).unwrap();
    assert_eq!(*client_local.ip(), ALICE_IPV4);
    assert_ne!(client_local.port(), 0);
    assert_eq!(client.getpeername(c).unwrap_err().errno, libc::ENOTCONN);
    assert_eq!(client.tcp_mss(c).unwrap_err().errno, libc::ENOTCONN);
    let ch = client.scheduler.from_raw_handle(connect.into()).unwrap();
    let sh = server.scheduler.from_raw_handle(accept.into()).unwrap();
    // Real native handshake, in-memory Ethernet transport; no EAL or kernel sockets.
    for _ in 0..100 {
        exchange(&mut client, &client_rt, &mut server, &server_rt);
        if ch.has_completed() && sh.has_completed() {
            break;
        }
    }
    assert!(ch.has_completed() && sh.has_completed(), "handshake did not complete");
    assert!(matches!(client.take_operation(ch).1, OperationResult::Connect));
    let accepted = match server.take_operation(sh).1 {
        OperationResult::Accept((qd, remote)) => {
            assert_eq!(remote, client_local);
            qd
        },
        result => panic!("unexpected accept result: {:?}", result),
    };
    assert_eq!(client.getsockname(c).unwrap(), client_local);
    assert_eq!(client.getpeername(c).unwrap(), local);
    assert_eq!(server.getsockname(accepted).unwrap(), local);
    assert_eq!(server.getpeername(accepted).unwrap(), client_local);
    assert_eq!(server.getsockname(listener).unwrap(), listener_local);
    assert_eq!(client.tcp_mss(c).unwrap(), 1000);
    // The client's 1200 is clamped to the server's own MSS.
    assert_eq!(server.tcp_mss(accepted).unwrap(), 1000);

    // Established connections must win over the still-bound listener in both directions.
    transfer_data(&mut client, &client_rt, c, &mut server, &server_rt, accepted, b"request");
    transfer_data(&mut server, &server_rt, accepted, &mut client, &client_rt, c, b"response");
    assert_eq!(server.getsockname(listener).unwrap(), listener_local);

    // An active local endpoint still reserves its port against overlapping binds.
    for ip in [ALICE_IPV4, Ipv4Addr::UNSPECIFIED] {
        let qd = client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
        assert_eq!(
            client.bind(qd, SocketAddrV4::new(ip, client_local.port())).unwrap_err().errno,
            libc::EADDRINUSE
        );
    }
}

#[test]
fn native_adapter_api_wildcard_bind_conflicts() {
    for listening in [false, true] {
        for (first_ip, second_ip) in [
            (Ipv4Addr::UNSPECIFIED, BOB_IPV4),
            (BOB_IPV4, Ipv4Addr::UNSPECIFIED),
            (BOB_IPV4, BOB_IPV4),
            (Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
        ] {
            let (mut server, _) = stack(BOB_IPV4, BOB_MAC, 1000);
            let first = server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
            let second = server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
            let addr = SocketAddrV4::new(first_ip, 2117);
            server.bind(first, addr).unwrap();
            if listening {
                server.listen(first, 8).unwrap();
            }
            assert_eq!(
                server.bind(second, SocketAddrV4::new(second_ip, 2117)).unwrap_err().errno,
                libc::EADDRINUSE
            );
            assert_eq!(server.getsockname(first).unwrap(), addr);
            assert_eq!(server.getsockname(second).unwrap(), SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
            server.bind(second, SocketAddrV4::new(second_ip, 2118)).unwrap();
        }
    }
}

#[test]
fn native_adapter_api_bind_distinct_addresses_and_port_zero() {
    let (mut server, _) = stack(BOB_IPV4, BOB_MAC, 1000);
    for ip in [ALICE_IPV4, BOB_IPV4] {
        let qd = server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
        server.bind(qd, SocketAddrV4::new(ip, 2117)).unwrap();
    }
    let mut ports = Vec::new();
    for ip in [Ipv4Addr::UNSPECIFIED, BOB_IPV4, Ipv4Addr::UNSPECIFIED] {
        let qd = server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
        server.bind(qd, SocketAddrV4::new(ip, 0)).unwrap();
        let local = server.getsockname(qd).unwrap();
        assert_eq!(*local.ip(), ip);
        assert_ne!(local.port(), 0);
        assert!(!ports.contains(&local.port()));
        ports.push(local.port());
    }
}

fn transfer_data(
    sender: &mut InetStack,
    sender_rt: &TestRuntime,
    send_qd: QDesc,
    receiver: &mut InetStack,
    receiver_rt: &TestRuntime,
    recv_qd: QDesc,
    bytes: &[u8],
) {
    let pop = receiver.pop(recv_qd, None).unwrap();
    let push = sender.push2(send_qd, bytes).unwrap();
    let ph = receiver.scheduler.from_raw_handle(pop.into()).unwrap();
    let sh = sender.scheduler.from_raw_handle(push.into()).unwrap();
    for _ in 0..100 {
        exchange(sender, sender_rt, receiver, receiver_rt);
        if ph.has_completed() && sh.has_completed() {
            break;
        }
    }
    assert!(ph.has_completed() && sh.has_completed(), "data transfer did not complete");
    assert!(matches!(sender.take_operation(sh).1, OperationResult::Push));
    match receiver.take_operation(ph).1 {
        OperationResult::Pop(None, data) => assert_eq!(&data[..], bytes),
        result => panic!("unexpected pop result: {:?}", result),
    }
}

#[test]
fn native_adapter_api_accept_timeout_releases_queue() {
    let (mut client, client_rt) = stack(ALICE_IPV4, ALICE_MAC, 1200);
    let (mut server, server_rt) = stack(BOB_IPV4, BOB_MAC, 1000);
    let listener = server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let address = SocketAddrV4::new(BOB_IPV4, 2117);
    server.bind(listener, address).unwrap();
    server.listen(listener, 8).unwrap();
    let accept = server.accept(listener).unwrap();
    let handle = server.scheduler.from_raw_handle(accept.into()).unwrap();
    let connection = client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let _connect = client.connect(connection, address).unwrap();

    // Deliver only the SYN. Withhold SYN+ACK from the client so the real
    // passive-open task times out and poll_accept must free its reserved qd.
    client.poll_bg_work();
    transfer(&client_rt, &server_rt);
    for _ in 0..4 {
        server.poll_bg_work();
    }
    assert!(!handle.has_completed());
    let timeout = server_rt.tcp_config.get_handshake_timeout();
    for _ in 0..=server_rt.tcp_config.get_handshake_retries() {
        server_rt.clock.advance_clock(server_rt.clock.now() + timeout);
        for _ in 0..4 {
            server.poll_bg_work();
        }
    }
    assert!(handle.has_completed(), "passive handshake did not time out");
    match server.take_operation(handle).1 {
        OperationResult::Failed(error) => assert_eq!(error.errno, libc::ETIMEDOUT),
        result => panic!("unexpected accept timeout result: {:?}", result),
    }
    server.close(listener).unwrap();
}

#[test]
fn native_adapter_api_close_listener_releases_address() {
    for ip in [BOB_IPV4, Ipv4Addr::UNSPECIFIED] {
        let (mut server, _) = stack(BOB_IPV4, BOB_MAC, 1000);
        let address = SocketAddrV4::new(ip, 2117);
        let listener = server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
        let replacement = server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
        server.bind(listener, address).unwrap();
        server.listen(listener, 8).unwrap();
        assert_eq!(server.bind(replacement, address).unwrap_err().errno, libc::EADDRINUSE);
        // Synchronous close already removes the passive endpoint. It must report
        // that success, including when an accept operation is outstanding.
        let _accept = server.accept(listener).unwrap();
        server.close(listener).unwrap();
        server.bind(replacement, address).unwrap();
        server.listen(replacement, 8).unwrap();
        server.close(replacement).unwrap();
        assert_eq!(server.close(QDesc::from(0)).unwrap_err().errno, libc::EBADF);
    }
}


// Complete a real scheduler operation, then transfer its owned receive buffer
// through the same take_operation path used by Catnip's demi_wait completion.
fn take_completed_pop(server: &mut InetStack, qd: QDesc, buf: DemiBuffer) -> DemiBuffer {
    let task = OperationTask::new(
        String::from("owned receive completion"),
        Box::pin(async move { (qd, OperationResult::Pop(None, buf)) }),
    );
    let handle = server.scheduler.insert(task).unwrap();
    server.scheduler.poll();
    assert!(handle.has_completed());
    let (result_qd, result) = server.take_operation(handle);
    assert_eq!(result_qd, qd);
    match result {
        OperationResult::Pop(None, buf) => buf,
        other => panic!("unexpected receive completion: {:?}", other),
    }
}

#[test]
fn native_adapter_api_completion_moves_buffer() {
    let (mut server, _) = stack(BOB_IPV4, BOB_MAC, 1200);
    let qd = server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let mut buf = DemiBuffer::new(32);
    buf.fill(0xa5);
    let original = buf.into_raw();
    // Reconstitute the same owned buffer, without cloning its metadata.
    let buf = unsafe { DemiBuffer::from_raw(original) };
    let received = take_completed_pop(&mut server, qd, buf);
    let returned = received.into_raw();
    let received = unsafe { DemiBuffer::from_raw(returned) };
    assert_eq!(returned, original, "taking an owned result must not clone the buffer");
    assert_eq!(&received[..], &[0xa5; 32]);
}

#[cfg(feature = "libdpdk")]
#[test]
#[ignore = "requires EAL CPU topology outside the Nix build sandbox"]
fn native_dpdk_completion_drains_full_pool() {
    use crate::runtime::libdpdk::{
        rte_eal_init, rte_mempool, rte_mempool_avail_count, rte_mempool_free,
        rte_pktmbuf_alloc, rte_pktmbuf_pool_create, RTE_MBUF_DEFAULT_BUF_SIZE,
    };
    use std::{ffi::CString, mem};
    extern "C" { fn rte_eal_cleanup() -> libc::c_int; }
    struct EalGuard;
    impl Drop for EalGuard {
        fn drop(&mut self) { unsafe { rte_eal_cleanup(); } }
    }
    struct PoolGuard(*mut rte_mempool);
    impl Drop for PoolGuard {
        fn drop(&mut self) { unsafe { rte_mempool_free(self.0); } }
    }

    // This test owns a separate process invocation, with no NICs, hugepages or
    // shared EAL state. Select an allowed CPU rather than assuming CPU zero.
    let mut cpus: libc::cpu_set_t = unsafe { mem::zeroed() };
    assert_eq!(unsafe { libc::sched_getaffinity(0, mem::size_of_val(&cpus), &mut cpus) }, 0);
    let cpu = (0..libc::CPU_SETSIZE as usize)
        .find(|&cpu| unsafe { libc::CPU_ISSET(cpu, &cpus) })
        .unwrap();
    let args = [
        String::from("native-completion-test"), format!("--lcores=0@{}", cpu),
        String::from("--no-pci"), String::from("--no-huge"), String::from("--no-shconf"),
        String::from("--no-telemetry"), format!("--file-prefix=demi-completion-{}", std::process::id()),
        String::from("-m"), String::from("64"),
    ];
    let args: Vec<CString> = args.iter().map(|arg| CString::new(arg.as_str()).unwrap()).collect();
    let argv: Vec<_> = args.iter().map(|arg| arg.as_ptr() as *mut u8).collect();
    assert!(unsafe { rte_eal_init(argv.len() as i32, argv.as_ptr() as *mut _) } >= 0);
    let _eal_guard = EalGuard;
    let name = CString::new("completion_pool").unwrap();
    let pool = unsafe { rte_pktmbuf_pool_create(name.as_ptr(), 255, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE as u16, -1) };
    assert!(!pool.is_null());
    let _pool_guard = PoolGuard(pool);
    let capacity = unsafe { (*pool).size };
    let (mut server, _) = stack(BOB_IPV4, BOB_MAC, 1200);
    let qd = server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let mut held = Vec::new();
    for i in 0..capacity {
        let mbuf = unsafe { rte_pktmbuf_alloc(pool) };
        assert!(!mbuf.is_null());
        unsafe {
            (*mbuf).__bindgen_anon_2.__bindgen_anon_1.data_len = 32;
            (*mbuf).__bindgen_anon_2.__bindgen_anon_1.pkt_len = 32;
        }
        let mut buf = unsafe { DemiBuffer::from_mbuf(mbuf) };
        buf.fill(i as u8);
        held.push(buf);
    }
    assert_eq!(unsafe { rte_mempool_avail_count(pool) }, 0);
    let payload = held.pop().unwrap();
    let original = payload.into_raw();
    let payload = unsafe { DemiBuffer::from_raw(original) };
    // A completed receive already owns its mbuf. Taking that result must work
    // with zero spare mbufs, so the application can drain and free the pool.
    let received = take_completed_pop(&mut server, qd, payload);
    let returned = received.into_raw();
    let received = unsafe { DemiBuffer::from_raw(returned) };
    assert_eq!(returned, original);
    assert_eq!(&received[..], &[(capacity - 1) as u8; 32]);
    assert_eq!(unsafe { rte_mempool_avail_count(pool) }, 0);
    drop(received);
    assert_eq!(unsafe { rte_mempool_avail_count(pool) }, 1);
    drop(held);
    assert_eq!(unsafe { rte_mempool_avail_count(pool) }, capacity);
    drop(server);
    // Guards also release the isolated pool/EAL resources if a regression panics.
}


#[test]
fn native_adapter_api_duplicate_reset_of_closed_connection() {
    use crate::inetstack::protocols::{ip::IpProtocol, tcp::segment::{TcpHeader, TcpSegment}};
    let (mut client, client_rt) = stack(ALICE_IPV4, ALICE_MAC, 1200);
    let (mut server, server_rt) = stack(BOB_IPV4, BOB_MAC, 1200);
    let listener = server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    server.bind(listener, SocketAddrV4::new(BOB_IPV4, 2117)).unwrap();
    server.listen(listener, 8).unwrap();
    let accept = server.accept(listener).unwrap();
    let c = client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let connect = client.connect(c, SocketAddrV4::new(BOB_IPV4, 2117)).unwrap();
    let ch = client.scheduler.from_raw_handle(connect.into()).unwrap();
    let sh = server.scheduler.from_raw_handle(accept.into()).unwrap();
    for _ in 0..100 {
        exchange(&mut client, &client_rt, &mut server, &server_rt);
        if ch.has_completed() && sh.has_completed() { break; }
    }
    assert!(ch.has_completed() && sh.has_completed());
    assert!(matches!(client.take_operation(ch).1, OperationResult::Connect));
    assert!(matches!(server.take_operation(sh).1, OperationResult::Accept(_)));

    // Obtain the actual in-window sequence/ACK from the native sender. Its
    // data is deliberately not delivered; use the header for a peer reset.
    let mut payload = DemiBuffer::new(1);
    payload.fill(0x44);
    let push = client.do_push(c, payload).unwrap();
    let _push = client.scheduler.insert(push).unwrap();
    client.poll_bg_work();
    let frame = client_rt.pop_frame_unchecked().expect("native sender produced no frame");
    let (_, payload) = Ethernet2Header::parse(frame).unwrap();
    let (ip, payload) = Ipv4Header::parse(payload).unwrap();
    let (mut tcp, payload) = TcpHeader::parse(&ip, payload, false).unwrap();
    assert_eq!(payload.len(), 1);
    tcp.rst = true;
    tcp.syn = false;
    tcp.fin = false;
    tcp.psh = false;
    let reset = TcpSegment {
        ethernet2_hdr: Ethernet2Header::new(BOB_MAC, ALICE_MAC, EtherType2::Ipv4),
        ipv4_hdr: Ipv4Header::new(ALICE_IPV4, BOB_IPV4, IpProtocol::TCP),
        tcp_hdr: tcp,
        data: None,
        tx_checksum_offload: false,
    };
    client_rt.transmit(Box::new(reset));
    let reset = client_rt.pop_frame_unchecked().unwrap();
    // Both are consumed within one poll, before teardown can remove the closed CB.
    server_rt.push_frame(reset.clone());
    server_rt.push_frame(reset);
    server.poll_bg_work();
    assert!(server_rt.pop_frame_unchecked().is_none(), "a reset must not elicit another reset");
}

#[test]
fn native_adapter_api_ready_qtokens() {
    let (mut client, client_rt) = stack(ALICE_IPV4, ALICE_MAC, 1200);
    let (mut server, server_rt) = stack(BOB_IPV4, BOB_MAC, 1200);
    let mut out = [0u64; 16];

    // Background TCP/ARP tasks must never appear in ready_qtokens.
    exchange(&mut client, &client_rt, &mut server, &server_rt);
    assert_eq!(client.ready_qtokens(&mut out), 0);
    assert_eq!(server.ready_qtokens(&mut out), 0);

    let listener = server.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    server.bind(listener, SocketAddrV4::new(BOB_IPV4, 2119)).unwrap();
    server.listen(listener, 8).unwrap();
    let accept_qt = server.accept(listener).unwrap();
    let c = client.socket(AF_INET_VALUE, SOCK_STREAM, 0).unwrap();
    let connect_qt = client.connect(c, SocketAddrV4::new(BOB_IPV4, 2119)).unwrap();

    let mut client_ready = 0;
    let mut server_ready = 0;
    let mut c_out = [0u64; 16];
    let mut s_out = [0u64; 16];
    for _ in 0..100 {
        exchange(&mut client, &client_rt, &mut server, &server_rt);
        client_ready = client.ready_qtokens(&mut c_out);
        server_ready = server.ready_qtokens(&mut s_out);
        if client_ready > 0 && server_ready > 0 {
            break;
        }
    }
    assert_eq!(client_ready, 1);
    assert_eq!(c_out[0], u64::from(connect_qt));
    assert_eq!(server_ready, 1);
    assert_eq!(s_out[0], u64::from(accept_qt));

    // Non-consuming check.
    assert_eq!(client.ready_qtokens(&mut c_out), 1);
    assert_eq!(server.ready_qtokens(&mut s_out), 1);

    let ch = client.scheduler.from_raw_handle(connect_qt.into()).unwrap();
    let sh = server.scheduler.from_raw_handle(accept_qt.into()).unwrap();
    assert!(matches!(client.take_operation(ch).1, OperationResult::Connect));
    let accepted = match server.take_operation(sh).1 {
        OperationResult::Accept((qd, _)) => qd,
        other => panic!("unexpected accept result: {:?}", other),
    };
    assert_eq!(client.ready_qtokens(&mut out), 0);
    assert_eq!(server.ready_qtokens(&mut out), 0);

    let pop_qt = server.pop(accepted, None).unwrap();
    let push_qt = client.push2(c, b"ready-qtokens").unwrap();
    client_ready = 0;
    server_ready = 0;
    for _ in 0..100 {
        exchange(&mut client, &client_rt, &mut server, &server_rt);
        client_ready = client.ready_qtokens(&mut c_out);
        server_ready = server.ready_qtokens(&mut s_out);
        if client_ready > 0 && server_ready > 0 {
            break;
        }
    }
    assert_eq!(client_ready, 1);
    assert_eq!(c_out[0], u64::from(push_qt));
    assert_eq!(server_ready, 1);
    assert_eq!(s_out[0], u64::from(pop_qt));

    let push_h = client.scheduler.from_raw_handle(push_qt.into()).unwrap();
    let pop_h = server.scheduler.from_raw_handle(pop_qt.into()).unwrap();
    assert!(matches!(client.take_operation(push_h).1, OperationResult::Push));
    match server.take_operation(pop_h).1 {
        OperationResult::Pop(_, buf) => assert_eq!(&buf[..], b"ready-qtokens"),
        other => panic!("unexpected pop result: {:?}", other),
    }
    assert_eq!(client.ready_qtokens(&mut out), 0);
    assert_eq!(server.ready_qtokens(&mut out), 0);
}

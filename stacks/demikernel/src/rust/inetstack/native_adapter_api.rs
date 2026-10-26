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
    let tcp = TcpConfig::new(Some(mss), None, None, None, None, None, None, None);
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
    assert_eq!(server.tcp_mss(accepted).unwrap(), 1200);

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

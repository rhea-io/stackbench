//! The C ABI on owner threads over the loopback link: owners 0 to N-1
//! share 198.18.0.1 and owner N, the peer, is 198.18.0.2, joined by
//! AF_UNIX datagram pairs that carry raw IPv4 packets. Most tests take one
//! owner and the peer (owners 0 and 1). No DPDK and no hardware.
//!
//! The stack is process-wide, so the tests take turns.
#![cfg(loopback)]

use ntcp_mux::*;
use std::ffi::CString;
use std::net::Ipv4Addr;
use std::num::NonZeroUsize;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Barrier, Mutex};
use std::time::{Duration, Instant};

const A: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
/// Linux 6.12's default net.core.rmem_max and wmem_max, which every test
/// configuration names, so that no test reads the kernel's from
/// /proc/sys/net/core (lib.rs BufferLimits), which some build sandboxes
/// lack, but the_kernels_rmem_max_and_wmem_max_clamp_without_a_configured_one.
macro_rules! limits {
    () => {
        r#""rmem_max": 212992, "wmem_max": 212992"#
    };
}
const LIMITS: &str = limits!();
const LOOPBACK: &str = concat!(
    r#"{"io": "loopback-pair", "address": "198.18.0.1", "owners": 1,
    "peer": "198.18.0.2", "prefix_len": 24, "mtu": 1500, "max_connections": 8, "#,
    limits!(),
    "}"
);
const PATIENCE: Duration = Duration::from_secs(10);

static SERIAL: Mutex<()> = Mutex::new(());

fn config_file(name: &str, text: &str) -> CString {
    let path = std::env::temp_dir().join(format!("ntcp-mux-{}-{name}.json", std::process::id()));
    std::fs::write(&path, text).unwrap();
    CString::new(path.into_os_string().into_encoded_bytes()).unwrap()
}

fn init(name: &str, text: &str) -> i32 {
    ntcp_mux_init(config_file(name, text).as_ptr())
}

/// `init` with the owners' buffer memory sized from `memory` bytes, a
/// test's small cap that no configuration names (ntcp_mux_init_sized).
fn init_sized(name: &str, text: &str, memory: usize) -> i32 {
    let memory = NonZeroUsize::new(memory).unwrap();
    ntcp_mux_init_sized(config_file(name, text).as_ptr(), memory)
}

/// Tears the stack down even after a failed test, for the next one.
struct Stack;

impl Drop for Stack {
    fn drop(&mut self) {
        let finished = ntcp_mux_fini();
        if !std::thread::panicking() {
            assert_eq!(finished, 0);
        }
    }
}

/// Run `zero` as owner 0 and `one` as owner 1 of a loopback-pair stack.
fn pair(name: &str, zero: impl FnOnce() + Send, one: impl FnOnce() + Send) {
    pair_config(name, LOOPBACK, zero, one);
}

/// `pair` with the loopback-pair configuration `text`.
fn pair_config(name: &str, text: &str, zero: impl FnOnce() + Send, one: impl FnOnce() + Send) {
    pair_sized(name, text, None, zero, one);
}

/// `pair_config` with the owners' buffer memory sized from `memory` bytes
/// (init_sized), None: ntcp's default.
fn pair_sized(
    name: &str,
    text: &str,
    memory: Option<usize>,
    zero: impl FnOnce() + Send,
    one: impl FnOnce() + Send,
) {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let started = match memory {
        Some(memory) => init_sized(name, text, memory),
        None => init(name, text),
    };
    assert_eq!(started, 0);
    let _stack = Stack;
    assert_eq!(ntcp_mux_owner_count(), 2);
    // Neither owner drops its end of the link while the other still uses it.
    let done = Barrier::new(2);
    std::thread::scope(|s| {
        for (owner, body) in [
            (0, Box::new(zero) as Box<dyn FnOnce() + Send>),
            (1, Box::new(one)),
        ] {
            let done = &done;
            s.spawn(move || {
                assert_eq!(ntcp_mux_thread_init(owner), 0);
                body();
                done.wait();
                assert_eq!(ntcp_mux_thread_fini(), 0);
            });
        }
    });
}

/// Wait for a message while driving this owner's Network.
fn pump<T>(rx: &Receiver<T>) -> T {
    let start = Instant::now();
    loop {
        if let Ok(value) = rx.try_recv() {
            return value;
        }
        assert_eq!(ntcp_mux_sync(), 0);
        assert!(start.elapsed() < PATIENCE, "the peer never answered");
        std::thread::sleep(Duration::from_micros(100));
    }
}

fn sockaddr(ip: Ipv4Addr, port: u16) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        },
        sin_zero: [0; 8],
    }
}

const SOCKADDR_LEN: libc::socklen_t = size_of::<libc::sockaddr_in>() as libc::socklen_t;

fn tcp_socket(flags: i32) -> i32 {
    let fd = ntcp_mux_socket(libc::AF_INET, libc::SOCK_STREAM | flags, 0);
    assert!(fd >= 0, "socket: {fd}");
    fd
}

fn bind(fd: i32, ip: Ipv4Addr, port: u16) -> i32 {
    let address = sockaddr(ip, port);
    unsafe { ntcp_mux_bind(fd, (&raw const address).cast(), SOCKADDR_LEN) }
}

fn connect(fd: i32, ip: Ipv4Addr, port: u16) -> i32 {
    let address = sockaddr(ip, port);
    unsafe { ntcp_mux_connect(fd, (&raw const address).cast(), SOCKADDR_LEN) }
}

fn accept(fd: i32, flags: i32) -> (i32, (Ipv4Addr, u16)) {
    let mut address = sockaddr(Ipv4Addr::UNSPECIFIED, 0);
    let mut len = SOCKADDR_LEN;
    let new = unsafe { ntcp_mux_accept(fd, (&raw mut address).cast(), &mut len, flags) };
    assert_eq!(len, SOCKADDR_LEN);
    (new, decode(&address))
}

fn decode(address: &libc::sockaddr_in) -> (Ipv4Addr, u16) {
    assert_eq!(i32::from(address.sin_family), libc::AF_INET);
    (
        Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)),
        u16::from_be(address.sin_port),
    )
}

fn name(fd: i32, peer: bool) -> (Ipv4Addr, u16) {
    let mut address = sockaddr(Ipv4Addr::UNSPECIFIED, 0);
    let mut len = SOCKADDR_LEN;
    let result = unsafe {
        if peer {
            ntcp_mux_getpeername(fd, (&raw mut address).cast(), &mut len)
        } else {
            ntcp_mux_getsockname(fd, (&raw mut address).cast(), &mut len)
        }
    };
    assert_eq!(result, 0);
    decode(&address)
}

fn write(fd: i32, data: &[u8]) -> isize {
    unsafe { ntcp_mux_write(fd, data.as_ptr().cast(), data.len()) }
}

fn read(fd: i32, out: &mut [u8]) -> isize {
    unsafe { ntcp_mux_read(fd, out.as_mut_ptr().cast(), out.len()) }
}

/// Blocking reads until `want` bytes arrived.
fn read_exact(fd: i32, want: usize) -> Vec<u8> {
    let mut data = vec![0; want];
    let mut got = 0;
    while got < want {
        let n = read(fd, &mut data[got..]);
        assert!(n > 0, "read: {n} after {got} of {want} bytes");
        got += n as usize;
    }
    data
}

fn setsockopt(fd: i32, level: i32, name: i32, value: i32) -> i32 {
    unsafe {
        ntcp_mux_setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            size_of::<i32>() as libc::socklen_t,
        )
    }
}

fn getsockopt(fd: i32, level: i32, name: i32) -> Result<i32, i32> {
    let mut value = -1;
    let mut len = size_of::<i32>() as libc::socklen_t;
    match unsafe { ntcp_mux_getsockopt(fd, level, name, (&raw mut value).cast(), &mut len) } {
        0 => Ok(value),
        error => Err(error),
    }
}

fn epoll_ctl(epfd: i32, op: i32, fd: i32, events: u32, data: u64) -> i32 {
    let mut event = libc::epoll_event { events, u64: data };
    unsafe { ntcp_mux_epoll_ctl(epfd, op, fd, &mut event) }
}

fn epoll_wait(epfd: i32, timeout_ms: i32) -> Vec<(u32, u64)> {
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 16];
    let n = unsafe { ntcp_mux_epoll_wait(epfd, events.as_mut_ptr(), 16, timeout_ms) };
    assert!(n >= 0, "epoll_wait: {n}");
    events[..n as usize]
        .iter()
        .map(|e| ({ e.events }, { e.u64 }))
        .collect()
}

/// epoll_wait until registration `data` is reported.
fn wait_for(epfd: i32, data: u64) -> u32 {
    let start = Instant::now();
    loop {
        if let Some(&(events, _)) = epoll_wait(epfd, 100).iter().find(|e| e.1 == data) {
            return events;
        }
        assert!(
            start.elapsed() < PATIENCE,
            "registration {data} never became ready"
        );
    }
}

/// Listen on `port`, tell `ready`, and accept one connection (blocking).
fn serve_one(port: u16, ready: &Sender<()>) -> i32 {
    let listener = tcp_socket(0);
    assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, port), 0);
    assert_eq!(ntcp_mux_listen(listener, 16), 0);
    ready.send(()).unwrap();
    let (fd, (ip, _)) = accept(listener, 0);
    assert!(fd >= 0, "accept: {fd}");
    assert_eq!(ip, A);
    assert_eq!(ntcp_mux_close(listener), 0);
    fd
}

/// Connect (blocking) to owner 1's `port` once it listens.
fn dial(port: u16, ready: &Receiver<()>) -> i32 {
    ready.recv().unwrap();
    let fd = tcp_socket(0);
    assert_eq!(connect(fd, B, port), 0);
    fd
}

#[test]
fn listen_accept_connect_read_write() {
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "basic",
        move || {
            let fd = dial(7000, &ready_rx);
            assert_eq!(name(fd, true), (B, 7000));
            let (ip, port) = name(fd, false);
            assert_eq!(ip, A);
            assert!((49152..=60999).contains(&port), "{port}");
            assert_eq!(write(fd, b"hello"), 5);
            assert_eq!(read_exact(fd, 5), b"world");
            // Nothing more to read: a nonblocking read would block.
            assert_eq!(ntcp_mux_get_nonblocking(fd), 0);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            assert_eq!(ntcp_mux_get_nonblocking(fd), 1);
            let mut buffer = [0; 16];
            assert_eq!(read(fd, &mut buffer), -(libc::EAGAIN as isize));
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
        },
        move || {
            // Only INADDR_ANY and the owner's own address can be bound.
            let other = tcp_socket(0);
            assert_eq!(bind(other, A, 7000), -libc::EADDRNOTAVAIL);
            assert_eq!(bind(other, B, 0), 0);
            let (ip, port) = name(other, false);
            assert_eq!(ip, B);
            assert_ne!(port, 0);
            assert_eq!(ntcp_mux_close(other), 0);

            let fd = serve_one(7000, &ready_tx);
            assert_eq!(name(fd, false), (B, 7000));
            assert_eq!(name(fd, true).0, A);
            assert_eq!(read_exact(fd, 5), b"hello");
            assert_eq!(write(fd, b"world"), 5);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn epoll_is_level_triggered_by_default_and_edge_triggered_with_epollet() {
    const LISTENER: u64 = 1;
    const LEVEL: u64 = 2;
    const EDGE: u64 = 3;
    let in_ = libc::EPOLLIN as u32;
    let (ready_tx, ready_rx) = channel();
    let (send_tx, send_rx) = channel::<&'static [u8]>();
    let (done_tx, done_rx) = channel();
    pair(
        "epoll",
        move || {
            ready_rx.recv().unwrap();
            let level = tcp_socket(0);
            assert_eq!(connect(level, B, 7001), 0);
            let edge = tcp_socket(0);
            assert_eq!(connect(edge, B, 7001), 0);
            // The first message goes to both, later ones to the edge-triggered.
            let message = pump(&send_rx);
            assert_eq!(write(level, message), message.len() as isize);
            assert_eq!(write(edge, message), message.len() as isize);
            let message = pump(&send_rx);
            assert_eq!(write(edge, message), message.len() as isize);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(level), 0);
            assert_eq!(ntcp_mux_close(edge), 0);
        },
        move || {
            let epfd = ntcp_mux_epoll_create();
            assert!(epfd >= 0);
            let listener = tcp_socket(libc::SOCK_NONBLOCK);
            assert_eq!(bind(listener, B, 7001), 0);
            assert_eq!(ntcp_mux_listen(listener, 16), 0);
            assert_eq!(
                epoll_ctl(epfd, libc::EPOLL_CTL_ADD, listener, in_, LISTENER),
                0
            );
            assert_eq!(
                epoll_ctl(epfd, libc::EPOLL_CTL_ADD, listener, in_, LISTENER),
                -libc::EEXIST
            );
            ready_tx.send(()).unwrap();
            let mut accepted = Vec::new();
            while accepted.len() < 2 {
                assert_eq!(wait_for(epfd, LISTENER) & in_, in_);
                loop {
                    let (fd, _) = accept(listener, libc::SOCK_NONBLOCK);
                    if fd == -libc::EAGAIN {
                        break;
                    }
                    assert!(fd >= 0, "accept: {fd}");
                    accepted.push(fd);
                }
            }
            let (level, edge) = (accepted[0], accepted[1]);
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_DEL, listener, 0, 0), 0);
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, level, in_, LEVEL), 0);
            let edge_events = in_ | libc::EPOLLET as u32;
            assert_eq!(
                epoll_ctl(epfd, libc::EPOLL_CTL_ADD, edge, edge_events, EDGE),
                0
            );
            assert!(epoll_wait(epfd, 0).is_empty());

            send_tx.send(b"0123456789").unwrap();
            // Both may come in one epoll_wait; the edge is reported once.
            let mut seen = Vec::new();
            let start = Instant::now();
            while !(seen.contains(&LEVEL) && seen.contains(&EDGE)) {
                seen.extend(epoll_wait(epfd, 100).iter().map(|e| e.1));
                assert!(start.elapsed() < PATIENCE, "only {seen:?} became ready");
            }
            let mut buffer = [0; 4];
            assert_eq!(read(level, &mut buffer), 4);
            assert_eq!(read(edge, &mut buffer), 4);
            // Bytes are left on both: level-triggered reports it again,
            // edge-triggered waits for new input.
            let ready = epoll_wait(epfd, 0);
            assert!(ready.iter().any(|e| e.1 == LEVEL), "{ready:?}");
            assert!(!ready.iter().any(|e| e.1 == EDGE), "{ready:?}");
            let mut rest = [0; 64];
            assert_eq!(read(level, &mut rest), 6);
            assert_eq!(&rest[..6], b"456789");
            assert_eq!(read(edge, &mut rest), 6);
            assert_eq!(read(level, &mut rest), -(libc::EAGAIN as isize));
            assert_eq!(read(edge, &mut rest), -(libc::EAGAIN as isize));
            assert!(epoll_wait(epfd, 0).is_empty());

            send_tx.send(b"abc").unwrap();
            assert_eq!(wait_for(epfd, EDGE) & in_, in_);
            // Reported once per edge, even with the bytes still unread.
            assert!(!epoll_wait(epfd, 0).iter().any(|e| e.1 == EDGE));
            assert_eq!(read(edge, &mut rest), 3);
            assert_eq!(&rest[..3], b"abc");
            done_tx.send(()).unwrap();
            for fd in [level, edge, listener, epfd] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
    );
}

#[test]
fn shutdown_write_gives_eof_while_the_peer_still_sends() {
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "shutdown",
        move || {
            let fd = dial(7002, &ready_rx);
            assert_eq!(write(fd, b"request"), 7);
            assert_eq!(ntcp_mux_shutdown(fd, libc::SHUT_WR), 0);
            assert_eq!(write(fd, b"more"), -(libc::EPIPE as isize));
            assert_eq!(ntcp_mux_shutdown(fd, 42), -libc::EINVAL);
            // The peer still sends, then closes.
            assert_eq!(read_exact(fd, 8), b"response");
            let mut buffer = [0; 16];
            assert_eq!(read(fd, &mut buffer), 0);
            assert_eq!(read(fd, &mut buffer), 0);
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
        },
        move || {
            let fd = serve_one(7002, &ready_tx);
            assert_eq!(read_exact(fd, 7), b"request");
            let mut buffer = [0; 16];
            assert_eq!(read(fd, &mut buffer), 0);
            assert_eq!(write(fd, b"response"), 8);
            assert_eq!(ntcp_mux_close(fd), 0);
            pump(&done_rx);
        },
    );
}

#[test]
fn close_sends_what_was_written_and_frees_the_descriptor() {
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "close",
        move || {
            let fd = dial(7003, &ready_rx);
            assert_eq!(write(fd, b"bye"), 3);
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(fd), -libc::EBADF);
            assert_eq!(write(fd, b"x"), -(libc::EBADF as isize));
            pump(&done_rx);
        },
        move || {
            let fd = serve_one(7003, &ready_tx);
            let epfd = ntcp_mux_epoll_create();
            let events = (libc::EPOLLIN | libc::EPOLLRDHUP) as u32;
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, events, 9), 0);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            // What was written before the close, then the end of the stream.
            let mut received = Vec::new();
            loop {
                wait_for(epfd, 9);
                let mut buffer = [0; 16];
                match read(fd, &mut buffer) {
                    0 => break,
                    n if n > 0 => received.extend_from_slice(&buffer[..n as usize]),
                    n => assert_eq!(n, -(libc::EAGAIN as isize)),
                }
            }
            assert_eq!(received, b"bye");
            let rdhup = (libc::EPOLLIN | libc::EPOLLRDHUP) as u32;
            assert_eq!(wait_for(epfd, 9) & rdhup, rdhup);
            let mut buffer = [0; 16];
            assert_eq!(read(fd, &mut buffer), 0);
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(epfd), 0);
            done_tx.send(()).unwrap();
        },
    );
}

#[test]
fn connect_to_a_closed_port_is_refused() {
    let (done_tx, done_rx) = channel();
    pair(
        "refused",
        move || {
            // Nonblocking: EINPROGRESS, then EPOLLOUT with EPOLLERR and SO_ERROR.
            let fd = tcp_socket(libc::SOCK_NONBLOCK);
            assert_eq!(connect(fd, B, 7999), -libc::EINPROGRESS);
            assert_eq!(connect(fd, B, 7999), -libc::EALREADY);
            let epfd = ntcp_mux_epoll_create();
            assert_eq!(
                epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, libc::EPOLLOUT as u32, 5),
                0
            );
            let events = wait_for(epfd, 5);
            let failed = (libc::EPOLLOUT | libc::EPOLLERR | libc::EPOLLHUP) as u32;
            assert_eq!(events & failed, failed, "{events:#x}");
            assert_eq!(
                getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR),
                Ok(libc::ECONNREFUSED)
            );
            assert_eq!(getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR), Ok(0));
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(epfd), 0);
            // Blocking: the error itself.
            let fd = tcp_socket(0);
            assert_eq!(connect(fd, B, 7998), -libc::ECONNREFUSED);
            assert_eq!(ntcp_mux_close(fd), 0);
            done_tx.send(()).unwrap();
        },
        move || pump(&done_rx),
    );
}

#[test]
fn socket_options() {
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "options",
        move || {
            ready_rx.recv().unwrap();
            let fd = tcp_socket(0);
            // TCP_NODELAY before the connection exists applies to it.
            assert_eq!(getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY), Ok(0));
            assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
            assert_eq!(getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY), Ok(1));
            assert_eq!(connect(fd, B, 7004), 0);
            assert_eq!(getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY), Ok(1));
            assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 0), 0);
            assert_eq!(getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY), Ok(0));
            assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
            for (level, option) in [
                (libc::SOL_SOCKET, libc::SO_RCVBUFFORCE),
                (libc::SOL_SOCKET, libc::SO_SNDBUFFORCE),
                (libc::SOL_SOCKET, libc::SO_KEEPALIVE),
                (libc::IPPROTO_TCP, libc::TCP_CORK),
            ] {
                assert_eq!(setsockopt(fd, level, option, 4096), -libc::ENOPROTOOPT);
                assert_eq!(getsockopt(fd, level, option), Err(-libc::ENOPROTOOPT));
            }
            for option in [libc::SO_REUSEADDR, libc::SO_REUSEPORT] {
                assert_eq!(setsockopt(fd, libc::SOL_SOCKET, option, 1), 0);
                assert_eq!(getsockopt(fd, libc::SOL_SOCKET, option), Ok(1));
            }
            assert_eq!(getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR), Ok(0));
            assert_eq!(
                getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE),
                Ok(libc::SOCK_STREAM)
            );
            // Only AF_INET stream sockets exist.
            assert_eq!(
                ntcp_mux_socket(libc::AF_INET6, libc::SOCK_STREAM, 0),
                -libc::EAFNOSUPPORT
            );
            assert_eq!(
                ntcp_mux_socket(libc::AF_INET, libc::SOCK_DGRAM, 0),
                -libc::EPROTONOSUPPORT
            );
            let cloexec = ntcp_mux_socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            assert!(cloexec >= 0);
            assert_eq!(ntcp_mux_close(cloexec), 0);
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
        },
        move || {
            let fd = serve_one(7004, &ready_tx);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn a_second_write_in_a_round_is_pushed_at_once() {
    let (ready_tx, ready_rx) = channel();
    let (written_tx, written_rx) = channel();
    let (checked_tx, checked_rx) = channel();
    let (synced_tx, synced_rx) = channel();
    pair(
        "flush",
        move || {
            let fd = dial(7005, &ready_rx);
            // No Nagle: only the push decides when the second byte leaves.
            assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
            assert_eq!(write(fd, b"a"), 1);
            assert_eq!(write(fd, b"b"), 1);
            written_tx.send(()).unwrap();
            // Not driving: each write call's push sent its byte.
            checked_rx.recv().unwrap();
            assert_eq!(ntcp_mux_sync(), 0);
            synced_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
            // Let the FIN out before the owner goes.
            assert_eq!(ntcp_mux_sync(), 0);
        },
        move || {
            let fd = serve_one(7005, &ready_tx);
            assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            pump(&written_rx);
            // Both writes went out at once (the loopback link completes
            // frames synchronously: nothing autocorks).
            let mut received = Vec::new();
            let start = Instant::now();
            while received.len() < 2 && start.elapsed() < Duration::from_millis(300) {
                assert_eq!(ntcp_mux_sync(), 0);
                let mut buffer = [0; 16];
                let n = read(fd, &mut buffer);
                if n > 0 {
                    received.extend_from_slice(&buffer[..n as usize]);
                } else {
                    assert_eq!(n, -(libc::EAGAIN as isize));
                }
            }
            assert_eq!(received, b"ab");
            checked_tx.send(()).unwrap();
            pump(&synced_rx);
            let start = Instant::now();
            while received.len() < 2 {
                assert_eq!(ntcp_mux_sync(), 0);
                let mut buffer = [0; 16];
                let n = read(fd, &mut buffer);
                if n > 0 {
                    received.extend_from_slice(&buffer[..n as usize]);
                }
                assert!(start.elapsed() < PATIENCE);
            }
            assert_eq!(received, b"ab");
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn only_initialized_owners_have_a_stack() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(ntcp_mux_owner_count(), 0);
    assert_eq!(ntcp_mux_thread_init(0), -libc::ENOTSUP);
    assert_eq!(ntcp_mux_fini(), -libc::ENOTSUP);
    assert_eq!(init("owners", LOOPBACK), 0);
    assert_eq!(init("owners", LOOPBACK), -libc::EBUSY);
    std::thread::scope(|s| {
        s.spawn(|| {
            // Not an owner thread.
            assert_eq!(
                ntcp_mux_socket(libc::AF_INET, libc::SOCK_STREAM, 0),
                -libc::ENOTSUP
            );
            assert_eq!(ntcp_mux_epoll_create(), -libc::ENOTSUP);
            assert_eq!(ntcp_mux_sync(), -libc::ENOTSUP);
            assert_eq!(ntcp_mux_thread_fini(), -libc::ENOTSUP);
            assert_eq!(ntcp_mux_thread_init(ntcp_mux_owner_count()), -libc::ENOTSUP);
            assert_eq!(ntcp_mux_thread_init(-1), -libc::EINVAL);
            assert_eq!(ntcp_mux_thread_init(0), 0);
            assert_eq!(ntcp_mux_thread_init(1), -libc::EBUSY);
            assert_eq!(ntcp_mux_fini(), -libc::EBUSY);
            let fd = tcp_socket(0);
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(fd), -libc::EBADF);
            assert_eq!(ntcp_mux_close(12345), -libc::EBADF);
            assert_eq!(ntcp_mux_thread_fini(), 0);
            assert_eq!(
                ntcp_mux_socket(libc::AF_INET, libc::SOCK_STREAM, 0),
                -libc::ENOTSUP
            );
        });
    });
    // Each owner is initialized once.
    std::thread::scope(|s| {
        s.spawn(|| assert_eq!(ntcp_mux_thread_init(0), -libc::EBUSY));
    });
    assert_eq!(ntcp_mux_fini(), 0);
    assert_eq!(ntcp_mux_owner_count(), 0);
}

#[test]
fn a_malformed_configuration_is_einval() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for (name, text) in [
        ("json", "{\"io\": "),
        ("io", r#"{"address": "198.18.0.1", "owners": 1}"#),
        (
            "no-owners",
            &LOOPBACK.replace("\"owners\": 1", "\"owners\": 0"),
        ),
        (
            "no-peer",
            &LOOPBACK.replace("\"peer\": \"198.18.0.2\",", ""),
        ),
        (
            "address",
            &LOOPBACK.replace("\"198.18.0.2\"", "\"localhost\""),
        ),
        ("unknown", &LOOPBACK.replace("\"mtu\"", "\"mtus\"")),
        // The hybrid flush's mode is retired: an unknown key.
        (
            "flush",
            &LOOPBACK.replace("\"mtu\"", "\"flush\": \"deferred\", \"mtu\""),
        ),
        (
            "lcores",
            &LOOPBACK.replace("\"mtu\"", "\"lcores\": \"every\", \"mtu\""),
        ),
        // The buffer memory is ntcp's: an unknown key.
        (
            "memory",
            &LOOPBACK.replace("\"mtu\"", "\"memory_bytes\": 16777216, \"mtu\""),
        ),
        // The loopback link starts no EAL.
        (
            "lcores-loopback",
            &LOOPBACK.replace(
                "\"mtu\"",
                "\"cpus\": [0, 0], \"lcores\": \"owners\", \"mtu\"",
            ),
        ),
    ] {
        assert_eq!(init(name, text), -libc::EINVAL, "{name}");
        assert_eq!(ntcp_mux_owner_count(), 0);
    }
    // A test's cap sizes the loopback link alone, never a port.
    let dpdk = r#"{"io": "dpdk", "pci": "0000:00:03.0", "address": "198.18.0.1",
        "owners": 1, "prefix_len": 24, "mtu": 1500, "max_connections": 8}"#;
    assert_eq!(init_sized("memory-dpdk", dpdk, 16 << 20), -libc::EINVAL);
    assert_eq!(ntcp_mux_owner_count(), 0);
    let missing = CString::new("/nonexistent/ntcp-mux.json").unwrap();
    assert_eq!(ntcp_mux_init(missing.as_ptr()), -libc::ENOENT);
    assert_eq!(ntcp_mux_init(std::ptr::null()), -libc::EFAULT);
    assert_eq!(ntcp_mux_owner_count(), 0);
}

// =============================================================================
// Further cases of the contract
// =============================================================================

#[test]
fn an_owner_whose_memory_share_is_below_its_floor_does_not_start() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // The original minimum cap is below the floor now. Use ntcp's own
    // charges, including its fixed stores, to bracket the 256-connection
    // floor. The same cap must still refuse 1,024 connections.
    let floor = |connections| {
        let mut config = ntcp_native::NetworkConfig::new(A.into(), 1500, 0);
        config.tcp.max_connections = connections;
        config.buffer_budget(connections, &Link).unwrap()
    };
    let cap = |memory| ntcp_native::NetworkConfig::memory_cap_for(memory).2;
    let needed = floor(256);
    assert!(cap(1) < needed);
    let mut memory = 1usize;
    while cap(memory) < needed {
        memory = memory.checked_mul(2).unwrap();
    }
    assert!(cap(memory) < floor(1024));
    let start = |connections: usize, memory| {
        let text = LOOPBACK.replace(
            "\"max_connections\": 8",
            &format!("\"max_connections\": {connections}"),
        );
        assert_eq!(init_sized("memory-floor", &text, memory), 0);
        let _stack = Stack;
        std::thread::scope(|s| {
            s.spawn(|| {
                let started = ntcp_mux_thread_init(0);
                if started == 0 {
                    assert_eq!(ntcp_mux_thread_fini(), 0);
                }
                started
            })
            .join()
            .unwrap()
        })
    };
    assert_eq!(start(256, 1), -libc::EINVAL);
    assert_eq!(start(256, memory / 2), -libc::EINVAL);
    assert_eq!(start(256, memory), 0);
    assert_eq!(start(1024, memory), -libc::EINVAL);

    // The network can start with room for one connection, but the shim
    // must admit all 256 configured connections before starting the owner.
    let mut config = ntcp_native::NetworkConfig::new(A.into(), 1500, 0);
    config.tcp.max_connections = 256;
    assert!(config.buffer_budget(1, &Link).unwrap() <= cap(24 << 20));
    assert!(cap(24 << 20) < config.buffer_budget(256, &Link).unwrap());
    assert_eq!(start(256, 24 << 20), -libc::EINVAL);
}

/// Over a stack whose owner has `MEMORY` bytes (a cap of 1.5 MiB), owner 0
/// writes `TOTAL` bytes on each of `CONNECTIONS` connections to the peer as
/// fast as epoll lets it, and closes each once it is written; the peer
/// reads them all. The open connections and the network's own buffers
/// fit the cap. Their queued data and send ledgers together exceed it,
/// so writes wait for memory until earlier data is acknowledged.
#[test]
fn a_small_memory_share_gives_pressure_and_throttled_writes_never_enomem() {
    const MEMORY: usize = 16 << 20;
    const CONNECTIONS: usize = 16;
    const TOTAL: usize = 256 * 1024;
    const CHUNK: usize = 64 * 1024;
    let path = status_path("memory");
    let text = LOOPBACK
        .replace(
            "\"max_connections\": 8",
            &format!("\"max_connections\": {CONNECTIONS}"),
        )
        .replace(
            "\"mtu\"",
            &format!("\"status\": \"{}\", \"mtu\"", path.display()),
        );
    // The stream of the connection from local port `port`.
    let seed = |port: u16| (port % 251) as u8;
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair_sized(
        "memory",
        &text,
        Some(MEMORY),
        move || {
            ready_rx.recv().unwrap();
            let fds: Vec<i32> = (0..CONNECTIONS)
                .map(|_| {
                    let fd = tcp_socket(0);
                    assert_eq!(connect(fd, B, 7031), 0);
                    assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
                    fd
                })
                .collect();
            let seeds: Vec<u8> = fds.iter().map(|&fd| seed(name(fd, false).1)).collect();
            let epfd = ntcp_mux_epoll_create();
            for (i, &fd) in fds.iter().enumerate() {
                assert_eq!(
                    epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, EPOLLOUT, i as u64),
                    0
                );
            }
            let (mut sent, mut written, start) = (vec![0; CONNECTIONS], 0, Instant::now());
            while written < CONNECTIONS {
                assert!(start.elapsed() < PATIENCE, "written {sent:?}");
                for (_, i) in epoll_wait(epfd, 100) {
                    let (i, fd) = (i as usize, fds[i as usize]);
                    let data: Vec<u8> = (sent[i]..TOTAL.min(sent[i] + CHUNK))
                        .map(|offset| pattern(seeds[i], offset))
                        .collect();
                    let n = write(fd, &data);
                    if n == EAGAIN {
                        continue;
                    }
                    // Never ENOMEM, nor any other failure: a write the
                    // budget refuses takes what fits.
                    assert!(n > 0, "write: {n} after {} bytes on {i}", sent[i]);
                    sent[i] += n as usize;
                    if sent[i] == TOTAL {
                        // Its ring returns once the connection is done.
                        assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_DEL, fd, 0, 0), 0);
                        assert_eq!(ntcp_mux_close(fd), 0);
                        written += 1;
                    }
                }
            }
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(epfd), 0);
        },
        move || {
            let listener = tcp_socket(0);
            assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, 7031), 0);
            assert_eq!(ntcp_mux_listen(listener, 16), 0);
            ready_tx.send(()).unwrap();
            let epfd = ntcp_mux_epoll_create();
            let mut streams = Vec::new();
            for i in 0..CONNECTIONS {
                let (fd, (ip, port)) = accept(listener, 0);
                assert!(fd >= 0 && ip == A, "accept: {fd}");
                assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
                assert_eq!(
                    epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, EPOLLIN, i as u64),
                    0
                );
                streams.push((fd, seed(port), Vec::new(), false));
            }
            let (mut buffer, start) = (vec![0u8; CHUNK], Instant::now());
            while !streams.iter().all(|s| s.3) {
                assert!(start.elapsed() < PATIENCE, "the writer stalled");
                for (_, i) in epoll_wait(epfd, 100) {
                    let (fd, _, data, ended) = &mut streams[i as usize];
                    loop {
                        let n = read(*fd, &mut buffer);
                        if n == EAGAIN {
                            break;
                        }
                        assert!(n >= 0, "read: {n}");
                        if n == 0 {
                            *ended = true;
                            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_DEL, *fd, 0, 0), 0);
                            break;
                        }
                        data.extend_from_slice(&buffer[..n as usize]);
                    }
                }
            }
            for (fd, seed, data, _) in streams {
                assert_eq!(data.len(), TOTAL);
                for (i, &b) in data.iter().enumerate() {
                    assert_eq!(b, pattern(seed, i), "byte {i}");
                }
                assert_eq!(ntcp_mux_close(fd), 0);
            }
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(epfd), 0);
            assert_eq!(ntcp_mux_close(listener), 0);
        },
    );
    let end = status(&path);
    assert_eq!(
        (end["memory_bytes"].as_u64(), &end["memory_source"]),
        (Some(MEMORY as u64), &serde_json::json!("test"))
    );
    let (low, pressure, max) = ntcp_native::NetworkConfig::memory_cap_for(MEMORY);
    assert_eq!(
        end["buffer_memory"],
        serde_json::json!({"low": low, "pressure": pressure, "max": max, "batch_bytes": 1 << 20})
    );
    let writer = &end["members"][0];
    assert_eq!(writer["max_buffer_bytes"].as_u64(), Some(max as u64));
    assert!(writer["buffer_floor"].as_u64().unwrap() < max as u64);
    let counter = |name: &str| writer["counters"][name].as_u64().unwrap();
    assert!(counter("memory_throttled_writes") > 0);
    assert!(counter("memory_pressures") > 0);
    assert!(counter("memory_refused_growths") > 0);
    assert_eq!(counter("memory_refused_opens"), 0);
    // Both members name ntcp 239fc292's receive memory counts.
    for member in [writer, &end["members"][1]] {
        for name in [
            "prune_called",
            "rcv_pruned",
            "ofo_pruned",
            "rcv_collapsed",
            "rcv_queue_drops",
            "ofo_drops",
        ] {
            assert!(member["counters"][name].is_u64(), "{name}: {member}");
        }
    }
    assert_eq!(
        writer["refusals"],
        serde_json::json!({"emfile": 0, "enomem": 0, "eaddrnotavail": 0})
    );
}

/// Owners 0 and 1 share one buffer memory, memory_cap_for of 160 MiB (low
/// 7,864,320 B, pressure 10,485,760 B, high 15,728,640 B), which their
/// charges, their inboxes, INBOXES, and what is set aside for the first
/// segments of open connections, at most RESERVES, never pass. Each takes up
/// to a batch of at most 1 MiB in advance, which the other can't use
/// (SharedBufferMemory). The peer reads nothing until the end, and its
/// listener's SO_RCVBUF locks each connection's receive window at WINDOW
/// bytes (Network::set_listener_receive_buffer, size_from_memory): the right
/// edge it offers stays within byte WINDOW of the stream while it reads
/// nothing (Connection::advertised_window offers the free space,
/// receive_free: the window less what the held frames take at the scaling
/// ratio, a full-size segment's, at least their payload). Each write is a fresh connection's only one, 64 KiB: it takes
/// SEND, its initial 64 KiB send buffer in whole segments of 1448 B
/// (Connection::calculate_send_space), copied into a chunk of its own of four
/// 16 KiB units, UNIT (TxPool::append_into, HeapChunkSource::
/// allocate_for_write). No whole write leaves the pool a shared tail; a
/// refused one may, which the next write fills before its own chunk of at
/// least three units. A chunk is freed only once its last byte is ACKed, and
/// a connection's entries and ledgers only once its queue is empty
/// (send_ring_reclaimable, ledgers_reclaimable): while the peer reads
/// nothing, every write keeps all it was charged. A connection below its
/// send floor is held to the hard cap alone, under pressure too
/// (Endpoint::send_growth_room, send_below_min), so a write is refused only
/// if its peak growth, at most GROWTH (Connection::send_growth_cost_in:
/// UNIT, 8 send entries of 56 B, the ledgers' 128 RACK entries of 64 B and
/// 68 scoreboard ranges of 8 B, and an arena page of 64 slots of 56 B with
/// its tables, at most 3,920 B up to 8 pages: TxPool::growth_bytes,
/// ChunkArena::growth_bytes), does not fit what the cap leaves. Each
/// owner's charge with its connections open is at most its floor,
/// buffer_budget for MAX_CONNECTIONS, including the network's own stores.
/// 1. owner 1 writes ONE + SPARE connections, each whole, as both floors,
///    the inboxes, a batch and (ONE + SPARE) GROWTH fit high, and aborts the
///    SPARE ones, which return at least SPARE UNIT, 2 batches;
/// 2. owner 0 writes its connections in turn until the cap refuses one,
///    connection X: once owner 1's ONE units and X - 1 of its own pass high
///    less a UNIT, at connection high / UNIT - ONE + 1 (217) at the latest.
///    Every write the cap took left both charges and the inboxes within
///    high, and the one it refused found them and the reserves past high
///    less a batch, owner 1's, and a GROWTH;
/// 3. owner 1 finishes (ntcp_mux_thread_fini): its Network leaves the group
///    with its charge (Budget::leave_group). Owner 0's and the inboxes, above
///    high less owner 1's (at most its floor and ONE GROWTH), the reserves, a
///    batch and a GROWTH, stay above low by more than a batch, so the group's
///    pressure, which X's refused growth entered, holds (tcp_mem hysteresis:
///    entered above tcp_mem[1], left only at or below tcp_mem[0],
///    __sk_mem_raise_allocated / __sk_mem_reduce_allocated);
/// 4. owner 0 writes the rest in turn until the cap refuses one again, now
///    with its own charge alone, within a GROWTH and the reserves of what
///    the inboxes leave of high: owner 0 grew by
///    more than owner 1's charge less a GROWTH. It takes at most (owner 1's
///    charge, a batch and a GROWTH) / 3 units more writes and the one
///    refused, within ROOM with those of step 2;
/// 5. the peer reads the last connection owner 0 wrote whole, its bytes
///    intact.
///
/// Owner 1 goes because the loopback peer sends every frame to owner 0,
/// which hands owner 1 its own.
#[test]
fn an_owner_that_finishes_returns_its_memory_and_another_owner_grows() {
    const MEMORY: usize = 160 << 20;
    const MAX_CONNECTIONS: usize = 256;
    const CHUNK: usize = 64 * 1024;
    const SEND: isize = 45 * 1448;
    const UNIT: u64 = 4 * 16 * 1024;
    // 78,640 B.
    const GROWTH: u64 = UNIT + 8 * 56 + 128 * 64 + 68 * 8 + 3920;
    // The peer's SO_RCVBUF: 8192 B of Linux's socket memory, a 4096 B
    // window, far short of the last byte of any chunk a write allocates
    // (byte 65,160 of its stream; a write after a refused one: its chunk
    // holds no fewer than the last 48,776).
    const WINDOW: i32 = 4096;
    const ONE: usize = 24;
    // Owner 1's connections it aborts: SPARE UNIT is 2 batches.
    const SPARE: usize = 32;
    // Owner 0's connections, the rest of the peer's table: its
    // max_connections and backlog are MAX_CONNECTIONS.
    const ROOM: usize = MAX_CONNECTIONS - ONE - SPARE;
    // Each owner's of 1,024 packets and the one being read (SharedFlows::new).
    const INBOXES: u64 = 2 * 1025 * 1500;
    // 3,943 B for each of the connections that stay open, and 7,840 B for
    // each owner (Budget::reserve_for).
    const RESERVES: u64 = (ROOM + ONE) as u64 * 3943 + 2 * 7840;
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let path = status_path("leave");
    let text = shared(2, MAX_CONNECTIONS, &path);
    assert_eq!(init_sized("leave", &text, MEMORY), 0);
    let _stack = Stack;
    assert_eq!(ntcp_mux_owner_count(), 3);
    let file = path.as_path();
    let header = status(file);
    let threshold = |name: &str| header["buffer_memory"][name].as_u64().unwrap();
    let (low, high, batch) = (threshold("low"), threshold("max"), threshold("batch_bytes"));
    assert_eq!(
        (low, threshold("pressure"), high, batch),
        (7_864_320, 10_485_760, 15_728_640, 1 << 20)
    );
    let (one_listening_tx, one_listening_rx) = channel::<()>();
    let (zero_listening_tx, zero_listening_rx) = channel::<()>();
    let (left_tx, left_rx) = channel::<u64>();
    let (gone_tx, gone_rx) = channel::<()>();
    let (drain_tx, drain_rx) = channel::<u16>();
    let (drained_tx, drained_rx) = channel::<()>();
    let done = &Barrier::new(2);
    let data: &Vec<u8> = &(0..CHUNK).map(|i| pattern(5, i)).collect();
    // Write `fd` once: whether the write took SEND, else memory refused it
    // whole or in part.
    let write_once = |fd: i32| -> bool {
        let n = write(fd, data);
        assert!(n == EAGAIN || (n > 0 && n <= SEND), "write: {n}");
        n == SEND
    };
    // Wait for a message while driving, for as long as the writes may take.
    let wait = |rx: &Receiver<()>| {
        let start = Instant::now();
        while rx.try_recv().is_err() {
            assert_eq!(ntcp_mux_sync(), 0);
            assert!(start.elapsed() < 6 * PATIENCE, "never told to go on");
            std::thread::sleep(Duration::from_micros(100));
        }
    };
    let dial = || {
        let fd = tcp_socket(0);
        assert_eq!(connect(fd, B, 7041), 0);
        assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
        fd
    };
    let counter = |counters: &serde_json::Value, name: &str| counters[name].as_u64().unwrap();
    let floor = |owner: usize| {
        status(file)["members"][owner]["buffer_floor"]
            .as_u64()
            .unwrap()
    };
    std::thread::scope(|s| {
        // The peer: accepts every connection, reads none until owner 0 asks
        // it to drain one, then reads that one only.
        s.spawn(move || {
            assert_eq!(ntcp_mux_thread_init(2), 0);
            let listener = tcp_socket(libc::SOCK_NONBLOCK);
            assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, 7041), 0);
            assert_eq!(
                setsockopt(listener, libc::SOL_SOCKET, libc::SO_RCVBUF, WINDOW),
                0
            );
            assert_eq!(ntcp_mux_listen(listener, MAX_CONNECTIONS as i32), 0);
            one_listening_tx.send(()).unwrap();
            zero_listening_tx.send(()).unwrap();
            let mut accepted: Vec<(i32, u16)> = Vec::new();
            // Every connection, up to a full table, where accept fails
            // EMFILE (as Linux's takes a descriptor first) whatever is
            // queued. Each has the listener's window, reported as Linux's
            // sk_rcvbuf, twice it.
            let take = |accepted: &mut Vec<(i32, u16)>| loop {
                if accepted.len() == MAX_CONNECTIONS {
                    return;
                }
                let (fd, (_, port)) = accept(listener, 0);
                if fd == -libc::EAGAIN {
                    return;
                }
                assert!(fd >= 0, "accept: {fd}");
                assert_eq!(
                    getsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF),
                    Ok(2 * WINDOW)
                );
                accepted.push((fd, port));
            };
            let start = Instant::now();
            let port = loop {
                take(&mut accepted);
                if let Ok(port) = drain_rx.try_recv() {
                    break port;
                }
                assert_eq!(ntcp_mux_sync(), 0);
                assert!(
                    start.elapsed() < 6 * PATIENCE,
                    "owner 0 never asked for a drain"
                );
                std::thread::sleep(Duration::from_micros(100));
            };
            take(&mut accepted);
            let &(zero, _) = accepted.iter().find(|a| a.1 == port).unwrap();
            let read = read_exact(zero, SEND as usize);
            for (i, &b) in read.iter().enumerate() {
                assert_eq!(b, pattern(5, i), "byte {i} of {SEND}");
            }
            drained_tx.send(()).unwrap();
            done.wait();
            for (fd, _) in accepted {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
            assert_eq!(ntcp_mux_close(listener), 0);
            assert_eq!(ntcp_mux_thread_fini(), 0);
        });
        // Owner 1 writes its connections, aborts the spare ones, reports
        // its charge at its peak and after, then goes.
        s.spawn(move || {
            assert_eq!(ntcp_mux_thread_init(1), 0);
            one_listening_rx.recv().unwrap();
            let mut fds: Vec<i32> = (0..ONE + SPARE).map(|_| dial()).collect();
            let opened = own_counters(file, 1, "one-opened");
            assert!(counter(&opened, "buffer_bytes") <= floor(1));
            for &fd in &fds {
                assert!(write_once(fd), "owner 1's write was refused");
            }
            let held = own_counters(file, 1, "one-held");
            assert_eq!(counter(&held, "memory_throttled_writes"), 0);
            for fd in fds.split_off(ONE) {
                assert_eq!(set_linger(fd, 1, 0, LINGER_LEN), 0);
                assert_eq!(ntcp_mux_close(fd), 0);
            }
            // An abort only asks for one (Network::abort, ntcp-native
            // lib.rs:2518-2533). The next drive carries it out first
            // (maintain_connections, driver.rs:1156, 4048): Connection::abort
            // ends the connection Aborted with its reset pending, which marks
            // its send queue for purging (connection.rs:5666-5668), and
            // Endpoint::abort's refresh frees the queued and unacknowledged
            // bytes' chunks, the send ring and the ledgers and returns their
            // charge there (refresh_walk, endpoint.rs:3847-3853; ntcp
            // 8a180d19), not when ntcp releases the connection. An owner
            // answers a snapshot after a drive (Owner::drive), so the first
            // answer after the closes shows the fall, unless ntcp put an
            // abort off behind an output reservation (driver.rs:3989-3991).
            // So owner 1 drives, asking again, until its reserve, whatever it
            // was, published downward since.
            let peak = counter(&held, "buffer_bytes");
            let (start, mut look) = (Instant::now(), 0);
            let left = loop {
                look += 1;
                let now = own_counters(file, 1, &format!("one-left-{look}"));
                let now = counter(&now, "buffer_bytes");
                if now + 2 * batch <= peak {
                    break now;
                }
                assert!(
                    start.elapsed() < PATIENCE,
                    "owner 1's charge fell only {} from {peak} to {now}",
                    peak.saturating_sub(now)
                );
            };
            left_tx.send(left).unwrap();
            wait(&gone_rx);
            assert_eq!(ntcp_mux_thread_fini(), 0);
        });
        // Owner 0: refused beside owner 1, then alone, nearer the cap.
        s.spawn(move || {
            assert_eq!(ntcp_mux_thread_init(0), 0);
            zero_listening_rx.recv().unwrap();
            let left = {
                let start = Instant::now();
                loop {
                    if let Ok(left) = left_rx.try_recv() {
                        break left;
                    }
                    assert_eq!(ntcp_mux_sync(), 0);
                    assert!(start.elapsed() < 6 * PATIENCE, "owner 1 never wrote");
                    std::thread::sleep(Duration::from_micros(100));
                }
            };
            // Step 1: both floors, the inboxes, a batch and owner 1's writes
            // fit high.
            // A member's floor is in the status file from its
            // ntcp_mux_thread_init (Status::running): owner 1's, which the
            // peer's listening does not wait for, once owner 1 wrote.
            let writes = (ONE + SPARE) as u64 * GROWTH;
            assert!(floor(0) + floor(1) + INBOXES + batch + writes <= high);
            let own = |token: String| own_counters(file, 0, &token);
            let fds: Vec<i32> = (0..ROOM).map(|_| dial()).collect();
            let opened = own("zero-opened".into());
            assert_eq!(counter(&opened, "memory_throttled_writes"), 0);
            assert_eq!(counter(&opened, "memory_refused_opens"), 0);
            assert!(counter(&opened, "buffer_bytes") <= floor(0));
            let throttled =
                |counters: &serde_json::Value| counter(counters, "memory_throttled_writes");
            // 2. Beside owner 1, until refused. Both owners' charges after
            // the last write the cap took.
            let mut last = None;
            let mut written = 0;
            loop {
                assert!(
                    written < ROOM,
                    "the peer's room of {ROOM} connections ran out before a refusal"
                );
                let whole = write_once(fds[written]);
                written += 1;
                let [zero, one] = both_counters(file, &format!("zero-{written}"));
                let (c0, c1) = (
                    counter(&zero, "buffer_bytes"),
                    counter(&one, "buffer_bytes"),
                );
                // Owner 1 writes nothing more: its charge only falls.
                assert!(c1 <= left, "owner 1's charge rose to {c1} from {left}");
                if !whole {
                    assert_eq!(throttled(&zero), 1, "connection {written}: a short write");
                    break;
                }
                assert_eq!(throttled(&zero), 0, "connection {written} took all");
                assert!(
                    c0 + c1 + INBOXES <= high,
                    "connection {written}: owners' charges {c0} + {c1} past high {high}"
                );
                last = Some((written, c0, c1));
            }
            let (last_fill, charged, other) = last.expect("the first connection was refused");
            // The cap took connection `last_fill` within high, and refused
            // the next one, its growth at most GROWTH, past what the
            // reserves and the batch that owner 1 may hold in advance leave.
            assert!(
                charged + other + INBOXES + RESERVES + batch + GROWTH > high,
                "connection {written} after {last_fill} refused with owners' charges {charged} + \
                 {other} more than {RESERVES}, a batch and {GROWTH} below high {high}"
            );
            assert!(
                written <= (high / UNIT) as usize - ONE + 1,
                "refused at {written}"
            );
            // 3. Owner 1 goes; the group's pressure holds.
            gone_tx.send(()).unwrap();
            let start = Instant::now();
            while status(file)["members"][1]["state"] == "running" {
                assert_eq!(ntcp_mux_sync(), 0);
                assert!(start.elapsed() < PATIENCE, "owner 1 never finished");
                std::thread::sleep(Duration::from_millis(1));
            }
            let alone = own("zero-alone".into());
            let mut before = counter(&alone, "buffer_bytes");
            assert!(before + INBOXES > low + batch, "owner 0 alone: {alone}");
            assert_eq!(
                alone["memory_pressure"].as_bool(),
                Some(true),
                "owner 0 alone: {alone}"
            );
            // 4. Alone, until refused again: within a GROWTH of high. Its
            // first write fits, as owner 1's charge is more than two
            // GROWTH.
            let mut kept = None;
            loop {
                assert!(
                    written < ROOM,
                    "the peer's room of {ROOM} connections ran out before owner 0 alone was refused"
                );
                let fd = fds[written];
                let whole = write_once(fd);
                written += 1;
                let now = own(format!("alone-{written}"));
                if !whole {
                    assert_eq!(throttled(&now), 2, "connection {written}: a short write");
                    break;
                }
                assert_eq!(throttled(&now), 1, "connection {written} took all");
                before = counter(&now, "buffer_bytes");
                assert!(
                    before + INBOXES <= high,
                    "connection {written}: owner 0's charge {before} past high {high}"
                );
                kept = Some(fd);
            }
            assert!(
                before + INBOXES + RESERVES + GROWTH > high,
                "owner 0 alone refused with its charge {before} more than {RESERVES} and {GROWTH} \
                 below high {high}"
            );
            assert!(
                before - charged + GROWTH > other,
                "owner 0 grew by only {} after owner 1 returned {other}",
                before - charged
            );
            // 5. The peer reads the last connection written whole.
            let fd = kept.expect("owner 0 alone wrote nothing whole");
            drain_tx.send(name(fd, false).1).unwrap();
            pump(&drained_rx);
            done.wait();
            for fd in fds {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
            assert_eq!(ntcp_mux_thread_fini(), 0);
        });
    });
    let end = status(&path);
    let counter =
        |owner: usize, name: &str| end["members"][owner]["counters"][name].as_u64().unwrap();
    assert_eq!(counter(0, "memory_throttled_writes"), 2);
    assert_eq!(counter(1, "memory_throttled_writes"), 0);
    // Owner 1's charge when it went held every chunk it wrote.
    assert!(
        counter(1, "buffer_bytes") >= ONE as u64 * UNIT,
        "{}",
        counter(1, "buffer_bytes")
    );
    for owner in 0..2 {
        assert_eq!(counter(owner, "memory_refused_opens"), 0, "{owner}");
    }
}

const EPOLLIN: u32 = libc::EPOLLIN as u32;
const EPOLLOUT: u32 = libc::EPOLLOUT as u32;
const EPOLLERR: u32 = libc::EPOLLERR as u32;
const EPOLLHUP: u32 = libc::EPOLLHUP as u32;
const EPOLLET: u32 = libc::EPOLLET as u32;
const EAGAIN: isize = -(libc::EAGAIN as isize);

/// An errno value none of the calls under test has a reason to produce.
const SENTINEL: i32 = libc::EDOM;

fn errno() -> i32 {
    // SAFETY: the calling thread's errno.
    unsafe { *libc::__errno_location() }
}

fn set_errno(value: i32) {
    // SAFETY: the calling thread's errno.
    unsafe { *libc::__errno_location() = value };
}

/// Byte `offset` of the stream that `seed` names.
fn pattern(seed: u8, offset: usize) -> u8 {
    (offset % 251) as u8 ^ seed
}

fn writev(fd: i32, parts: &[&[u8]]) -> isize {
    let iov: Vec<libc::iovec> = parts
        .iter()
        .map(|p| libc::iovec {
            iov_base: p.as_ptr().cast_mut().cast(),
            iov_len: p.len(),
        })
        .collect();
    unsafe { ntcp_mux_writev(fd, iov.as_ptr(), iov.len() as i32) }
}

fn readv(fd: i32, parts: &mut [&mut [u8]]) -> isize {
    let iov: Vec<libc::iovec> = parts
        .iter_mut()
        .map(|p| libc::iovec {
            iov_base: p.as_mut_ptr().cast(),
            iov_len: p.len(),
        })
        .collect();
    unsafe { ntcp_mux_readv(fd, iov.as_ptr(), iov.len() as i32) }
}

/// The CPUs the calling thread may run on.
fn affinity() -> Vec<usize> {
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) },
        0
    );
    (0..libc::CPU_SETSIZE as usize)
        .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) })
        .collect()
}

/// Abort the test binary unless `returned` is told within `limit`: a call
/// that never returns fails instead of hanging the build.
fn watchdog(what: &'static str, limit: Duration) -> Sender<()> {
    let (returned_tx, returned_rx) = channel::<()>();
    std::thread::spawn(move || {
        if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = returned_rx.recv_timeout(limit) {
            eprintln!("{what} did not return within {limit:?}");
            std::process::abort();
        }
    });
    returned_tx
}

#[test]
fn a_nonblocking_connect_completes_through_epollout_and_so_error() {
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "inprogress",
        move || {
            ready_rx.recv().unwrap();
            let fd = tcp_socket(libc::SOCK_NONBLOCK);
            assert_eq!(connect(fd, B, 7010), -libc::EINPROGRESS);
            let epfd = ntcp_mux_epoll_create();
            assert!(epfd >= 0);
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, EPOLLOUT, 1), 0);
            let events = wait_for(epfd, 1);
            assert_eq!(events & EPOLLOUT, EPOLLOUT, "{events:#x}");
            assert_eq!(events & (EPOLLERR | EPOLLHUP), 0, "{events:#x}");
            assert_eq!(getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR), Ok(0));
            assert_eq!(name(fd, true), (B, 7010));
            // Level-triggered: a writable socket is reported on every wait.
            for _ in 0..3 {
                let ready = epoll_wait(epfd, 0);
                assert!(
                    ready.iter().any(|&(e, d)| d == 1 && e & EPOLLOUT != 0),
                    "{ready:?}"
                );
            }
            assert_eq!(write(fd, b"ping"), 4);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 0), 0);
            assert_eq!(read_exact(fd, 4), b"pong");
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(epfd), 0);
        },
        move || {
            let fd = serve_one(7010, &ready_tx);
            assert_eq!(read_exact(fd, 4), b"ping");
            assert_eq!(write(fd, b"pong"), 4);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn a_full_send_buffer_gives_eagain_until_the_peer_reads() {
    const CHUNK: usize = 64 * 1024;
    const LIMIT: usize = 512 << 20;
    let (ready_tx, ready_rx) = channel();
    let (stopped_tx, stopped_rx) = channel();
    let (count_tx, count_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "eagain",
        move || {
            let fd = dial(7011, &ready_rx);
            // The peer drives no more once it has accepted: what it sent
            // until then is on this owner's link, and one drive takes it in.
            // Nothing can make room in the send buffer afterwards.
            pump(&stopped_rx);
            assert_eq!(ntcp_mux_sync(), 0);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let level = ntcp_mux_epoll_create();
            let edge = ntcp_mux_epoll_create();
            assert_eq!(epoll_ctl(level, libc::EPOLL_CTL_ADD, fd, EPOLLOUT, 1), 0);
            let edge_events = EPOLLOUT | EPOLLET;
            assert_eq!(epoll_ctl(edge, libc::EPOLL_CTL_ADD, fd, edge_events, 2), 0);
            assert_eq!(wait_for(level, 1) & EPOLLOUT, EPOLLOUT);
            assert_eq!(wait_for(edge, 2) & EPOLLOUT, EPOLLOUT);
            assert!(epoll_wait(edge, 0).is_empty());
            // The peer does not drive: the send buffer fills.
            let mut sent = 0;
            loop {
                let data: Vec<u8> = (sent..sent + CHUNK).map(|i| pattern(0, i)).collect();
                let n = write(fd, &data);
                if n == EAGAIN {
                    break;
                }
                assert!(n > 0, "write: {n} after {sent} bytes");
                sent += n as usize;
                assert!(sent < LIMIT, "{sent} bytes written without EAGAIN");
            }
            assert_eq!(write(fd, b"x"), EAGAIN);
            // Not writable in either mode until the peer reads.
            assert!(epoll_wait(level, 50).is_empty());
            assert!(epoll_wait(edge, 50).is_empty());
            count_tx.send(sent).unwrap();
            assert_eq!(wait_for(level, 1) & EPOLLOUT, EPOLLOUT);
            assert_eq!(wait_for(edge, 2) & EPOLLOUT, EPOLLOUT);
            assert!(!epoll_wait(edge, 0).iter().any(|e| e.1 == 2));
            assert_eq!(write(fd, b"tail"), 4);
            pump(&done_rx);
            for fd in [fd, level, edge] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let fd = serve_one(7011, &ready_tx);
            stopped_tx.send(()).unwrap();
            let sent = count_rx.recv().unwrap();
            let data = read_exact(fd, sent + 4);
            for (i, &b) in data[..sent].iter().enumerate() {
                assert_eq!(b, pattern(0, i), "byte {i} of {sent}");
            }
            assert_eq!(&data[sent..], b"tail");
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

/// A blocking write that the peer resets after part of it was taken
/// returns that part, as Linux's tcp_sendmsg returns what it copied, and
/// the next call reports the reset (c231).
#[test]
fn a_blocking_write_reset_midway_returns_what_it_took_and_the_next_call_the_reset() {
    const TOTAL: usize = 4 << 20;
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "reset-midway",
        move || {
            ready_rx.recv().unwrap();
            let fd = tcp_socket(0);
            // A small send buffer and the peer's small window: the write
            // blocks long before it is taken whole.
            assert_eq!(setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, 4096), 0);
            assert_eq!(connect(fd, B, 7024), 0);
            let data: Vec<u8> = (0..TOTAL).map(|i| pattern(0, i)).collect();
            let returned = watchdog("the reset blocking write", PATIENCE);
            let n = write(fd, &data);
            returned.send(()).unwrap();
            assert!(n > 0 && (n as usize) < TOTAL, "write: {n}");
            assert_eq!(write(fd, b"x"), -(libc::ECONNRESET as isize));
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
        },
        move || {
            let listener = tcp_socket(0);
            assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, 7024), 0);
            assert_eq!(
                setsockopt(listener, libc::SOL_SOCKET, libc::SO_RCVBUF, 4096),
                0
            );
            assert_eq!(ntcp_mux_listen(listener, 1), 0);
            ready_tx.send(()).unwrap();
            let (fd, _) = accept(listener, 0);
            assert!(fd >= 0, "accept: {fd}");
            // Data arrived, so owner 0 is in its write: drive on without
            // reading until it has filled the window and blocked, then reset.
            let epfd = ntcp_mux_epoll_create();
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, EPOLLIN, 1), 0);
            assert_eq!(wait_for(epfd, 1) & EPOLLIN, EPOLLIN);
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(100) {
                epoll_wait(epfd, 10);
            }
            assert_eq!(set_linger(fd, 1, 0, LINGER_LEN), 0);
            for fd in [fd, epfd, listener] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
            pump(&done_rx);
        },
    );
}

/// Send the stream `mine` and receive the stream `theirs`, each its pattern
/// and its bytes, over `fd` with a nonblocking epoll loop that reads and
/// writes only when epoll reports it: level-triggered, one call per report;
/// edge-triggered, until EAGAIN. The writes refused with EAGAIN.
fn exchange(fd: i32, edge: bool, mine: (u8, usize), theirs: (u8, usize)) -> usize {
    let ((mine, to_send), (theirs, to_receive)) = (mine, theirs);
    assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
    let epfd = ntcp_mux_epoll_create();
    assert!(epfd >= 0);
    let mode = if edge { EPOLLET } else { 0 };
    assert_eq!(
        epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, EPOLLIN | EPOLLOUT | mode, 7),
        0
    );
    let (mut sent, mut received, mut refused) = (0, 0, 0);
    let mut out = vec![0u8; 16 * 1024 + 7];
    let mut input = vec![0u8; 9 * 1024 + 3];
    let start = Instant::now();
    while sent < to_send || received < to_receive {
        assert!(
            start.elapsed() < PATIENCE,
            "edge {edge}: sent {sent} of {to_send}, received {received} of {to_receive}"
        );
        let ready = epoll_wait(epfd, 100);
        let Some(&(mask, _)) = ready.iter().find(|e| e.1 == 7) else {
            continue;
        };
        if mask & EPOLLOUT != 0 {
            while sent < to_send {
                let n = (to_send - sent).min(out.len());
                for (i, b) in out[..n].iter_mut().enumerate() {
                    *b = pattern(mine, sent + i);
                }
                let w = write(fd, &out[..n]);
                if w == EAGAIN {
                    refused += 1;
                    break;
                }
                assert!(w > 0, "write: {w} after {sent}");
                sent += w as usize;
                if !edge {
                    break;
                }
            }
            if sent == to_send && !edge {
                assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_MOD, fd, EPOLLIN, 7), 0);
            }
        }
        if mask & EPOLLIN != 0 {
            loop {
                let r = read(fd, &mut input);
                if r == EAGAIN {
                    break;
                }
                assert!(r > 0, "read: {r} after {received}");
                for (i, &b) in input[..r as usize].iter().enumerate() {
                    assert_eq!(b, pattern(theirs, received + i), "byte {}", received + i);
                }
                received += r as usize;
                if !edge {
                    break;
                }
            }
        }
    }
    assert_eq!(ntcp_mux_close(epfd), 0);
    refused
}

/// Owner 0's and owner 1's `bytes` to the other at once (`exchange`), over
/// sockets of SO_SNDBUF and SO_RCVBUF `buffer`, None: ntcp's own sizes,
/// fixed at 64 KiB if `fixed`. How often the link refused a packet.
fn duplex(
    name: &str,
    port: u16,
    edge: bool,
    bytes: [usize; 2],
    buffer: Option<i32>,
    fixed: bool,
) -> u64 {
    let (zero, one) = ((0x11, bytes[0]), (0x22, bytes[1]));
    let (ready_tx, ready_rx) = channel();
    let (zero_tx, zero_rx) = channel();
    let (one_tx, one_rx) = channel();
    let size = move |fd| {
        for name in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
            if let Some(bytes) = buffer {
                assert_eq!(setsockopt(fd, libc::SOL_SOCKET, name, bytes), 0);
            }
        }
    };
    let path = status_path(name);
    let mut config = shared(1, 8, &path);
    if fixed {
        config = config.replace(
            LIMITS,
            &format!(r#"{LIMITS}, "send_capacity": 65536, "receive_capacity": 65536"#),
        );
    }
    pair_config(
        name,
        &config,
        move || {
            let fd = dial(port, &ready_rx);
            size(fd);
            let refused = exchange(fd, edge, zero, one);
            zero_tx.send(refused).unwrap();
            // Edge-triggered, each side writes before it reads: with buffers
            // below `bytes` not both can go without a refused write.
            let refused = refused + pump(&one_rx);
            assert!(!edge || buffer.is_none() || refused > 0);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
        move || {
            let fd = serve_one(port, &ready_tx);
            size(fd);
            one_tx.send(exchange(fd, edge, one, zero)).unwrap();
            pump(&zero_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
    let end = status(&path);
    std::fs::remove_file(&path).unwrap();
    if fixed {
        for owner in [0, 1] {
            let buffers = &end["members"][owner]["buffers"];
            assert_eq!(buffers["window_scale"], 1);
            for direction in ["send", "receive"] {
                assert_eq!(
                    buffers[direction],
                    serde_json::json!({
                        "min": 4096, "initial": 65536, "max": 65536, "tuned": false
                    })
                );
            }
        }
    }
    [0, 1]
        .map(|owner| {
            end["members"][owner]["counters"]["backend_backpressure"]
                .as_u64()
                .unwrap()
        })
        .iter()
        .sum()
}

#[test]
fn a_level_triggered_epoll_loop_moves_megabytes_both_ways() {
    duplex("duplex-level", 7012, false, [2 << 20; 2], None, false);
}

#[test]
fn configured_capacities_move_megabytes_both_ways_without_socket_options() {
    duplex("capacities", 7012, false, [2 << 20; 2], None, true);
}

/// Writes are refused by TCP's full send buffer, never packets by the link:
/// the sockets' windows, 64 KiB, are below what it holds (93 packets of 1500
/// bytes at Linux's net.core.wmem_default). ntcp can stand still after a
/// refused packet (the ignored test below). Owner 0 sends 2 MiB more than it
/// receives: there no EPOLLIN report, which tells of EPOLLOUT too, stands in
/// for a lost EPOLLOUT edge.
#[test]
fn an_edge_triggered_epoll_loop_moves_megabytes_both_ways() {
    let refused = duplex(
        "duplex-edge",
        7022,
        true,
        [4 << 20, 2 << 20],
        Some(64 << 10),
        false,
    );
    assert_eq!(refused, 0, "packets the link refused");
}

/// Two faults of ntcp (9fde3ca6 to f0a5369f at least) after the link refused
/// a connection's packet, while ntcp sets aside what arrives for it:
/// - It has max_connections + 1 buffers for that and, with those used up,
///   receives nothing. This link takes packets again only once the peer
///   receives, so two owners refused at once stand still for good: 10 of 25
///   runs, the fault seen here.
/// - What is set aside waits for the connection to leave the fast path, that
///   for room in its full send buffer, and that for the ACKs set aside: also
///   on a link that empties by itself (told by ntcp's owner; this IP link
///   has no fast path).
#[test]
#[ignore = "ntcp can stand still for good after the link refused a packet"]
fn an_edge_triggered_epoll_loop_moves_megabytes_over_a_link_that_refuses_packets() {
    // A run in which the link happens to refuse none passes as well.
    duplex("duplex-refused", 7025, true, [2 << 20; 2], None, false);
}

#[test]
fn readv_and_writev_gather_and_scatter_in_order() {
    const BIG: usize = 8 << 20;
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "iovec",
        move || {
            let fd = dial(7013, &ready_rx);
            assert_eq!(writev(fd, &[b"gat", b"", b"her", b"ed!"]), 9);
            assert_eq!(writev(fd, &[]), 0);
            assert_eq!(
                unsafe { ntcp_mux_writev(fd, std::ptr::null(), -1) },
                -(libc::EINVAL as isize)
            );
            // More than the send buffer holds: blocking, resumed where ntcp
            // stopped taking it.
            let big: Vec<u8> = (0..BIG).map(|i| pattern(1, i)).collect();
            let (x, rest) = big.split_at(BIG / 3 + 1);
            let (y, z) = rest.split_at(BIG / 3);
            assert_eq!(writev(fd, &[x, y, z]), BIG as isize);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
        move || {
            let fd = serve_one(7013, &ready_tx);
            assert_eq!(
                unsafe { ntcp_mux_readv(fd, std::ptr::null(), -1) },
                -(libc::EINVAL as isize)
            );
            let stream = |i: usize| match i {
                0..9 => b"gathered!"[i],
                _ => pattern(1, i - 9),
            };
            let mut position = 0;
            while position < 9 + BIG {
                let (mut a, mut none, mut b) = ([0u8; 5], [0u8; 0], [0u8; 9000]);
                let n = readv(fd, &mut [&mut a, &mut none, &mut b]);
                assert!(n > 0, "readv: {n} at {position}");
                let n = n as usize;
                // Each buffer fills before the next.
                let got = a[..n.min(5)].iter().chain(&b[..n.saturating_sub(5)]);
                for (i, &byte) in got.enumerate() {
                    assert_eq!(byte, stream(position + i), "byte {}", position + i);
                }
                position += n;
            }
            assert_eq!(position, 9 + BIG);
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

/// Owner 1's receiving side of the flush tests: drive and read for
/// `window` and return what arrived, or until EOF if `window` is None.
fn collect(fd: i32, window: Option<Duration>) -> (Vec<u8>, bool) {
    let mut received = Vec::new();
    let start = Instant::now();
    loop {
        match window {
            Some(window) if start.elapsed() >= window => return (received, false),
            None => assert!(start.elapsed() < PATIENCE, "no EOF after {received:?}"),
            Some(_) => {}
        }
        assert_eq!(ntcp_mux_sync(), 0);
        let mut buffer = [0; 16];
        match read(fd, &mut buffer) {
            0 => return (received, true),
            n if n > 0 => received.extend_from_slice(&buffer[..n as usize]),
            n => assert_eq!(n, EAGAIN),
        }
    }
}

#[test]
fn every_write_call_leaves_at_once_and_shutdown_pushes_the_fin() {
    let (ready_tx, ready_rx) = channel();
    let (written_tx, written_rx) = channel();
    let (checked_tx, checked_rx) = channel();
    let (shut_tx, shut_rx) = channel();
    let (flushed_tx, flushed_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "push-shutdown",
        move || {
            let fd = dial(7014, &ready_rx);
            assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
            assert_eq!(write(fd, b"a"), 1);
            assert_eq!(write(fd, b"b"), 1);
            assert_eq!(ntcp_mux_sync(), 0);
            // Every write call is pushed, before and after a drive alike.
            assert_eq!(write(fd, b"c"), 1);
            assert_eq!(write(fd, b"d"), 1);
            written_tx.send(()).unwrap();
            checked_rx.recv().unwrap();
            // shutdown pushes the FIN; this owner drives no more until the
            // peer has it.
            assert_eq!(ntcp_mux_shutdown(fd, libc::SHUT_WR), 0);
            shut_tx.send(()).unwrap();
            flushed_rx.recv().unwrap();
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
        move || {
            let fd = serve_one(7014, &ready_tx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            pump(&written_rx);
            let (first, eof) = collect(fd, Some(Duration::from_millis(300)));
            assert_eq!((first.as_slice(), eof), (&b"abcd"[..], false));
            checked_tx.send(()).unwrap();
            pump(&shut_rx);
            let (rest, eof) = collect(fd, Some(Duration::from_millis(300)));
            assert!(rest.is_empty() && eof, "{rest:?}");
            flushed_tx.send(()).unwrap();
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn close_flushes_the_rounds_writes() {
    let (ready_tx, ready_rx) = channel();
    let (closed_tx, closed_rx) = channel();
    let (checked_tx, checked_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "close-flush",
        move || {
            let fd = dial(7015, &ready_rx);
            assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
            assert_eq!(write(fd, b"x"), 1);
            assert_eq!(write(fd, b"y"), 1);
            assert_eq!(ntcp_mux_close(fd), 0);
            closed_tx.send(()).unwrap();
            // No driving until the peer has both bytes.
            checked_rx.recv().unwrap();
            pump(&done_rx);
        },
        move || {
            let fd = serve_one(7015, &ready_tx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            pump(&closed_rx);
            let (received, _) = collect(fd, Some(Duration::from_millis(300)));
            assert_eq!(received, b"xy");
            checked_tx.send(()).unwrap();
            let (rest, eof) = collect(fd, None);
            assert!(rest.is_empty() && eof, "{rest:?}");
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn epoll_wait_waits_for_its_timeout_or_forever() {
    let (ready_tx, ready_rx) = channel();
    let (go_tx, go_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "timeout",
        move || {
            let fd = dial(7016, &ready_rx);
            let epfd = ntcp_mux_epoll_create();
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, EPOLLIN, 1), 0);
            let start = Instant::now();
            assert!(epoll_wait(epfd, 0).is_empty());
            assert!(start.elapsed() < PATIENCE);
            let start = Instant::now();
            assert!(epoll_wait(epfd, 150).is_empty());
            let waited = start.elapsed();
            assert!(waited >= Duration::from_millis(150), "{waited:?}");
            assert!(waited < PATIENCE, "{waited:?}");
            // -1: until the peer's data arrives, however long that takes.
            go_tx.send(()).unwrap();
            let returned = watchdog("epoll_wait(-1)", PATIENCE);
            let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
            let n = unsafe { ntcp_mux_epoll_wait(epfd, events.as_mut_ptr(), 4, -1) };
            returned.send(()).unwrap();
            assert_eq!(n, 1);
            assert_eq!(
                ({ events[0].events } & EPOLLIN, { events[0].u64 }),
                (EPOLLIN, 1)
            );
            assert_eq!(read_exact(fd, 5), b"later");
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(epfd), 0);
        },
        move || {
            let fd = serve_one(7016, &ready_tx);
            go_rx.recv().unwrap();
            std::thread::sleep(Duration::from_millis(200));
            assert_eq!(write(fd, b"later"), 5);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn max_connections_connections_fit_and_one_more_is_emfile() {
    // More than ntcp's default buffer budget admits (about 55).
    const N: usize = 64;
    let config = LOOPBACK.replace("\"max_connections\": 8", "\"max_connections\": 64");
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair_config(
        "capacity",
        &config,
        move || {
            ready_rx.recv().unwrap();
            let fds: Vec<i32> = (0..N)
                .map(|i| {
                    let fd = tcp_socket(0);
                    assert_eq!(connect(fd, B, 7017), 0, "connection {i}");
                    fd
                })
                .collect();
            let extra = tcp_socket(0);
            assert_eq!(connect(extra, B, 7017), -libc::EMFILE);
            assert_eq!(ntcp_mux_close(extra), 0);
            for (i, &fd) in fds.iter().enumerate() {
                assert_eq!(write(fd, &[i as u8]), 1);
            }
            pump(&done_rx);
            for fd in fds {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let listener = tcp_socket(0);
            assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, 7017), 0);
            assert_eq!(ntcp_mux_listen(listener, N as i32), 0);
            ready_tx.send(()).unwrap();
            let fds: Vec<i32> = (0..N)
                .map(|i| {
                    let (fd, _) = accept(listener, 0);
                    assert!(fd >= 0, "accept {i}: {fd}");
                    fd
                })
                .collect();
            let mut indices: Vec<u8> = fds.iter().map(|&fd| read_exact(fd, 1)[0]).collect();
            indices.sort();
            assert_eq!(indices, (0..N as u8).collect::<Vec<_>>());
            done_tx.send(()).unwrap();
            for fd in fds {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
            assert_eq!(ntcp_mux_close(listener), 0);
        },
    );
}

#[test]
fn descriptors_are_small_and_each_owners_own() {
    let (number_tx, number_rx) = channel();
    let (closed_tx, closed_rx) = channel();
    pair(
        "namespace",
        move || {
            let fd = tcp_socket(0);
            assert!((0..16).contains(&fd), "{fd}");
            assert_eq!(bind(fd, Ipv4Addr::UNSPECIFIED, 7018), 0);
            number_tx.send(fd).unwrap();
            // Owner 1 closed its own descriptor of that number, not this one.
            closed_rx.recv().unwrap();
            assert_eq!(name(fd, false), (Ipv4Addr::UNSPECIFIED, 7018));
            assert_eq!(ntcp_mux_close(fd), 0);
        },
        move || {
            let fd = tcp_socket(0);
            // Numbered in this owner's namespace alone: owner 0's socket
            // took nothing from it.
            assert_eq!(fd, number_rx.recv().unwrap());
            assert_eq!(bind(fd, Ipv4Addr::UNSPECIFIED, 7018), 0);
            assert_eq!(ntcp_mux_close(fd), 0);
            closed_tx.send(()).unwrap();
        },
    );
}

#[test]
fn every_call_off_an_owner_thread_is_enotsup_and_leaves_errno_alone() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(init("strangers", LOOPBACK), 0);
    let _stack = Stack;
    std::thread::scope(|s| {
        s.spawn(|| {
            let address = sockaddr(B, 7019);
            let mut out = sockaddr(Ipv4Addr::UNSPECIFIED, 0);
            let mut len = SOCKADDR_LEN;
            let mut buffer = [0u8; 8];
            let b = buffer.as_mut_ptr().cast::<libc::c_void>();
            let iov = [libc::iovec {
                iov_base: b,
                iov_len: 8,
            }];
            let mut value = 1i32;
            let mut value_len = size_of::<i32>() as libc::socklen_t;
            let mut event = libc::epoll_event {
                events: EPOLLIN,
                u64: 0,
            };
            let a = (&raw const address).cast::<libc::sockaddr>();
            let o = (&raw mut out).cast::<libc::sockaddr>();
            let n = &raw mut len;
            let v = iov.as_ptr();
            let x = (&raw mut value).cast::<libc::c_void>();
            let xn = &raw mut value_len;
            let e = &raw mut event;
            let calls: Vec<(&str, Box<dyn Fn() -> isize>)> = vec![
                (
                    "socket",
                    Box::new(|| ntcp_mux_socket(libc::AF_INET, libc::SOCK_STREAM, 0) as isize),
                ),
                (
                    "bind",
                    Box::new(move || unsafe { ntcp_mux_bind(0, a, SOCKADDR_LEN) } as isize),
                ),
                ("listen", Box::new(|| ntcp_mux_listen(0, 1) as isize)),
                (
                    "accept",
                    Box::new(move || unsafe { ntcp_mux_accept(0, o, n, 0) } as isize),
                ),
                (
                    "connect",
                    Box::new(move || unsafe { ntcp_mux_connect(0, a, SOCKADDR_LEN) } as isize),
                ),
                ("read", Box::new(move || unsafe { ntcp_mux_read(0, b, 8) })),
                (
                    "readv",
                    Box::new(move || unsafe { ntcp_mux_readv(0, v, 1) }),
                ),
                (
                    "write",
                    Box::new(move || unsafe { ntcp_mux_write(0, b, 8) }),
                ),
                (
                    "writev",
                    Box::new(move || unsafe { ntcp_mux_writev(0, v, 1) }),
                ),
                (
                    "shutdown",
                    Box::new(|| ntcp_mux_shutdown(0, libc::SHUT_WR) as isize),
                ),
                ("close", Box::new(|| ntcp_mux_close(0) as isize)),
                (
                    "setsockopt",
                    Box::new(move || unsafe {
                        ntcp_mux_setsockopt(0, libc::IPPROTO_TCP, libc::TCP_NODELAY, x, 4)
                    } as isize),
                ),
                (
                    "getsockopt",
                    Box::new(move || unsafe {
                        ntcp_mux_getsockopt(0, libc::SOL_SOCKET, libc::SO_ERROR, x, xn)
                    } as isize),
                ),
                (
                    "getsockname",
                    Box::new(move || unsafe { ntcp_mux_getsockname(0, o, n) } as isize),
                ),
                (
                    "getpeername",
                    Box::new(move || unsafe { ntcp_mux_getpeername(0, o, n) } as isize),
                ),
                (
                    "get_nonblocking",
                    Box::new(|| ntcp_mux_get_nonblocking(0) as isize),
                ),
                (
                    "set_nonblocking",
                    Box::new(|| ntcp_mux_set_nonblocking(0, 1) as isize),
                ),
                (
                    "epoll_create",
                    Box::new(|| ntcp_mux_epoll_create() as isize),
                ),
                (
                    "epoll_ctl",
                    Box::new(
                        move || unsafe { ntcp_mux_epoll_ctl(0, libc::EPOLL_CTL_ADD, 1, e) }
                            as isize,
                    ),
                ),
                (
                    "epoll_wait",
                    Box::new(move || unsafe { ntcp_mux_epoll_wait(0, e, 1, 0) } as isize),
                ),
                ("sync", Box::new(|| ntcp_mux_sync() as isize)),
                ("thread_fini", Box::new(|| ntcp_mux_thread_fini() as isize)),
            ];
            for (name, call) in &calls {
                set_errno(SENTINEL);
                assert_eq!(call(), -(libc::ENOTSUP as isize), "{name}");
                assert_eq!(errno(), SENTINEL, "{name} set errno");
            }
        });
    });
}

#[test]
fn failing_calls_on_an_owner_thread_leave_errno_alone() {
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "errno",
        move || {
            let fd = dial(7021, &ready_rx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let epfd = ntcp_mux_epoll_create();
            let fresh = tcp_socket(0);
            let mut buffer = [0u8; 8];
            let mut checks: Vec<(&str, isize, Box<dyn FnMut() -> isize>)> = vec![
                (
                    "read of an empty receive buffer",
                    EAGAIN,
                    Box::new(|| read(fd, &mut buffer)),
                ),
                (
                    "write of an unconnected socket",
                    -(libc::ENOTCONN as isize),
                    Box::new(|| write(fresh, b"x")),
                ),
                (
                    "close of no descriptor",
                    -(libc::EBADF as isize),
                    Box::new(|| ntcp_mux_close(9999) as isize),
                ),
                (
                    "socket of AF_INET6",
                    -(libc::EAFNOSUPPORT as isize),
                    Box::new(|| ntcp_mux_socket(libc::AF_INET6, libc::SOCK_STREAM, 0) as isize),
                ),
                (
                    "setsockopt SO_RCVBUFFORCE",
                    -(libc::ENOPROTOOPT as isize),
                    Box::new(|| {
                        setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, 4096) as isize
                    }),
                ),
                (
                    "setsockopt SO_RCVBUF of a short optlen",
                    -(libc::EINVAL as isize),
                    Box::new(|| unsafe {
                        let value = 4096i32;
                        ntcp_mux_setsockopt(
                            fd,
                            libc::SOL_SOCKET,
                            libc::SO_RCVBUF,
                            (&raw const value).cast(),
                            3,
                        ) as isize
                    }),
                ),
                (
                    "bind to the other owner's address",
                    -(libc::EADDRNOTAVAIL as isize),
                    Box::new(|| bind(fresh, B, 0) as isize),
                ),
                (
                    "epoll_ctl DEL of no registration",
                    -(libc::ENOENT as isize),
                    Box::new(|| epoll_ctl(epfd, libc::EPOLL_CTL_DEL, fresh, 0, 0) as isize),
                ),
                (
                    "thread_init of an owner beyond the count",
                    -(libc::ENOTSUP as isize),
                    Box::new(|| ntcp_mux_thread_init(5) as isize),
                ),
            ];
            for (what, want, call) in &mut checks {
                set_errno(SENTINEL);
                assert_eq!(call(), *want, "{what}");
                assert_eq!(errno(), SENTINEL, "{what} set errno");
            }
            drop(checks);
            done_tx.send(()).unwrap();
            for fd in [fd, fresh, epfd] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let fd = serve_one(7021, &ready_tx);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn calls_that_drive_the_network_leave_errno_alone() {
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "errno-drive",
        move || {
            let fd = dial(7023, &ready_rx);
            let epfd = ntcp_mux_epoll_create();
            let refused = tcp_socket(0);
            let checks: [(&str, isize, Box<dyn Fn() -> isize>); 4] = [
                ("sync", 0, Box::new(|| ntcp_mux_sync() as isize)),
                (
                    "epoll_wait with nothing ready",
                    0,
                    Box::new(|| epoll_wait(epfd, 0).len() as isize),
                ),
                ("write", 1, Box::new(|| write(fd, b"x"))),
                (
                    "a blocking connect to a closed port",
                    -(libc::ECONNREFUSED as isize),
                    Box::new(|| connect(refused, B, 7998) as isize),
                ),
            ];
            let mut changed = Vec::new();
            for (what, want, call) in &checks {
                set_errno(SENTINEL);
                assert_eq!(call(), *want, "{what}");
                if errno() != SENTINEL {
                    changed.push((*what, errno()));
                }
            }
            assert!(changed.is_empty(), "errno set by {changed:?}");
            done_tx.send(()).unwrap();
            for fd in [fd, epfd, refused] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let fd = serve_one(7023, &ready_tx);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn a_port_in_use_is_eaddrinuse_until_its_socket_closes() {
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "addrinuse",
        move || {
            let fd = dial(7020, &ready_rx);
            assert_eq!(write(fd, b"again"), 5);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
        move || {
            let first = tcp_socket(0);
            assert_eq!(bind(first, Ipv4Addr::UNSPECIFIED, 7020), 0);
            let second = tcp_socket(0);
            assert_eq!(bind(second, B, 7020), -libc::EADDRINUSE);
            assert_eq!(ntcp_mux_listen(first, 4), 0);
            assert_eq!(bind(second, Ipv4Addr::UNSPECIFIED, 7020), -libc::EADDRINUSE);
            assert_eq!(ntcp_mux_close(first), 0);
            // The port is free once its listener is closed.
            assert_eq!(bind(second, Ipv4Addr::UNSPECIFIED, 7020), 0);
            assert_eq!(ntcp_mux_listen(second, 4), 0);
            ready_tx.send(()).unwrap();
            let fd =
                unsafe { ntcp_mux_accept(second, std::ptr::null_mut(), std::ptr::null_mut(), 0) };
            assert!(fd >= 0, "accept: {fd}");
            assert_eq!(read_exact(fd, 5), b"again");
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(second), 0);
        },
    );
}

#[test]
fn owners_are_pinned_to_their_cpus_only_when_the_configuration_names_them() {
    let allowed = affinity();
    let cpus = [allowed[0], *allowed.last().unwrap()];
    let config = format!(
        r#"{{"io": "loopback-pair", "address": "198.18.0.1", "owners": 1,
            "peer": "198.18.0.2", "prefix_len": 24, "gateway": "198.18.0.254", "mtu": 1500,
            "cpus": [{}, {}], "max_connections": 8, "eal_args": [], {LIMITS}}}"#,
        cpus[0], cpus[1]
    );
    pair_config(
        "pinned",
        &config,
        move || assert_eq!(affinity(), [cpus[0]]),
        move || assert_eq!(affinity(), [cpus[1]]),
    );
    let (zero, one) = (allowed.clone(), allowed);
    pair(
        "unpinned",
        move || assert_eq!(affinity(), zero),
        move || assert_eq!(affinity(), one),
    );
}

#[test]
fn concurrent_initializations_admit_one_stack_and_one_thread_per_owner() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let path = config_file("race", LOOPBACK);
    let start = Barrier::new(8);
    let inits: Vec<i32> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    start.wait();
                    ntcp_mux_init(path.as_ptr())
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(inits.iter().filter(|&&r| r == 0).count(), 1, "{inits:?}");
    assert!(inits.iter().all(|&r| r <= 0), "{inits:?}");
    let _stack = Stack;
    let start = Barrier::new(8);
    let finished = Barrier::new(8);
    let owners: Vec<i32> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    start.wait();
                    let result = ntcp_mux_thread_init(0);
                    finished.wait();
                    if result == 0 {
                        assert_eq!(ntcp_mux_thread_fini(), 0);
                    }
                    result
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(owners.iter().filter(|&&r| r == 0).count(), 1, "{owners:?}");
    assert!(owners.iter().all(|&r| r <= 0), "{owners:?}");
}

#[test]
fn a_rejected_configuration_leaves_the_stack_uninitialized() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let without_max = LOOPBACK.replace(", \"max_connections\": 8", "");
    for (name, text) in [
        ("empty", ""),
        ("array", "[]"),
        (
            "dpdk-without-pci",
            r#"{"io": "dpdk", "address": "198.18.0.1", "owners": 1, "prefix_len": 24,
                "mtu": 1500, "max_connections": 8}"#,
        ),
        ("io-number", &LOOPBACK.replace("\"loopback-pair\"", "5")),
        (
            "no-address",
            &LOOPBACK.replace("\"address\": \"198.18.0.1\",", ""),
        ),
        (
            "status-not-a-path",
            &LOOPBACK.replace("\"mtu\"", "\"status\": 5, \"mtu\""),
        ),
        ("mtu-string", &LOOPBACK.replace("1500", "\"1500\"")),
        ("no-max-connections", &without_max),
        (
            "cpus-mismatch",
            &LOOPBACK.replace("\"mtu\"", "\"cpus\": [0], \"mtu\""),
        ),
    ] {
        assert_eq!(init(name, text), -libc::EINVAL, "{name}");
        assert_eq!(ntcp_mux_owner_count(), 0, "{name}");
        assert_eq!(ntcp_mux_thread_init(0), -libc::ENOTSUP, "{name}");
        assert_eq!(ntcp_mux_fini(), -libc::ENOTSUP, "{name}");
    }
    // A status file that cannot be written fails the initialization.
    let unwritable = LOOPBACK.replace("\"mtu\"", "\"status\": \"/nonexistent/s.json\", \"mtu\"");
    assert_eq!(init("status-unwritable", &unwritable), -libc::ENOENT);
    assert_eq!(ntcp_mux_owner_count(), 0);
    assert_eq!(init("valid-after", LOOPBACK), 0);
    assert_eq!(ntcp_mux_owner_count(), 2);
    assert_eq!(ntcp_mux_fini(), 0);
}

/// The environment variable that runs one case of
/// `every_init_failure_is_diagnosed_on_stderr` in a child process, whose
/// stderr libtest does not capture.
const DIAGNOSTIC_CASE: &str = "NTCP_MUX_TEST_DIAGNOSTIC_CASE";

fn diagnostic_case(case: &str) {
    match case {
        "missing" => {
            let path = CString::new("/nonexistent/ntcp-mux-diagnostic.json").unwrap();
            assert_eq!(ntcp_mux_init(path.as_ptr()), -libc::ENOENT);
        }
        "malformed" => assert_eq!(init("diagnostic", "{\"io\": "), -libc::EINVAL),
        "pin" | "owner" => {
            let config = LOOPBACK.replace("\"mtu\"", "\"cpus\": [0, 1023], \"mtu\"");
            let text = if case == "pin" { &config } else { LOOPBACK };
            assert_eq!(init("diagnostic", text), 0);
            std::thread::scope(|s| {
                s.spawn(|| {
                    if case == "pin" {
                        // No machine this runs on has CPU 1023.
                        assert!(ntcp_mux_thread_init(1) < 0);
                    } else {
                        assert_eq!(ntcp_mux_thread_init(2), -libc::ENOTSUP);
                    }
                });
            });
            assert_eq!(ntcp_mux_fini(), 0);
        }
        _ => unreachable!("{case}"),
    }
}

/// Run each case of `test` in a child process and check that its stderr
/// is not empty and names `mention`.
fn diagnosed(test: &str, cases: &[(&str, &str)]) {
    for &(case, mention) in cases {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env(DIAGNOSTIC_CASE, case)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{case}: {stdout}{stderr}"
        );
        assert!(!stderr.trim().is_empty(), "{case}: nothing on stderr");
        assert!(stderr.contains(mention), "{case}: {stderr}");
    }
}

#[test]
fn every_init_failure_is_diagnosed_on_stderr() {
    if let Ok(case) = std::env::var(DIAGNOSTIC_CASE) {
        return diagnostic_case(&case);
    }
    diagnosed(
        "every_init_failure_is_diagnosed_on_stderr",
        &[
            ("missing", "/nonexistent/ntcp-mux-diagnostic.json"),
            ("malformed", ""),
            ("pin", "1023"),
        ],
    );
}

#[test]
fn a_thread_init_of_an_owner_beyond_the_count_is_diagnosed_on_stderr() {
    if let Ok(case) = std::env::var(DIAGNOSTIC_CASE) {
        return diagnostic_case(&case);
    }
    diagnosed(
        "a_thread_init_of_an_owner_beyond_the_count_is_diagnosed_on_stderr",
        &[("owner", "2")],
    );
}

// =============================================================================
// Readiness from ntcp's own queries
// =============================================================================

#[test]
fn epollout_returns_once_the_peer_drains_a_write_that_filled_the_send_buffer() {
    const SIZE: usize = 16 << 20;
    let (ready_tx, ready_rx) = channel();
    let (count_tx, count_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "filled",
        move || {
            let fd = dial(7030, &ready_rx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let level = ntcp_mux_epoll_create();
            let edge = ntcp_mux_epoll_create();
            assert_eq!(epoll_ctl(level, libc::EPOLL_CTL_ADD, fd, EPOLLOUT, 1), 0);
            let edge_events = EPOLLOUT | EPOLLET;
            assert_eq!(epoll_ctl(edge, libc::EPOLL_CTL_ADD, fd, edge_events, 2), 0);
            assert_eq!(wait_for(level, 1) & EPOLLOUT, EPOLLOUT);
            assert_eq!(wait_for(edge, 2) & EPOLLOUT, EPOLLOUT);
            assert!(epoll_wait(edge, 0).is_empty());
            // The peer does not drive: one write fills the send buffer and
            // returns what it took.
            let data: Vec<u8> = (0..SIZE).map(|i| pattern(3, i)).collect();
            let n = write(fd, &data);
            assert!(n > 0 && (n as usize) < SIZE, "write: {n}");
            assert!(epoll_wait(level, 50).is_empty());
            assert!(epoll_wait(edge, 50).is_empty());
            count_tx.send(n as usize).unwrap();
            // Writable again in both modes once the peer reads.
            assert_eq!(wait_for(level, 1) & EPOLLOUT, EPOLLOUT);
            assert_eq!(wait_for(edge, 2) & EPOLLOUT, EPOLLOUT);
            assert!(!epoll_wait(edge, 0).iter().any(|e| e.1 == 2));
            assert!(epoll_wait(level, 0).iter().any(|e| e.1 == 1));
            pump(&done_rx);
            for fd in [fd, level, edge] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let fd = serve_one(7030, &ready_tx);
            let sent = count_rx.recv().unwrap();
            let data = read_exact(fd, sent);
            for (i, &b) in data.iter().enumerate() {
                assert_eq!(b, pattern(3, i), "byte {i} of {sent}");
            }
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn level_triggered_epollin_holds_while_unread_data_remains() {
    const MESSAGE: &[u8] = b"0123456789abcdef";
    let (ready_tx, ready_rx) = channel();
    let (send_tx, send_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "level-in",
        move || {
            let fd = dial(7031, &ready_rx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let epfd = ntcp_mux_epoll_create();
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, EPOLLIN, 1), 0);
            assert!(epoll_wait(epfd, 0).is_empty());
            send_tx.send(()).unwrap();
            assert_eq!(wait_for(epfd, 1) & EPOLLIN, EPOLLIN);
            let mut buffer = [0; 4];
            for chunk in MESSAGE.chunks(4) {
                // Every wait reports the bytes still unread.
                for _ in 0..2 {
                    let ready = epoll_wait(epfd, 0);
                    assert!(
                        ready.iter().any(|&(e, d)| d == 1 && e & EPOLLIN != 0),
                        "{ready:?}"
                    );
                }
                assert_eq!(read(fd, &mut buffer), 4);
                assert_eq!(buffer, chunk);
            }
            // The last read took the last byte: no read has to find nothing
            // for the registration to end.
            assert!(epoll_wait(epfd, 50).is_empty());
            assert_eq!(read(fd, &mut buffer), EAGAIN);
            assert!(epoll_wait(epfd, 0).is_empty());
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(epfd), 0);
        },
        move || {
            let fd = serve_one(7031, &ready_tx);
            pump(&send_rx);
            assert_eq!(write(fd, MESSAGE), MESSAGE.len() as isize);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn epollet_reports_each_later_arrival_once() {
    const MESSAGES: [&[u8]; 4] = [b"first", b"second", b"third", b"fourth"];
    let (ready_tx, ready_rx) = channel();
    let (send_tx, send_rx) = channel::<&'static [u8]>();
    let (done_tx, done_rx) = channel();
    pair(
        "edge-in",
        move || {
            let fd = dial(7032, &ready_rx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let epfd = ntcp_mux_epoll_create();
            let events = EPOLLIN | EPOLLET;
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, events, 1), 0);
            assert!(epoll_wait(epfd, 0).is_empty());
            for (round, message) in MESSAGES.into_iter().enumerate() {
                send_tx.send(message).unwrap();
                assert_eq!(wait_for(epfd, 1) & EPOLLIN, EPOLLIN, "round {round}");
                // Once per arrival, with its bytes unread or read in part.
                assert!(!epoll_wait(epfd, 50).iter().any(|e| e.1 == 1));
                let mut head = [0; 2];
                assert_eq!(read(fd, &mut head), 2);
                assert!(!epoll_wait(epfd, 50).iter().any(|e| e.1 == 1));
                // The rest, exactly: the next arrival is reported whether or
                // not a read then finds nothing.
                let mut tail = vec![0; message.len() - 2];
                assert_eq!(read(fd, &mut tail), tail.len() as isize);
                assert_eq!([&head[..], &tail].concat(), message);
                if round % 2 == 0 {
                    assert_eq!(read(fd, &mut tail), EAGAIN);
                }
            }
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(epfd), 0);
        },
        move || {
            let fd = serve_one(7032, &ready_tx);
            for _ in MESSAGES {
                let message = pump(&send_rx);
                assert_eq!(write(fd, message), message.len() as isize);
            }
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn epollrdhup_follows_the_peers_shutdown_and_epollhup_the_end_of_both_directions() {
    const RDHUP: u32 = libc::EPOLLRDHUP as u32;
    let (ready_tx, ready_rx) = channel();
    let (shut_tx, shut_rx) = channel();
    let (close_tx, close_rx) = channel();
    let (closed_tx, closed_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "hangup",
        move || {
            let fd = dial(7033, &ready_rx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let level = ntcp_mux_epoll_create();
            let edge = ntcp_mux_epoll_create();
            let events = EPOLLIN | RDHUP;
            assert_eq!(epoll_ctl(level, libc::EPOLL_CTL_ADD, fd, events, 1), 0);
            let edge_events = events | EPOLLET;
            assert_eq!(epoll_ctl(edge, libc::EPOLL_CTL_ADD, fd, edge_events, 2), 0);
            assert!(epoll_wait(level, 0).is_empty());
            assert!(epoll_wait(edge, 0).is_empty());
            // The peer's FIN: the end of the stream, not of the connection.
            shut_tx.send(()).unwrap();
            for (epfd, data) in [(level, 1), (edge, 2)] {
                let events = wait_for(epfd, data);
                assert_eq!(events & (EPOLLIN | RDHUP), EPOLLIN | RDHUP, "{events:#x}");
                assert_eq!(events & EPOLLHUP, 0, "{events:#x}");
            }
            let mut buffer = [0; 16];
            assert_eq!(read(fd, &mut buffer), 0);
            assert!(epoll_wait(level, 0).iter().any(|e| e.1 == 1));
            assert!(!epoll_wait(edge, 50).iter().any(|e| e.1 == 2));
            close_tx.send(()).unwrap();
            pump(&closed_rx);
            // This side's FIN ends both directions.
            assert_eq!(ntcp_mux_shutdown(fd, libc::SHUT_WR), 0);
            let hangup = EPOLLIN | RDHUP | EPOLLHUP;
            for (epfd, data) in [(level, 1), (edge, 2)] {
                let events = wait_for(epfd, data);
                assert_eq!(events & hangup, hangup, "{events:#x}");
            }
            let ready = epoll_wait(level, 0);
            assert!(
                ready.iter().any(|&(e, d)| d == 1 && e & EPOLLHUP != 0),
                "{ready:?}"
            );
            // The peer's ACK of this FIN ends the connection: a change that
            // may wake the edge once more, as Linux's state change does.
            epoll_wait(edge, 50);
            assert!(!epoll_wait(edge, 50).iter().any(|e| e.1 == 2));
            done_tx.send(()).unwrap();
            for fd in [fd, level, edge] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let fd = serve_one(7033, &ready_tx);
            pump(&shut_rx);
            assert_eq!(ntcp_mux_shutdown(fd, libc::SHUT_WR), 0);
            pump(&close_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
            closed_tx.send(()).unwrap();
            pump(&done_rx);
        },
    );
}

#[test]
fn a_listener_is_epollin_while_connections_wait_to_be_accepted() {
    let (ready_tx, ready_rx) = channel();
    let (connected_tx, connected_rx) = channel();
    let (again_tx, again_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "acceptable",
        move || {
            ready_rx.recv().unwrap();
            let mut fds = Vec::new();
            for _ in 0..2 {
                let fd = tcp_socket(0);
                assert_eq!(connect(fd, B, 7034), 0);
                fds.push(fd);
            }
            connected_tx.send(()).unwrap();
            pump(&again_rx);
            let fd = tcp_socket(0);
            assert_eq!(connect(fd, B, 7034), 0);
            fds.push(fd);
            connected_tx.send(()).unwrap();
            pump(&done_rx);
            for fd in fds {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let epfd = ntcp_mux_epoll_create();
            let listener = tcp_socket(libc::SOCK_NONBLOCK);
            assert_eq!(bind(listener, B, 7034), 0);
            assert_eq!(ntcp_mux_listen(listener, 16), 0);
            assert_eq!(
                epoll_ctl(epfd, libc::EPOLL_CTL_ADD, listener, EPOLLIN, 1),
                0
            );
            assert!(epoll_wait(epfd, 0).is_empty());
            ready_tx.send(()).unwrap();
            pump(&connected_rx);
            // The handshakes' last ACKs arrive.
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(100) {
                assert_eq!(ntcp_mux_sync(), 0);
                std::thread::sleep(Duration::from_millis(1));
            }
            let mut accepted = Vec::new();
            for _ in 0..2 {
                // Reported while a connection waits.
                let ready = epoll_wait(epfd, 0);
                assert!(
                    ready.iter().any(|&(e, d)| d == 1 && e & EPOLLIN != 0),
                    "{ready:?}"
                );
                let (fd, _) = accept(listener, libc::SOCK_NONBLOCK);
                assert!(fd >= 0, "accept: {fd}");
                accepted.push(fd);
            }
            // The last accept emptied the queue.
            assert!(epoll_wait(epfd, 0).is_empty());
            assert!(epoll_wait(epfd, 50).is_empty());
            assert_eq!(accept(listener, libc::SOCK_NONBLOCK).0, -libc::EAGAIN);
            // A later connection is reported again.
            again_tx.send(()).unwrap();
            assert_eq!(wait_for(epfd, 1) & EPOLLIN, EPOLLIN);
            let (fd, _) = accept(listener, libc::SOCK_NONBLOCK);
            assert!(fd >= 0, "accept: {fd}");
            accepted.push(fd);
            assert!(epoll_wait(epfd, 0).is_empty());
            pump(&connected_rx);
            done_tx.send(()).unwrap();
            for fd in accepted.into_iter().chain([listener, epfd]) {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
    );
}

// =============================================================================
// Readiness after a read that left data, re-polls and a stopped Network
// =============================================================================

const RDHUP: u32 = libc::EPOLLRDHUP as u32;

/// epoll_wait for at most `max` registrations.
fn epoll_wait_max(epfd: i32, max: usize, timeout_ms: i32) -> Vec<(u32, u64)> {
    let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; max];
    let n = unsafe { ntcp_mux_epoll_wait(epfd, events.as_mut_ptr(), max as i32, timeout_ms) };
    assert!(n >= 0, "epoll_wait: {n}");
    events[..n as usize]
        .iter()
        .map(|e| ({ e.events }, { e.u64 }))
        .collect()
}

#[test]
fn epollet_reports_an_arrival_while_an_earlier_one_is_unread() {
    let (ready_tx, ready_rx) = channel();
    let (send_tx, send_rx) = channel::<&'static [u8]>();
    let (done_tx, done_rx) = channel();
    pair(
        "edge-unread",
        move || {
            let fd = dial(7040, &ready_rx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let epfd = ntcp_mux_epoll_create();
            let events = EPOLLIN | EPOLLET;
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, events, 1), 0);
            send_tx.send(b"first").unwrap();
            assert_eq!(wait_for(epfd, 1) & EPOLLIN, EPOLLIN);
            // A part of it: the rest stays unread.
            let mut head = [0; 2];
            assert_eq!(read(fd, &mut head), 2);
            // A later arrival wakes the registration, as on Linux.
            send_tx.send(b"second").unwrap();
            assert_eq!(wait_for(epfd, 1) & EPOLLIN, EPOLLIN);
            let mut rest = [0; 64];
            assert_eq!(read(fd, &mut rest), 9);
            assert_eq!(&rest[..9], b"rstsecond");
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(epfd), 0);
        },
        move || {
            let fd = serve_one(7040, &ready_tx);
            for _ in 0..2 {
                let message = pump(&send_rx);
                assert_eq!(write(fd, message), message.len() as isize);
            }
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn epollet_reports_the_peers_fin_while_data_is_unread() {
    let (ready_tx, ready_rx) = channel();
    let (send_tx, send_rx) = channel();
    let (shut_tx, shut_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "edge-fin-unread",
        move || {
            let fd = dial(7041, &ready_rx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let epfd = ntcp_mux_epoll_create();
            let events = EPOLLIN | RDHUP | EPOLLET;
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, events, 1), 0);
            send_tx.send(()).unwrap();
            let events = wait_for(epfd, 1);
            assert_eq!(events & (EPOLLIN | RDHUP), EPOLLIN, "{events:#x}");
            let mut head = [0; 2];
            assert_eq!(read(fd, &mut head), 2);
            // The end of the stream is a change: reported with the data
            // still unread.
            shut_tx.send(()).unwrap();
            let events = wait_for(epfd, 1);
            assert_eq!(events & (EPOLLIN | RDHUP), EPOLLIN | RDHUP, "{events:#x}");
            let mut rest = [0; 16];
            assert_eq!(read(fd, &mut rest), 2);
            assert_eq!(&rest[..2], b"ta");
            assert_eq!(read(fd, &mut rest), 0);
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(epfd), 0);
        },
        move || {
            let fd = serve_one(7041, &ready_tx);
            pump(&send_rx);
            assert_eq!(write(fd, b"data"), 4);
            pump(&shut_rx);
            assert_eq!(ntcp_mux_shutdown(fd, libc::SHUT_WR), 0);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn a_level_triggered_epollrdhup_registration_sees_the_peers_fin_with_data_unread() {
    let (ready_tx, ready_rx) = channel();
    let (send_tx, send_rx) = channel();
    let (shut_tx, shut_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "level-rdhup",
        move || {
            let fd = dial(7042, &ready_rx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let epfd = ntcp_mux_epoll_create();
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, RDHUP, 1), 0);
            // Unread data is not what the registration asks for.
            send_tx.send(()).unwrap();
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(200) {
                assert!(epoll_wait(epfd, 10).is_empty());
            }
            shut_tx.send(()).unwrap();
            let events = wait_for(epfd, 1);
            assert_eq!(events & RDHUP, RDHUP, "{events:#x}");
            // Level-triggered: reported again while it holds.
            assert!(epoll_wait(epfd, 0).iter().any(|e| e.1 == 1));
            assert_eq!(read_exact(fd, 4), b"data");
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(epfd), 0);
        },
        move || {
            let fd = serve_one(7042, &ready_tx);
            pump(&send_rx);
            assert_eq!(write(fd, b"data"), 4);
            pump(&shut_rx);
            assert_eq!(ntcp_mux_shutdown(fd, libc::SHUT_WR), 0);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn epoll_ctl_mod_reports_readiness_the_socket_already_has() {
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "mod-repoll",
        move || {
            let fd = dial(7043, &ready_rx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let epfd = ntcp_mux_epoll_create();
            let edge = EPOLLIN | EPOLLET;
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, edge, 1), 0);
            assert_eq!(wait_for(epfd, 1) & EPOLLIN, EPOLLIN);
            assert!(!epoll_wait(epfd, 50).iter().any(|e| e.1 == 1));
            // MOD polls the socket: its unread data is reported once more.
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_MOD, fd, edge, 2), 0);
            let ready = epoll_wait(epfd, 0);
            assert!(
                ready.iter().any(|&(e, d)| d == 2 && e & EPOLLIN != 0),
                "{ready:?}"
            );
            assert!(epoll_wait(epfd, 50).is_empty());
            // EPOLLONESHOT: once, then disabled until the next MOD.
            let oneshot = EPOLLIN | libc::EPOLLONESHOT as u32;
            for data in [3, 4] {
                assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_MOD, fd, oneshot, data), 0);
                let ready = epoll_wait(epfd, 0);
                assert!(
                    ready.iter().any(|&(e, d)| d == data && e & EPOLLIN != 0),
                    "{ready:?}"
                );
                assert!(epoll_wait(epfd, 50).is_empty());
            }
            // Level-triggered again: on every wait while the data is unread.
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_MOD, fd, EPOLLIN, 5), 0);
            for _ in 0..3 {
                assert!(epoll_wait(epfd, 0).iter().any(|e| e.1 == 5));
            }
            let mut buffer = [0; 16];
            assert_eq!(read(fd, &mut buffer), 7);
            assert_eq!(&buffer[..7], b"pending");
            assert!(epoll_wait(epfd, 50).is_empty());
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(epfd), 0);
        },
        move || {
            let fd = serve_one(7043, &ready_tx);
            assert_eq!(write(fd, b"pending"), 7);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn an_epollet_listener_is_reported_for_each_connection_joining_the_queue() {
    let (ready_tx, ready_rx) = channel();
    let (again_tx, again_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "edge-listener",
        move || {
            ready_rx.recv().unwrap();
            let first = tcp_socket(0);
            assert_eq!(connect(first, B, 7044), 0);
            pump(&again_rx);
            let second = tcp_socket(0);
            assert_eq!(connect(second, B, 7044), 0);
            pump(&done_rx);
            for fd in [first, second] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let epfd = ntcp_mux_epoll_create();
            let listener = tcp_socket(libc::SOCK_NONBLOCK);
            assert_eq!(bind(listener, B, 7044), 0);
            assert_eq!(ntcp_mux_listen(listener, 16), 0);
            let events = EPOLLIN | EPOLLET;
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, listener, events, 1), 0);
            ready_tx.send(()).unwrap();
            assert_eq!(wait_for(epfd, 1) & EPOLLIN, EPOLLIN);
            // Once, with the connection still unaccepted.
            assert!(epoll_wait(epfd, 50).is_empty());
            // The second joins the queue before the first is accepted: as
            // each new connection wakes a Linux listener, it is reported
            // again, once.
            again_tx.send(()).unwrap();
            assert_eq!(wait_for(epfd, 1) & EPOLLIN, EPOLLIN);
            assert!(epoll_wait(epfd, 50).is_empty());
            // Both wait to be accepted.
            let accepted: Vec<i32> = (0..2)
                .map(|_| {
                    let (fd, _) = accept(listener, libc::SOCK_NONBLOCK);
                    assert!(fd >= 0, "accept: {fd}");
                    fd
                })
                .collect();
            assert_eq!(accept(listener, libc::SOCK_NONBLOCK).0, -libc::EAGAIN);
            done_tx.send(()).unwrap();
            for fd in accepted.into_iter().chain([listener, epfd]) {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
    );
}

#[test]
fn an_epollet_registration_with_data_unread_is_reported_for_each_later_segment_and_the_fin() {
    const MESSAGES: [&[u8]; 3] = [b"first", b"second", b"third"];
    let (ready_tx, ready_rx) = channel();
    // A segment, or None for the peer's FIN.
    let (send_tx, send_rx) = channel::<Option<&'static [u8]>>();
    let (sent_tx, sent_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "edge-later",
        move || {
            let fd = dial(7047, &ready_rx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let epfd = ntcp_mux_epoll_create();
            let events = EPOLLIN | RDHUP | EPOLLET;
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, events, 1), 0);
            assert!(epoll_wait(epfd, 0).is_empty());
            // Each segment is on the link before this owner drives again:
            // the drive that receives it follows the reads before it.
            let mut unread = Vec::new();
            for (round, message) in MESSAGES.into_iter().enumerate() {
                send_tx.send(Some(message)).unwrap();
                sent_rx.recv().unwrap();
                let events = wait_for(epfd, 1);
                assert_eq!(
                    events & (EPOLLIN | RDHUP),
                    EPOLLIN,
                    "round {round}: {events:#x}"
                );
                assert!(
                    !epoll_wait(epfd, 50).iter().any(|e| e.1 == 1),
                    "round {round}"
                );
                unread.extend_from_slice(message);
                // The first is left wholly unread; later ones in part, just
                // before the next segment or the FIN arrives.
                if round > 0 {
                    let mut head = [0; 2];
                    assert_eq!(read(fd, &mut head), 2);
                    assert_eq!(head, unread[..2]);
                    unread.drain(..2);
                }
            }
            send_tx.send(None).unwrap();
            sent_rx.recv().unwrap();
            let events = wait_for(epfd, 1);
            assert_eq!(events & (EPOLLIN | RDHUP), EPOLLIN | RDHUP, "{events:#x}");
            assert!(!epoll_wait(epfd, 50).iter().any(|e| e.1 == 1));
            let mut rest = [0; 64];
            assert_eq!(read(fd, &mut rest), unread.len() as isize);
            assert_eq!(rest[..unread.len()], unread);
            assert_eq!(read(fd, &mut rest), 0);
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_close(epfd), 0);
        },
        move || {
            let fd = serve_one(7047, &ready_tx);
            assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
            // Every write call is pushed, and shutdown pushes its FIN.
            loop {
                match pump(&send_rx) {
                    Some(message) => assert_eq!(write(fd, message), message.len() as isize),
                    None => break,
                }
                sent_tx.send(()).unwrap();
            }
            assert_eq!(ntcp_mux_shutdown(fd, libc::SHUT_WR), 0);
            sent_tx.send(()).unwrap();
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn an_epollet_registration_is_not_reported_for_packets_another_socket_receives() {
    let (ready_tx, ready_rx) = channel();
    let (ports_tx, ports_rx) = channel();
    // Which connection sends (the watched one if true), and what.
    let (send_tx, send_rx) = channel::<(bool, &'static [u8])>();
    let (sent_tx, sent_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "edge-other",
        move || {
            ready_rx.recv().unwrap();
            let [watched, other] = [0; 2].map(|_| {
                let fd = tcp_socket(0);
                assert_eq!(connect(fd, B, 7048), 0);
                assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
                fd
            });
            ports_tx
                .send((name(watched, false).1, name(other, false).1))
                .unwrap();
            let epfd = ntcp_mux_epoll_create();
            let events = EPOLLIN | RDHUP | EPOLLET;
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, watched, events, 1), 0);
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, other, EPOLLIN, 2), 0);
            // The watched connection's data, reported once and left unread.
            send_tx.send((true, b"watched")).unwrap();
            sent_rx.recv().unwrap();
            assert_eq!(wait_for(epfd, 1) & EPOLLIN, EPOLLIN);
            assert!(!epoll_wait(epfd, 50).iter().any(|e| e.1 == 1));
            let mut buffer = [0; 64];
            for round in 0..3 {
                // A part read just before the other's packets arrive.
                if round == 1 {
                    assert_eq!(read(watched, &mut buffer[..2]), 2);
                    assert_eq!(&buffer[..2], b"wa");
                }
                send_tx.send((false, b"other")).unwrap();
                sent_rx.recv().unwrap();
                let start = Instant::now();
                loop {
                    let ready = epoll_wait(epfd, 100);
                    assert!(!ready.iter().any(|e| e.1 == 1), "round {round}: {ready:?}");
                    if ready.iter().any(|e| e.1 == 2) {
                        break;
                    }
                    assert!(start.elapsed() < PATIENCE, "round {round}: never reported");
                }
                assert_eq!(read(other, &mut buffer), 5);
                assert_eq!(&buffer[..5], b"other");
                let ready = epoll_wait(epfd, 50);
                assert!(!ready.iter().any(|e| e.1 == 1), "round {round}: {ready:?}");
            }
            // Its own connection's next segment still wakes it.
            send_tx.send((true, b"again")).unwrap();
            sent_rx.recv().unwrap();
            assert_eq!(wait_for(epfd, 1) & EPOLLIN, EPOLLIN);
            assert_eq!(read(watched, &mut buffer), 10);
            assert_eq!(&buffer[..10], b"tchedagain");
            done_tx.send(()).unwrap();
            for fd in [watched, other, epfd] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let listener = tcp_socket(0);
            assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, 7048), 0);
            assert_eq!(ntcp_mux_listen(listener, 16), 0);
            ready_tx.send(()).unwrap();
            let fds = [0; 2].map(|_| {
                let (fd, _) = accept(listener, 0);
                assert!(fd >= 0, "accept: {fd}");
                assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
                fd
            });
            let (watched_port, other_port) = pump(&ports_rx);
            let by_port = |port| *fds.iter().find(|&&fd| name(fd, true).1 == port).unwrap();
            let (watched, other) = (by_port(watched_port), by_port(other_port));
            // Every write call is pushed at once.
            loop {
                let (to_watched, message) = pump(&send_rx);
                let fd = if to_watched { watched } else { other };
                assert_eq!(write(fd, message), message.len() as isize);
                sent_tx.send(()).unwrap();
                if message == b"again" {
                    break;
                }
            }
            pump(&done_rx);
            for fd in fds.into_iter().chain([listener]) {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
    );
}

#[test]
fn epollrdhup_without_epollin_is_reported_for_the_fin_not_for_later_data_while_data_is_unread() {
    let (ready_tx, ready_rx) = channel();
    // A segment, or None for the peer's FIN.
    let (send_tx, send_rx) = channel::<Option<&'static [u8]>>();
    let (sent_tx, sent_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "rdhup-only",
        move || {
            let fd = dial(7049, &ready_rx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let level = ntcp_mux_epoll_create();
            let edge = ntcp_mux_epoll_create();
            assert_eq!(epoll_ctl(level, libc::EPOLL_CTL_ADD, fd, RDHUP, 1), 0);
            let edge_events = RDHUP | EPOLLET;
            assert_eq!(epoll_ctl(edge, libc::EPOLL_CTL_ADD, fd, edge_events, 2), 0);
            // Neither asks for data: two segments, the first read in part
            // before the second arrives, report neither.
            for (round, message) in [b"first" as &[u8], b"second"].into_iter().enumerate() {
                send_tx.send(Some(message)).unwrap();
                sent_rx.recv().unwrap();
                let start = Instant::now();
                while start.elapsed() < Duration::from_millis(200) {
                    for epfd in [level, edge] {
                        let ready = epoll_wait(epfd, 10);
                        assert!(ready.is_empty(), "round {round}: {ready:?}");
                    }
                }
                if round == 0 {
                    let mut head = [0; 2];
                    assert_eq!(read(fd, &mut head), 2);
                    assert_eq!(&head, b"fi");
                }
            }
            // The peer's FIN, with data still unread.
            send_tx.send(None).unwrap();
            sent_rx.recv().unwrap();
            for (epfd, data) in [(level, 1), (edge, 2)] {
                let events = wait_for(epfd, data);
                assert_eq!(events & (EPOLLIN | RDHUP), RDHUP, "{events:#x}");
            }
            // Level-triggered: again while it holds; EPOLLET: once.
            assert!(epoll_wait(level, 0).iter().any(|e| e.1 == 1));
            assert!(epoll_wait(edge, 50).is_empty());
            let mut rest = [0; 16];
            assert_eq!(read(fd, &mut rest), 9);
            assert_eq!(&rest[..9], b"rstsecond");
            assert_eq!(read(fd, &mut rest), 0);
            done_tx.send(()).unwrap();
            for fd in [fd, level, edge] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let fd = serve_one(7049, &ready_tx);
            assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
            while let Some(message) = pump(&send_rx) {
                assert_eq!(write(fd, message), message.len() as isize);
                sent_tx.send(()).unwrap();
            }
            assert_eq!(ntcp_mux_shutdown(fd, libc::SHUT_WR), 0);
            sent_tx.send(()).unwrap();
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
}

#[test]
fn an_epollet_registration_with_data_unread_is_not_reported_for_packets_that_bring_it_nothing() {
    const WATCHED: u64 = 1;
    const OTHER: u64 = 2;
    const LISTENER: u64 = 3;
    /// What owner 1 does next.
    enum Step {
        /// Write to the watched connection.
        Send(&'static [u8]),
        /// Shut the other connection's sending side down.
        OtherFin,
        /// Read what owner 0 wrote on the watched connection; owner 1's
        /// ACK of it is a bare one.
        Ack(usize),
        /// Connect to owner 0's listener.
        Join,
    }
    let (ready_tx, ready_rx) = channel();
    let (ports_tx, ports_rx) = channel();
    let (step_tx, step_rx) = channel::<Step>();
    let (stepped_tx, stepped_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "edge-nothing",
        move || {
            let listener = tcp_socket(libc::SOCK_NONBLOCK);
            assert_eq!(bind(listener, A, 7051), 0);
            assert_eq!(ntcp_mux_listen(listener, 16), 0);
            ready_rx.recv().unwrap();
            let [watched, other] = [0; 2].map(|_| {
                let fd = tcp_socket(0);
                assert_eq!(connect(fd, B, 7050), 0);
                assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
                fd
            });
            ports_tx
                .send((name(watched, false).1, name(other, false).1))
                .unwrap();
            let epfd = ntcp_mux_epoll_create();
            let edge = EPOLLIN | RDHUP | EPOLLET;
            assert_eq!(
                epoll_ctl(epfd, libc::EPOLL_CTL_ADD, watched, edge, WATCHED),
                0
            );
            let level = EPOLLIN | RDHUP;
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, other, level, OTHER), 0);
            assert_eq!(
                epoll_ctl(epfd, libc::EPOLL_CTL_ADD, listener, EPOLLIN, LISTENER),
                0
            );
            // The watched connection's data, reported once and left unread.
            step_tx.send(Step::Send(b"watched")).unwrap();
            stepped_rx.recv().unwrap();
            assert_eq!(wait_for(epfd, WATCHED) & EPOLLIN, EPOLLIN);
            assert!(!epoll_wait(epfd, 50).iter().any(|e| e.1 == WATCHED));
            // Until `data` is reported, the watched registration is not.
            let until = |what: &str, data: u64| {
                let start = Instant::now();
                loop {
                    let ready = epoll_wait(epfd, 100);
                    assert!(!ready.iter().any(|e| e.1 == WATCHED), "{what}: {ready:?}");
                    if let Some(&(events, _)) = ready.iter().find(|e| e.1 == data) {
                        return events;
                    }
                    assert!(start.elapsed() < PATIENCE, "{what}: never reported");
                }
            };
            // Another connection's FIN.
            step_tx.send(Step::OtherFin).unwrap();
            stepped_rx.recv().unwrap();
            let events = until("the other's FIN", OTHER);
            assert_eq!(events & RDHUP, RDHUP, "{events:#x}");
            assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_DEL, other, 0, 0), 0);
            let ready = epoll_wait(epfd, 50);
            assert!(!ready.iter().any(|e| e.1 == WATCHED), "{ready:?}");
            // A connection joining another socket's queue: its handshake.
            step_tx.send(Step::Join).unwrap();
            stepped_rx.recv().unwrap();
            assert_eq!(until("the join", LISTENER) & EPOLLIN, EPOLLIN);
            let (joined, _) = accept(listener, libc::SOCK_NONBLOCK);
            assert!(joined >= 0, "accept: {joined}");
            let ready = epoll_wait(epfd, 50);
            assert!(!ready.iter().any(|e| e.1 == WATCHED), "{ready:?}");
            // Its own write, and the peer's bare ACK of it (delayed at most
            // 200 ms).
            assert_eq!(write(watched, b"ping"), 4);
            step_tx.send(Step::Ack(4)).unwrap();
            stepped_rx.recv().unwrap();
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(600) {
                let ready = epoll_wait(epfd, 50);
                assert!(!ready.iter().any(|e| e.1 == WATCHED), "the ACK: {ready:?}");
            }
            // Its own connection's next segment still wakes it.
            step_tx.send(Step::Send(b"again")).unwrap();
            stepped_rx.recv().unwrap();
            assert_eq!(wait_for(epfd, WATCHED) & EPOLLIN, EPOLLIN);
            let mut buffer = [0; 64];
            assert_eq!(read(watched, &mut buffer), 12);
            assert_eq!(&buffer[..12], b"watchedagain");
            done_tx.send(()).unwrap();
            for fd in [watched, other, joined, listener, epfd] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let listener = tcp_socket(0);
            assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, 7050), 0);
            assert_eq!(ntcp_mux_listen(listener, 16), 0);
            ready_tx.send(()).unwrap();
            let fds = [0; 2].map(|_| {
                let (fd, _) = accept(listener, 0);
                assert!(fd >= 0, "accept: {fd}");
                assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
                fd
            });
            let (watched_port, other_port) = pump(&ports_rx);
            let by_port = |port| *fds.iter().find(|&&fd| name(fd, true).1 == port).unwrap();
            let (watched, other) = (by_port(watched_port), by_port(other_port));
            let mut joining = None;
            loop {
                match pump(&step_rx) {
                    Step::Send(message) => {
                        assert_eq!(write(watched, message), message.len() as isize);
                        stepped_tx.send(()).unwrap();
                        if message == b"again" {
                            break;
                        }
                    }
                    Step::OtherFin => {
                        assert_eq!(ntcp_mux_shutdown(other, libc::SHUT_WR), 0);
                        stepped_tx.send(()).unwrap();
                    }
                    Step::Ack(len) => {
                        assert_eq!(read_exact(watched, len), b"ping");
                        stepped_tx.send(()).unwrap();
                    }
                    Step::Join => {
                        // Owner 0 answers the SYN only while it drives.
                        let fd = tcp_socket(libc::SOCK_NONBLOCK);
                        assert_eq!(connect(fd, A, 7051), -libc::EINPROGRESS);
                        joining = Some(fd);
                        stepped_tx.send(()).unwrap();
                    }
                }
            }
            pump(&done_rx);
            for fd in fds.into_iter().chain(joining).chain([listener]) {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
    );
}

#[test]
fn level_triggered_registrations_beyond_maxevents_stay_listed() {
    const N: usize = 3;
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "maxevents",
        move || {
            ready_rx.recv().unwrap();
            let fds: Vec<i32> = (0..N)
                .map(|_| {
                    let fd = tcp_socket(0);
                    assert_eq!(connect(fd, B, 7045), 0);
                    fd
                })
                .collect();
            pump(&done_rx);
            for fd in fds {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let listener = tcp_socket(0);
            assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, 7045), 0);
            assert_eq!(ntcp_mux_listen(listener, 16), 0);
            ready_tx.send(()).unwrap();
            let epfd = ntcp_mux_epoll_create();
            let fds: Vec<i32> = (0..N)
                .map(|i| {
                    let (fd, _) = accept(listener, 0);
                    assert!(fd >= 0, "accept: {fd}");
                    assert_eq!(
                        epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, EPOLLOUT, i as u64),
                        0
                    );
                    fd
                })
                .collect();
            // Every writable registration is reported in N waits of one.
            for round in 0..2 {
                let mut seen = Vec::new();
                for _ in 0..N {
                    let ready = epoll_wait_max(epfd, 1, 0);
                    assert_eq!(ready.len(), 1, "round {round}: {ready:?}");
                    assert_eq!(ready[0].0 & EPOLLOUT, EPOLLOUT);
                    seen.push(ready[0].1);
                }
                seen.sort();
                assert_eq!(seen, (0..N as u64).collect::<Vec<_>>(), "round {round}");
            }
            done_tx.send(()).unwrap();
            for fd in fds.into_iter().chain([listener, epfd]) {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
    );
}

#[test]
fn a_stopped_network_reports_its_connections_hung_up_with_enetdown() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(init("stopped", LOOPBACK), 0);
    let _stack = Stack;
    let (ready_tx, ready_rx) = channel();
    let (gone_tx, gone_rx) = channel();
    std::thread::scope(|s| {
        s.spawn(move || {
            assert_eq!(ntcp_mux_thread_init(0), 0);
            let fd = dial(7046, &ready_rx);
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            let level = ntcp_mux_epoll_create();
            let edge = ntcp_mux_epoll_create();
            assert_eq!(epoll_ctl(level, libc::EPOLL_CTL_ADD, fd, EPOLLIN, 1), 0);
            let edge_events = EPOLLIN | EPOLLET;
            assert_eq!(epoll_ctl(edge, libc::EPOLL_CTL_ADD, fd, edge_events, 2), 0);
            assert!(epoll_wait(level, 0).is_empty());
            // Owner 1 dropped its end of the link: the next transmit fails
            // and stops this owner's Network.
            gone_rx.recv().unwrap();
            assert_eq!(write(fd, b"x"), 1);
            let hangup = EPOLLIN | EPOLLHUP | EPOLLERR;
            let events = wait_for(level, 1);
            assert_eq!(events & hangup, hangup, "{events:#x}");
            let events = wait_for(edge, 2);
            assert_eq!(events & hangup, hangup, "{events:#x}");
            assert!(epoll_wait(edge, 0).is_empty());
            assert_eq!(
                getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR),
                Ok(libc::ENETDOWN)
            );
            // The error is taken; the connection stays hung up.
            let ready = epoll_wait(level, 0);
            assert!(
                ready
                    .iter()
                    .any(|&(e, d)| d == 1 && e & EPOLLHUP != 0 && e & EPOLLERR == 0),
                "{ready:?}"
            );
            assert_eq!(ntcp_mux_sync(), -libc::ENETDOWN);
            for fd in [fd, level, edge] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
            assert_eq!(ntcp_mux_thread_fini(), 0);
        });
        s.spawn(move || {
            assert_eq!(ntcp_mux_thread_init(1), 0);
            let fd = serve_one(7046, &ready_tx);
            assert_eq!(ntcp_mux_close(fd), 0);
            assert_eq!(ntcp_mux_thread_fini(), 0);
            gone_tx.send(()).unwrap();
        });
    });
}

// =============================================================================
// Owners sharing one address
// =============================================================================

/// A configuration of `owners` owners on A and the peer on B, with a status
/// file at `status`.
fn shared(owners: usize, max_connections: usize, status: &std::path::Path) -> String {
    format!(
        r#"{{"io": "loopback-pair", "address": "198.18.0.1", "owners": {owners},
            "peer": "198.18.0.2", "prefix_len": 24, "mtu": 1500,
            "max_connections": {max_connections}, "status": "{}", {LIMITS}}}"#,
        status.display()
    )
}

/// What ntcp's formula asks of the loopback link: raw IP packets, copied, as
/// ntcp_io::PacketIo's defaults have it.
struct Link;

impl ntcp_io::PacketIo for Link {
    fn layer(&self) -> ntcp_io::PacketLayer {
        ntcp_io::PacketLayer::Ip
    }
    fn receive(&mut self, _: &mut [u8]) -> std::io::Result<Option<usize>> {
        unreachable!()
    }
    fn transmit(&mut self, _: &[u8]) -> std::io::Result<ntcp_io::TxOutcome> {
        unreachable!()
    }
}

fn status_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "ntcp-mux-{}-{name}-status.json",
        std::process::id()
    ))
}

fn status(path: &std::path::Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The counters of owners `0..owners` once they settle: snapshots asked
/// for through the status file at `path` until two in a row are the same.
/// The owners must keep driving, and whoever sends them packets must stop.
fn settled(path: &std::path::Path, owners: usize) -> Vec<serde_json::Value> {
    let request = format!("{}.snapshot", path.display());
    let start = Instant::now();
    let mut last = None;
    for token in 1.. {
        let token = token.to_string();
        std::fs::write(format!("{request}.tmp"), &token).unwrap();
        std::fs::rename(format!("{request}.tmp"), &request).unwrap();
        let counters = loop {
            let now = status(path);
            let members = &now["members"].as_array().unwrap()[..owners];
            if members.iter().all(|m| m["snapshot"]["token"] == *token) {
                break members
                    .iter()
                    .map(|m| m["snapshot"]["counters"].clone())
                    .collect::<Vec<_>>();
            }
            assert!(start.elapsed() < PATIENCE, "unanswered snapshot: {now}");
            std::thread::sleep(Duration::from_millis(1));
        };
        if last.as_ref() == Some(&counters) {
            std::fs::remove_file(&request).unwrap();
            return counters;
        }
        last = Some(counters);
    }
    unreachable!()
}

/// Run `bodies[i]` as owner i of the stack of `text`, all at once.
fn owners_config(name: &str, text: &str, bodies: Vec<Box<dyn FnOnce() + Send + '_>>) {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(init(name, text), 0);
    let _stack = Stack;
    assert_eq!(ntcp_mux_owner_count() as usize, bodies.len());
    // Finish even on panic, before the scope ends and Stack tears down.
    struct Owner;
    impl Drop for Owner {
        fn drop(&mut self) {
            let finished = ntcp_mux_thread_fini();
            if !std::thread::panicking() {
                assert_eq!(finished, 0);
            }
        }
    }
    // No owner leaves the flows while another may still hand it packets.
    // A panic disconnects its channel and releases the other waiters as
    // the scope unwinds. A Barrier would wait forever for the missing owner.
    std::thread::scope(|s| {
        let mut owners = Vec::new();
        for (owner, body) in bodies.into_iter().enumerate() {
            let (done_tx, done_rx) = channel();
            let (leave_tx, leave_rx) = channel();
            owners.push((done_rx, leave_tx));
            s.spawn(move || {
                assert_eq!(ntcp_mux_thread_init(owner as i32), 0);
                let _owner = Owner;
                body();
                done_tx.send(()).unwrap();
                leave_rx.recv().unwrap();
            });
        }
        for (done, _) in &owners {
            done.recv().unwrap();
        }
        for (_, leave) in owners {
            leave.send(()).unwrap();
        }
    });
}

#[test]
fn owners_on_one_address_each_accept_the_flows_they_own() {
    const OWNERS: usize = 4;
    const CONNECTIONS: usize = 32;
    const PORT: u16 = 7100;
    let path = status_path("shared");
    let config = shared(OWNERS, CONNECTIONS, &path);
    let listening = Barrier::new(OWNERS + 1);
    let accepted = std::sync::atomic::AtomicUsize::new(0);
    let finished = std::sync::atomic::AtomicBool::new(false);
    let per_owner: Vec<std::sync::atomic::AtomicUsize> = (0..OWNERS)
        .map(|_| std::sync::atomic::AtomicUsize::new(0))
        .collect();
    let mut bodies: Vec<Box<dyn FnOnce() + Send + '_>> = Vec::new();
    for owner in 0..OWNERS {
        let (listening, accepted, finished, mine) =
            (&listening, &accepted, &finished, &per_owner[owner]);
        let path = &path;
        bodies.push(Box::new(move || {
            // Not listening yet: the address does not serve the port.
            assert_eq!(
                status(path)["members"][owner]["listening"],
                serde_json::json!([])
            );
            let fd = tcp_socket(libc::SOCK_NONBLOCK);
            assert_eq!(bind(fd, Ipv4Addr::UNSPECIFIED, PORT), 0);
            assert_eq!(ntcp_mux_listen(fd, 16), 0);
            listening.wait();
            let mut connections = Vec::new();
            let start = Instant::now();
            // Every owner keeps driving until the peer is done: owner 0's
            // link carries every owner's flows.
            while !finished.load(std::sync::atomic::Ordering::Acquire) {
                let (new, (peer, _)) = accept(fd, libc::SOCK_NONBLOCK);
                if new >= 0 {
                    assert_eq!(peer, B);
                    assert_eq!(name(new, false), (A, PORT));
                    connections.push(new);
                    mine.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    accepted.fetch_add(1, std::sync::atomic::Ordering::Release);
                } else {
                    assert_eq!(new, -libc::EAGAIN);
                }
                for &c in &connections {
                    let mut byte = [0u8; 1];
                    if read(c, &mut byte) == 1 {
                        assert_eq!(write(c, &byte), 1);
                    }
                }
                assert_eq!(ntcp_mux_sync(), 0);
                assert!(start.elapsed() < PATIENCE, "owner {owner} waited too long");
            }
            for c in connections {
                assert_eq!(ntcp_mux_close(c), 0);
            }
            assert_eq!(ntcp_mux_close(fd), 0);
        }));
    }
    let (listening, accepted, finished, path_ref) = (&listening, &accepted, &finished, &path);
    bodies.push(Box::new(move || {
        listening.wait();
        // Every owner listens: the status file says so.
        let now = status(path_ref);
        for owner in 0..OWNERS {
            assert_eq!(now["members"][owner]["state"], "running");
            assert_eq!(
                now["members"][owner]["listening"],
                serde_json::json!([PORT])
            );
            assert_eq!(
                now["members"][owner]["backlogs"],
                serde_json::json!({PORT.to_string(): 16})
            );
        }
        assert_eq!(now["members"][OWNERS]["address"], "198.18.0.2");
        let fds: Vec<i32> = (0..CONNECTIONS)
            .map(|i| {
                let fd = tcp_socket(0);
                assert_eq!(connect(fd, A, PORT), 0, "connection {i}");
                fd
            })
            .collect();
        for (i, &fd) in fds.iter().enumerate() {
            assert_eq!(write(fd, &[i as u8]), 1);
            assert_eq!(read_exact(fd, 1), [i as u8]);
        }
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::Acquire),
            CONNECTIONS
        );
        for fd in fds {
            assert_eq!(ntcp_mux_close(fd), 0);
        }
        // The FINs leave, and the peer sends nothing more: it drives no
        // more until it stops. Owner 0 takes in what is on its link and
        // hands the other owners their packets; once the counters settle,
        // every owner took in every packet handed to it. Their counters
        // after they stop need not show it: a packet handed to an owner
        // that already stopped stays in its inbox.
        assert_eq!(ntcp_mux_sync(), 0);
        let counters = settled(path_ref, OWNERS);
        let count = |owner: usize, name: &str| counters[owner][name].as_u64().unwrap();
        // A snapshot on the loopback link reads no port either.
        for owner in 0..OWNERS {
            for name in ["rx_nombuf", "rx_missed", "rx_missed_unmeasured"] {
                assert_eq!(counters[owner].get(name), None, "{owner} {name}");
            }
            assert_eq!(count(owner, "tx_nombuf"), 0, "{owner}");
        }
        let handed = count(0, "handed_off");
        let received: u64 = (1..OWNERS).map(|o| count(o, "handoffs_received")).sum();
        assert!(handed > 0, "{counters:?}");
        assert_eq!(received, handed, "{counters:?}");
        for owner in 0..OWNERS {
            assert_eq!(count(owner, "handoffs_dropped"), 0, "{counters:?}");
        }
        finished.store(true, std::sync::atomic::Ordering::Release);
    }));
    owners_config("shared", &config, bodies);
    let shares: Vec<usize> = per_owner
        .iter()
        .map(|n| n.load(std::sync::atomic::Ordering::Relaxed))
        .collect();
    assert_eq!(shares.iter().sum::<usize>(), CONNECTIONS);
    assert!(
        shares.iter().filter(|&&n| n > 0).count() > 1,
        "one owner took every connection: {shares:?}"
    );
    let end = status(&path);
    assert_eq!(end["schema"], "ntcp-mux-status-v5");
    assert_eq!(
        (end["owners"].as_u64(), end["threads"].as_u64()),
        (Some(4), Some(5))
    );
    assert_eq!(end["steering"]["mode"], "loopback");
    // The loopback link segments nothing, and the shim asks it for nothing.
    assert_eq!(
        end["tso"],
        serde_json::json!({"requested": false, "active": false})
    );
    // Nor can ntcp's fast path run on it: no owner's Network supports it.
    assert_eq!(
        end["fast_path"],
        serde_json::json!({"supported": false, "active": false})
    );
    // Nor does it verify or complete TCP checksums: ntcp does in software.
    assert_eq!(
        end["checksum_offload"],
        serde_json::json!({"requested": false, "rx": false, "tx": false})
    );
    // No port, no mbuf pools and no EAL.
    assert_eq!(end["port"], serde_json::Value::Null);
    assert_eq!(end["mbufs_per_queue"], serde_json::Value::Null);
    assert_eq!(end["eal_args"], serde_json::Value::Null);
    assert_eq!(end["driver"], serde_json::Value::Null);
    assert_eq!(end["build"]["debug_assertions"], cfg!(debug_assertions));
    // The retired flush mode is not named.
    assert_eq!(end.get("flush"), None);
    assert_eq!(end["lcores"], "main");
    assert_eq!(end["autocorking"], true);
    // The timer wheel is named, not left to ntcp's default: Datacenter's
    // geometry in nanoseconds, as ntcp resolves it. Since ntcp 9ec0cd9 that
    // is Internet's: a 1024 ns tick, 64 slots, 13 levels, 63 << 46 ns.
    let g = ntcp::TimerWheel::Datacenter
        .geometry(1_000_000_000)
        .unwrap();
    assert_eq!(
        end["timer_wheel"],
        serde_json::json!({"preset": "datacenter", "tick_ns": g.tick, "slots": g.slots,
                           "levels": g.levels, "coverage_ns": g.coverage})
    );
    assert_eq!(end["timer_wheel"]["tick_ns"], 1024);
    assert_eq!(end["timer_wheel"]["slots"], 64);
    assert_eq!(end["timer_wheel"]["levels"], 13);
    assert_eq!(end["timer_wheel"]["coverage_ns"], 63u64 << 46);
    let members = end["members"].as_array().unwrap();
    assert_eq!(members.len(), OWNERS + 1);
    // No test's cap: each owner's limit is ntcp's for its connections
    // with the 4 MiB to send and 32 MiB received that ntcp tunes up to, and
    // twice its inbox and batch (lib.rs Group::share); pressure ends at 1/2
    // of it and begins at 2/3.
    assert_eq!(
        (&end["memory_bytes"], &end["memory_source"]),
        (&serde_json::Value::Null, &serde_json::json!("ntcp"))
    );
    let limit = ntcp_native::NetworkConfig::memory_for(1500, CONNECTIONS, 4 << 20, 32 << 20, &Link);
    let own = |inbox: u64| limit.unwrap() as u64 + 2 * (inbox + (1 << 20));
    let max = own(1025 * 1500);
    assert_eq!(
        end["buffer_memory"],
        serde_json::json!({"low": max / 2, "pressure": max / 3 * 2 + max % 3 * 2 / 3, "max": max,
                           "batch_bytes": 1 << 20})
    );
    assert!(max > 0);
    let counter = |m: &serde_json::Value, name: &str| m["counters"][name].as_u64().unwrap();
    for (owner, member) in members.iter().enumerate() {
        assert_eq!(member["state"], "finished", "{owner}");
        // The loopback link has no port: its device counters are unread,
        // left out rather than 0 (no device read, no error), and no queue
        // pool to run short of.
        for name in [
            "rx_nombuf",
            "rx_missed",
            "rx_missed_unmeasured",
            "device_counters_error",
        ] {
            assert_eq!(member["counters"].get(name), None, "{owner} {name}");
        }
        assert_eq!(counter(member, "tx_nombuf"), 0, "{owner}");
        // Each owner, the peer too, has the limit of its own connections;
        // the peer, the one member of its group, has no inbox.
        let budget = if owner == OWNERS { own(0) } else { max };
        assert_eq!(member["max_buffer_bytes"].as_u64(), Some(budget), "{owner}");
        let floor = member["buffer_floor"].as_u64().unwrap();
        assert!(0 < floor && floor <= budget, "{owner}");
        assert_eq!(
            member["tcp_segmentation"],
            serde_json::Value::Null,
            "{owner}"
        );
        // The loopback link has no device frame budget, so neither
        // received-frame counter advances.
        assert_eq!(
            member["rx_frame_budget"],
            serde_json::Value::Null,
            "{owner}"
        );
        for name in ["rx_frames_held", "rx_frames_copied"] {
            assert_eq!(counter(member, name), 0, "{owner} {name}");
        }
        // TCP alone between the owners: no ICMP message originated, none
        // dropped, unsent, refused or rate limited.
        for name in [
            "icmp_echo_replies",
            "icmp_errors",
            "icmp_dropped",
            "icmp_unauthorized_routes",
            "icmp_unsent",
            "icmp_rate_limited_global",
            "icmp_rate_limited_host",
        ] {
            assert_eq!(counter(member, name), 0, "{owner} {name}");
        }
        // ntcp's NetworkConfig::new sizes, which the shim keeps: send limits
        // autotuned up to 4 MiB, receive rings up to 32 MiB (wscale 10).
        assert_eq!(
            member["buffers"],
            serde_json::json!({
                "send": {"min": 4096, "initial": 65536, "max": 4194304, "tuned": true},
                "receive": {"min": 4096, "initial": 65536, "max": 33554432, "tuned": true},
                "window_scale": 10}),
            "{owner}"
        );
        assert_eq!(counter(member, "segmented"), 0, "{owner}");
        assert_eq!(counter(member, "time_wait_overflows"), 0, "{owner}");
        assert_eq!(member["listening"], serde_json::json!([]), "{owner}");
        assert_eq!(member["backlogs"], serde_json::json!({}), "{owner}");
        assert_eq!(counter(member, "listen_drops"), 0, "{owner}");
        // Every owner listened before the first SYN: none was redirected.
        assert_eq!(counter(member, "redirected"), 0, "{owner}");
        assert_eq!(counter(member, "redirects_dropped"), 0, "{owner}");
        assert_eq!(counter(member, "memory_throttled_writes"), 0, "{owner}");
        // Every frame on the link is ntcp's own, checksummed in software.
        assert_eq!(counter(member, "tcp_checksum_errors"), 0, "{owner}");
        assert_eq!(counter(member, "ip_header_errors"), 0, "{owner}");
        // Every discard by reason, which discarded sums; the drop feed stays off.
        let drops = member["counters"]["drops"].as_object().unwrap();
        assert!(drops.contains_key("NO_SOCKET") && drops.contains_key("TCP_RESET"));
        assert_eq!(
            drops.values().map(|v| v.as_u64().unwrap()).sum::<u64>(),
            counter(member, "discarded"),
            "{owner}"
        );
        assert_eq!(counter(member, "drop_events_lost"), 0, "{owner}");
        for name in [
            "retransmitted_segments",
            "timeout_retransmitted_segments",
            "timeouts",
            "reno_failures",
            "sack_failures",
            "reno_recovery_failures",
            "sack_recovery_failures",
            "loss_failures",
            "loss_probes",
            "loss_probe_recoveries",
            "sack_recoveries",
            "reno_recoveries",
            "dsack_received",
        ] {
            assert!(member["counters"][name].is_u64(), "{owner} {name}");
        }
        assert_eq!(
            member["refusals"],
            serde_json::json!({"emfile": 0, "enomem": 0, "eaddrnotavail": 0})
        );
    }
    // The peer sends everything to owner 0, which hands the other owners'
    // flows to them (the settled counters show they took every one in);
    // they hand nothing back.
    for owner in 0..OWNERS {
        assert!(members[owner]["snapshot"]["token"].is_string(), "{owner}");
    }
    assert_eq!(members[OWNERS]["snapshot"], serde_json::Value::Null);
    for owner in 1..OWNERS {
        assert_eq!(counter(&members[owner], "handed_off"), 0, "{owner}");
    }
    std::fs::remove_file(&path).unwrap();
}

/// epoll_wait as `epoll_wait_max`, noting how many events it returned.
fn counted_wait(waits: &mut Vec<usize>, epfd: i32, max: usize, timeout_ms: i32) -> Vec<(u32, u64)> {
    let ready = epoll_wait_max(epfd, max, timeout_ms);
    waits.push(ready.len());
    ready
}

/// The status file's bucket of an epoll_wait that returned `events` events.
fn event_bucket(events: usize) -> &'static str {
    match events {
        1 => "1",
        2 => "2",
        3 => "3",
        4 => "4",
        5..=8 => "5-8",
        9..=16 => "9-16",
        _ => "17+",
    }
}

#[test]
fn the_shim_defers_no_write_and_counts_the_events_of_each_epoll_wait() {
    const CONNECTIONS: usize = 6;
    const LISTENER: u64 = 100;
    let path = status_path("shim");
    let config = shared(1, 8, &path);
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    let (waits_tx, waits_rx) = channel();
    owners_config(
        "shim",
        &config,
        vec![
            Box::new(move || {
                let mut waits = Vec::new();
                let listener = tcp_socket(libc::SOCK_NONBLOCK);
                assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, 7102), 0);
                assert_eq!(ntcp_mux_listen(listener, 16), 0);
                let epfd = ntcp_mux_epoll_create();
                assert!(epfd >= 0);
                assert_eq!(
                    epoll_ctl(epfd, libc::EPOLL_CTL_ADD, listener, EPOLLIN, LISTENER),
                    0
                );
                ready_tx.send(()).unwrap();
                // Accept every connection and read the byte that names it.
                let mut accepted = Vec::new();
                let mut by_byte = [None; CONNECTIONS];
                let start = Instant::now();
                while by_byte.iter().any(Option::is_none) {
                    for (_, data) in counted_wait(&mut waits, epfd, 16, 100) {
                        if data == LISTENER {
                            loop {
                                let (new, _) = accept(listener, libc::SOCK_NONBLOCK);
                                if new == -libc::EAGAIN {
                                    break;
                                }
                                assert!(new >= 0, "accept: {new}");
                                let index = accepted.len() as u64;
                                assert_eq!(
                                    epoll_ctl(epfd, libc::EPOLL_CTL_ADD, new, EPOLLIN, index),
                                    0
                                );
                                accepted.push(new);
                            }
                        } else {
                            let fd = accepted[data as usize];
                            let mut byte = [0u8; 1];
                            assert_eq!(read(fd, &mut byte), 1);
                            by_byte[usize::from(byte[0])] = Some(fd);
                        }
                    }
                    assert!(start.elapsed() < PATIENCE, "connections {by_byte:?}");
                }
                let [Some(zero), Some(one), ..] = by_byte else {
                    unreachable!()
                };
                // Rounds of writes, each write call pushed,
                // whatever follows (epoll_wait, sync, close).
                assert_eq!(write(zero, b"1"), 1);
                assert_eq!(write(one, b"2"), 1);
                assert!(counted_wait(&mut waits, epfd, 16, 0).is_empty());
                assert_eq!(write(zero, b"3"), 1);
                assert_eq!(write(one, b"4"), 1);
                assert_eq!(write(zero, b"5"), 1);
                assert_eq!(ntcp_mux_sync(), 0);
                assert_eq!(write(zero, b"6"), 1);
                assert_eq!(ntcp_mux_sync(), 0);
                assert_eq!(write(zero, b"7"), 1);
                assert_eq!(write(one, b"8"), 1);
                assert_eq!(ntcp_mux_close(zero), 0);
                // Every connection left writable at once: one wait returns
                // all five, and one of at most three returns three.
                for (index, &fd) in accepted.iter().enumerate() {
                    if fd != zero {
                        assert_eq!(
                            epoll_ctl(epfd, libc::EPOLL_CTL_MOD, fd, EPOLLOUT, index as u64),
                            0
                        );
                    }
                }
                assert_eq!(counted_wait(&mut waits, epfd, 16, 0).len(), CONNECTIONS - 1);
                assert_eq!(counted_wait(&mut waits, epfd, 3, 0).len(), 3);
                pump(&done_rx);
                for fd in accepted.into_iter().filter(|&fd| fd != zero) {
                    assert_eq!(ntcp_mux_close(fd), 0);
                }
                assert_eq!(ntcp_mux_close(listener), 0);
                assert_eq!(ntcp_mux_close(epfd), 0);
                waits_tx.send(waits).unwrap();
            }),
            Box::new(move || {
                ready_rx.recv().unwrap();
                let fds: Vec<i32> = (0..CONNECTIONS)
                    .map(|i| {
                        let fd = tcp_socket(0);
                        assert_eq!(connect(fd, A, 7102), 0, "connection {i}");
                        assert_eq!(write(fd, &[i as u8]), 1);
                        fd
                    })
                    .collect();
                assert_eq!(read_exact(fds[0], 5), b"13567");
                assert_eq!(read_exact(fds[1], 3), b"248");
                for fd in fds {
                    assert_eq!(ntcp_mux_close(fd), 0);
                }
                done_tx.send(()).unwrap();
            }),
        ],
    );
    let waits = waits_rx.recv().unwrap();
    let mut events_per_wait = serde_json::Map::new();
    for bucket in ["1", "2", "3", "4", "5-8", "9-16", "17+"] {
        let count = waits
            .iter()
            .filter(|&&n| n > 0 && event_bucket(n) == bucket)
            .count();
        events_per_wait.insert(bucket.into(), count.into());
    }
    let end = status(&path);
    let shim = &end["members"][0]["shim"];
    assert!(
        shim["spin_ns"].as_u64().unwrap() <= shim["wait_ns"].as_u64().unwrap(),
        "{shim}"
    );
    // Each drive reads the clock, and each epoll_wait reads it for its
    // drives alone, at least one service drive each.
    let count = |name: &str| shim[name].as_u64().unwrap();
    assert!(
        count("clock_reads") >= count("drives_flush") + count("drives_service"),
        "{shim}"
    );
    assert!(
        count("drives_service") >= count("epoll_waits") + count("empty_epoll_waits"),
        "{shim}"
    );
    let mut counts = shim.clone();
    for timed in [
        "wait_ns",
        "spin_ns",
        "clock_reads",
        "drives_flush",
        "drives_service",
        "polls_empty",
        "received_per_drive",
        "transmitted_per_flush_drive",
        "transmitted_per_service_drive",
        "run_ns",
    ] {
        counts.as_object_mut().unwrap().remove(timed);
    }
    // Every drive that returned a report, by the frames it transmitted.
    let drives = |name: &str| -> u64 {
        shim[name]
            .as_object()
            .unwrap()
            .values()
            .map(|v| v.as_u64().unwrap())
            .sum()
    };
    assert_eq!(drives("transmitted_per_flush_drive"), count("drives_flush"));
    assert_eq!(
        drives("transmitted_per_service_drive"),
        count("drives_service")
    );
    // The eight one-byte writes, one slice each, and no other.
    for (histogram, bucket) in [("write_bytes", "1-1"), ("write_slices", "1")] {
        let taken = counts.as_object_mut().unwrap().remove(histogram).unwrap();
        let taken = taken.as_object().unwrap();
        assert_eq!(taken[bucket], 8, "{histogram}");
        assert_eq!(
            taken.values().map(|v| v.as_u64().unwrap()).sum::<u64>(),
            8,
            "{histogram}"
        );
    }
    assert_eq!(
        counts,
        serde_json::json!({
            "epoll_waits": waits.iter().filter(|&&n| n > 0).count(),
            "empty_epoll_waits": waits.iter().filter(|&&n| n == 0).count(),
            "events_per_wait": events_per_wait,
            "aborts": 0,
            "send_buffer_locks": 0,
            "receive_buffer_locks": 0,
            "buffer_refusals": 0,
            // No output was reserved.
            "readable_after_flush_only": 0,
            "accepted_nodelay": 0,
            "accepted_nagle": 6,
            "connected_nodelay": 0,
            "connected_nagle": 0,
            "nodelay_calls": 0,
            "nodelay_failures": 0,
            "connections": {"open": 0, "nagle": 0, "listed": []},
        }),
        "waits {waits:?}"
    );
    assert!(shim["events_per_wait"]["5-8"].as_u64().unwrap() >= 1);
    assert!(shim["events_per_wait"]["3"].as_u64().unwrap() >= 1);
    assert!(shim["empty_epoll_waits"].as_u64().unwrap() >= 1);
    // The peer waited in no epoll_wait.
    assert_eq!(end["members"][1]["shim"]["epoll_waits"], 0);
    assert_eq!(end["members"][1]["shim"]["empty_epoll_waits"], 0);
    std::fs::remove_file(&path).unwrap();
}

/// This owner thread's (owner `owner`'s) counters from a counter snapshot
/// `token` of the status file at `path` it answers itself, syncing until its
/// answer is there.
fn own_counters(path: &std::path::Path, owner: usize, token: &str) -> serde_json::Value {
    let request = format!("{}.snapshot", path.display());
    std::fs::write(format!("{request}.tmp"), token).unwrap();
    std::fs::rename(format!("{request}.tmp"), &request).unwrap();
    let start = Instant::now();
    loop {
        assert_eq!(ntcp_mux_sync(), 0);
        let now = status(path);
        let snapshot = &now["members"][owner]["snapshot"];
        if snapshot["token"] == token {
            std::fs::remove_file(&request).unwrap();
            return snapshot["counters"].clone();
        }
        assert!(start.elapsed() < PATIENCE, "unanswered snapshot: {now}");
    }
}

/// Owners 0 and 1's counters from a counter snapshot `token` of the status
/// file at `path`, asked for by owner 0, which syncs until both answered
/// (owner 1 must be driving).
fn both_counters(path: &std::path::Path, token: &str) -> [serde_json::Value; 2] {
    let request = format!("{}.snapshot", path.display());
    std::fs::write(format!("{request}.tmp"), token).unwrap();
    std::fs::rename(format!("{request}.tmp"), &request).unwrap();
    let start = Instant::now();
    loop {
        assert_eq!(ntcp_mux_sync(), 0);
        let now = status(path);
        let members = &now["members"];
        if (0..2).all(|o| members[o]["snapshot"]["token"] == token) {
            std::fs::remove_file(&request).unwrap();
            return [0, 1].map(|o| members[o]["snapshot"]["counters"].clone());
        }
        assert!(start.elapsed() < PATIENCE, "unanswered snapshot: {now}");
    }
}

/// An inotify watch of a directory for files closed after reading
/// (IN_CLOSE_NOWRITE) and renamed into it (IN_MOVED_TO).
struct DirectoryWatch(std::os::fd::OwnedFd);

impl DirectoryWatch {
    fn new(directory: &std::path::Path) -> Self {
        use std::os::fd::FromRawFd;
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: no pointers.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: a descriptor inotify_init1 just returned, owned here alone.
        let watch = Self(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) });
        let path = CString::new(directory.as_os_str().as_bytes()).unwrap();
        let mask = libc::IN_CLOSE_NOWRITE | libc::IN_MOVED_TO;
        // SAFETY: a valid descriptor and NUL-terminated path.
        let added = unsafe { libc::inotify_add_watch(fd, path.as_ptr(), mask) };
        assert!(added >= 0, "{}", std::io::Error::last_os_error());
        watch
    }

    /// Wait, at most until `deadline`, for an event of `mask` on the file
    /// `name` of the directory; whether one came.
    fn wait(&self, name: &std::ffi::OsStr, mask: u32, deadline: Instant) -> bool {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;
        const HEADER: usize = size_of::<libc::inotify_event>();
        #[repr(C, align(8))]
        struct Buffer([u8; 4096]);
        let mut buffer = Buffer([0; 4096]);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            let mut fd = libc::pollfd {
                fd: self.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: polls one descriptor of `fd`, which outlives the call.
            let ready = unsafe { libc::poll(&mut fd, 1, left.as_millis().max(1) as i32) };
            assert!(ready >= 0, "{}", std::io::Error::last_os_error());
            if ready == 0 {
                return false;
            }
            // SAFETY: reads into `buffer`, which outlives the call.
            let n = unsafe {
                libc::read(
                    self.0.as_raw_fd(),
                    buffer.0.as_mut_ptr().cast(),
                    buffer.0.len(),
                )
            };
            assert!(n > 0, "{}", std::io::Error::last_os_error());
            let (n, mut at, mut found) = (n as usize, 0, false);
            while at + HEADER <= n {
                // SAFETY: the kernel wrote a whole event at `at`, aligned.
                let event = unsafe { &*buffer.0.as_ptr().add(at).cast::<libc::inotify_event>() };
                let len = event.len as usize;
                let named = &buffer.0[at + HEADER..at + HEADER + len];
                let named = &named[..named.iter().position(|&b| b == 0).unwrap_or(len)];
                found |= event.mask & mask != 0 && named == name.as_bytes();
                at += HEADER + len;
            }
            if found {
                return true;
            }
        }
    }
}

/// Once the writer has told the owners of the request (it closes the
/// request file then), drive them once and wait for their answers. If
/// one answers late the writer may publish the answers separately.
fn sync_snapshot(
    path: &std::path::Path,
    token: &str,
    owners: &[usize],
    sync: impl FnOnce(),
) -> serde_json::Value {
    let request = std::path::PathBuf::from(format!("{}.snapshot", path.display()));
    let directory = DirectoryWatch::new(path.parent().unwrap());
    std::fs::write(format!("{}.tmp", request.display()), token).unwrap();
    std::fs::rename(format!("{}.tmp", request.display()), &request).unwrap();
    let deadline = Instant::now() + PATIENCE;
    assert!(
        directory.wait(
            request.file_name().unwrap(),
            libc::IN_CLOSE_NOWRITE,
            deadline
        ),
        "the status writer did not read the request {token}"
    );
    sync();
    loop {
        assert!(
            directory.wait(path.file_name().unwrap(), libc::IN_MOVED_TO, deadline),
            "unanswered snapshot: {token}"
        );
        let now = status(path);
        if owners
            .iter()
            .all(|&owner| now["members"][owner]["snapshot"]["token"] == token)
        {
            std::fs::remove_file(&request).unwrap();
            return now;
        }
    }
}

/// This owner's shim counts before and after the sync that answers the
/// snapshot (one service drive and its clock read), without the empty
/// polls, which the sync's are not told apart from.
fn own_shim(
    path: &std::path::Path,
    owner: usize,
    token: &str,
) -> (serde_json::Value, serde_json::Value) {
    let now = sync_snapshot(path, token, &[owner], || assert_eq!(ntcp_mux_sync(), 0));
    let mut after = now["members"][owner]["snapshot"]["shim"].clone();
    after.as_object_mut().unwrap().remove("polls_empty");
    let mut before = after.clone();
    for synced in ["drives_service", "clock_reads"] {
        before[synced] = (after[synced].as_u64().unwrap() - 1).into();
    }
    (before, after)
}

/// The growth of each count of shim counts `before` to `after`, nested
/// ones (events_per_wait) alike; "connections" is no count.
fn shim_growth(before: &serde_json::Value, after: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match (before, after) {
        (Value::Object(old), Value::Object(new)) => {
            assert_eq!(
                old.keys().collect::<Vec<_>>(),
                new.keys().collect::<Vec<_>>()
            );
            Value::Object(
                new.iter()
                    .filter(|(k, _)| k.as_str() != "connections")
                    .map(|(k, v)| (k.clone(), shim_growth(&old[k], v)))
                    .collect(),
            )
        }
        (old, new) => Value::from(new.as_u64().unwrap() - old.as_u64().unwrap()),
    }
}

#[test]
fn the_shim_counts_the_time_and_the_drives_of_each_epoll_wait() {
    const LISTENER: u64 = 100;
    let path = status_path("spin");
    let config = shared(1, 8, &path);
    let (ready_tx, ready_rx) = channel();
    let (go_tx, go_rx) = channel();
    let (sent_tx, sent_rx) = channel();
    let (replied_tx, replied_rx) = channel();
    let (done_tx, done_rx) = channel();
    let (phases_tx, phases_rx) = channel();
    let status_file = path.clone();
    owners_config(
        "spin",
        &config,
        vec![
            Box::new(move || {
                let path = status_file;
                let listener = tcp_socket(libc::SOCK_NONBLOCK);
                assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, 7106), 0);
                assert_eq!(ntcp_mux_listen(listener, 16), 0);
                let epfd = ntcp_mux_epoll_create();
                assert!(epfd >= 0);
                assert_eq!(
                    epoll_ctl(epfd, libc::EPOLL_CTL_ADD, listener, EPOLLIN, LISTENER),
                    0
                );
                ready_tx.send(()).unwrap();
                let mut accepted = Vec::new();
                let start = Instant::now();
                while accepted.len() < 2 {
                    if !epoll_wait(epfd, 100).is_empty() {
                        loop {
                            let (new, _) = accept(listener, libc::SOCK_NONBLOCK);
                            if new == -libc::EAGAIN {
                                break;
                            }
                            assert!(new >= 0, "accept: {new}");
                            accepted.push(new);
                        }
                    }
                    assert!(start.elapsed() < PATIENCE, "accepted {accepted:?}");
                }
                assert_eq!(accepted.len(), 2);
                for (index, &fd) in accepted.iter().enumerate() {
                    assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
                    assert_eq!(
                        epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, EPOLLIN, index as u64),
                        0
                    );
                }
                // Idle: nothing arrives while a timed wait waits.
                let idle = own_shim(&path, 0, "idle");
                let start = Instant::now();
                assert!(epoll_wait(epfd, 50).is_empty());
                let elapsed = start.elapsed().as_nanos() as u64;
                let ready = own_shim(&path, 0, "ready");
                // Both requests are in before the wait: its first drive
                // receives them.
                go_tx.send(()).unwrap();
                sent_rx.recv().unwrap();
                let found = epoll_wait(epfd, 1000);
                assert_eq!(found.len(), 2, "{found:?}");
                let woken = own_shim(&path, 0, "woken");
                // A reply each, each write call pushed at once.
                for ((_, index), reply) in found.into_iter().zip([b"A", b"B"]) {
                    let fd = accepted[index as usize];
                    let mut byte = [0; 1];
                    assert_eq!(read(fd, &mut byte), 1);
                    assert_eq!(write(fd, reply), 1);
                }
                assert!(epoll_wait(epfd, 0).is_empty());
                let replied = own_shim(&path, 0, "replied");
                replied_tx.send(()).unwrap();
                pump(&done_rx);
                for fd in accepted {
                    assert_eq!(ntcp_mux_close(fd), 0);
                }
                assert_eq!(ntcp_mux_close(listener), 0);
                assert_eq!(ntcp_mux_close(epfd), 0);
                phases_tx
                    .send((idle, ready, woken, replied, elapsed))
                    .unwrap();
            }),
            Box::new(move || {
                ready_rx.recv().unwrap();
                let fds: Vec<i32> = (0..2)
                    .map(|i| {
                        let fd = tcp_socket(0);
                        assert_eq!(connect(fd, A, 7106), 0, "connection {i}");
                        fd
                    })
                    .collect();
                go_rx.recv().unwrap();
                assert_eq!(write(fds[0], b"a"), 1);
                assert_eq!(write(fds[1], b"b"), 1);
                assert_eq!(ntcp_mux_sync(), 0);
                sent_tx.send(()).unwrap();
                replied_rx.recv().unwrap();
                let mut replies = [read_exact(fds[0], 1), read_exact(fds[1], 1)].concat();
                replies.sort_unstable();
                assert_eq!(replies, b"AB");
                for fd in fds {
                    assert_eq!(ntcp_mux_close(fd), 0);
                }
                done_tx.send(()).unwrap();
            }),
        ],
    );
    let (idle, ready, woken, replied, elapsed) = phases_rx.recv().unwrap();
    let count = |v: &serde_json::Value, name: &str| v[name].as_u64().unwrap();
    // The idle wait spun from its first drive to its timeout, sleeping on
    // the link between its drives.
    let grown = shim_growth(&idle.1, &ready.0);
    assert_eq!(count(&grown, "empty_epoll_waits"), 1, "{grown}");
    assert_eq!(count(&grown, "epoll_waits"), 0, "{grown}");
    assert!(count(&grown, "wait_ns") >= 50_000_000, "{grown}");
    assert!(count(&grown, "wait_ns") <= elapsed, "{grown}, {elapsed} ns");
    assert!(count(&grown, "spin_ns") >= 49_000_000, "{grown}");
    assert!(
        count(&grown, "spin_ns") <= count(&grown, "wait_ns"),
        "{grown}"
    );
    assert_eq!(count(&grown, "drives_flush"), 0, "{grown}");
    assert!(count(&grown, "drives_service") >= 2, "{grown}");
    // The link has a descriptor: the owner slept through most of its spin,
    // which its thread's CPU time (run_ns) leaves out.
    assert!(
        count(&grown, "run_ns") < count(&grown, "spin_ns") / 2,
        "{grown}"
    );
    // The wake whose first drive found two events: no spin, one full
    // drive, no flush.
    let grown = shim_growth(&ready.1, &woken.0);
    assert_eq!(count(&grown, "epoll_waits"), 1, "{grown}");
    assert_eq!(grown["events_per_wait"]["2"], 1, "{grown}");
    assert_eq!(count(&grown, "empty_epoll_waits"), 0, "{grown}");
    // No time either: the wait runs from its first drive's tick, which
    // ends it.
    assert_eq!(count(&grown, "spin_ns"), 0, "{grown}");
    assert_eq!(count(&grown, "wait_ns"), 0, "{grown}");
    assert_eq!(count(&grown, "drives_service"), 1, "{grown}");
    assert_eq!(count(&grown, "drives_flush"), 0, "{grown}");
    // One clock read: that drive's, the timeout's base too, no entry's.
    assert_eq!(count(&grown, "clock_reads"), 1, "{grown}");
    // The replies: a push each (no drive, a clock read each), and the
    // epoll_wait's full drive (its drive's read).
    let grown = shim_growth(&woken.1, &replied.0);
    assert_eq!(count(&grown, "drives_flush"), 0, "{grown}");
    assert_eq!(count(&grown, "drives_service"), 1, "{grown}");
    assert_eq!(count(&grown, "clock_reads"), 3, "{grown}");
    assert_eq!(count(&grown, "empty_epoll_waits"), 1, "{grown}");
    assert!(
        count(&grown, "spin_ns") <= count(&grown, "wait_ns"),
        "{grown}"
    );
    // The peer drove in its blocking calls and syncs but waited in no
    // epoll_wait: none of that is waiting or spinning.
    let end = status(&path);
    let peer = &end["members"][1]["shim"];
    assert!(count(peer, "drives_service") > 0, "{peer}");
    assert!(count(peer, "drives_flush") > 0, "{peer}");
    assert!(count(peer, "run_ns") > 0, "{peer}");
    assert!(
        count(peer, "clock_reads") >= count(peer, "drives_service") + count(peer, "drives_flush"),
        "{peer}"
    );
    assert_eq!(
        (count(peer, "wait_ns"), count(peer, "spin_ns")),
        (0, 0),
        "{peer}"
    );
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn full_drives_are_counted_by_the_frames_they_received() {
    // 72 frames are more than a drive's receive budget of 64.
    const BURSTS: [(usize, &str); 2] = [(3, "three"), (72, "burst")];
    const CONNECTIONS: usize = 3 + 72;
    const PORT: u16 = 7107;
    let path = status_path("received");
    let config = shared(1, CONNECTIONS, &path);
    let (ready_tx, ready_rx) = channel();
    let (go_tx, go_rx) = channel();
    let (sent_tx, sent_rx) = channel();
    let (phases_tx, phases_rx) = channel();
    let status_file = path.clone();
    owners_config(
        "received",
        &config,
        vec![
            Box::new(move || {
                let path = status_file;
                let listener = tcp_socket(libc::SOCK_NONBLOCK);
                assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, PORT), 0);
                assert_eq!(ntcp_mux_listen(listener, CONNECTIONS as i32), 0);
                ready_tx.send(()).unwrap();
                // Let the peer send the whole burst before we receive it.
                // With zero resets this just drives each owner in turn.
                let take = |frames: usize| {
                    go_tx.send(Some(frames)).unwrap();
                    sent_rx.recv_timeout(PATIENCE).unwrap();
                    assert_eq!(ntcp_mux_sync(), 0);
                };
                let mut accepted = Vec::new();
                let start = Instant::now();
                while accepted.len() < CONNECTIONS {
                    let (fd, _) = accept(listener, libc::SOCK_NONBLOCK);
                    if fd == -libc::EAGAIN {
                        assert!(start.elapsed() < PATIENCE, "accepted {accepted:?}");
                        take(0);
                    } else {
                        assert!(fd >= 0, "accept: {fd}");
                        accepted.push(fd);
                    }
                }
                // Drain any duplicate handshake packets and their replies
                // before the first snapshot. Answer each on an idle link.
                take(0);
                take(0);
                let snapshot = |token| {
                    let mut now = sync_snapshot(&path, token, &[0, 1], || take(0));
                    now["members"][0]["snapshot"].take()
                };
                let mut snapshots = vec![snapshot("start"), snapshot("idle")];
                for (frames, token) in BURSTS {
                    take(frames);
                    snapshots.push(snapshot(token));
                }
                go_tx.send(None).unwrap();
                for fd in accepted {
                    assert_eq!(read(fd, &mut [0]), -(libc::ECONNRESET as isize));
                    assert_eq!(ntcp_mux_close(fd), 0);
                }
                assert_eq!(ntcp_mux_close(listener), 0);
                phases_tx.send(snapshots).unwrap();
            }),
            Box::new(move || {
                ready_rx.recv_timeout(PATIENCE).unwrap();
                let mut fds: Vec<i32> = (0..CONNECTIONS)
                    .map(|i| {
                        let fd = tcp_socket(libc::SOCK_NONBLOCK);
                        assert_eq!(set_linger(fd, 1, 0, LINGER_LEN), 0);
                        assert_eq!(connect(fd, A, PORT), -libc::EINPROGRESS, "connection {i}");
                        fd
                    })
                    .collect();
                // Each frame is a reset. Data would come again if the other
                // owner took longer than the sender's timers wait, 2 ms for a
                // loss probe; a reset is sent once, however late it is taken.
                while let Some(frames) = go_rx.recv_timeout(PATIENCE).unwrap() {
                    for fd in fds.drain(..frames) {
                        assert_eq!(ntcp_mux_close(fd), 0);
                    }
                    for _ in 0..=frames / 64 {
                        assert_eq!(ntcp_mux_sync(), 0);
                    }
                    sent_tx.send(()).unwrap();
                }
            }),
        ],
    );
    let snapshots = phases_rx.recv().unwrap();
    // Per phase: the growth of the frames ntcp received and of each bucket.
    let growth = |phase: usize| {
        let (old, new) = (&snapshots[phase - 1], &snapshots[phase]);
        let received = new["counters"]["received"].as_u64().unwrap()
            - old["counters"]["received"].as_u64().unwrap();
        (
            received,
            shim_growth(
                &old["shim"]["received_per_drive"],
                &new["shim"]["received_per_drive"],
            ),
        )
    };
    let buckets = ["0", "1", "2-3", "4-7", "8-15", "16-31", "32-64"];
    let filled = |bucket: &serde_json::Value| -> Vec<(&'static str, u64)> {
        buckets
            .iter()
            .map(|&name| (name, bucket[name].as_u64().unwrap()))
            .filter(|&(name, count)| name != "0" && count > 0)
            .collect()
    };
    // Negative control: idle syncs fill the empty bucket alone.
    let (received, idle) = growth(1);
    assert_eq!((received, filled(&idle)), (0, vec![]), "{idle}");
    assert!(idle["0"].as_u64().unwrap() >= 1, "{idle}");
    // Three frames in one drive.
    let (received, three) = growth(2);
    assert_eq!((received, filled(&three)), (3, vec![("2-3", 1)]), "{three}");
    // 72: the budget's 64 in one drive, the other 8 in the next.
    let (received, burst) = growth(3);
    assert_eq!(
        (received, filled(&burst)),
        (72, vec![("8-15", 1), ("32-64", 1)]),
        "{burst}"
    );
    // At the end, the empty polls are the empty bucket's.
    let end = status(&path);
    for member in [0, 1] {
        let shim = &end["members"][member]["shim"];
        assert_eq!(
            shim["polls_empty"], shim["received_per_drive"]["0"],
            "{shim}"
        );
    }
    std::fs::remove_file(&path).unwrap();
}

/// Owner 0 accepts two connections of the peer and, in one pass over an
/// epoll_wait that finds both writable, writes a byte to each ("1" first,
/// "2" second); then it drives no more until the peer has looked for
/// 300 ms. Returns what the peer received in those 300 ms, sorted, and the
/// status file once the owners finished. `extra`: further keys of the
/// configuration (", \"autocorking\": false"), if any.
fn a_round_of_two_writes(name: &str, port: u16, extra: &str) -> (Vec<u8>, serde_json::Value) {
    const LISTENER: u64 = 100;
    let path = status_path(name);
    let mut config = shared(1, 8, &path);
    let end = config.rfind('}').unwrap();
    config.replace_range(end.., &format!("{extra}}}"));
    let (ready_tx, ready_rx) = channel();
    let (written_tx, written_rx) = channel();
    let (checked_tx, checked_rx) = channel();
    let (flushed_tx, flushed_rx) = channel();
    let (done_tx, done_rx) = channel();
    let (window_tx, window_rx) = channel();
    owners_config(
        name,
        &config,
        vec![
            Box::new(move || {
                let listener = tcp_socket(libc::SOCK_NONBLOCK);
                assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, port), 0);
                assert_eq!(ntcp_mux_listen(listener, 16), 0);
                let epfd = ntcp_mux_epoll_create();
                assert!(epfd >= 0);
                assert_eq!(
                    epoll_ctl(epfd, libc::EPOLL_CTL_ADD, listener, EPOLLIN, LISTENER),
                    0
                );
                ready_tx.send(()).unwrap();
                let mut accepted = Vec::new();
                let start = Instant::now();
                while accepted.len() < 2 {
                    if !epoll_wait(epfd, 100).is_empty() {
                        loop {
                            let (new, _) = accept(listener, libc::SOCK_NONBLOCK);
                            if new == -libc::EAGAIN {
                                break;
                            }
                            assert!(new >= 0, "accept: {new}");
                            accepted.push(new);
                        }
                    }
                    assert!(start.elapsed() < PATIENCE, "accepted {accepted:?}");
                }
                assert_eq!(accepted.len(), 2);
                for (index, &fd) in accepted.iter().enumerate() {
                    // No Nagle: only the push or a flush decides when a byte
                    // leaves.
                    assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
                    assert_eq!(
                        epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, EPOLLOUT, index as u64),
                        0
                    );
                }
                // Both connections are ready in one pass: a write to each.
                let ready = epoll_wait(epfd, 0);
                assert_eq!(ready.len(), 2, "{ready:?}");
                for (byte, &(_, index)) in [b"1", b"2"].into_iter().zip(&ready) {
                    assert_eq!(write(accepted[index as usize], byte), 1);
                }
                written_tx.send(()).unwrap();
                // Not driving until the peer looked.
                checked_rx.recv().unwrap();
                // The next epoll_wait drives what is left.
                epoll_wait(epfd, 0);
                flushed_tx.send(()).unwrap();
                pump(&done_rx);
                for fd in accepted {
                    assert_eq!(ntcp_mux_close(fd), 0);
                }
                assert_eq!(ntcp_mux_close(listener), 0);
                assert_eq!(ntcp_mux_close(epfd), 0);
            }),
            Box::new(move || {
                ready_rx.recv().unwrap();
                let fds: Vec<i32> = (0..2)
                    .map(|i| {
                        let fd = tcp_socket(0);
                        assert_eq!(connect(fd, A, port), 0, "connection {i}");
                        assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
                        fd
                    })
                    .collect();
                pump(&written_rx);
                let mut received = Vec::new();
                let mut take = |received: &mut Vec<u8>| {
                    assert_eq!(ntcp_mux_sync(), 0);
                    for &fd in &fds {
                        let mut buffer = [0; 16];
                        match read(fd, &mut buffer) {
                            n if n > 0 => received.extend_from_slice(&buffer[..n as usize]),
                            n => assert_eq!(n, EAGAIN),
                        }
                    }
                };
                let start = Instant::now();
                while start.elapsed() < Duration::from_millis(300) {
                    take(&mut received);
                }
                let mut window = received.clone();
                window.sort_unstable();
                checked_tx.send(()).unwrap();
                pump(&flushed_rx);
                let start = Instant::now();
                while received.len() < 2 {
                    take(&mut received);
                    assert!(start.elapsed() < PATIENCE, "received {received:?}");
                }
                received.sort_unstable();
                assert_eq!(received, b"12");
                for fd in fds {
                    assert_eq!(ntcp_mux_close(fd), 0);
                }
                done_tx.send(()).unwrap();
                window_tx.send(window).unwrap();
            }),
        ],
    );
    let end = status(&path);
    std::fs::remove_file(&path).unwrap();
    (window_rx.recv().unwrap(), end)
}

#[test]
fn every_write_of_a_round_is_pushed_at_once() {
    for (name, port, extra, autocorking) in [
        ("push-default", 7104, "", true),
        ("no-autocork", 7109, r#", "autocorking": false"#, false),
    ] {
        let (window, end) = a_round_of_two_writes(name, port, extra);
        // Each write call's push sent it before the next epoll_wait; the
        // loopback link completes frames at once, so autocorking or not,
        // nothing is held.
        assert_eq!(window, b"12", "{name}");
        assert_eq!(end["autocorking"], autocorking, "{name}");
        let member = &end["members"][0];
        assert_eq!(member["counters"]["autocorked"], 0, "{name}");
        assert!(
            member["counters"]["out_segments"].as_u64().unwrap() >= 2,
            "{name}: {member}"
        );
    }
}

#[test]
fn a_refusal_for_room_is_counted_in_the_status_file() {
    let path = status_path("refusal");
    let config = shared(1, 1, &path);
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    owners_config(
        "refusal",
        &config,
        vec![
            Box::new(move || {
                let fd = dial(7101, &ready_rx);
                // One connection fills the table.
                let second = tcp_socket(0);
                assert_eq!(connect(second, B, 7101), -libc::EMFILE);
                done_tx.send(()).unwrap();
                assert_eq!(ntcp_mux_close(fd), 0);
            }),
            Box::new(move || {
                let fd = tcp_socket(0);
                assert_eq!(bind(fd, B, 7101), 0);
                assert_eq!(ntcp_mux_listen(fd, 4), 0);
                ready_tx.send(()).unwrap();
                let (new, _) = accept(fd, 0);
                assert!(new >= 0);
                pump(&done_rx);
            }),
        ],
    );
    let end = status(&path);
    assert_eq!(end["members"][0]["refusals"]["emfile"], 1);
    assert_eq!(end["members"][1]["refusals"]["emfile"], 0);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn listen_clamps_its_backlog_as_linux_and_the_status_file_names_it() {
    // (port, listen()'s backlog, ntcp's) under max_connections 5000: as
    // Linux's __sys_listen, the backlog compared as unsigned against
    // somaxconn (4096), then max_connections.
    const BACKLOGS: [(u16, i32, u64); 5] = [
        (7120, 0, 0),
        (7121, 16, 16),
        (7122, 4097, 4096),
        (7123, -1, 4096),
        (7124, i32::MIN, 4096),
    ];
    let path = status_path("backlog");
    let config = shared(1, 5000, &path);
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    let path_ref = &path;
    owners_config(
        "backlog",
        &config,
        vec![
            Box::new(move || {
                let listeners: Vec<i32> = BACKLOGS
                    .iter()
                    .map(|&(port, backlog, _)| {
                        let fd = tcp_socket(0);
                        assert_eq!(bind(fd, Ipv4Addr::UNSPECIFIED, port), 0);
                        assert_eq!(ntcp_mux_listen(fd, backlog), 0, "{port}");
                        fd
                    })
                    .collect();
                let member = &status(path_ref)["members"][0];
                let expected: serde_json::Map<String, serde_json::Value> = BACKLOGS
                    .iter()
                    .map(|&(port, _, took)| (port.to_string(), took.into()))
                    .collect();
                assert_eq!(member["backlogs"], serde_json::Value::Object(expected));
                ready_tx.send(()).unwrap();
                // A backlog of 0 still accepts a connection.
                let (fd, (ip, _)) = accept(listeners[0], 0);
                assert!(fd >= 0, "accept: {fd}");
                assert_eq!(ip, B);
                assert_eq!(read_exact(fd, 1), [7]);
                done_tx.send(()).unwrap();
                assert_eq!(ntcp_mux_close(fd), 0);
                assert_eq!(ntcp_mux_close(listeners[1]), 0);
                let member = &status(path_ref)["members"][0];
                assert_eq!(
                    member["listening"],
                    serde_json::json!([7120, 7122, 7123, 7124])
                );
                assert_eq!(
                    member["backlogs"],
                    serde_json::json!({"7120": 0, "7122": 4096, "7123": 4096, "7124": 4096})
                );
                for (i, &fd) in listeners.iter().enumerate() {
                    if i != 1 {
                        assert_eq!(ntcp_mux_close(fd), 0);
                    }
                }
            }),
            Box::new(move || {
                ready_rx.recv().unwrap();
                let fd = tcp_socket(0);
                assert_eq!(connect(fd, A, 7120), 0);
                assert_eq!(write(fd, &[7]), 1);
                pump(&done_rx);
                assert_eq!(ntcp_mux_close(fd), 0);
            }),
        ],
    );
    let end = status(&path);
    assert_eq!(end["members"][0]["backlogs"], serde_json::json!({}));
    std::fs::remove_file(&path).unwrap();
    // max_connections bounds the backlog below somaxconn.
    let path = status_path("backlog-limit");
    let config = shared(1, 8, &path);
    let path_ref = &path;
    owners_config(
        "backlog-limit",
        &config,
        vec![
            Box::new(move || {
                let listeners: Vec<i32> = [(7125, 9), (7126, -1), (7127, 8)]
                    .into_iter()
                    .map(|(port, backlog)| {
                        let fd = tcp_socket(0);
                        assert_eq!(bind(fd, Ipv4Addr::UNSPECIFIED, port), 0);
                        assert_eq!(ntcp_mux_listen(fd, backlog), 0, "{port}");
                        fd
                    })
                    .collect();
                assert_eq!(
                    status(path_ref)["members"][0]["backlogs"],
                    serde_json::json!({"7125": 8, "7126": 8, "7127": 8})
                );
                for fd in listeners {
                    assert_eq!(ntcp_mux_close(fd), 0);
                }
            }),
            Box::new(|| {}),
        ],
    );
    std::fs::remove_file(&path).unwrap();
}

fn set_linger(fd: i32, onoff: i32, seconds: i32, len: libc::socklen_t) -> i32 {
    let linger = [onoff, seconds, 0, 0];
    unsafe {
        ntcp_mux_setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            linger.as_ptr().cast(),
            len,
        )
    }
}

const LINGER_LEN: libc::socklen_t = size_of::<libc::linger>() as libc::socklen_t;

/// getsockopt(SO_LINGER) into 16 bytes of 0xa5 with `*optlen` `requested`:
/// its result, the length it reported and the bytes.
fn get_linger_bytes(fd: i32, requested: libc::socklen_t) -> (i32, libc::socklen_t, [u8; 16]) {
    let mut bytes = [0xa5u8; 16];
    let mut len = requested;
    let result = unsafe {
        ntcp_mux_getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            bytes.as_mut_ptr().cast(),
            &mut len,
        )
    };
    (result, len, bytes)
}

fn get_linger(fd: i32) -> [i32; 2] {
    let (result, len, bytes) = get_linger_bytes(fd, LINGER_LEN);
    assert_eq!((result, len), (0, LINGER_LEN));
    [
        i32::from_ne_bytes(bytes[..4].try_into().unwrap()),
        i32::from_ne_bytes(bytes[4..8].try_into().unwrap()),
    ]
}

#[test]
fn so_linger_round_trips_as_linux_keeps_it_and_a_short_optlen_is_einval() {
    pair(
        "linger-option",
        || {
            let fd = tcp_socket(0);
            assert_eq!(get_linger(fd), [0, 0]);
            assert_eq!(set_linger(fd, 1, 5, LINGER_LEN), 0);
            assert_eq!(get_linger(fd), [1, 5]);
            // Linux copies min(*optlen, sizeof(struct linger)).
            let (result, len, bytes) = get_linger_bytes(fd, 16);
            assert_eq!((result, len), (0, LINGER_LEN));
            assert_eq!(bytes[8..], [0xa5; 8]);
            let (result, len, bytes) = get_linger_bytes(fd, 4);
            assert_eq!((result, len), (0, 4));
            assert_eq!(bytes[..4], 1i32.to_ne_bytes());
            assert_eq!(bytes[4..], [0xa5; 12]);
            let (result, len, _) = get_linger_bytes(fd, u32::MAX);
            assert_eq!((result, len), (-libc::EINVAL, u32::MAX));
            let mut len = LINGER_LEN;
            let no_value = unsafe {
                ntcp_mux_getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    std::ptr::null_mut(),
                    &mut len,
                )
            };
            assert_eq!(no_value, -libc::EFAULT);
            // A short struct is refused before it is read and changes nothing.
            assert_eq!(set_linger(fd, 0, 9, 7), -libc::EINVAL);
            assert_eq!(set_linger(fd, 0, 9, 3), -libc::EINVAL);
            let null = |len| unsafe {
                ntcp_mux_setsockopt(fd, libc::SOL_SOCKET, libc::SO_LINGER, std::ptr::null(), len)
            };
            assert_eq!(null(LINGER_LEN), -libc::EFAULT);
            // Linux checks an int's length before it reads one.
            assert_eq!(null(2), -libc::EINVAL);
            assert_eq!(get_linger(fd), [1, 5]);
            // Clearing l_onoff keeps the time; a longer optlen is taken.
            assert_eq!(set_linger(fd, 0, 9, 16), 0);
            assert_eq!(get_linger(fd), [0, 5]);
            // A negative time is unbounded: LONG_MAX / HZ (1000) as an int.
            assert_eq!(set_linger(fd, 1, -1, LINGER_LEN), 0);
            assert_eq!(get_linger(fd), [1, (i64::MAX / 1000) as i32]);
            assert_eq!(set_linger(fd, 2, 0, LINGER_LEN), 0);
            assert_eq!(get_linger(fd), [1, 0]);
            assert_eq!(get_linger_bytes(99, LINGER_LEN).0, -libc::EBADF);
            assert_eq!(set_linger(99, 1, 0, LINGER_LEN), -libc::EBADF);
            let epfd = ntcp_mux_epoll_create();
            assert_eq!(get_linger_bytes(epfd, LINGER_LEN).0, -libc::ENOTSOCK);
            assert_eq!(set_linger(epfd, 1, 0, LINGER_LEN), -libc::ENOTSOCK);
            assert_eq!(ntcp_mux_close(epfd), 0);
            // A socket never connected closes at once.
            assert_eq!(ntcp_mux_close(fd), 0);
        },
        || {},
    );
}

#[test]
fn a_zero_linger_close_resets_and_leaves_no_time_wait() {
    let path = status_path("abort");
    let config = shared(1, 8, &path);
    let (ready_tx, ready_rx) = channel();
    // The server's steps, each told to the client.
    let (step_tx, step_rx) = channel();
    let (client_tx, client_rx) = channel();
    owners_config(
        "abort",
        &config,
        vec![
            Box::new(move || {
                ready_rx.recv().unwrap();
                let dial = || {
                    let fd = tcp_socket(0);
                    assert_eq!(connect(fd, B, 7130), 0);
                    fd
                };
                let (x, y, z) = (dial(), dial(), dial());
                // x: both FINs, so the client is in TIME-WAIT, where a zero
                // linger sends nothing and keeps the TIME-WAIT.
                assert_eq!(ntcp_mux_shutdown(x, libc::SHUT_WR), 0);
                let mut buffer = [0; 8];
                assert_eq!(read(x, &mut buffer), 0);
                assert_eq!(set_linger(x, 1, 0, LINGER_LEN), 0);
                assert_eq!(ntcp_mux_close(x), 0);
                // y: established; the server has read what was written.
                assert_eq!(write(y, b"data"), 4);
                pump(&step_rx);
                assert_eq!(set_linger(y, 1, 0, LINGER_LEN), 0);
                assert_eq!(ntcp_mux_close(y), 0);
                // z: FIN-WAIT-2 after shutdown (the server's byte acknowledged
                // the FIN).
                assert_eq!(ntcp_mux_shutdown(z, libc::SHUT_WR), 0);
                assert_eq!(read_exact(z, 1), [7]);
                assert_eq!(set_linger(z, 1, 0, LINGER_LEN), 0);
                assert_eq!(ntcp_mux_close(z), 0);
                pump(&client_rx);
            }),
            Box::new(move || {
                let listener = tcp_socket(0);
                assert_eq!(bind(listener, B, 7130), 0);
                assert_eq!(ntcp_mux_listen(listener, 8), 0);
                ready_tx.send(()).unwrap();
                let (x, _) = accept(listener, 0);
                let (y, _) = accept(listener, 0);
                let (z, _) = accept(listener, 0);
                assert!(x >= 0 && y >= 0 && z >= 0);
                let mut buffer = [0; 8];
                assert_eq!(read(x, &mut buffer), 0);
                assert_eq!(ntcp_mux_close(x), 0);
                assert_eq!(read_exact(y, 4), b"data");
                step_tx.send(()).unwrap();
                // The reset ends y: the read fails with it.
                assert_eq!(read(y, &mut buffer), -(libc::ECONNRESET as isize));
                assert_eq!(read(z, &mut buffer), 0);
                assert_eq!(write(z, &[7]), 1);
                let epfd = ntcp_mux_epoll_create();
                assert_eq!(
                    epoll_ctl(epfd, libc::EPOLL_CTL_ADD, z, libc::EPOLLIN as u32, 3),
                    0
                );
                // z read the end of the stream, so it is EPOLLIN at once:
                // wait for the reset.
                let ended = (libc::EPOLLERR | libc::EPOLLHUP) as u32;
                let start = Instant::now();
                while wait_for(epfd, 3) & ended != ended {
                    assert!(start.elapsed() < PATIENCE, "z never ended");
                    std::thread::sleep(Duration::from_millis(1));
                }
                assert_eq!(
                    getsockopt(z, libc::SOL_SOCKET, libc::SO_ERROR),
                    Ok(libc::ECONNRESET)
                );
                for fd in [epfd, y, z, listener] {
                    assert_eq!(ntcp_mux_close(fd), 0);
                }
                client_tx.send(()).unwrap();
            }),
        ],
    );
    let end = status(&path);
    let client = &end["members"][0];
    // Only x, closed normally, is in TIME-WAIT.
    assert_eq!(client["counters"]["time_wait_connections"], 1);
    assert_eq!(client["shim"]["aborts"], 2);
    assert_eq!(end["members"][1]["counters"]["time_wait_connections"], 0);
    assert_eq!(end["members"][1]["shim"]["aborts"], 0);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn an_accepted_socket_takes_its_listeners_linger() {
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "linger-inherit",
        move || {
            ready_rx.recv().unwrap();
            let first = tcp_socket(0);
            assert_eq!(connect(first, B, 7131), 0);
            // The accepted socket's close aborts.
            let mut buffer = [0; 8];
            assert_eq!(read(first, &mut buffer), -(libc::ECONNRESET as isize));
            let second = tcp_socket(0);
            assert_eq!(connect(second, B, 7131), 0);
            pump(&done_rx);
            for fd in [first, second] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let listener = tcp_socket(0);
            assert_eq!(bind(listener, B, 7131), 0);
            assert_eq!(set_linger(listener, 1, 0, LINGER_LEN), 0);
            assert_eq!(ntcp_mux_listen(listener, 8), 0);
            ready_tx.send(()).unwrap();
            let (first, _) = accept(listener, 0);
            assert!(first >= 0);
            assert_eq!(get_linger(first), [1, 0]);
            // The listener's later change is its own.
            assert_eq!(set_linger(listener, 1, 7, LINGER_LEN), 0);
            assert_eq!(get_linger(first), [1, 0]);
            assert_eq!(ntcp_mux_close(first), 0);
            let (second, _) = accept(listener, 0);
            assert!(second >= 0);
            assert_eq!(get_linger(second), [1, 7]);
            assert_eq!(set_linger(second, 0, 0, LINGER_LEN), 0);
            done_tx.send(()).unwrap();
            for fd in [second, listener] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
    );
}

#[test]
fn a_lingering_close_returns_once_its_fin_is_acknowledged() {
    // The server stops driving until `go`, which a helper thread sends
    // DELAY after the client's close began: only then is the FIN
    // acknowledged.
    const DELAY: Duration = Duration::from_millis(300);
    let (ready_tx, ready_rx) = channel();
    let (accepted_tx, accepted_rx) = channel();
    let (go_tx, go_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "linger-acknowledged",
        move || {
            let fd = dial(7132, &ready_rx);
            pump(&accepted_rx);
            // As in Linux's inet_release, a nonblocking socket lingers too.
            assert_eq!(ntcp_mux_set_nonblocking(fd, 1), 0);
            assert_eq!(set_linger(fd, 1, 5, LINGER_LEN), 0);
            assert_eq!(write(fd, b"bye"), 3);
            let start = Instant::now();
            std::thread::spawn(move || {
                std::thread::sleep(DELAY);
                go_tx.send(()).unwrap();
            });
            assert_eq!(ntcp_mux_close(fd), 0);
            let took = start.elapsed();
            assert!(took >= DELAY, "close returned after {took:?}");
            assert!(
                took < Duration::from_secs(4),
                "close returned after {took:?}"
            );
            pump(&done_rx);
        },
        move || {
            let fd = serve_one(7132, &ready_tx);
            accepted_tx.send(()).unwrap();
            go_rx.recv().unwrap();
            assert_eq!(read_exact(fd, 3), b"bye");
            let mut buffer = [0; 8];
            assert_eq!(read(fd, &mut buffer), 0);
            assert_eq!(ntcp_mux_close(fd), 0);
            done_tx.send(()).unwrap();
        },
    );
}

#[test]
fn a_lingering_close_to_an_unresponsive_peer_returns_at_its_time_and_carries_on() {
    let (ready_tx, ready_rx) = channel();
    let (accepted_tx, accepted_rx) = channel();
    let (go_tx, go_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair(
        "linger-timeout",
        move || {
            let fd = dial(7133, &ready_rx);
            pump(&accepted_rx);
            assert_eq!(set_linger(fd, 1, 1, LINGER_LEN), 0);
            assert_eq!(write(fd, b"bye"), 3);
            let start = Instant::now();
            assert_eq!(ntcp_mux_close(fd), 0);
            let took = start.elapsed();
            assert!(
                took >= Duration::from_secs(1),
                "close returned after {took:?}"
            );
            assert!(
                took < Duration::from_secs(4),
                "close returned after {took:?}"
            );
            // The close carries on: the data and the FIN reach the peer.
            go_tx.send(()).unwrap();
            pump(&done_rx);
        },
        move || {
            let fd = serve_one(7133, &ready_tx);
            accepted_tx.send(()).unwrap();
            // Unresponsive: no drive until the client's close returned.
            go_rx.recv().unwrap();
            assert_eq!(read_exact(fd, 3), b"bye");
            let mut buffer = [0; 8];
            assert_eq!(read(fd, &mut buffer), 0);
            assert_eq!(ntcp_mux_close(fd), 0);
            done_tx.send(()).unwrap();
        },
    );
}

/// setsockopt(SOL_SOCKET, `name`) with `len` bytes at `value`.
fn setsockopt_raw(fd: i32, name: i32, value: *const i32, len: libc::socklen_t) -> i32 {
    unsafe { ntcp_mux_setsockopt(fd, libc::SOL_SOCKET, name, value.cast(), len) }
}

/// getsockopt(SOL_SOCKET, `name`) into `value` with *len `len`: its result,
/// the length it left and the 8 bytes at `value` (filled with 0xff first).
fn getsockopt_raw(fd: i32, name: i32, len: libc::socklen_t) -> (i32, libc::socklen_t, [u8; 8]) {
    let mut value = [0xffu8; 8];
    let mut len = len;
    let result = unsafe {
        ntcp_mux_getsockopt(
            fd,
            libc::SOL_SOCKET,
            name,
            value.as_mut_ptr().cast(),
            &mut len,
        )
    };
    (result, len, value)
}

/// SO_RCVBUF and SO_SNDBUF through the C ABI, with Linux 6.12's default
/// net.core.rmem_max and wmem_max (212992) in the configuration (LIMITS).
#[test]
fn socket_buffers_are_clamped_doubled_locked_and_inherited_as_linux() {
    let path = status_path("buffers");
    assert_eq!(LIMITS, r#""rmem_max": 212992, "wmem_max": 212992"#);
    let text = LOOPBACK.replace(
        "\"mtu\"",
        &format!("\"status\": \"{}\", \"mtu\"", path.display()),
    );
    let (ready_tx, ready_rx) = channel();
    let (second_tx, second_rx) = channel();
    let (done_tx, done_rx) = channel();
    let (rcv, snd) = (libc::SO_RCVBUF, libc::SO_SNDBUF);
    pair_config(
        "buffers",
        &text,
        move || {
            ready_rx.recv().unwrap();
            let fd = tcp_socket(0);
            // Unlocked: Linux's memory for ntcp's initial sizes, twice the
            // 64 KiB window, the 64 KiB send limit itself.
            assert_eq!(getsockopt(fd, libc::SOL_SOCKET, rcv), Ok(131072));
            assert_eq!(getsockopt(fd, libc::SOL_SOCKET, snd), Ok(65536));
            assert_eq!(connect(fd, B, 7200), 0);
            assert_eq!(getsockopt(fd, libc::SOL_SOCKET, rcv), Ok(131072));
            assert_eq!(getsockopt(fd, libc::SOL_SOCKET, snd), Ok(65536));
            // Clamped to rmem_max and wmem_max, doubled, floored.
            for (value, rcvbuf, sndbuf) in [
                (2 << 20, 425984, 425984),
                (-1, 425984, 425984),
                (50_000, 100_000, 100_000),
                (1, 2304, 4608),
                (0, 2304, 4608),
            ] {
                assert_eq!(setsockopt(fd, libc::SOL_SOCKET, rcv, value), 0);
                assert_eq!(setsockopt(fd, libc::SOL_SOCKET, snd, value), 0);
                assert_eq!(getsockopt(fd, libc::SOL_SOCKET, rcv), Ok(rcvbuf), "{value}");
                assert_eq!(getsockopt(fd, libc::SOL_SOCKET, snd), Ok(sndbuf), "{value}");
            }
            // Linux's order of checks: the descriptor, a negative or short
            // optlen (EINVAL), then the value's copy (EFAULT).
            let value = 65536i32;
            assert_eq!(setsockopt_raw(9999, rcv, &value, 3), -libc::EBADF);
            assert_eq!(setsockopt_raw(fd, rcv, &value, 3), -libc::EINVAL);
            assert_eq!(setsockopt_raw(fd, rcv, std::ptr::null(), 3), -libc::EINVAL);
            assert_eq!(setsockopt_raw(fd, snd, std::ptr::null(), 4), -libc::EFAULT);
            assert_eq!(setsockopt_raw(fd, snd, &value, u32::MAX), -libc::EINVAL);
            // A longer optlen takes the int.
            assert_eq!(setsockopt_raw(fd, rcv, &value, 8), 0);
            assert_eq!(getsockopt(fd, libc::SOL_SOCKET, rcv), Ok(131072));
            // getsockopt: a negative *len is EINVAL, a longer one is cut to
            // an int's, a shorter one cuts the int.
            assert_eq!(getsockopt_raw(fd, rcv, u32::MAX).0, -libc::EINVAL);
            let int = 131072i32.to_ne_bytes();
            let (result, len, bytes) = getsockopt_raw(fd, rcv, 8);
            assert_eq!(
                (result, len, &bytes[..4], &bytes[4..]),
                (0, 4, &int[..], &[0xff; 4][..])
            );
            let (result, len, bytes) = getsockopt_raw(fd, rcv, 2);
            assert_eq!(
                (result, len, &bytes[..2], &bytes[2..4]),
                (0, 2, &int[..2], &[0xff; 2][..])
            );
            let mut len = 4;
            assert_eq!(
                unsafe {
                    ntcp_mux_getsockopt(fd, libc::SOL_SOCKET, snd, std::ptr::null_mut(), &mut len)
                },
                -libc::EFAULT
            );
            len = 0;
            assert_eq!(
                unsafe {
                    ntcp_mux_getsockopt(fd, libc::SOL_SOCKET, snd, std::ptr::null_mut(), &mut len)
                },
                0
            );
            assert_eq!(
                unsafe {
                    ntcp_mux_getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        snd,
                        (&raw mut len).cast(),
                        std::ptr::null_mut(),
                    )
                },
                -libc::EFAULT
            );
            assert_eq!(getsockopt_raw(9999, snd, 4).0, -libc::EBADF);
            // A refused connect keeps its sizes for getsockopt.
            let refused = tcp_socket(0);
            assert_eq!(setsockopt(refused, libc::SOL_SOCKET, rcv, 212992), 0);
            assert_eq!(connect(refused, B, 7299), -libc::ECONNREFUSED);
            assert_eq!(getsockopt(refused, libc::SOL_SOCKET, rcv), Ok(425984));
            assert_eq!(getsockopt(refused, libc::SOL_SOCKET, snd), Ok(65536));
            second_tx.send(()).unwrap();
            let later = tcp_socket(0);
            assert_eq!(connect(later, B, 7200), 0);
            pump(&done_rx);
            for fd in [fd, refused, later] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
        move || {
            let listener = tcp_socket(0);
            // Set before listen, as SPDK's utcp sets its listener's.
            assert_eq!(setsockopt(listener, libc::SOL_SOCKET, rcv, 2 << 20), 0);
            assert_eq!(setsockopt(listener, libc::SOL_SOCKET, snd, 2 << 20), 0);
            assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, 7200), 0);
            assert_eq!(ntcp_mux_listen(listener, 16), 0);
            assert_eq!(getsockopt(listener, libc::SOL_SOCKET, rcv), Ok(425984));
            assert_eq!(getsockopt(listener, libc::SOL_SOCKET, snd), Ok(425984));
            ready_tx.send(()).unwrap();
            let (child, _) = accept(listener, 0);
            assert!(child >= 0, "accept: {child}");
            assert_eq!(getsockopt(child, libc::SOL_SOCKET, rcv), Ok(425984));
            assert_eq!(getsockopt(child, libc::SOL_SOCKET, snd), Ok(425984));
            // Changed on the listener: for the children accepted later.
            assert_eq!(setsockopt(listener, libc::SOL_SOCKET, rcv, 65536), 0);
            assert_eq!(getsockopt(listener, libc::SOL_SOCKET, rcv), Ok(131072));
            pump(&second_rx);
            let (later, _) = accept(listener, 0);
            assert!(later >= 0, "accept: {later}");
            assert_eq!(getsockopt(later, libc::SOL_SOCKET, rcv), Ok(131072));
            assert_eq!(getsockopt(later, libc::SOL_SOCKET, snd), Ok(425984));
            assert_eq!(getsockopt(child, libc::SOL_SOCKET, rcv), Ok(425984));
            done_tx.send(()).unwrap();
            for fd in [child, later, listener] {
                assert_eq!(ntcp_mux_close(fd), 0);
            }
        },
    );
    let end = status(&path);
    assert_eq!(
        end["socket_buffers"],
        serde_json::json!({"rmem_max": 212992, "wmem_max": 212992, "source": "config",
                           "min_rcvbuf": 2304, "min_sndbuf": 4608, "scaling_ratio": 128})
    );
    // Owner 0: the connection (both), the refused socket (receive).
    // Owner 1: the listener and its two children (both).
    for (owner, send, receive) in [(0, 1, 2), (1, 3, 3)] {
        let shim = &end["members"][owner]["shim"];
        assert_eq!(
            (
                &shim["send_buffer_locks"],
                &shim["receive_buffer_locks"],
                &shim["buffer_refusals"]
            ),
            (
                &serde_json::json!(send),
                &serde_json::json!(receive),
                &serde_json::json!(0)
            ),
            "owner {owner}: {shim}"
        );
        assert_eq!(end["members"][owner]["refusals"]["enomem"], 0);
    }
    std::fs::remove_file(&path).unwrap();
}

/// Without "rmem_max" and "wmem_max" the shim reads the kernel's. Skipped,
/// saying so, where /proc/sys/net/core/rmem_max is absent (some build
/// sandboxes), which the shim reads.
#[test]
fn the_kernels_rmem_max_and_wmem_max_clamp_without_a_configured_one() {
    if !std::path::Path::new("/proc/sys/net/core/rmem_max").exists() {
        eprintln!("skipped: no /proc/sys/net/core/rmem_max");
        return;
    }
    let read = |name: &str| -> i64 {
        std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    let (rmem_max, wmem_max) = (read("rmem_max"), read("wmem_max"));
    let path = status_path("proc-limits");
    let without = LOOPBACK.replace(&format!(", {LIMITS}"), "");
    assert!(!without.contains("mem_max"), "{without}");
    let text = without.replace(
        "\"mtu\"",
        &format!("\"status\": \"{}\", \"mtu\"", path.display()),
    );
    pair_config(
        "proc-limits",
        &text,
        move || {
            let fd = tcp_socket(0);
            assert_eq!(
                setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, i32::MAX),
                0
            );
            let expect = (wmem_max.min(i64::from(i32::MAX / 2)) * 2) as i32;
            assert_eq!(
                getsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF),
                Ok(expect)
            );
            assert_eq!(ntcp_mux_close(fd), 0);
        },
        || {},
    );
    let end = status(&path);
    assert_eq!(end["socket_buffers"]["source"], "proc");
    assert_eq!(end["socket_buffers"]["rmem_max"], rmem_max);
    assert_eq!(end["socket_buffers"]["wmem_max"], wmem_max);
    std::fs::remove_file(&path).unwrap();
}

/// A receive size far past ntcp's buffer budget is taken, as Linux takes
/// it: since ntcp 239fc292 (n0bw stage 1) a receive size is a limit, which
/// allocates nothing (received data is charged frame by frame while it is
/// held), so no setter is refused for memory. Up to ad6f234 it grew the
/// connection's ring at once, which the budget refused with ENOMEM.
#[test]
fn a_receive_size_past_the_budget_is_taken_and_no_refusal() {
    let path = status_path("buffer-enomem");
    // A cap of about 1.5 MiB (tcp_init_mem of 16 MiB), rmem_max 64 MiB.
    assert!(LOOPBACK.contains(LIMITS));
    let text = LOOPBACK
        .replace(LIMITS, r#""rmem_max": 67108864, "wmem_max": 67108864"#)
        .replace(
            "\"mtu\"",
            &format!("\"status\": \"{}\", \"mtu\"", path.display()),
        );
    let (ready_tx, ready_rx) = channel();
    let (done_tx, done_rx) = channel();
    pair_sized(
        "buffer-enomem",
        &text,
        Some(16 << 20),
        move || {
            let fd = dial(7201, &ready_rx);
            let rcv = libc::SO_RCVBUF;
            // 32 MiB, doubled as Linux's sk_setsockopt does, against a cap
            // of about 1.5 MiB.
            assert_eq!(setsockopt(fd, libc::SOL_SOCKET, rcv, 32 << 20), 0);
            assert_eq!(getsockopt(fd, libc::SOL_SOCKET, rcv), Ok(64 << 20));
            // A smaller size afterwards is taken too.
            assert_eq!(setsockopt(fd, libc::SOL_SOCKET, rcv, 16384), 0);
            assert_eq!(getsockopt(fd, libc::SOL_SOCKET, rcv), Ok(32768));
            done_tx.send(()).unwrap();
            assert_eq!(ntcp_mux_close(fd), 0);
        },
        move || {
            let fd = serve_one(7201, &ready_tx);
            pump(&done_rx);
            assert_eq!(ntcp_mux_close(fd), 0);
        },
    );
    let end = status(&path);
    let client = &end["members"][0];
    assert_eq!(client["shim"]["buffer_refusals"], 0);
    assert_eq!(client["shim"]["receive_buffer_locks"], 1);
    assert_eq!(client["refusals"]["enomem"], 0);
    assert_eq!(end["members"][1]["shim"]["buffer_refusals"], 0);
    std::fs::remove_file(&path).unwrap();
}

/// Owner 0 serves two of the peer's connections `rounds` times once its
/// clock calibration had 400 ms: each round the peer writes a request on
/// both, and once both are readable owner 0 reads them, writes a reply to
/// each (each write call pushed at once) and drives no more for 20 ms,
/// until an epoll_wait. Then it writes a byte
/// no request asked for. Returns the status file once the owners finished;
/// `residence`: the configuration's, if it names one.
fn served_rounds(
    name: &str,
    port: u16,
    residence: Option<bool>,
    rounds: usize,
) -> serde_json::Value {
    let path = status_path(name);
    let mut config = shared(1, 8, &path);
    if let Some(on) = residence {
        let end = config.rfind('}').unwrap();
        config.replace_range(end.., &format!(r#", "residence": {on}}}"#));
    }
    let (ready_tx, ready_rx) = channel();
    let (go_tx, go_rx) = channel();
    let (queued_tx, queued_rx) = channel();
    let (done_tx, done_rx) = channel();
    owners_config(
        name,
        &config,
        vec![
            Box::new(move || {
                let listener = tcp_socket(libc::SOCK_NONBLOCK);
                assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, port), 0);
                assert_eq!(ntcp_mux_listen(listener, 16), 0);
                let epfd = ntcp_mux_epoll_create();
                assert!(epfd >= 0);
                assert_eq!(
                    epoll_ctl(epfd, libc::EPOLL_CTL_ADD, listener, EPOLLIN, 100),
                    0
                );
                ready_tx.send(()).unwrap();
                let mut accepted = Vec::new();
                let start = Instant::now();
                while accepted.len() < 2 {
                    if !epoll_wait(epfd, 100).is_empty() {
                        loop {
                            let (new, _) = accept(listener, libc::SOCK_NONBLOCK);
                            if new == -libc::EAGAIN {
                                break;
                            }
                            assert!(new >= 0, "accept: {new}");
                            accepted.push(new);
                        }
                    }
                    assert!(start.elapsed() < PATIENCE, "accepted {accepted:?}");
                }
                assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_DEL, listener, 0, 0), 0);
                for (index, &fd) in accepted.iter().enumerate() {
                    assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
                    assert_eq!(
                        epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, EPOLLIN, index as u64),
                        0
                    );
                }
                // Three clock pairs and more, 100 ms apart, before any request.
                let start = Instant::now();
                while start.elapsed() < Duration::from_millis(400) {
                    epoll_wait(epfd, 20);
                }
                for round in 0..rounds {
                    // The link stamps a request on receive. Keep both out of
                    // the previous round's last poll and queue both before
                    // this one so a pause between writes costs neither reply.
                    go_tx.send(()).unwrap();
                    queued_rx.recv_timeout(PATIENCE).unwrap();
                    let mut readable = [false; 2];
                    let start = Instant::now();
                    while readable != [true, true] {
                        for (_, index) in epoll_wait(epfd, 100) {
                            readable[index as usize] = true;
                        }
                        assert!(start.elapsed() < PATIENCE, "round {round}: {readable:?}");
                    }
                    for &fd in &accepted {
                        assert_eq!(read_exact(fd, 1), b"q");
                    }
                    for &fd in &accepted {
                        assert_eq!(write(fd, b"r"), 1);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                    epoll_wait(epfd, 0);
                }
                assert_eq!(write(accepted[0], b"!"), 1);
                epoll_wait(epfd, 0);
                pump(&done_rx);
                for fd in accepted {
                    assert_eq!(ntcp_mux_close(fd), 0);
                }
                assert_eq!(ntcp_mux_close(listener), 0);
                assert_eq!(ntcp_mux_close(epfd), 0);
            }),
            Box::new(move || {
                ready_rx.recv_timeout(PATIENCE).unwrap();
                // Keep driving while waiting for the other owner, with a
                // deadline even if it fails before sending a reply.
                let epfd = ntcp_mux_epoll_create();
                assert!(epfd >= 0);
                let fds: Vec<i32> = (0..2)
                    .map(|i| {
                        let fd = tcp_socket(libc::SOCK_NONBLOCK);
                        assert_eq!(connect(fd, A, port), -libc::EINPROGRESS, "connection {i}");
                        let key = fd as u64;
                        assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, EPOLLOUT, key), 0);
                        assert_eq!(wait_for(epfd, key), EPOLLOUT);
                        assert_eq!(epoll_ctl(epfd, libc::EPOLL_CTL_MOD, fd, EPOLLIN, key), 0);
                        assert_eq!(setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1), 0);
                        fd
                    })
                    .collect();
                for _ in 0..rounds {
                    pump(&go_rx);
                    for &fd in &fds {
                        assert_eq!(write(fd, b"q"), 1);
                    }
                    assert_eq!(ntcp_mux_sync(), 0);
                    queued_tx.send(()).unwrap();
                    for &fd in &fds {
                        wait_for(epfd, fd as u64);
                        assert_eq!(read_exact(fd, 1), b"r");
                    }
                }
                wait_for(epfd, fds[0] as u64);
                assert_eq!(read_exact(fds[0], 1), b"!");
                assert_eq!(ntcp_mux_close(epfd), 0);
                for fd in fds {
                    assert_eq!(ntcp_mux_close(fd), 0);
                }
                done_tx.send(()).unwrap();
            }),
        ],
    );
    let end = status(&path);
    std::fs::remove_file(&path).unwrap();
    end
}

/// The count of histogram `name` of `residence` with a lower bound of at
/// least `least` nanoseconds, below it, and the largest lower bound.
fn split(residence: &serde_json::Value, name: &str, least: u64) -> (u64, u64, u64) {
    let histogram = residence["histograms"][name].as_object().unwrap();
    let (mut above, mut below, mut largest) = (0, 0, 0);
    for (lower, count) in histogram {
        let (lower, count) = (lower.parse::<u64>().unwrap(), count.as_u64().unwrap());
        largest = largest.max(lower);
        if lower >= least {
            above += count;
        } else {
            below += count;
        }
    }
    (above, below, largest)
}

#[test]
fn residence_pairs_each_request_with_its_reply_and_splits_out_the_deferral() {
    const ROUNDS: u64 = 5;
    let end = served_rounds("residence", 7190, Some(true), ROUNDS as usize);
    assert_eq!(end["residence"]["tx_timestamp_phases"], 8, "{end}");
    assert_eq!(end["residence"]["rx_timestamp_ranges"], 8, "{end}");
    assert_eq!(end["residence"]["calibration_period_ns"], 100_000_000);
    let residence = &end["members"][0]["shim"]["residence"];
    let count = |name: &str| residence["counts"][name].as_u64().unwrap();
    assert_eq!(
        residence["rx_timestamps"],
        serde_json::json!({"supported": true, "queue_enabled": true})
    );
    // A sample per request, each from the flush that sent its reply.
    assert_eq!(count("samples"), 2 * ROUNDS, "{residence}");
    assert_eq!(count("samples_flush"), 2 * ROUNDS, "{residence}");
    assert_eq!((count("samples_service"), count("tx_blocked")), (0, 0));
    assert_eq!(count("stamped_reads"), 2 * ROUNDS, "{residence}");
    for name in [
        "unstamped_reads",
        "uncalibrated_reads",
        "coalesced_reads",
        "capacity_writes",
        "partial_writes",
        "open_writes",
        "cancelled",
        "closed",
        "closed_events",
        "unmatched",
        "negative",
        "calibration_rejected",
        "clock_errors",
    ] {
        assert_eq!(count(name), 0, "{name}: {residence}");
    }
    // The byte no request asked for.
    assert_eq!(count("continuation_writes"), 1, "{residence}");
    assert!(count("calibrations") >= 4, "{residence}");
    // The loopback link's synthetic device clock: 0.8 ns a tick.
    let fit = &residence["fit"];
    assert!(
        (fit["rate_ns_per_tick"].as_f64().unwrap() - 0.8).abs() < 1e-3,
        "{fit}"
    );
    assert!(fit["residual_rms_ns"].as_f64().unwrap() < 1e6, "{fit}");
    // Each reply was pushed by its write call, neither waiting the 20 ms
    // before the round's next epoll_wait (a push is told as a drive with
    // the flush budget).
    let ms = 1_000_000;
    let (deferred, prompt, _) = split(residence, "deferral_ns", 16 * ms);
    assert_eq!((deferred, prompt), (0, 2 * ROUNDS), "{residence}");
    let (late, early, lower) = split(residence, "lower_ns", 16 * ms);
    assert_eq!((late, early), (0, 2 * ROUNDS), "{residence}");
    let (_, _, upper) = split(residence, "upper_ns", 0);
    assert!(upper >= lower, "{residence}");
    let (above, _, _) = split(residence, "upper_ns", 16 * ms);
    assert_eq!(above, 0, "{residence}");
    assert!(lower < 1000 * ms, "{residence}");
    // Every request was a response, and every sample split at its pickup:
    // the drive that received it, before the owner read both. Neither
    // reply's time in the owner nor its pickup wait has the 20 ms.
    assert_eq!(count("responses"), 2 * ROUNDS, "{residence}");
    assert_eq!(
        (count("unsplit"), count("ahead_unknown")),
        (0, 0),
        "{residence}"
    );
    let (late, early, _) = split(residence, "in_owner_ns", 16 * ms);
    assert_eq!((late, early), (0, 2 * ROUNDS), "{residence}");
    let (late, early, _) = split(residence, "pickup_ns", 16 * ms);
    assert_eq!((late, early), (0, 2 * ROUNDS), "{residence}");
    // Both requests of a round were picked up before either reply left,
    // and after the last round's: none was served ahead of any.
    let ahead = residence["ahead"]["by_lower_ns"].as_object().unwrap();
    let mut served = std::collections::BTreeMap::new();
    for row in ahead.values() {
        for (count, n) in row.as_object().unwrap() {
            *served.entry(count.clone()).or_insert(0) += n.as_u64().unwrap();
        }
    }
    assert_eq!(
        served,
        std::collections::BTreeMap::from([("0".to_string(), 2 * ROUNDS)]),
        "{residence}"
    );
    // Drives of every kind were timed, and the longest of each kept (no
    // snapshot was asked for: since the start).
    let drives = &residence["drives"];
    for kind in ["idle", "rx", "flush"] {
        let histogram = drives[format!("{kind}_ns")].as_object().unwrap();
        assert!(!histogram.is_empty(), "{kind}: {drives}");
        let longest = &drives["longest"][kind];
        let ns = longest["ns"].as_u64().unwrap();
        let largest = histogram
            .keys()
            .map(|k| k.parse::<u64>().unwrap())
            .max()
            .unwrap();
        assert!(ns >= largest, "{kind}: {drives}");
        assert!(longest["tick_ns"].as_u64().unwrap() <= residence["tick_ns"].as_u64().unwrap());
    }
    assert_eq!(end["residence"]["emissions"], 1024, "{end}");
}

#[test]
fn without_residence_the_status_and_the_owners_are_as_before() {
    // No "residence", and "residence": false, are the same: the header and
    // the shim sections name none, and the buffer floor has no timestamp
    // records in its charge.
    let mut floors = Vec::new();
    for (name, port, residence) in [
        ("residence-none", 7191, None),
        ("residence-off", 7192, Some(false)),
        ("residence-on", 7193, Some(true)),
    ] {
        let end = served_rounds(name, port, residence, 1);
        let on = residence == Some(true);
        assert_eq!(end.get("residence").is_some(), on, "{end}");
        for member in end["members"].as_array().unwrap() {
            assert_eq!(member["shim"].get("residence").is_some(), on, "{member}");
            // The loopback link has no DPDK queue: no "tx" (external,
            // copied), rather than zeros.
            assert_eq!(member["shim"].get("tx"), None, "{member}");
        }
        floors.push(end["members"][0]["buffer_floor"].as_u64().unwrap());
    }
    assert_eq!(floors[0], floors[1]);
    assert!(floors[2] > floors[1], "{floors:?}");
}

#[test]
fn a_residence_configuration_that_is_no_boolean_is_einval() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let text = LOOPBACK.replace("\"mtu\"", "\"residence\": \"on\", \"mtu\"");
    assert_eq!(init("residence-bad", &text), -libc::EINVAL);
    assert_eq!(ntcp_mux_owner_count(), 0);
}

#[test]
fn malformed_settings_are_einval() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for (name, settings) in [
        ("not-object", "1"),
        ("unknown", r#"{"unknown": 1}"#),
        ("flush-bytes", r#"{"flush_bytes": 262144}"#),
        ("gap-low", r#"{"receive_gap_ns": 99999}"#),
        ("gap-high", r#"{"receive_gap_ns": 400001}"#),
        ("budget-low", r#"{"receive_budget": 149}"#),
        ("budget-high", r#"{"receive_budget": 601}"#),
        ("work-low", r#"{"work_budget_receive": 31}"#),
        ("work-high", r#"{"work_budget_receive": 129}"#),
        ("tx-low", r#"{"tx_flush_threshold": 3}"#),
        ("tx-high", r#"{"tx_flush_threshold": 17}"#),
        ("string", r#"{"receive_gap_ns": "200000"}"#),
        ("negative", r#"{"tx_flush_threshold": -1}"#),
    ] {
        let text = LOOPBACK.replace("\"mtu\"", &format!("\"settings\": {settings}, \"mtu\""));
        let tag = format!("settings-{name}");
        assert_eq!(init(&tag, &text), -libc::EINVAL, "{name}");
        assert_eq!(ntcp_mux_owner_count(), 0, "{name}");
    }
}

#[test]
fn default_settings_are_recorded_in_the_status_file() {
    let path = status_path("settings-default");
    let config = shared(1, 8, &path);
    let path_ref = &path;
    owners_config(
        "settings-default",
        &config,
        vec![
            Box::new(move || {
                assert_eq!(
                    status(path_ref)["settings"],
                    serde_json::json!({
                        "receive_gap_ns": 200_000,
                        "receive_budget": 300,
                        "work_budget_receive": 64,
                        "tx_flush_threshold": 8,
                    })
                );
            }),
            Box::new(|| {}),
        ],
    );
    let end = status(&path);
    assert_eq!(
        end["settings"],
        serde_json::json!({
            "receive_gap_ns": 200_000,
            "receive_budget": 300,
            "work_budget_receive": 64,
            "tx_flush_threshold": 8,
        })
    );
    let received = end["members"][0]["shim"]["received_per_drive"]
        .as_object()
        .unwrap();
    assert_eq!(received.len(), 7);
    assert!(!received.contains_key("65-128"));
    std::fs::remove_file(&path).unwrap();
}

/// Run a burst of `frames` resets against owner 0 with `settings_json` in
/// `"settings"` and return (status at finish, burst bucket growth, snapshot
/// received_per_drive keys).
fn received_burst_with_settings(
    name: &str,
    port: u16,
    frames: usize,
    settings_json: &str,
) -> (serde_json::Value, serde_json::Value, Vec<String>) {
    let path = status_path(name);
    let mut config = shared(1, frames, &path);
    let end = config.rfind('}').unwrap();
    config.replace_range(end.., &format!(r#", "settings": {settings_json}}}"#));
    let (ready_tx, ready_rx) = channel();
    let (go_tx, go_rx) = channel();
    let (sent_tx, sent_rx) = channel();
    let (phases_tx, phases_rx) = channel();
    let status_file = path.clone();
    owners_config(
        name,
        &config,
        vec![
            Box::new(move || {
                let path = status_file;
                let listener = tcp_socket(libc::SOCK_NONBLOCK);
                assert_eq!(bind(listener, Ipv4Addr::UNSPECIFIED, port), 0);
                assert_eq!(ntcp_mux_listen(listener, frames as i32), 0);
                ready_tx.send(()).unwrap();
                let take = |count: usize| {
                    go_tx.send(Some(count)).unwrap();
                    sent_rx.recv_timeout(PATIENCE).unwrap();
                    assert_eq!(ntcp_mux_sync(), 0);
                };
                let mut accepted = Vec::new();
                let start = Instant::now();
                while accepted.len() < frames {
                    let (fd, _) = accept(listener, libc::SOCK_NONBLOCK);
                    if fd == -libc::EAGAIN {
                        assert!(start.elapsed() < PATIENCE, "accepted {}", accepted.len());
                        take(0);
                    } else {
                        assert!(fd >= 0, "accept: {fd}");
                        accepted.push(fd);
                    }
                }
                take(0);
                take(0);
                let snapshot = |token| {
                    let mut now = sync_snapshot(&path, token, &[0, 1], || take(0));
                    now["members"][0]["snapshot"].take()
                };
                let before = snapshot("before");
                take(frames);
                let after = snapshot("after");
                go_tx.send(None).unwrap();
                for fd in accepted {
                    assert_eq!(read(fd, &mut [0]), -(libc::ECONNRESET as isize));
                    assert_eq!(ntcp_mux_close(fd), 0);
                }
                assert_eq!(ntcp_mux_close(listener), 0);
                phases_tx.send((before, after)).unwrap();
            }),
            Box::new(move || {
                ready_rx.recv_timeout(PATIENCE).unwrap();
                let mut fds: Vec<i32> = (0..frames)
                    .map(|i| {
                        let fd = tcp_socket(libc::SOCK_NONBLOCK);
                        assert_eq!(set_linger(fd, 1, 0, LINGER_LEN), 0);
                        assert_eq!(connect(fd, A, port), -libc::EINPROGRESS, "connection {i}");
                        fd
                    })
                    .collect();
                while let Some(count) = go_rx.recv_timeout(PATIENCE).unwrap() {
                    for fd in fds.drain(..count) {
                        assert_eq!(ntcp_mux_close(fd), 0);
                    }
                    for _ in 0..=count / 64 {
                        assert_eq!(ntcp_mux_sync(), 0);
                    }
                    sent_tx.send(()).unwrap();
                }
            }),
        ],
    );
    let (before, after) = phases_rx.recv().unwrap();
    let growth = shim_growth(
        &before["shim"]["received_per_drive"],
        &after["shim"]["received_per_drive"],
    );
    let mut keys: Vec<String> = after["shim"]["received_per_drive"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    keys.sort();
    let end = status(&path);
    std::fs::remove_file(&path).unwrap();
    (end, growth, keys)
}

#[test]
fn configured_settings_apply_and_appear_in_the_status_file() {
    let seven = ["0", "1", "16-31", "2-3", "32-64", "4-7", "8-15"];
    let eight = ["0", "1", "16-31", "2-3", "32-64", "4-7", "65-128", "8-15"];

    // work_budget_receive = 32: a 40-frame burst splits into 32 + 8, and the
    // status file keeps the seven buckets without "65-128".
    let (end, growth, snap_keys) = received_burst_with_settings(
        "settings-32",
        7108,
        40,
        r#"{"receive_gap_ns": 100000, "receive_budget": 150,
            "work_budget_receive": 32, "tx_flush_threshold": 4}"#,
    );
    assert_eq!(
        end["settings"],
        serde_json::json!({
            "receive_gap_ns": 100_000,
            "receive_budget": 150,
            "work_budget_receive": 32,
            "tx_flush_threshold": 4,
        })
    );
    assert_eq!(snap_keys, seven);
    let mut end_keys: Vec<String> = end["members"][0]["shim"]["received_per_drive"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    end_keys.sort();
    assert_eq!(end_keys, seven);
    assert_eq!(growth["32-64"], 1, "{growth}");
    assert_eq!(growth["8-15"], 1, "{growth}");

    // work_budget_receive = 128: a 72-frame burst fits in one drive, and
    // "65-128" appears in both snapshot and finish histograms.
    let (end, growth, snap_keys) = received_burst_with_settings(
        "settings-128",
        7110,
        72,
        r#"{"receive_gap_ns": 400000, "receive_budget": 600,
            "work_budget_receive": 128, "tx_flush_threshold": 16}"#,
    );
    assert_eq!(
        end["settings"],
        serde_json::json!({
            "receive_gap_ns": 400_000,
            "receive_budget": 600,
            "work_budget_receive": 128,
            "tx_flush_threshold": 16,
        })
    );
    assert_eq!(snap_keys, eight);
    let mut end_keys: Vec<String> = end["members"][0]["shim"]["received_per_drive"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    end_keys.sort();
    assert_eq!(end_keys, eight);
    assert_eq!(growth["65-128"], 1, "{growth}");
    assert_eq!(growth["32-64"], 0, "{growth}");
}

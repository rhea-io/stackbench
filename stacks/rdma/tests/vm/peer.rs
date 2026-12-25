// Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT

//! The clients of the tests in the VM, on xylem-rdma's own client side.
//!
//! peer SERVER CASE [NUMBER...]    one case against a test server, whose
//!                                 behaviour a connection's first byte chooses
//!                                 (frameworks/socket-mux/tests/rdma_server.c)
//! peer SERVER exchange NAME COUNT PAUSE
//!                                 any server: COUNT connections at once send
//!                                 the file NAME.requests, the n-th in pieces
//!                                 of n bytes, each a message of its own while
//!                                 the server has slots, and get exactly
//!                                 NAME.answers. They read only after PAUSE ms.
//! peer SERVER load NAME COUNT     the exchange NAME and then NAME-again over
//!                                 and over on COUNT connections, "busy" once
//!                                 each has repeated it, until the server's
//!                                 death broke them all
//! peer SERVER relay PORT PIECE    carries TCP connections to 127.0.0.1:PORT
//!                                 over RDMA, in writes of at most PIECE bytes
//!                                 (0: as they come), until it is killed
//!
//! Every wait has a limit, so a connection that gets no further fails the case.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};
use xylem_rdma::{
    Cause, Config, ConnId, Context, Device, Event, Failure, ReadError, Received, WriteError,
};

/// Without progress for this long, something is stuck
const STUCK: Duration = Duration::from_secs(30);

/// The byte at `at` of stream `number`, as rdma_server.c's `pattern`
fn pattern(number: u32, at: usize) -> u8 {
    let x = (at as u32).wrapping_mul(2_654_435_761) ^ number.wrapping_mul(0x9e37_79b9);
    (x >> 24 ^ x >> 11 ^ x) as u8
}

/// What a connection has come to
#[derive(Debug, PartialEq)]
enum Ended {
    No,
    End,
    Broken(Cause),
}

struct Client {
    context: Context,
    events: Vec<Event>,
}

impl Client {
    fn new(server: SocketAddr, connections: u32, slots: u16) -> Self {
        let config = Config {
            device: Device::Toward(server),
            max_connections: connections,
            slots,
            ..Config::default()
        };
        let context = Context::open(&config).unwrap_or_else(|error| panic!("{error}"));
        Self {
            context,
            events: Vec::new(),
        }
    }

    fn work(&mut self) {
        let done = self
            .context
            .wait(&mut self.events, 0, Some(Duration::from_micros(100)));
        done.unwrap_or_else(|error| panic!("{}", error.0));
    }

    fn connect(&mut self, server: SocketAddr, count: usize) -> Vec<ConnId> {
        let ids: Vec<ConnId> = (0..count)
            .map(|_| {
                self.context
                    .connect(server, 0)
                    .unwrap_or_else(|error| panic!("{error:?}"))
            })
            .collect();
        let limit = Instant::now() + STUCK;
        for &id in &ids {
            loop {
                let info = self.context.info(id).expect("it is open");
                if let Some(Failure { detail, .. }) = info.failure {
                    panic!("connecting: {detail}");
                }
                if info.peer_slots > 0 {
                    break;
                }
                assert!(Instant::now() < limit, "no answer to a connect");
                self.work();
            }
        }
        ids
    }

    /// Writes as much of `data` as the engine takes
    fn write(&mut self, id: ConnId, data: &[u8]) -> usize {
        match self.context.write(id, data) {
            Ok(taken) => taken,
            Err(WriteError::NoSlot | WriteError::QueueFull | WriteError::NoSendBuffer) => 0,
            Err(error) => panic!("write: {error:?}"),
        }
    }

    fn write_all(&mut self, id: ConnId, mut data: &[u8]) {
        let mut limit = Instant::now() + STUCK;
        while !data.is_empty() {
            let taken = self.write(id, data);
            if taken > 0 {
                limit = Instant::now() + STUCK;
            }
            assert!(
                Instant::now() < limit,
                "stuck with {} bytes to write",
                data.len()
            );
            data = &data[taken..];
            self.work();
        }
    }

    /// Appends what has arrived
    fn read(&mut self, id: ConnId, into: &mut Vec<u8>) -> Ended {
        let mut buffer = [0; 8192];
        loop {
            match self.context.read(id, &mut buffer) {
                Ok(Received::Bytes(bytes)) => into.extend_from_slice(&buffer[..bytes]),
                Ok(Received::End) => return Ended::End,
                Err(ReadError::Empty) => return Ended::No,
                Err(ReadError::Broken(failure)) => return Ended::Broken(failure.cause),
                Err(error) => panic!("read: {error:?}"),
            }
        }
    }

    /// Waits until something has arrived
    fn first_answer(&mut self, id: ConnId) -> Vec<u8> {
        let (mut got, limit) = (Vec::new(), Instant::now() + STUCK);
        while got.is_empty() {
            assert_eq!(self.read(id, &mut got), Ended::No);
            assert!(Instant::now() < limit, "no answer");
            self.work();
        }
        got
    }

    /// Everything until the connection ends, and how it did
    fn read_to_end(&mut self, id: ConnId) -> (Vec<u8>, Ended) {
        let (mut got, mut limit) = (Vec::new(), Instant::now() + STUCK);
        loop {
            let before = got.len();
            match self.read(id, &mut got) {
                Ended::No => {}
                ended => return (got, ended),
            }
            if got.len() > before {
                limit = Instant::now() + STUCK;
            }
            assert!(Instant::now() < limit, "stuck after {} bytes", got.len());
            self.work();
        }
    }

    fn close(&mut self, ids: &[ConnId]) {
        for &id in ids {
            self.context.close(id).expect("it is open");
        }
        let limit = Instant::now() + STUCK;
        while self.context.totals().closing > 0 {
            assert!(Instant::now() < limit, "a close doesn't end");
            self.work();
        }
        let totals = self.context.totals();
        assert_eq!(totals.closes_cut, 0, "{:?}", totals.last_cut);
    }
}

fn check(what: &str, number: u32, got: &[u8], from: usize) {
    for (at, &byte) in got.iter().enumerate() {
        let wanted = pattern(number, from + at);
        assert_eq!(
            byte,
            wanted,
            "{what}: byte {} of stream {number}",
            from + at
        );
    }
}

/// `count` connections at once send `bytes` each, in pieces of every size up
/// to 9,000, and get them back
fn echo(server: SocketAddr, count: usize, bytes: usize) {
    let mut client = Client::new(server, count as u32, 16);
    let ids = client.connect(server, count);
    let mut sent = vec![0; count];
    let mut got = vec![Vec::new(); count];
    let mut piece = 1;
    let mut limit = Instant::now() + STUCK;
    for &id in &ids {
        client.write_all(id, b"e");
    }
    while got.iter().any(|got| got.len() < bytes) {
        for (n, &id) in ids.iter().enumerate() {
            let len = piece.min(bytes - sent[n]);
            piece = piece * 7 % 9001;
            if len > 0 {
                let data: Vec<u8> = (sent[n]..sent[n] + len)
                    .map(|at| pattern(n as u32, at))
                    .collect();
                sent[n] += client.write(id, &data);
            }
            let before = got[n].len();
            assert_eq!(client.read(id, &mut got[n]), Ended::No);
            if got[n].len() > before {
                limit = Instant::now() + STUCK;
            }
        }
        assert!(
            Instant::now() < limit,
            "stuck: {:?}",
            got.iter().map(Vec::len).min()
        );
        client.work();
    }
    for (n, got) in got.iter().enumerate() {
        assert_eq!(got.len(), bytes);
        check("echo", n as u32, got, 0);
    }
    client.close(&ids);
}

/// The server sends `bytes` and closes at once. This side has 4 slots, and
/// looks only after `pause` ms.
fn source(server: SocketAddr, bytes: usize, pause: u64) {
    let mut client = Client::new(server, 1, 4);
    let id = client.connect(server, 1)[0];
    let mut request = b"s".to_vec();
    request.extend_from_slice(&(bytes as u32).to_le_bytes());
    client.write_all(id, &request);
    std::thread::sleep(Duration::from_millis(pause));
    let (got, ended) = client.read_to_end(id);
    assert_eq!((got.len(), ended), (bytes, Ended::End));
    check("source", 0, &got, 0);
    client.close(&[id]);
}

/// This side ends first and still gets the answer, the number of its bytes
fn half_close(server: SocketAddr) {
    let mut client = Client::new(server, 1, 16);
    let id = client.connect(server, 1)[0];
    client.write_all(id, &[b"h", &[7; 30_000][..]].concat());
    client.context.shutdown(id).expect("it is open");
    let (got, ended) = client.read_to_end(id);
    assert_eq!(
        (&got[..], ended),
        (&30_000u32.to_le_bytes()[..], Ended::End)
    );
    client.close(&[id]);
}

/// The server ends first, and still reads
fn server_ends_first(server: SocketAddr) {
    let mut client = Client::new(server, 1, 16);
    let id = client.connect(server, 1)[0];
    client.write_all(id, b"d");
    let (got, ended) = client.read_to_end(id);
    assert_eq!((&got[..], ended), (&b"bye"[..], Ended::End));
    client.write_all(id, &[9; 20_000]);
    client.close(&[id]);
}

/// Both sides end, or this one breaks off, with the interest and in the order
/// that each number stands for (rdma_server.c's `ends`)
fn ends(server: SocketAddr) {
    for how in 0..16 {
        let mut client = Client::new(server, 1, 4);
        let id = client.connect(server, 1)[0];
        client.write_all(id, &[b'p', how]);
        // The server's end may come with its answer
        let (mut got, limit) = (Vec::new(), Instant::now() + STUCK);
        while got.is_empty() {
            client.read(id, &mut got);
            assert!(Instant::now() < limit, "no answer");
            client.work();
        }
        assert_eq!(got, b"p");
        if how / 4 == 3 {
            client.context.abort(id).expect("it is open");
            while client.context.totals().closing > 0 {
                client.work();
            }
            continue;
        }
        client.write_all(id, b"xyz");
        client.context.shutdown(id).expect("it is open");
        assert_eq!(client.read_to_end(id), (Vec::new(), Ended::End));
        client.close(&[id]);
    }
}

/// The server breaks the connection off (SO_LINGER {1, 0})
fn reset(server: SocketAddr) {
    let mut client = Client::new(server, 1, 16);
    let id = client.connect(server, 1)[0];
    client.write_all(id, b"l");
    assert_eq!(client.read_to_end(id).1, Ended::Broken(Cause::Disconnected));
}

/// The server writes until it is refused, then once more, `bytes` (0 or 1)
/// that are taken whole, and closes when epoll tells it of room
fn room(server: SocketAddr) {
    for bytes in [0, 1] {
        let mut client = Client::new(server, 1, 4);
        let id = client.connect(server, 1)[0];
        client.write_all(id, &[b'o', bytes]);
        std::thread::sleep(Duration::from_millis(500));
        let (got, ended) = client.read_to_end(id);
        assert_eq!(ended, Ended::End);
        check("room", 0, &got, 0);
        client.close(&[id]);
    }
}

/// One connection has bytes for a server that takes one event at a time, while
/// another waits to be accepted: the server answers once both were reported
fn in_turn(server: SocketAddr) {
    let mut client = Client::new(server, 2, 4);
    let first = client.connect(server, 1)[0];
    client.write_all(first, b"n");
    assert_eq!(client.first_answer(first), b"n");
    let second = client.connect(server, 1)[0];
    client.write_all(first, b"!");
    assert_eq!(client.first_answer(first), b"!");
    client.close(&[first, second]);
}

/// `count` connections take every place of the server, and two more clients are
/// refused for want of one
fn full(server: SocketAddr, count: usize) {
    let mut client = Client::new(server, count as u32, 4);
    let ids = client.connect(server, count);
    for _ in 0..2 {
        let mut late = Client::new(server, 1, 4);
        let id = late.context.connect(server, 0).expect("it has a place");
        let limit = Instant::now() + STUCK;
        let failure = loop {
            let info = late.context.info(id).expect("it is open");
            if let Some(failure) = info.failure {
                break failure;
            }
            assert!(info.peer_slots == 0 && Instant::now() < limit, "{info:?}");
            late.work();
        };
        assert_eq!(failure.cause, Cause::PeerFull, "{failure}");
    }
    client.close(&ids);
}

/// `count` connections at once get `bytes` each from a server with one send
/// buffer more than places, for which they stand in line
fn pool(server: SocketAddr, count: usize, bytes: usize) {
    let mut client = Client::new(server, count as u32, 4);
    let ids = client.connect(server, count);
    for &id in &ids {
        client.write_all(id, &[b"b", &(bytes as u32).to_le_bytes()[..]].concat());
    }
    let (mut got, mut limit) = (vec![Vec::new(); count], Instant::now() + STUCK);
    let mut open: Vec<usize> = (0..count).collect();
    while !open.is_empty() {
        open.retain(|&n| {
            let before = got[n].len();
            let ended = client.read(ids[n], &mut got[n]);
            if got[n].len() > before {
                limit = Instant::now() + STUCK;
            }
            assert!(matches!(ended, Ended::No | Ended::End), "{ended:?}");
            ended == Ended::No
        });
        assert!(Instant::now() < limit, "stuck: {open:?}");
        client.work();
    }
    for got in &got {
        assert_eq!(got.len(), bytes);
        check("pool", 0, got, 0);
    }
    client.close(&ids);
}

/// This side breaks `count` connections off, half of them with bytes under way
fn abort(server: SocketAddr, count: usize) {
    let mut client = Client::new(server, count as u32, 16);
    let ids = client.connect(server, count);
    for &id in &ids {
        client.write_all(id, b"w");
    }
    // The server says that it has them, or the abort could overtake the byte
    for &id in &ids {
        client.first_answer(id);
    }
    for (n, &id) in ids.iter().enumerate() {
        if n % 2 == 1 {
            client.write(id, &[1; 5000]);
        }
        client.context.abort(id).expect("it is open");
    }
    while client.context.totals().closing > 0 {
        client.work();
    }
}

/// Keeps `count` connections busy until this process is killed
fn endless(server: SocketAddr, count: usize) {
    let mut client = Client::new(server, count as u32, 16);
    let ids = client.connect(server, count);
    for &id in &ids {
        client.write_all(id, b"e");
    }
    println!("busy");
    loop {
        for &id in &ids {
            client.write(id, &[3; 3000]);
            let mut got = Vec::new();
            assert_eq!(client.read(id, &mut got), Ended::No);
        }
        client.work();
    }
}

/// Asks the server to stop while it still holds `count` other connections
fn quit(server: SocketAddr, count: usize) {
    let mut client = Client::new(server, count as u32 + 1, 4);
    let ids = client.connect(server, count + 1);
    // An answer from each: one the server hasn't accepted yet is reset
    for &id in &ids[1..] {
        client.write_all(id, b"e!");
    }
    for &id in &ids[1..] {
        client.first_answer(id);
    }
    client.write_all(ids[0], b"q");
    for &id in &ids {
        // In order, though the server is stopping
        assert_eq!(client.read_to_end(id).1, Ended::End);
    }
    client.close(&ids);
}

fn exchange(server: SocketAddr, name: &str, count: usize, pause: u64) {
    let file = |what| std::fs::read(format!("{name}.{what}")).expect("the file");
    let (requests, answers) = (file("requests"), file("answers"));
    let mut client = Client::new(server, count as u32, 16);
    let ids = client.connect(server, count);
    let mut sent = vec![0; count];
    let mut got = vec![Vec::new(); count];
    let start = Instant::now();
    let (pause, mut progress) = (Duration::from_millis(pause), start);
    while got.iter().any(|got| got.len() < answers.len()) {
        for (n, &id) in ids.iter().enumerate() {
            let rest = &requests[sent[n]..];
            let piece = &rest[..rest.len().min(n + 1)];
            let taken = if piece.is_empty() {
                0
            } else {
                client.write(id, piece)
            };
            sent[n] += taken;
            let before = got[n].len();
            if start.elapsed() >= pause {
                assert_eq!(client.read(id, &mut got[n]), Ended::No, "connection {n}");
            }
            if taken > 0 || got[n].len() > before {
                progress = Instant::now();
            }
        }
        assert!(
            progress.elapsed() < STUCK + pause,
            "stuck: {:?}",
            got.iter().map(Vec::len).min()
        );
        client.work();
    }
    for (n, got) in got.iter().enumerate() {
        let wrong = got
            .iter()
            .zip(&answers)
            .position(|(got, wanted)| got != wanted);
        assert_eq!((got.len(), wrong), (answers.len(), None), "connection {n}");
    }
    client.close(&ids);
    println!(
        "{} bytes answered in {:?}",
        count * answers.len(),
        start.elapsed()
    );
}

fn load(server: SocketAddr, name: &str, count: usize) {
    let file = |what: String| std::fs::read(what).expect("the file");
    // Requests and answers: the first exchange, and each one after it
    let exchanges = [name.to_string(), format!("{name}-again")].map(|name| {
        (
            file(format!("{name}.requests")),
            file(format!("{name}.answers")),
        )
    });
    let mut client = Client::new(server, count as u32, 16);
    // How much of the requests was sent, the answers so far, exchanges done
    let mut open: Vec<_> = client
        .connect(server, count)
        .into_iter()
        .map(|id| (id, 0, Vec::new(), 0))
        .collect();
    let (mut busy, mut total) = (false, 0);
    let mut limit = Instant::now() + STUCK;
    while !open.is_empty() {
        open.retain_mut(|(id, sent, got, done)| {
            let (requests, answers) = &exchanges[usize::from(*done > 0)];
            if *sent < requests.len() {
                match client.context.write(*id, &requests[*sent..]) {
                    Ok(taken) => *sent += taken,
                    // The read below tells why
                    Err(WriteError::Broken(_)) => {}
                    Err(WriteError::NoSlot | WriteError::QueueFull | WriteError::NoSendBuffer) => {}
                    Err(error) => panic!("write: {error:?}"),
                }
            }
            let before = got.len();
            let ended = client.read(*id, got);
            let wrong = got
                .iter()
                .zip(answers)
                .position(|(got, wanted)| got != wanted);
            assert!(
                wrong.is_none() && got.len() <= answers.len(),
                "exchange {done}: {} of {} bytes, wrong at {wrong:?}",
                got.len(),
                answers.len()
            );
            if got.len() > before || ended != Ended::No {
                limit = Instant::now() + STUCK;
            }
            if got.len() == answers.len() {
                got.clear();
                *sent = 0;
                *done += 1;
                total += 1;
            }
            assert!(
                matches!(ended, Ended::No | Ended::Broken(Cause::Disconnected)),
                "{ended:?}"
            );
            ended == Ended::No
        });
        if !busy && open.iter().all(|(.., done)| *done > 1) {
            busy = true;
            println!("busy");
        }
        assert!(Instant::now() < limit, "stuck");
        client.work();
    }
    println!("{count} connections broke: the server is gone; {total} exchanges before that");
}

/// One TCP connection carried over RDMA
struct Relayed {
    tcp: TcpStream,
    /// Read from TCP and not yet taken by the engine, and the other way
    up: Vec<u8>,
    down: Vec<u8>,
    tcp_ended: bool,
}

fn relay(server: SocketAddr, port: u16, piece: usize) {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("the relay's port");
    listener.set_nonblocking(true).unwrap();
    let mut client = Client::new(server, 300, 16);
    let mut open: HashMap<ConnId, Relayed> = HashMap::new();
    let mut buffer = vec![0; 1 << 16];
    println!("relaying");
    loop {
        while let Ok((tcp, _)) = listener.accept() {
            tcp.set_nonblocking(true).unwrap();
            tcp.set_nodelay(true).unwrap();
            let id = client.connect(server, 1)[0];
            let relayed = Relayed {
                tcp,
                up: Vec::new(),
                down: Vec::new(),
                tcp_ended: false,
            };
            open.insert(id, relayed);
        }
        client.work();
        let mut done = Vec::new();
        for (&id, relayed) in &mut open {
            if relayed.up.is_empty() && !relayed.tcp_ended {
                match relayed.tcp.read(&mut buffer) {
                    Ok(0) => {
                        relayed.tcp_ended = true;
                        client.context.shutdown(id).expect("it is open");
                    }
                    Ok(bytes) => relayed.up.extend_from_slice(&buffer[..bytes]),
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                    Err(error) => panic!("TCP: {error}"),
                }
            }
            if !relayed.up.is_empty() {
                let len = if piece == 0 {
                    relayed.up.len()
                } else {
                    piece.min(relayed.up.len())
                };
                let taken = client.write(id, &relayed.up[..len]);
                relayed.up.drain(..taken);
            }
            let ended = client.read(id, &mut relayed.down);
            match relayed.tcp.write(&relayed.down) {
                Ok(bytes) => drop(relayed.down.drain(..bytes)),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(_) => relayed.down.clear(),
            }
            if ended != Ended::No && relayed.down.is_empty() {
                if ended != Ended::End {
                    println!("relayed connection: {ended:?}");
                }
                done.push(id);
            }
        }
        for id in done {
            open.remove(&id);
            client.context.close(id).expect("it is open");
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [server, case, numbers @ ..] = args.as_slice() else {
        panic!("usage: peer SERVER CASE [NUMBER...]");
    };
    let server: SocketAddr = server.parse().expect("ADDRESS:PORT");
    if let ("exchange", [name, count, pause]) = (case.as_str(), numbers) {
        let number = |text: &String| text.parse().expect("a number");
        return exchange(server, name, number(count), number(pause) as u64);
    }
    if let ("load", [name, count]) = (case.as_str(), numbers) {
        return load(server, name, count.parse().expect("a number"));
    }
    let numbers: Vec<usize> = numbers
        .iter()
        .map(|n| n.parse().expect("a number"))
        .collect();
    match (case.as_str(), numbers.as_slice()) {
        ("echo", &[count, bytes]) => echo(server, count, bytes),
        ("source", &[bytes, pause]) => source(server, bytes, pause as u64),
        ("half-close", []) => half_close(server),
        ("server-ends-first", []) => server_ends_first(server),
        ("ends", []) => ends(server),
        ("reset", []) => reset(server),
        ("full", &[count]) => full(server, count),
        ("in-turn", []) => in_turn(server),
        ("room", []) => room(server),
        ("pool", &[count, bytes]) => pool(server, count, bytes),
        ("abort", &[count]) => abort(server, count),
        ("endless", &[count]) => endless(server, count),
        ("quit", &[count]) => quit(server, count),
        ("relay", &[port, piece]) => relay(server, port as u16, piece),
        _ => panic!("no case {case} with {} numbers", numbers.len()),
    }
}

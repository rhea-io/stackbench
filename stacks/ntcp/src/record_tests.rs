//! The recorder on a loopback Network. The hardware cases use the TSC in
//! place of the card's clock. The file's places are numbers here, to hold
//! the recorder against the format as written.

use super::*;
use crate::engine::Wire;
use ntcp_native::{Network, NetworkConfig};
use std::os::unix::net::UnixDatagram;

struct Run {
    server: Server,
    shared: &'static Shared,
    net: Network<Wire>,
    file: PathBuf,
    requests: u64,
}

fn run(name: &str, clock: CardClock) -> Run {
    run_after(60, 60, name, Some(clock), None)
}

fn run_after(
    delay: u64,
    window: u64,
    name: &str,
    clock: Option<CardClock>,
    loader: Option<&str>,
) -> Run {
    let dir = std::env::temp_dir().join(format!("record-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("latency.rec");
    // SAFETY: a plain system call.
    let cpu = unsafe { libc::sched_getcpu() } as usize;
    let text = format!(
        r#"{{"file": {file:?}, "cpu": {cpu}, "after_requests": 1000, "delay_ms": {delay}, "window_ms": {window},
            "max_requests": 300000}}"#
    );
    let mut given: Value = serde_json::from_str(&text).unwrap();
    if let Some(body) = loader {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("loader");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o700)).unwrap();
        given["interruptions"] = serde_json::json!({"program": path, "cpu": cpu});
    }
    let settings = Settings::parse(&given).unwrap();
    // SAFETY: as ntcp_mux_record's.
    let shared: &'static Shared = Box::leak(Box::new(unsafe { std::mem::zeroed() }));
    let hz = crate::owner::tsc_hz();
    let server = start(&settings, shared, clock, usize::from(cpu == 0), hz, 1500).unwrap();
    let wire = Wire(UnixDatagram::pair().unwrap().0);
    let mut config = NetworkConfig::new("198.18.0.1".parse().unwrap(), 1500, 0);
    config.tcp.max_buffer_bytes = config.buffer_budget(1, &wire).unwrap();
    let net = Network::new(config, wire, [7; 32], 0).unwrap();
    Run {
        server,
        shared,
        net,
        file,
        requests: 0,
    }
}

impl Run {
    /// A pass of the application's loop: the switch if wanted, a round with a
    /// frame, a request. Whether the window is open after it.
    fn pass(&mut self) -> bool {
        let shared = self.shared;
        if shared.wanted.load(Acquire) != shared.on.load(Relaxed) {
            self.server.switch(&mut self.net, self.requests);
        }
        let now = tsc();
        let place = self.server.round_begins(&self.net);
        self.server.round(&mut self.net, now, place, 1);
        if shared.on.load(Relaxed) == 0 {
            return false;
        }
        // record.hh's record_request, with one unread byte on alternate turns.
        if self.requests == 0 {
            assert_eq!(shared.s_high.load(Relaxed), now >> 32);
        }
        let at = shared.s_at.load(Relaxed);
        let time = tsc();
        let left = (self.requests + 1) % 2;
        let extra = u64::from(left != 0 || time >> 32 != shared.s_high.load(Relaxed));
        let word = S_TSC.put(time) | S_FD.put(5) | S_KEPT.put(left) | S_EXT.put(extra);
        // SAFETY: S's ring, which start() leaked.
        let ring = unsafe { std::slice::from_raw_parts(shared.s.load(Relaxed), RING) };
        ring[at as usize % RING].store(word, Relaxed);
        if extra != 0 {
            let high = time >> 32;
            ring[(at as usize + 1) % RING].store(S_HIGH.put(high) | S_LEFT.put(left), Relaxed);
            shared.s_high.store(high, Relaxed);
            shared.s_extensions.fetch_add(1, Relaxed);
        }
        shared.s_at.store(at + 1 + extra, Release);
        self.requests += 1;
        true
    }

    fn open(&mut self) {
        self.shared.requests.store(1000, Relaxed);
        while !self.pass() {
            assert!(!self.server.thread.is_finished(), "{:?}", self.file);
        }
    }
}

fn card() -> CardClock {
    Box::new(|| Ok(tsc()))
}

#[test]
fn a_window_becomes_a_file_with_nothing_missing() {
    check_window("window", Some(card()));
    check_window("poll", None);
}

fn check_window(name: &str, clock: Option<CardClock>) {
    let software = clock.is_none();
    let mut run = run_after(0, 400, name, clock, None);
    run.open();
    // At most a request in 2 us, so that the thread has 130 ms to come back
    // from another; many times what the ring holds.
    while run.pass() {
        let last = std::time::Instant::now();
        while last.elapsed().as_nanos() < 2000 {
            std::hint::spin_loop();
        }
    }
    assert!(
        run.shared.s_at.load(Relaxed) > RING as u64,
        "{}",
        run.requests
    );
    run.server.finish().unwrap();
    let data = std::fs::read(&run.file).unwrap();
    let words: Vec<u64> = data
        .as_chunks()
        .0
        .iter()
        .map(|w| u64::from_le_bytes(*w))
        .collect();
    assert_eq!(data[..16], *b"SBLATREC\x08\0\0\0\0\x10\0\0");
    assert_eq!([words[46], words[49]], [40, 40]); // connection rows at both edges
    let (start, end) = (words[4], words[5]);
    let window = (end - start) as f64 / words[2] as f64;
    assert!((1.4..5.0).contains(&window), "{window} s");
    // Requests count from a second after its start.
    assert_eq!(words[91] - start, words[2]);
    let flags = if software { 6 | 8 } else { 6 };
    assert_eq!(words[6], flags | 1460 << 32);
    assert_eq!(words[22..32], [0; 10]);
    // Requests and frames against the application's count.
    assert_eq!([words[18], words[19]], [0, run.requests]);
    let count = |stream: usize| {
        let [made, emptied, on_disk] = words[64 + 3 * stream..][..3] else {
            unreachable!()
        };
        assert_eq!((made, emptied), (emptied, on_disk), "stream {stream}");
        made
    };
    let s_words = run.requests + run.shared.s_extensions.load(Relaxed);
    assert_eq!([0, 1, 6].map(count), [0, s_words, 0]);
    assert_eq!([words[36], words[37]], [s_words, 8]);
    // A round for each request.
    assert_eq!(count(2), run.requests);
    let pairs = count(4);
    assert_eq!(words[51], pairs);
    if software {
        assert_eq!(words[3], 0);
        assert_eq!(pairs, 0);
    } else {
        assert!(pairs >= 3);
        // The card's clock is the TSC here.
        assert!(
            words[3].abs_diff(words[2]) < words[2] / 10_000,
            "{} {}",
            words[2],
            words[3]
        );
    }
    let mut at = 4096;
    for (i, section) in words[32..59].as_chunks::<3>().0.iter().enumerate() {
        assert_eq!(section[0], at, "section {i}");
        at = (at + section[1] * section[2]).next_multiple_of(64);
    }
    assert_eq!(data.len() as u64, at);
    // The first round is the window's start, and rounds and requests alternate.
    let mut s = &words[words[35] as usize / 8..][..s_words as usize];
    let r = &words[words[38] as usize / 8..][..run.requests as usize * 2];
    assert_eq!(r[0], start);
    let mut last = start;
    for (i, round) in r.chunks_exact(2).enumerate() {
        let extra = (s[0] >> 47 & 1) as usize;
        let left = (i + 1) as u64 % 2;
        assert_eq!(s[0] >> 32 & 0x7fff, 5 | left << 14);
        let mut high = last >> 32;
        if extra != 0 {
            assert_eq!(s[1] >> 32, left);
            high = s[1] as u32 as u64;
        }
        let time = high << 32 | s[0] as u32 as u64;
        assert_eq!(extra != 0, left != 0 || high != last >> 32);
        assert!(round[0] < time, "request {i}");
        assert!(i == 0 || last < round[0], "round {i}");
        last = time;
        s = &s[1 + extra..];
    }
    assert!(s.is_empty());
    // The readings lie around the window.
    assert!(words[89] <= start && words[90] >= end);
    assert!((0..19).all(|row| words[92 + 2 * row] <= words[93 + 2 * row]));
    std::fs::remove_dir_all(run.file.parent().unwrap()).unwrap();
}

#[test]
fn the_window_needs_the_loaders_ready_success_and_file() {
    for (name, ready, on_term, valid, written) in [
        ("loader", "ready", r#"echo "$@" > "$4""#, true, true),
        ("unready", "no", "exit 0", false, false),
        (
            "failed",
            "ready",
            r#"echo "$@" > "$4"; exit 1"#,
            false,
            true,
        ),
        ("missing", "ready", "exit 0", false, false),
    ] {
        let script = format!("trap '{on_term}; exit 0' TERM\necho {ready}\nwhile :; do :; done");
        let mut run = run_after(100, 400, name, Some(card()), Some(&script));
        let reached = std::time::Instant::now();
        run.shared.requests.store(1000, Relaxed);
        while !run.server.thread.is_finished() {
            run.pass();
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // Even the loader that immediately says "no" starts after the delay.
        assert!(reached.elapsed().as_millis() >= 95, "{name}");
        let status = run.server.finish();
        let taken = run.file.with_file_name("taken.rec");
        assert_eq!(run.requests != 0, ready == "ready", "{name}: {status:?}");
        assert_eq!(status.is_ok(), valid, "{name}: {status:?}");
        assert_eq!(run.file.exists(), valid, "{name}");
        assert_eq!(taken.exists(), written, "{name}");
        if written {
            let line = std::fs::read_to_string(&taken).unwrap();
            // SAFETY: a plain system call.
            let tid = unsafe { libc::gettid() };
            assert!(
                line.starts_with(&format!("{tid} "))
                    && line.ends_with(&format!(" {}\n", taken.display()))
            );
        }
        std::fs::remove_dir_all(run.file.parent().unwrap()).unwrap();
    }
}

#[test]
fn s_wraps_between_words_and_reserves_an_unpublished_extension() {
    let mut stream = Stream {
        ring: ring(4),
        entry: ENTRY_WORDS[SECTION_S],
        at: Box::leak(Box::new(AtomicU64::new(3))),
        taken: 3,
        kept: Vec::new(),
    };
    stream.ring[3].store(1 << 47, Relaxed);
    stream.ring[0].store(42, Relaxed);
    stream.at.store(5, Release);
    stream.empty("S").unwrap();
    assert_eq!(stream.kept, [1 << 47, 42]);
    // Three published words leave just one slot. The next entry could
    // already be writing its second word over the oldest one.
    stream.at.store(8, Release);
    assert_eq!(
        stream.empty("S").unwrap_err(),
        "S's ring holds 4 words, 3 waited"
    );
}

#[test]
fn an_overrun_ring_ends_the_recording_and_not_the_owner() {
    static STUCK: AtomicBool = AtomicBool::new(false);
    let mut run = run(
        "overrun",
        Box::new(|| {
            while STUCK.load(Relaxed) {
                std::hint::spin_loop();
            }
            Ok(tsc())
        }),
    );
    run.open();
    STUCK.store(true, Relaxed);
    // Until the thread takes nothing any more, and then more than fits.
    std::thread::sleep(std::time::Duration::from_millis(120));
    for _ in 0..RING {
        assert!(run.pass());
    }
    STUCK.store(false, Relaxed);
    while run.pass() {}
    let why = run.server.finish().unwrap_err();
    assert!(why.starts_with("S's ring holds 131072 words, "), "{why}");
    assert!(!run.file.exists());
    std::fs::remove_dir_all(run.file.parent().unwrap()).unwrap();
}

#[test]
fn no_file_without_a_window_a_clock_or_a_connections_positions() {
    // One request short of the 1000 that the recording waits for.
    let stopped = run_after(0, 60, "stopped", Some(card()), None);
    stopped.shared.requests.store(999, Relaxed);
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(stopped.shared.wanted.load(Relaxed), 0);
    let why = stopped.server.finish().unwrap_err();
    let told = "stopped before the end; it begins after 1000 requests, 999 were served";
    assert_eq!(why, told);

    let clockless = run(
        "clockless",
        Box::new(|| Err(std::io::ErrorKind::Unsupported.into())),
    );
    while !clockless.server.thread.is_finished() {}
    let why = clockless.server.finish().unwrap_err();
    assert!(why.starts_with("read the card's clock"), "{why}");

    let invalid = run("invalid-fd", card());
    invalid.server.opened(&invalid.net, 1 << 14, None);
    let why = invalid.server.finish().unwrap_err();
    assert_eq!(why, "descriptor 16384 doesn't fit the entries");

    let mut unknown = run("unknown", card());
    unknown.open();
    unknown.server.opened(&unknown.net, 6, None);
    while unknown.pass() {}
    let why = unknown.server.finish().unwrap_err();
    assert!(why.contains("descriptor 6's positions"), "{why}");
    for file in [stopped.file, clockless.file, invalid.file, unknown.file] {
        assert!(!file.exists());
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }
}

#[test]
fn empty_rounds_flushes_and_calls_are_told_as_the_format_says() {
    let mut run = run("rounds", card());
    run.open();
    let (server, net, shared) = (&mut run.server, &mut run.net, run.shared);
    // ntcp's counts: 7 bursts, one of them refused whole.
    let bursts: &'static [AtomicU64; 9] = Box::leak(Box::default());
    bursts[0].store(7, Relaxed);
    bursts[1].store(13, Relaxed);
    bursts[8].store(1, Relaxed);
    shared
        .bursts
        .store(bursts.as_ptr().cast_mut().cast(), Relaxed);
    let last = |server: &Server| {
        let at = server.rounds() - 2;
        // SAFETY: R's ring, which start() leaked.
        let ring = unsafe { std::slice::from_raw_parts(shared.r.load(Relaxed), RING) };
        [0, 1].map(|i| ring[at as usize % RING + i].load(Relaxed))
    };
    let (before, now) = (server.rounds(), tsc());
    server.round(net, now, 0, 0);
    assert_eq!(
        (server.rounds(), last(server)),
        (before + 2, [now, 6 << 48])
    );
    assert_eq!(shared.packets.load(Relaxed), 13);
    let empty = server.empty_at;
    server.round(net, now + server.beat - 1, 0, 0);
    assert_eq!(server.rounds(), before + 2);
    assert_eq!(server.empty_at, empty);
    // An owner that polls shows it before its silence looks like a stop.
    server.round(net, now + server.beat, 0, 0);
    assert_eq!(server.rounds(), before + 4);
    assert_eq!(last(server)[0], now + server.beat);
    // Frames that went to the driver, and an entry of another kind, are told of by the next round.
    bursts[0].store(9, Relaxed);
    bursts[1].store(27, Relaxed);
    server.round(net, now + server.beat + 1, 0, 0);
    assert_eq!(shared.packets.load(Relaxed), 27);
    assert_eq!((server.rounds(), last(server)[1]), (before + 6, 8 << 48));
    server.rare(net, KIND_FREEING, now, [0; 3]);
    server.round(net, now + server.beat + 2, 0, 0);
    server.round(net, now + server.beat + 3, 0, 0);
    assert_eq!(server.rounds(), before + 8);
    // A round with frames; it ran inside a read, whose own work goes on at its end.
    let ahead = server.rounds();
    bursts[0].store(10, Relaxed);
    bursts[1].store(32, Relaxed);
    server.round(net, now + server.beat + 4, 0x5_1234_5678, 300);
    assert_eq!(last(server)[1], 9 << 48 | 300 << 32 | 0x1234_5678);
    assert_eq!(shared.packets.load(Relaxed), 32);
    let x = |back: u64| {
        let at = (shared.x_at.load(Relaxed) - back * X_WORDS as u64) as usize % X_RING;
        server.x[at..][..X_WORDS]
            .iter()
            .map(|w| w.load(Relaxed))
            .collect::<Vec<_>>()
    };
    server.inside(net, CALL_READ, ahead);
    assert_eq!(x(1)[0], KIND_ROUND_END | CALL_READ << 32);
    assert_eq!(shared.s_at.load(Relaxed), 2);
    assert_eq!(x(1)[3], 1); // one extended request preceded both rare entries
    assert_eq!(x(2)[3], 1);
    assert_eq!(
        (x(1)[1], x(1)[4]),
        (shared.read_clock.load(Relaxed), server.rounds() / 2)
    );
    // One that wasn't told of has no end either, but the read's work begins behind it all the same.
    let (rare, clock) = (shared.x_at.load(Relaxed), shared.read_clock.load(Relaxed));
    server.inside(net, CALL_READ, server.rounds());
    assert_eq!(shared.x_at.load(Relaxed), rare);
    assert!(shared.read_clock.load(Relaxed) > clock);
    shared.wanted.store(0, Relaxed);
    server.switch(net, run.requests);
    assert_eq!(server.edge.as_ref().unwrap().counters[COUNTER_FLUSHES], 0);
    drop(run.server.finish());
    std::fs::remove_dir_all(run.file.parent().unwrap()).unwrap();
}

#[test]
fn the_newest_stamp_is_the_last_frames_and_not_held_outputs() {
    let long = |stamp: u64, flags: u64| [stamp | 0xffff << 32 | 9 << 48, 5 << 32 | flags << 48, 77];
    let (short, held) = (0x1234 << 48 | 5 << 32 | 0xfeed_0001, long(0, 2));
    assert_eq!(newest_stamp(&[short]), Some(0xfeed_0001));
    let pruned = [0xffff << 32, 5 << 32 | 1 << 52, 0];
    let words = [&[short][..], &long(0xfeed_0002, 1), &held, &pruned].concat();
    assert_eq!(newest_stamp(&words), Some(0xfeed_0002));
    // Cut off in the last entry, and nothing but held output.
    assert_eq!(newest_stamp(&words[..3]), Some(0xfeed_0001));
    assert_eq!(newest_stamp(&held), None);
}

#[test]
fn a_gap_is_the_machines_only_where_the_owner_read_no_clock() {
    let begin = (7 << 32) - 1000;
    let gap = |kept| [([begin, begin + 100_000], kept)];
    let window = [begin - 5000, begin + 500_000];
    let stops = |gaps: &[Gap], s: &[u64], r: &[u64], x: &[u64]| {
        let mut requests = Vec::new();
        let mut high = window[0] >> 32;
        for t in s {
            let time = begin + t;
            let extra = time >> 32 != high;
            requests.push(S_TSC.put(time) | S_EXT.put(u64::from(extra)));
            if extra {
                high = time >> 32;
                requests.push(high);
            }
        }
        let rounds = r.iter().flat_map(|t| [begin + t, 0]).collect::<Vec<_>>();
        super::stops(gaps, [&requests, &rounds, x], window, 40_000)
    };
    let whole = vec![[begin, begin + 100_000]];
    assert_eq!(stops(&gap([0, 0]), &[], &[], &[]), whole);
    // Entries before the gap and after it are no reads in it.
    assert_eq!(
        stops(&gap([0, 2]), &[200_000], &[50_000, 100_001], &[]),
        whole
    );
    // Reads near its ends leave the stop between them, any in the middle none.
    let ends = stops(&gap([0, 0]), &[300], &[99_000], &[]);
    assert_eq!(ends, [[begin + 300, begin + 99_000]]);
    assert!(stops(&gap([0, 0]), &[35_000], &[70_000], &[]).is_empty());
    let x = [3, begin + 61_000, 0, 0, 0, 0, 0, 0];
    assert!(stops(&gap([0, 0]), &[30_000], &[], &x).is_empty());
    // Outside the window.
    let early = [([begin - 90_000, begin - 6000], [0, 0])];
    assert!(stops(&early, &[], &[], &[]).is_empty());
}

#[test]
fn short_requests_keep_the_high_half_from_before_the_gap() {
    let base = 9 << 32;
    let gaps = [
        ([base, base + 100], [2, 0]),
        ([base + 100, base + 200], [3, 0]),
    ];
    // The window opened several low-half wraps before the first S. Only
    // its extension, already copied before either gap, gives the high half.
    let requests = [1 << 47, 9, 25, 175];
    let stops = stops(&gaps, [&requests, &[], &[]], [1 << 32, base + 500], 60);
    assert_eq!(stops, [[base + 25, base + 100], [base + 100, base + 175]]);
}

#[test]
fn only_the_part_of_a_gap_inside_the_window_can_be_a_stop() {
    let wrap = 7_u64 << 32;
    let (start, end) = (wrap - 60_000, wrap + 60_000);
    let (early, late) = (start - 200_000, end + 200_000);
    let gap = |begin, finish, rounds: &[u64]| {
        let gaps = [([begin, finish], [0, 0])];
        stops(&gaps, [&[], rounds, &[]], [start, end], 100_000)
    };
    // A stale tick before the first round, or a late one after the final drain.
    assert!(gap(early, start + 99_999, &[start, 0]).is_empty());
    assert!(gap(end - 99_999, late, &[]).is_empty());
    assert!(gap(early, start - 1, &[]).is_empty());
    assert!(gap(end + 1, late, &[]).is_empty());
    // Exactly the threshold survives at either edge, even across a low-half wrap.
    assert_eq!(
        gap(early, start + 100_000, &[start, 0]),
        [[start, start + 100_000]]
    );
    assert_eq!(gap(end - 100_000, late, &[]), [[end - 100_000, end]]);
    // A round at the wrap leaves neither side long enough.
    assert!(gap(early, late, &[start, 0, wrap, 0]).is_empty());
}

#[test]
fn the_readings_take_the_cpus_own_column() {
    let proc = std::env::temp_dir().join(format!("record-proc-{}", std::process::id()));
    let task = proc.join("self/task/42");
    std::fs::create_dir_all(&task).unwrap();
    let write = |name: &str, text: &str| std::fs::write(proc.join(name), text).unwrap();
    // CPU 1 is offline.
    write(
        "interrupts",
        "      CPU0  CPU2\n  8:  1  2  IO-APIC  8-edge  rtc0\n 24:  3  40  PCI-MSI  1-edge  nic\n\
         NMI:  5  600  Non-maskable interrupts\nLOC:  7  8000  Local timer interrupts\n\
         TLB:  9  90000  TLB shootdowns\nERR:  77\nMIS:  0\n",
    );
    write(
        "softirqs",
        "      CPU0  CPU2\n  HI:  1  11\n NET_RX:  2  22\n RCU:  3  33\n",
    );
    write(
        "self/task/42/status",
        "Name:\tmtd\nnonvoluntary_ctxt_switches:\t17\n",
    );
    write("self/task/42/schedstat", "123456 789 55\n");
    let read = |cpu| readings(proc.to_str().unwrap(), cpu, 42);
    let mut rows = [0; 19];
    for (row, count) in [
        (0, 8000),
        (3, 90000),
        (4, 42),
        (5, 600),
        (6, 11),
        (9, 22),
        (15, 33),
    ] {
        rows[row] = count;
    }
    (rows[16], rows[17], rows[18]) = (17, 789, 123456);
    assert_eq!(read(2).unwrap(), rows);
    assert!(read(1).unwrap_err().contains("no column for CPU 1"));
    write("self/task/42/schedstat", "\n");
    assert!(read(2).unwrap_err().contains("no reading 17"));
    std::fs::remove_dir_all(proc).unwrap();
}

#[test]
fn the_settings_are_all_six_or_an_error() {
    let parse = |text: &str| Settings::parse(&serde_json::from_str(text).unwrap());
    let all = r#"{"file": "/a", "cpu": 3, "after_requests": 2, "delay_ms": 1, "window_ms": 9,
        "max_requests": 5}"#;
    assert_eq!(parse(all).unwrap().window_ms, 9);
    for (from, to, why) in [
        ("\"cpu\": 3, ", "", "needs \"cpu\""),
        ("\"/a\"", "7", "needs \"file\""),
        ("9", "-9", "needs \"window_ms\""),
        ("\"cpu\"", "\"core\": 1, \"cpu\"", "unknown key"),
    ] {
        let error = parse(&all.replace(from, to)).unwrap_err();
        assert!(error.contains(why), "{error}");
    }
    assert!(parse("true").unwrap_err().contains("needs"));
}

#[test]
fn a_window_of_nothing_is_refused() {
    let all = r#"{"file": "/a", "cpu": 3, "after_requests": 2, "delay_ms": 0, "window_ms": 9,
        "max_requests": 5}"#;
    for (key, number) in [("after_requests", 2), ("window_ms", 9), ("max_requests", 5)] {
        let text = all.replace(&format!("\"{key}\": {number}"), &format!("\"{key}\": 0"));
        let error = Settings::parse(&serde_json::from_str(&text).unwrap()).unwrap_err();
        assert!(error.contains(&format!("has 0 as \"{key}\"")), "{error}");
    }
}

#[test]
fn the_ticks_stop_of_both_cpus_goes_unnamed_and_the_firmwares_doesnt() {
    // At 1 GHz.
    let named = |ns: u64| {
        let gap = [([5000, 5000 + ns], [0, 0])];
        super::stops(
            &gap,
            [&[]; 3],
            [0, 1 << 30],
            cycles_of(STOP_NS, 1_000_000_000),
        )
        .len()
    };
    assert_eq!([50_000, 99_999, 100_000, 200_000].map(named), [0, 0, 1, 1]);
}

#[test]
fn only_a_stamp_of_the_last_10_ms_is_the_cards() {
    let (hz, now) = (1_000_000_000, 7 << 32 | 1000); // shortly after a turn of the low half
    let before = |ns: u64| just_before((now - ns) as u32, now, hz);
    assert!(before(0) && before(9_999_999));
    assert!(!before(10_000_000) && !before(1_000_000_000));
    assert!(
        !just_before(now as u32 + 1, now, hz),
        "a stamp of the future"
    );
}

fn edge(place: u64, last: u64) -> Edge {
    Edge {
        tsc: 0,
        place,
        last,
        counters: [7; 6],
        partial_bursts: 0,
        table: Vec::new(),
    }
}

#[test]
fn a_frame_without_a_stamp_ends_the_recording_as_a_dropped_entry_does() {
    let start = edge(0, 0);
    check_frames(&start, &edge(0, 0)).unwrap();
    for (id, why) in [
        (COUNTER_UNSTAMPED, "2 frames came without a stamp"),
        (COUNTER_DROPPED, "2 entries of F were dropped"),
    ] {
        let mut end = edge(0, 0);
        end.counters[id] += 2;
        let error = check_frames(&start, &end).unwrap_err();
        assert!(error.starts_with(why), "{error}");
    }
}

#[test]
fn the_copy_has_every_word_of_batches_of_any_length() {
    // Without room at first, as if more came than `max_requests`. The batches
    // begin and end anywhere in a line.
    let (mut kept, mut want) = (Vec::new(), Vec::new());
    for count in 0..70 {
        let batch: Vec<u64> = (0..count).map(|i| count << 32 | i).collect();
        want.extend_from_slice(&batch);
        keep(&mut kept, batch.into_iter());
        assert_eq!(kept, want);
    }
}

#[test]
fn another_cpu_sees_the_copy_as_soon_as_it_hears_of_it() {
    const WORDS: u64 = 2000;
    static TOLD: AtomicU64 = AtomicU64::new(0);
    static SEEN: AtomicU64 = AtomicU64::new(0);
    let mut kept = vec![0; WORDS as usize];
    kept.clear();
    let first = kept.as_ptr() as usize;
    let other = std::thread::spawn(move || {
        let late = |word: &u64| {
            while TOLD.load(Acquire) != *word {
                std::hint::spin_loop();
            }
            let place = (first as *const u64).wrapping_add(*word as usize - 1);
            // SAFETY: the copy has room for all and outlives this thread.
            let there = unsafe { place.read_volatile() };
            SEEN.store(*word, Release);
            there != *word
        };
        (1..=WORDS).filter(late).count()
    });
    for word in 1..=WORDS {
        keep(&mut kept, std::iter::once(word));
        TOLD.store(word, Release);
        // Another store would push an unfenced one out.
        while SEEN.load(Acquire) != word {
            std::hint::spin_loop();
        }
    }
    assert_eq!(other.join().unwrap(), 0, "words told of and not there");
}

#[test]
fn emptied_is_what_was_kept_and_not_what_should_have_been() {
    static AT: AtomicU64 = AtomicU64::new(3);
    let stream = |words| Stream {
        ring: &[],
        entry: X_WORDS,
        at: &AT,
        taken: 3,
        kept: vec![0; words],
    };
    assert_eq!(
        [3 * X_WORDS, 2 * X_WORDS].map(|n| stream(n).emptied()),
        [3, 2]
    );
    // The window has 100 words of F, 4 more came in the round after it.
    let end = edge(100, 104);
    assert_eq!(
        [104, 103, 105].map(|kept| emptied_of_f(kept, &end)),
        [100, 99, 101]
    );
}

//! Where every request's time in a Linux server went, from the file that stackbench-linux-record wrote
//! (launch/record/linux_record.h, with the entries of deps/latency-record).
//!
//! A request's time runs from the arrival of its last octet to the hand-over of its answer to the card's driver.
//! Arrival is measured at the card or, in software_poll mode, when software first sees the frame.
//! The hand-off is inferred. The send marks record admission by the socket.
//! Every moment of the interval has one name:
//!   execution   the round's share for its own frame (a round that takes K frames is divided by K), and its own turn
//!   queueing    the CPU works for others: earlier requests, by arrival; frames handled by interrupt;
//!               or batching, which is work for later requests before the answer is written, and any work
//!               between the write and the moment the answer leaves;
//!               or the system (freeing old values, empty turns, interrupts without data)
//!   sync        the poll that finds the frame, octets missing in front of it, or an idle CPU while the
//!               answer is held
//!   preemption  something else has the server's CPU, or the whole machine stands still
//! A file that fails a check gives a reason and no table.
//!
//! One pass over the entries lays the CPU's time out in pieces without gaps and matches requests to frames by their
//! place in the connection's stream. A second one walks the pieces: where an answer is written the request's parts are
//! the differences of running sums, the work for later requests is read from a Fenwick tree over the order of arrival,
//! and what is left is the work for earlier ones. A third one does the same for the requests around p50 and p99.
//!
//! Built with overflow checks: arithmetic that may wrap says so.
#![forbid(unsafe_code)]

#[path = "../../deps/latency-record/latency_record.rs"]
mod latency_record;

use latency_record::*;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Arguments;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const NONE: u32 = u32::MAX;
const NEVER: i64 = i64::MAX;
const FRACTION: u32 = 10; // shares of a round are kept in 1/1024 cycle
const PAIR_MAX_WIDTH_S: f64 = 10e-6; // a clock pair wider than this says too little
const PAIR_MAX_GAP_S: f64 = 1.0;
const PAIR_SLACK_S: f64 = 50e-9; // beside the pairs' own widths, before the card's clock counts as having jumped
const CLOCK_MAX_DEVIATION: f64 = 500e-6; // of the card's clock from its nominal rate
const CLOCK_HZ: u64 = 1_000_000_000; // the card's clock and CLOCK_MONOTONIC both count ns
const CUT_EDGE_CYCLES: i64 = 500; // how far a stop's edges may reach over a clock read of the server

/// Files written so far: they go too when the program ends early.
static UNFINISHED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

fn stop(status: i32, why: Arguments) -> ! {
    eprintln!("stackbench-latency-split: {why}");
    for path in UNFINISHED.lock().unwrap().iter() {
        fs::remove_file(path).unwrap_or_else(|error| eprintln!("{}: {error}", path.display()));
    }
    std::process::exit(status)
}

/// The program couldn't do its work.
macro_rules! fail {
    ($($why:tt)*) => { stop(2, format_args!($($why)*)) };
}
/// The file must not be used.
macro_rules! refuse {
    ($($why:tt)*) => { stop(3, format_args!("INVALID FILE: {}", format_args!($($why)*))) };
}
macro_rules! refuse_if {
    ($wrong:expr, $($why:tt)*) => { if $wrong { refuse!($($why)*) } };
}

/// Whether two counts are more than 0.1 % of `whole` apart.
fn too_far(a: u64, b: u64, whole: u64) -> bool {
    a.abs_diff(b) as u128 * 1000 > whole as u128
}

fn check_counter(what: &str, entries: u64, counted: u64) {
    refuse_if!(too_far(entries, counted, counted),
        "{entries} {what} in the file, but the counter says {counted} (more than 0.1 % off)");
}

// ---- The file ----

#[derive(Default)]
struct Record<'a> {
    f: &'a [u64],
    s: &'a [u64], // S_*, and R_*
    r: &'a [u64],
    x: Vec<&'a [u64]>,
    pairs: Vec<&'a [u64]>,
    stops: Vec<[u64; 2]>,
    start: u64, // the recording's full TSC, origin of every other time
    length: i64,
    count_from: i64,
    window: Range<i64>, // the recording starts before the measurement window
    tsc_hz: u64,
    software_poll: bool,
    stop_threshold: u64, // cycles
    server_cpu: u64,
    server_thread: u64,
    utc: [u64; 3], // active start, counted start and counted end, ns
    requests: u64, // the counters: requests the application served, handshakes included
    data_frames: u64,
    received: u64,
    readings: [[u64; 2]; READINGS], // the kernel's counts before and after the recording
    reading_ns: u64, // between these two
    kernel: BTreeMap<&'static str, u64>,
}

fn stop_pairs(words: &[u64]) -> Vec<[u64; 2]> {
    let pairs = words.chunks_exact(2);
    refuse_if!(!pairs.remainder().is_empty(), "incomplete stop pair");
    pairs.map(|p| [p[0], p[1]]).collect()
}

impl<'a> Record<'a> {
    fn linux(mut bytes: &[u8], streams: &'a mut [Vec<u64>; 10]) -> (Self, Taken) {
        refuse_if!(!matches!(bytes.get(..4), Some(b"A\0\0\0" | b"K\0\0\0")),
            "it doesn't begin with a kernel reading or a clock pair");
        let mut texts = HashMap::new();
        // A and B have no padding. Even the following block header can be unaligned.
        while !bytes.is_empty() {
            let Some((head, rest)) = bytes.split_at_checked(8) else { refuse!("incomplete block") };
            let word = [u64::from_le_bytes(head.try_into().unwrap())];
            let (tag, size) = (L_TAG.get(&word), L_BYTES.get(&word) as usize);
            let Some((data, rest)) = rest.split_at_checked(size) else { refuse!("incomplete block payload") };
            bytes = rest;
            let tag = u8::try_from(tag).unwrap_or_else(|_| refuse!("unknown block {tag}"));
            if matches!(tag, b'A' | b'B') {
                let Some((path, text)) = std::str::from_utf8(data).ok().and_then(|s| s.split_once('\0')) else {
                    refuse!("incomplete kernel reading")
                };
                texts.insert((tag, path), text);
                continue;
            }
            let Some(i) = b"FSRXTKPWMC".iter().position(|&k| k == tag) else { refuse!("unknown block {tag}") };
            let mut width = [1, 1, 1, 8, L_PIECE_WORDS, 3, 3, 2, L_MARKS_WORDS, L_COUNTERS_WORDS][i] * 8;
            if tag == b'M' && size == width + 8 { width += 8 }
            refuse_if!(size % width != 0 || i >= 5 && size != width || tag == b'M' && !bytes.starts_with(b"C\0\0\0") ||
                tag == b'C' && !bytes.is_empty(), "incomplete or misplaced {} block", tag as char);
            streams[i].extend(data.chunks_exact(8).map(|w| u64::from_le_bytes(w.try_into().unwrap())));
        }
        let [f, s, r, x, t, k, p, w, m, c] = streams;
        refuse_if!(c.len() != L_COUNTERS_WORDS || m.is_empty() || k.len() < 9 || s.is_empty() || r.is_empty(),
            "incomplete Linux recording");
        let software_poll = match m.get(L_MARKS_WORDS) {
            None => false,
            Some(&FLAG_SOFTWARE_POLL) => true,
            Some(&flags) => refuse!("unknown flags {flags:#x} in Linux M block"),
        };
        let counts = [s.len() as u64, r.len() as u64, (x.len() / 8) as u64];
        refuse_if!(m[3..6] != counts || m[6..9] != counts || m[9] != (k.len() / 3) as u64 || m[10] != (p.len() / 3) as u64,
            "incomplete S/R/X/K/P streams");
        refuse_if!(m[12] != (w.len() / 2) as u64, "incomplete W stream");
        refuse_if!(m[11] != 0, "{} recursion misses", m[11]);
        let (cpu, tid) = (L_CPU.get(c), L_TID.get(c));
        let ring = c[L_FRAMES_AT..].chunks_exact(L_RING_WORDS).nth(cpu as usize).unwrap_or_else(|| refuse!("invalid CPU {cpu}"));
        refuse_if!(ring[0] != f.len() as u64 || ring[16] != ring[0] || ring[1] != 0 || ring[9..12] != [0; 3],
            "incomplete F stream");
        let pairs: Vec<_> = k.chunks_exact(3).collect();
        let mid = |p: &[u64]| p[0].midpoint(p[2]);
        let (first, last) = (pairs[0], pairs[pairs.len() - 1]);
        // K brackets the entire recording. Use its inner edges, including for odd-width pairs.
        let (start, end) = (first[2], last[0]);
        refuse_if!(last[1] <= first[1] || end <= start || mid(last) <= mid(first), "K clocks go back");
        let hz = (1e9 * (mid(last) - mid(first)) as f64 / (last[1] - first[1]) as f64).round() as u64;
        // The reader calibrated 100 us separately across attach(). Allow 0.1 % between calibrations.
        let (nominal, threshold) = (hz / 10_000, L_STOP_THRESHOLD.get(m));
        refuse_if!(threshold == 0 || too_far(threshold, nominal, nominal),
            "invalid Linux stop threshold {threshold} cycles for a TSC of {hz} Hz");
        let mut readings = [[0; 2]; READINGS];
        let mut kernel = linux_counts(&texts, &mut readings, cpu, tid);
        kernel.insert("skbs", ring[3]);
        let x: Vec<_> = x.chunks_exact(8).collect();
        let opened = x.iter().filter(|e| X_KIND.get(e) == KIND_OPENED).count() as u64;
        let requests = m[2].checked_add(opened)
            .unwrap_or_else(|| refuse!("request count in M overflows with the handshakes"));
        let length = (end - start) as i64;
        let mut record = Record { f, s, r, x, pairs: p.chunks_exact(3).collect(), stops: stop_pairs(w),
            start, length, window: 0..length, tsc_hz: hz, software_poll, stop_threshold: threshold,
            server_cpu: cpu, server_thread: tid, utc: [m[14], m[15], m[16]], requests, data_frames: ring[6],
            received: kernel["rx_packets"], readings, kernel, ..Default::default() };
        let mono = Clocks::new(&record, "CLOCK_MONOTONIC", &pairs);
        refuse_if!(m[0] < c[2] || m[1] > c[3] || m[1] <= m[0].saturating_add(1_000_000_000), "incomplete Linux window");
        record.reading_ns = L_TO.get(c) - L_FROM.get(c);
        record.window = mono.tsc_at(m[0], &mut 0)..mono.tsc_at(m[1], &mut 0);
        record.count_from = mono.tsc_at(m[0] + 1_000_000_000, &mut 0);
        let taken = Taken::decode(&record, c, t.chunks_exact(3).collect(), mono);
        (record, taken)
    }

    fn since_start(&self, tsc: u64) -> i64 {
        tsc.wrapping_sub(self.start) as i64
    }

    fn end(&self) -> u64 {
        self.start + self.length as u64
    }

    /// Nanoseconds in a cycle.
    fn ns(&self) -> f64 {
        1e9 / self.tsc_hz as f64
    }

    /// What the kernel counted between the two readings.
    fn grown(&self, row: usize) -> u64 {
        let [first, second] = self.readings[row];
        second.checked_sub(first).unwrap_or_else(|| refuse!("the kernel's count {row} goes back from {first} to {second}"))
    }

    /// The server thread's share of the interval covered by schedstat.
    fn on_cpu_share(&self) -> f64 {
        self.grown(READING_ON_CPU) as f64 / self.reading_ns as f64
    }

    fn streams(&self) -> [Stream<'a>; 2] {
        let mut streams = [
            Stream { words: self.s, name: "S", tsc: S_TSC, before: X_SERVED, next: 0, x: 0, time: 0 },
            Stream { words: self.r, name: "R", tsc: R_TSC, before: X_ROUNDS, next: 0, x: 0, time: 0 },
        ];
        for stream in &mut streams { stream.unwrap(self) }
        streams
    }

    /// Merge the server's clock reads in TSC order, with the same full-time anchors as lay_out().
    fn linux_reads(&self) -> impl Iterator<Item = u64> + '_ {
        let [mut s, mut r] = self.streams();
        let mut rare = self.x.iter().enumerate().peekable();
        let mut freeing_end = None;
        std::iter::from_fn(move || {
            if let Some(t) = freeing_end.take() { return Some(t) }
            let next = s.time.min(r.time);
            if let Some((i, &x)) = rare.next_if(|(_, x)| self.since_start(X_TSC.get(x)) <= next) {
                refuse_if!(X_SERVED.get(x) != s.next as u64 || X_ROUNDS.get(x) != r.next as u64,
                    "rare entry {i} disagrees with the order of requests and sends");
                let t = X_TSC.get(x);
                refuse_if!(X_KIND.get(x) == KIND_TIME && self.since_start(t) != next,
                    "full time at rare entry {i} doesn't match the next S or R");
                if X_KIND.get(x) == KIND_FREEING {
                    let end = X_A.get(x);
                    refuse_if!(self.since_start(end) > next || rare.peek().is_some_and(|(_, x)| X_TSC.get(x) < end),
                        "freeing at rare entry {i} overlaps the next entry");
                    freeing_end = Some(end);
                }
                return Some(t);
            }
            if next == NEVER { return None }
            refuse_if!(next > self.length, "an entry {} cycles after the window's end", next - self.length);
            let stream = if s.time < r.time { &mut s } else { &mut r };
            stream.next += 1;
            stream.unwrap(self);
            Some(self.start + next as u64)
        })
    }

    fn check_stops(&mut self) {
        let least = self.stop_threshold;
        for (i, &[begin, end]) in self.stops.iter().enumerate() {
            refuse_if!(end <= begin || i > 0 && begin < self.stops[i - 1][1],
                "stop {i} of the machine ends before it begins or overlaps the one before it");
            refuse_if!(end - begin < least, "stop {i} is shorter than the watcher's threshold");
        }
        if self.stops.is_empty() { return }

        // W measures the reader alone. Keep only the longest stretch without a server clock read
        // in each gap (later on ties). Both streams advance once, regardless of gap count.
        let mut gaps = std::mem::take(&mut self.stops);
        let mut reads = self.linux_reads().peekable();
        gaps.retain_mut(|gap| {
            let mut from = gap[0].max(self.start);
            let end = gap[1].min(self.end());
            if from >= end || end - from < least { return false }
            let mut longest = (0, 0);
            while let Some(t) = reads.next_if(|&t| t < end) {
                if t > from {
                    longest = longest.max((t - from, from));
                    from = t;
                }
            }
            let (length, start) = longest.max((end - from, from));
            *gap = [start, start + length];
            length >= least
        });
        reads.for_each(drop); // check the stream order even after the last gap
        self.stops = gaps;
    }

    fn check_rare_entries(&self) {
        let window_end = self.end();
        for (i, &x) in self.x.iter().enumerate() {
            let (kind, tsc, a) = (X_KIND.get(x), X_TSC.get(x), X_A.get(x));
            refuse_if!(!matches!(kind, KIND_TIME | KIND_FREEING | KIND_EMPTY_TURN | KIND_OPENED | KIND_CLOSED),
                "rare entry {i} has the unknown kind {kind}");
            refuse_if!(tsc < self.start || tsc > window_end, "rare entry {i} is outside the window");
            let too_many = X_SERVED.get(x) > self.s.len() as u64 || X_ROUNDS.get(x) > self.r.len() as u64;
            refuse_if!(too_many || X_PLACE.get(x) > self.f.len() as u64, "rare entry {i} counts more entries than there are");
            let earlier = |field: &Field| i > 0 && field.get(x) < field.get(self.x[i - 1]);
            refuse_if!([X_SERVED, X_ROUNDS, X_PLACE, X_TSC].iter().any(earlier),
                "rare entries {} and {i} aren't in order", i - 1);
            refuse_if!(kind == KIND_FREEING && (a <= tsc || a > window_end),
                "the freeing at rare entry {i} doesn't end after it begins");
            refuse_if!(kind == KIND_EMPTY_TURN && TURN_ZERO.get(x) != 0, "the turn at rare entry {i} has unknown bits");
        }
    }
}

fn linux_counts(texts: &HashMap<(u8, &str), &str>, rows: &mut [[u64; 2]; READINGS], cpu: u64, tid: u64)
    -> BTreeMap<&'static str, u64>
{
    let number = |v: Option<&str>| v.and_then(|s| s.parse::<u64>().ok()).unwrap_or_else(|| refuse!("incomplete kernel counter"));
    let mut readings = Vec::new();
    let mut processed = [0; 2];
    for (side, tag) in [b'A', b'B'].into_iter().enumerate() {
        let read = |path: &str| *texts.get(&(tag, path)).unwrap_or_else(|| refuse!("incomplete recording: missing {path}"));
        let mut values = HashMap::new();
        for (path, soft) in [("/proc/interrupts", false), ("/proc/softirqs", true)] {
            let mut lines = read(path).lines();
            let col = lines.next().and_then(|s| s.split_whitespace().position(|v| v == format!("CPU{cpu}")))
                .unwrap_or_else(|| refuse!("incomplete {path} for CPU {cpu}"));
            for line in lines {
                let Some((name, tail)) = line.split_once(':') else { continue };
                let name = name.trim();
                if matches!(name, "ERR" | "MIS") { continue }
                let row = if soft {
                    EVENTS.iter().position(|v| v == &format!("softirq.{}", name.to_ascii_lowercase()))
                        .unwrap_or_else(|| refuse!("unknown softirq {name}"))
                } else {
                    match name { "LOC" => 0, "RES" => 1, "CAL" => 2, "TLB" => 3, _ if name.parse::<u32>().is_ok() => 4, _ => 5 }
                };
                values.insert((row, name), number(tail.split_whitespace().nth(col)));
            }
        }
        readings.push(values);
        let status = read(&format!("/proc/{tid}/status"));
        let mut sched = read(&format!("/proc/{tid}/schedstat")).split_whitespace();
        let mut set = |i: usize, v| rows[i][side] = v;
        set(READING_SWITCHES, number(status.lines().find_map(|s| s.strip_prefix("nonvoluntary_ctxt_switches:")).map(str::trim)));
        set(READING_ON_CPU, number(sched.next()));
        set(READING_WAIT, number(sched.next()));
        // On 6.8 field 13 identifies the CPU even when other CPUs are offline.
        let hex = |s: &str| u32::from_str_radix(s, 16).ok();
        processed[side] = read("/proc/net/softnet_stat").lines().find_map(|line| {
            let mut cells = line.split_whitespace();
            let n = hex(cells.next()?)?;
            (hex(cells.nth(11)?)? as u64 == cpu).then_some(n)
        }).unwrap_or_else(|| refuse!("incomplete softnet_stat for CPU {cpu}"));
    }
    let mut interrupts = 0;
    for (&(row, name), &b) in &readings[1] {
        let &a = readings[0].get(&(row, name)).unwrap_or_else(|| refuse!("incomplete first reading of {name}"));
        let delta = (b as u32).wrapping_sub(a as u32) as u64;
        rows[row][1] += delta;
        if row < 6 && !matches!(name, "RES" | "NMI" | "TLB" | "PMI" | "MCE" | "MCP" | "RTR") { interrupts += delta }
    }
    let mut out = BTreeMap::from([("interrupts", interrupts),
        ("softnet_processed", processed[1].wrapping_sub(processed[0]) as u64)]);
    let drops = ["TCPBacklogDrop", "TCPRcvQDrop", "TCPOFODrop", "PruneCalled", "RcvPruned", "OfoPruned"];
    for name in ["TCPAutoCorking", "TCPOFOQueue", "ListenDrops", "InReceives", "InNoECTPkts", "InECT0Pkts", "InECT1Pkts",
                 "InCEPkts", "rx_packets", "rx_dropped"].into_iter().chain(drops) {
        let [Some(a), Some(b)] = [b'A', b'B'].map(|tag| {
            let find = |path| texts.get(&(tag, path)).copied().unwrap_or_else(|| refuse!("incomplete {path}"));
            let mut lines = find(if name == "InReceives" { "/proc/net/snmp" } else { "/proc/net/netstat" }).lines();
            while let (Some(names), Some(vals)) = (lines.next(), lines.next()) {
                if let Some(i) = names.split_whitespace().position(|v| v == name) { return Some(number(vals.split_whitespace().nth(i))) }
            }
            if drops.contains(&name) { return None }
            Some(number(texts.iter().find(|((t, path), _)| *t == tag && path.ends_with(name)).map(|(_, v)| v.trim())))
        }) else { continue };
        if drops.contains(&name) {
            refuse_if!(b > a, "{name} grew from {a} to {b}: TCP dropped data after the hook");
            continue;
        }
        out.insert(name, b.checked_sub(a).unwrap_or_else(|| refuse!("{name} went back")));
    }
    out
}

// ---- The other clocks: the card's, and the kernel's ----

#[derive(Default)]
struct Clocks {
    tsc: Vec<f64>, // of each pair: cycles from the window's start, the other clock's ticks from the first pair
    ticks: Vec<f64>,
    first: u64,
    tolerance: f64, // cycles: the widest pair's half
    residual: f64,  // cycles: the largest distance of a pair from the line through its neighbours
    deviation: f64, // of the whole window's rate from the nominal one
}

impl Clocks {
    fn new(record: &Record, name: &str, pairs: &[&[u64]]) -> Self {
        let (n, hz) = (pairs.len(), record.tsc_hz as f64);
        refuse_if!(n < 3, "{name}: {n} clock pairs, at least 3 are needed");
        let width = |i: usize| PAIR_AFTER.get(pairs[i]).wrapping_sub(PAIR_BEFORE.get(pairs[i])) as i64 as f64;
        let mut c = Clocks { first: PAIR_CARD.get(pairs[0]), ..Default::default() };
        for (i, pair) in pairs.iter().enumerate() {
            c.tsc.push(record.since_start(PAIR_BEFORE.get(pair)) as f64 + width(i) / 2.0);
            c.ticks.push(PAIR_CARD.get(pair).wrapping_sub(c.first) as i64 as f64);
            refuse_if!(width(i) < 0.0 || width(i) > PAIR_MAX_WIDTH_S * hz,
                "{name}: clock pair {i} is {:.0} ns wide", width(i) / hz * 1e9);
            c.tolerance = c.tolerance.max(width(i) / 2.0);
            if i > 0 {
                let gap = c.tsc[i] - c.tsc[i - 1];
                refuse_if!(gap <= 0.0 || c.ticks[i] <= c.ticks[i - 1],
                    "{name}: clock pair {i} isn't later than the one before it");
                refuse_if!(gap > PAIR_MAX_GAP_S * hz, "{name}: {:.2} s without a clock pair before pair {i}", gap / hz);
            }
        }
        refuse_if!(c.tsc[0] > record.window.start as f64 || c.tsc[n - 1] < record.window.end as f64,
            "{name}: the clock pairs don't cover the window");
        for i in 1..n - 1 {
            let (before, after) = (c.tsc[i] - c.tsc[i - 1], c.tsc[i + 1] - c.tsc[i]);
            let rate = (c.ticks[i + 1] - c.ticks[i - 1]) / (before + after);
            let off = (c.ticks[i] - c.ticks[i - 1] - before * rate).abs() / rate;
            let nearer = after / (before + after);
            let widths = width(i) + nearer * width(i - 1) + (1.0 - nearer) * width(i + 1);
            c.residual = c.residual.max(off);
            refuse_if!(off > widths / 2.0 + PAIR_SLACK_S * hz,
                "{name} jumps at clock pair {i}: {:.0} ns off the line through its neighbours", off / hz * 1e9);
        }
        let rate = c.ticks[n - 1] / (c.tsc[n - 1] - c.tsc[0]) * hz;
        c.deviation = rate / CLOCK_HZ as f64 - 1.0;
        refuse_if!(c.deviation.abs() > CLOCK_MAX_DEVIATION,
            "{name} runs at {rate:.0} Hz, not at {CLOCK_HZ}");
        c
    }

    /// The TSC, from the window's start, at a time of the other clock.
    fn tsc_at(&self, time: u64, hint: &mut usize) -> i64 {
        interpolate(&self.ticks, &self.tsc, time.wrapping_sub(self.first) as i64 as f64, hint).round() as i64
    }
}

/// The value at `x` of the line through the points around it; `hint` is where the last search ended.
fn interpolate(xs: &[f64], ys: &[f64], x: f64, hint: &mut usize) -> f64 {
    let mut i = *hint;
    while i > 0 && xs[i] > x {
        i -= 1;
    }
    while i + 2 < xs.len() && xs[i + 1] <= x {
        i += 1;
    }
    *hint = i;
    ys[i] + (x - xs[i]) * (ys[i + 1] - ys[i]) / (xs[i + 1] - xs[i])
}

// ---- What the program knows ----

// Kinds of the pieces that the server's time is laid out in.
const STOPPED: usize = 0; // the machine stood still
const TAKEN: usize = 1; // something else had the CPU
const ASLEEP: usize = 2; // nothing had it: the server slept
const FREE: usize = 3; // freeing of old values
const SYSTEM: usize = 4; // a turn that served nobody
const TURN: usize = 5; // a request's turn; owner = request
const IDLE: usize = 6; // polling until a round finds something
const IRQ_SYSTEM: usize = 7; // TIMER or a softirq without data, including while an answer is held
const ROUND: usize = 8; // owner = round
const KINDS: usize = 9;
const KIND_SHIFT: u32 = 28;
const PIECE_LAST: u32 = 1 << 27; // the round's last piece
const OWNER_MASK: u32 = PIECE_LAST - 1;

// In request_frame.
const SPECIAL: u32 = 1 << 31; // the place in `specials`, not the frame
const SHARES_FRAME: u32 = 1 << 30; // its frame has octets of another request too
const FRAME_MASK: u32 = SHARES_FRAME - 1;

/// A stretch in which the server's CPU didn't run its program: STOPPED, TAKEN or ASLEEP.
struct Cut {
    begin: i64,
    end: i64,
    kind: usize,
}

/// Who else had the server's CPU, from T, and the receives among it.
#[derive(Default)]
struct Taken {
    pieces: Vec<Cut>, // some lie inside others
    clocks: Clocks,
    interrupts: u32, // begun in the window, as the other two
    softirqs: u32,
    switches: u32, // from the server to another thread
    rounds: Vec<(usize, i64, Range<u64>)>, // F's place and TSC at receive end, raw CLOCK_MONOTONIC bounds in ns
    net_rx: Vec<i64>,
    mixed_net_rx_pieces: u32,
    mixed_net_rx_cycles: i64,
}

/// Octets of the stream up to `end` came with `frame`, and could be read once `taken` was in. NONE: they have no entry,
/// because a later frame jumped over them.
struct Segment {
    end: u64,
    frame: u32,
    taken: u32,
}

/// Octets that came before those in front of them.
struct Copy {
    begin: u64,
    end: u64,
    frame: u32,
}

#[derive(Default)]
struct Connection {
    fd: u64,
    first: u32,
    accepted: u64, // full positions so far
    served: u64,
    newest: i64, // latest arrival among the octets looked at
    inside_frame: bool, // the last request ended before its frame did
    segments: VecDeque<Segment>, // not yet served
    copies: Vec<Copy>, // disjoint pending ranges in stream order
    kept: VecDeque<u32>, // pending answers in order, including the active request
    last_write: i64,
}

/// A request with more than one own frame, or with octets missing in front of it when it arrived.
struct Special {
    frame: u32, // its arrival's frame; the frame after which the application could have it
    taken: u32,
    own: Range<usize>, // its frames, in own_frames
    complete: i64,     // arrival of the last octet up to its end
}

/// For --requests only.
#[derive(Clone, Default)]
struct Detail {
    fd: u64,
    end: u64,
    work_start: i64,
    work_end: i64,
}

#[derive(Default)]
struct Split<'a> {
    record: Record<'a>,
    card: Option<Clocks>,
    hint_tsc: usize,
    hint_stamp: usize,
    taken: Taken,
    cuts: Vec<Cut>, // disjoint and in order
    cut_at: usize,
    running_at: usize,

    piece_start: Vec<i64>, // in the end one more than there are pieces: the window's end
    piece_what: Vec<u32>,  // kind, PIECE_LAST, owner
    round_frame: Vec<u32>, // rounds: first frame (and one more: all frames), first piece, time without stops
    round_piece: Vec<u32>,
    round_end: Vec<u32>, // one past the last piece actually emitted, even when a stop covers the tail
    round_net: Vec<u32>,
    frame_arrival: Vec<i64>, // frames with data: arrival, round
    frame_round: Vec<u32>,
    request_frame: Vec<u32>, // requests: the frame whose arrival is theirs, or NONE; own turn without stops
    request_net: Vec<u32>,
    specials: Vec<Special>,
    own_frames: Vec<u32>,
    details: Vec<Detail>,

    connections: Vec<Connection>,
    openings: HashMap<(u64, u64), VecDeque<u32>>,
    by_fd: Vec<u32>, // the open connection with this descriptor (S), and the one with this slot (F)
    by_slot: Vec<u32>,
    opened: u32, // the next connection to be opened

    // The requests in the order in which their answers were written, the piece that begins where the write ends, and
    // the one that begins when the answer left for the driver (NONE: not in the window).
    written_request: Vec<u32>,
    written_piece: Vec<u32>,
    handed_piece: Vec<u32>,

    // Places in arrival order, from 1. Frames and requests have separate ranges of the same tree, to
    // distinguish later work by interrupt from later turns.
    frame_order: Vec<u32>,
    request_order: Vec<u32>,
    tree: Vec<u64>, // work done so far, by the place of the frame or request it was for
    tree_sum: u64,
    marks: Vec<Sums>, // before every 64th piece

    // For the table.
    totals: Vec<u64>,
    arrival_variance_over_mean: Option<f64>,
    multi_request_frame_share: Option<f64>,
    bounded_frame: Vec<bool>,
    bounded: Vec<u64>,
    merged: u64,
    out_of_order: u64,
    received_frames: u64,
    held_answers: u32,
    late_frames: u32,
    unaligned: u32,
    without_stamp: u32,
    before_count: u32,
    came_before: u32,
    left_after: u32,
    during_round: u32,
    over_frames: u32,
    shares_frame: u32,
    waited: u32,
    missing_octets: u32,
    answer_wait_freeing: u128,
}

// ---- Who else had the server's CPU ----

// The file is blocks of a word and a payload; a test holds these numbers against launch/record/linux_record.h.
const L_TAG: Field = Field(0, 0, 32);
const L_BYTES: Field = Field(0, 32, 32);
const L_PIECE_WORDS: usize = 3;
const L_BEGIN: Field = Field(0, 0, 64); // CLOCK_MONOTONIC, ns
const L_END: Field = Field(1, 0, 64);
const L_KIND: Field = Field(2, 0, 8);
const L_INTERRUPT: u64 = 1; // with the softirqs that follow it
const L_THREAD: u64 = 2;
const L_SOFTIRQ: u64 = 3; // in a thread's time
const L_RESCHED: u64 = 4; // reschedule IPI, outside the generic IRQ count
const L_IDLE: u64 = 5;
const L_COUNTERS_WORDS: usize = 8243;
const L_MARKS_WORDS: usize = 17;
const L_STOP_THRESHOLD: Field = Field(13, 0, 64);
const L_RING_WORDS: usize = 32;
const L_TID: Field = Field(0, 0, 32);
const L_CPU: Field = Field(0, 32, 32);
const L_PORT: Field = Field(1, 0, 32);
const L_FROM: Field = Field(2, 0, 64); // CLOCK_MONOTONIC, ns
const L_TO: Field = Field(3, 0, 64);
const L_WRITTEN: Field = Field(4, 0, 64); // pieces, but for the one that the loader adds at the end
const L_LOST: Field = Field(5, 0, 64);
const L_RUNNING: Field = Field(26, 0, 32); // the thread at the end
const L_UNMATCHED: Field = Field(26, 32, 32);
const L_TOO_DEEP: Field = Field(27, 0, 32);
const L_RESCHEDULE_TRACED: Field = Field(27, 32, 32);
const L_READ: Field = Field(35, 0, 64);
const L_REPEATS_AT: usize = 36; // ten softirq vectors, for diagnostics
const L_FRAMES_AT: usize = 51; // from here on: counts of linux's frames

impl Taken {
    fn decode(record: &Record, c: &[u64], entries: Vec<&[u64]>, clocks: Clocks) -> Self {
        let (tid, port) = (L_TID.get(c), L_PORT.get(c));
        refuse_if!(port == 0 && c[L_FRAMES_AT..].iter().any(|&n| n != 0), "the loader counted frames, but had no port");
        let (lost, too_deep, unmatched) = (L_LOST.get(c), L_TOO_DEEP.get(c), L_UNMATCHED.get(c));
        refuse_if!(lost != 0 || too_deep != 0 || unmatched > 1,
            "the loader lost {lost} pieces, {too_deep} interrupts were in two others, {unmatched} had no begin");
        let (written, read, added) = (L_WRITTEN.get(c), L_READ.get(c), (L_RUNNING.get(c) != tid) as u64);
        refuse_if!(entries.len() as u64 != written + added || read != written, "the loader's file has {} pieces, but its \
            programs wrote {written}, it read {read} and added {added}", entries.len());

        refuse_if!(L_RESCHEDULE_TRACED.get(c) != 1, "missing reschedule probes");
        let (mut reschedules, mut reschedule_end, mut last_exit) = (0u64, 0, 0);
        let (mut rounds, mut net_rx, mut place, mut counts) = (Vec::new(), Vec::new(), 0, [0u64; 4]);
        let (mut mixed_net_rx_pieces, mut mixed_net_rx_cycles) = (0, 0);
        let mut hint = 0;
        let mut at = |ns| clocks.tsc_at(ns, &mut hint);
        let (from, to) = (at(L_FROM.get(c)), at(L_TO.get(c)));
        refuse_if!(from > record.window.start || to < record.window.end, "the loader's file runs from {from:+} to {to:+} cycles from the window's \
            start, the window until {:+}", record.length);
        let (mut pieces, mut begun, mut away_until) = (Vec::with_capacity(entries.len()), [0; L_IDLE as usize + 1], 0);
        for (i, entry) in entries.iter().enumerate() {
            let (kind, begin, end) = (L_KIND.get(entry), L_BEGIN.get(entry), L_END.get(entry));
            refuse_if!(![L_INTERRUPT, L_THREAD, L_SOFTIRQ, L_RESCHED, L_IDLE].contains(&kind), "piece {i} has the unknown kind {kind}");
            if kind == L_RESCHED {
                refuse_if!(entry[2] != L_RESCHED, "reschedule piece {i} has extra payload");
                refuse_if!(i as u64 >= written || begin >= end || begin < L_FROM.get(c) || end > L_TO.get(c),
                    "invalid reschedule interval {begin}..{end} at piece {i}");
                // T is written on exit. Nothing else exits inside a reschedule IPI, even in an idle thread.
                refuse_if!(begin < last_exit, "reschedule piece {i} overlaps an earlier exit or is out of order");
                reschedule_end = end;
                reschedules += 1;
            }
            refuse_if!(end < reschedule_end, "piece {i} ends before a preceding reschedule");
            last_exit = last_exit.max(end);
            refuse_if!(end < begin, "piece {i} of the loader ends before it begins");
            let mut piece = Cut { begin: at(begin), end: at(end), kind: if kind == L_IDLE { ASLEEP } else { TAKEN } };
            if matches!(kind, L_INTERRUPT | L_SOFTIRQ) {
                let mask = (entry[2] >> 8) & 0x3ff;
                let (rx, timer) = (mask & (1 << 3) != 0, mask & (1 << 1) != 0);
                let vectors = mask.count_ones();
                let last = (entry[2] >> 32) as usize;
                counts[0] += (kind == L_INTERRUPT) as u64;
                let repeats = (entry[2] >> 18) & 127;
                counts[1] += timer as u64 + repeats % 10;
                counts[2] += rx as u64 + repeats / 10;
                counts[3] += vectors as u64 + ((entry[2] >> 25) & 127);
                if rx || timer { piece.kind = IRQ_SYSTEM }
                if rx {
                    if vectors > 1 {
                        // Raw T piece durations include nested time. We cannot split them between vectors.
                        let overlap = piece.end.min(record.window.end) - piece.begin.max(record.count_from);
                        if overlap > 0 {
                            mixed_net_rx_pieces += 1;
                            mixed_net_rx_cycles += overlap;
                        }
                    }
                    net_rx.push(piece.end);
                    if last != place {
                        refuse_if!(last < place || last > record.f.len(), "incomplete F at piece {i}");
                        piece.kind = ROUND + rounds.len();
                        rounds.push((last, piece.end, begin..end));
                        place = last;
                    }
                }
            }
            // The next thread's piece begins when the last one's ends: the server left the CPU only once.
            let goes_on = kind == L_THREAD && begin == away_until;
            begun[kind as usize] += (record.window.contains(&piece.begin) && !goes_on) as u32;
            if kind == L_THREAD || kind == L_IDLE {
                away_until = end;
            }
            pieces.push(piece);
        }
        let [interrupts, softirqs, switches] = [L_INTERRUPT, L_SOFTIRQ, L_THREAD].map(|kind| begun[kind as usize]);
        refuse_if!(place != record.f.len(), "incomplete T for F");
        // The snapshots bracket the enabled period and can count additional IPIs at either edge.
        let res = record.grown(1);
        refuse_if!(reschedules > res, "entries/kernel reschedule {reschedules}/{res}");
        let all_softirqs = (6..READING_SWITCHES).map(|i| record.grown(i)).sum();
        let kernel = [record.kernel["interrupts"], record.grown(7), record.grown(9), all_softirqs];
        if counts.into_iter().zip(kernel).any(|(n, k)| too_far(n, k, k)) {
            let vectors = (0..10).map(|i| {
                let bits = entries.iter().filter(|e| e[2] & (1 << (8 + i)) != 0).count() as u64;
                let n = match i { 1 => counts[1], 3 => counts[2], _ => bits + c[L_REPEATS_AT + i] };
                format!("{} {n}/{}", EVENTS[6 + i][8..].to_ascii_uppercase(), record.grown(6 + i))
            }).collect::<Vec<_>>().join(" ");
            refuse!("entries/kernel interrupts {}/{} softirqs {}/{} {vectors}", counts[0], kernel[0], counts[3], kernel[3]);
        }
        Taken { pieces, clocks, interrupts, softirqs, switches, rounds, net_rx, mixed_net_rx_pieces, mixed_net_rx_cycles }
    }
}

// ---- First pass: entries to pieces, requests to frames ----

/// The stretches without the server, disjoint and in order. They may lie inside each other or overlap: a moment counts
/// once, for a stop if there is one, or else for the innermost piece.
fn lay_out_cuts(record: &Record, taken: &[Cut]) -> Vec<Cut> {
    let mut edges = Vec::new();
    let mut claim = |begin: i64, end: i64, i: usize| {
        let (a, b) = (begin.clamp(0, record.length), end.clamp(0, record.length));
        if a < b { edges.extend([(a, i, 1), (b, i, -1)]) }
    };
    for stop in &record.stops {
        claim(record.since_start(STOP_BEGIN.get(stop)), record.since_start(STOP_END.get(stop)), 0);
    }
    for (i, piece) in taken.iter().enumerate() {
        claim(piece.begin, piece.end, i + 1);
    }
    edges.sort_unstable();
    // Stops have index zero. T is written on exit, so the first active T entry is the innermost.
    let (mut cuts, mut active, mut since) = (Vec::new(), std::collections::BTreeSet::<usize>::new(), 0);
    for (at, i, step) in edges {
        if let Some(&inner) = active.first().filter(|_| since < at) {
            cuts.push(Cut { begin: since, end: at, kind: if inner == 0 { STOPPED } else { taken[inner - 1].kind } });
        }
        if step == 1 { active.insert(i); } else { active.remove(&i); }
        since = at;
    }
    cuts
}

impl Connection {
    fn new(fd: u64) -> Self {
        refuse_if!(S_FD.get(&[S_FD.put(fd)]) != fd, "connection fd {fd} doesn't fit the entries");
        Connection { fd, newest: i64::MIN, ..Default::default() }
    }

    /// `frame` holds [begin, end) of the stream, which has reached `next` with it.
    fn accept(&mut self, frame: u32, begin: u64, end: u64, next: u64) {
        // Fill only gaps: octets that came before keep their frame.
        let mut begin = begin.max(self.accepted);
        let mut i = 0;
        while begin < end {
            let right = self.copies.get(i).map_or(end, |copy| end.min(copy.begin));
            if begin < right {
                self.copies.insert(i, Copy { begin, end: right, frame });
                begin = right;
            } else {
                begin = begin.max(self.copies[i].end);
            }
            i += 1;
        }
        for copy in &self.copies {
            if copy.begin >= next { break }
            if self.accepted < copy.begin {
                self.segments.push_back(Segment { end: copy.begin, frame: NONE, taken: frame });
            }
            self.accepted = copy.end.min(next);
            self.segments.push_back(Segment { end: self.accepted, frame: copy.frame, taken: frame });
        }
        if self.accepted < next {
            self.segments.push_back(Segment { end: next, frame: NONE, taken: frame });
            self.accepted = next;
        }
        self.copies.retain(|copy| copy.end > next);
        if let Some(copy) = self.copies.first_mut() { copy.begin = copy.begin.max(next) }
    }
}

/// One stream's times, unwrapped by themselves and by the full times that rare entries give.
struct Stream<'a> {
    words: &'a [u64],
    name: &'static str,
    tsc: Field,
    before: Field, // entries of the stream before a rare one
    next: usize,
    x: usize,
    time: i64, // of the next entry, NEVER behind the last
}

impl Stream<'_> {
    fn unwrap(&mut self, record: &Record) {
        let Some(&word) = self.words.get(self.next) else {
            self.time = NEVER;
            return;
        };
        while let Some(x) = record.x.get(self.x).filter(|x| self.before.get(x) <= self.next as u64) {
            let t = record.since_start(X_TSC.get(x));
            refuse_if!(t < self.time,
                "rare entry {} is {} cycles older than the entry of {} it follows", self.x, self.time - t, self.name);
            self.time = t;
            self.x += 1;
        }
        let known = record.start.wrapping_add_signed(self.time) as u32;
        let gap = (self.tsc.get(&[word]) as u32).wrapping_sub(known);
        refuse_if!(gap >= 1 << 31, "entry {} of {} comes {gap} cycles after the last known time: a full time is missing, \
            or the times aren't in order", self.next, self.name);
        self.time += gap as i64;
    }
}

/// The length of a turn or round.
fn cycles(net: i64) -> u32 {
    u32::try_from(net).unwrap_or_else(|_| refuse!("a turn or round of {net} cycles"))
}

#[derive(Clone, Copy, PartialEq)]
enum Doing {
    Poll,
    Turn,
    System,
}

impl<'a> Split<'a> {
    fn new(record: Record<'a>, card: Option<Clocks>, taken: Taken, with_details: bool) -> Self {
        let (nf, ns, nr) = (record.f.len(), record.s.len(), taken.rounds.len());
        let cuts = lay_out_cuts(&record, &taken.pieces);
        let pieces = ns + nr + 3 * record.x.len() + 3 * cuts.len() + 16;
        let mut connections = Vec::new();
        let mut openings = HashMap::<_, VecDeque<_>>::new();
        for x in record.x.iter().filter(|x| X_KIND.get(x) == KIND_OPENED) {
            refuse_if!(X_C.get(x) != LINUX_VERSION, "Linux opening has version {}, expected {LINUX_VERSION}", X_C.get(x));
            openings.entry((X_A.get(x), OPEN_SLOT.get(x) | X_B.get(x) << 16)).or_default().push_back(connections.len() as u32);
            connections.push(Connection::new(OPEN_FD.get(x)));
        }
        refuse_if!(openings.is_empty(), "no Linux opening");
        Split {
            record,
            card,
            taken,
            cuts,
            connections,
            openings,
            by_fd: vec![NONE; 1 << 16],
            by_slot: vec![NONE; 1 << 16],
            piece_start: Vec::with_capacity(pieces + 1),
            piece_what: Vec::with_capacity(pieces),
            round_frame: vec![0; nr + 1],
            round_piece: vec![0; nr],
            round_end: vec![0; nr],
            round_net: vec![0; nr],
            frame_arrival: Vec::with_capacity(nf),
            frame_round: Vec::with_capacity(nf),
            request_frame: vec![NONE; ns],
            request_net: vec![0; ns],
            details: vec![Detail::default(); if with_details { ns } else { 0 }],
            written_request: Vec::with_capacity(ns),
            written_piece: Vec::with_capacity(ns),
            handed_piece: Vec::with_capacity(ns),
            ..Default::default()
        }
    }

    fn pieces(&self) -> usize {
        self.piece_what.len()
    }

    fn kind(&self, p: usize) -> usize {
        (self.piece_what[p] >> KIND_SHIFT) as usize
    }

    fn owner(&self, p: usize) -> usize {
        (self.piece_what[p] & OWNER_MASK) as usize
    }

    /// The round that ends with this piece.
    fn ended_round(&self, p: usize) -> Option<usize> {
        (self.piece_what[p] & PIECE_LAST != 0).then(|| self.owner(p))
    }

    fn length(&self, p: usize) -> i64 {
        self.piece_start[p + 1] - self.piece_start[p]
    }

    fn data_frames_of(&self, round: usize) -> Range<usize> {
        self.round_frame[round] as usize..self.round_frame[round + 1] as usize
    }

    /// What the CPU did from `begin` to `end`, stops taken out. Returns the time that is left.
    fn emit(&mut self, kind: usize, owner: usize, mut begin: i64, end: i64) -> i64 {
        refuse_if!(end < begin, "two entries overlap at {begin:+} cycles from the window's start");
        let mut net = 0;
        while begin < end {
            while self.cuts.get(self.cut_at).is_some_and(|cut| cut.end <= begin) {
                self.cut_at += 1;
            }
            let (mut what, mut to) = ((kind as u32) << KIND_SHIFT | owner as u32, end);
            match self.cuts.get(self.cut_at) {
                Some(cut) if cut.begin <= begin && cut.kind >= ROUND => {
                    let round = cut.kind - ROUND;
                    to = cut.end.min(end);
                    // A Linux SYN can advance F by a slot assignment alone. It still counts as NET_RX
                    // for hand-off, but there are no data frames to share the interrupt's work.
                    if self.data_frames_of(round).is_empty() {
                        what = (IRQ_SYSTEM as u32) << KIND_SHIFT;
                    } else {
                        what = (ROUND as u32) << KIND_SHIFT | round as u32;
                        if self.round_net[round] == 0 { self.round_piece[round] = self.pieces() as u32 }
                        self.round_net[round] += cycles(to - begin);
                        self.round_end[round] = self.pieces() as u32 + 1;
                    }
                }
                Some(cut) if cut.begin <= begin => (what, to) = ((cut.kind as u32) << KIND_SHIFT, cut.end.min(end)),
                Some(cut) => to = cut.begin.min(end),
                None => {}
            }
            if what >> KIND_SHIFT == kind as u32 {
                net += to - begin;
            }
            self.piece_start.push(begin);
            self.piece_what.push(what);
            begin = to;
        }
        net
    }

    /// The server read its clock at `t`, so it ran.
    fn check_running(&mut self, t: i64) {
        while self.cuts.get(self.running_at).is_some_and(|cut| cut.end <= t) {
            self.running_at += 1;
        }
        if let Some(&Cut { begin, end, kind }) = self.cuts.get(self.running_at) {
            let what = match kind {
                STOPPED => "the whole machine is said to have stood still",
                ASLEEP => "it is said to have slept",
                _ => "its CPU is said to be taken",
            };
            // The kernel's clock is known only so well.
            let blur = if kind == STOPPED { 0 } else { self.taken.clocks.tolerance as i64 };
            refuse_if!(begin + CUT_EDGE_CYCLES + blur < t && t + CUT_EDGE_CYCLES + blur < end,
                "the server read its clock {} cycles into a stretch of {} in which {what}", t - begin, end - begin);
        }
    }

    /// An fd can close and reopen between two sends with the same S count. Follow those X entries in the
    /// merged stream, including any after the last S.
    fn follow_connection(&mut self, x: &[u64]) {
        let fd = OPEN_FD.get(x);
        let id = &mut self.by_fd[fd as usize];
        if X_KIND.get(x) == KIND_OPENED {
            refuse_if!(*id != NONE, "fd {fd} was opened while in use");
            *id = self.opened;
            self.opened += 1;
        } else {
            refuse_if!(*id == NONE, "fd {fd} was closed, but isn't open");
            let c = &self.connections[*id as usize];
            refuse_if!(!c.kept.is_empty(), "fd {fd} closed with {} replies missing a send", c.kept.len());
            refuse_if!(c.served != X_C.get(x), "positions of fd {fd} differ at its closing: requests");
            *id = NONE;
        }
    }

    /// F's words from `from` to `to`, logged by the receive `round`, which ended at `end`.
    fn take_frames(&mut self, round: usize, from: usize, to: usize, end: i64) {
        let f = self.record.f;
        // Unwrap F_STAMP against the round's end in the same clock. T gives that time in ns directly.
        let (ticks_end, early_limit) = if let Some(card) = &self.card {
            let ticks = interpolate(&card.tsc, &card.ticks, end as f64, &mut self.hint_tsc);
            let limit = (card.tolerance * (CLOCK_HZ as f64 / self.record.tsc_hz as f64)) as i32 + 2;
            (card.first.wrapping_add_signed(ticks.round() as i64), limit)
        } else {
            (self.taken.rounds[round].2.end, 0)
        };

        self.round_frame[round] = self.frame_arrival.len() as u32;
        let mut at = from;
        while at < to {
            let is_long = F_SLOT.get(&f[at..]) == F_LONG;
            let words = if is_long { F_LONG_WORDS } else { 1 };
            refuse_if!(to - at < words, "a long entry of F at {at} is cut by the next round");
            let entry = &f[at..at + words];
            let slot = if is_long { F_LONG_SLOT } else { F_SLOT }.get(entry);
            if is_long && F_LONG_OCTETS.get(entry) == 0 {
                let ids = self.openings.get_mut(&(entry[2], F_LONG_SEQ.get(entry)));
                self.by_slot[slot as usize] = ids.and_then(VecDeque::pop_front).unwrap_or(NONE);
                at += words;
                continue;
            }
            let id = self.by_slot[slot as usize];
            refuse_if!(id == NONE, "F's entry at {at} names slot {slot}, which isn't open");
            let c = &mut self.connections[id as usize];
            let first = c.accepted == 0;
            if first {
                refuse_if!(!is_long, "missing first sequence number for slot {slot}");
                c.first = F_LONG_SEQ.get(entry) as u32;
            }
            let (fd, accepted, expected) = (c.fd, c.accepted, c.first.wrapping_add(c.accepted as u32));
            let mark = if is_long { F_LONG_MARK.get(entry) } else { 0 };
            let merged = mark == F_MERGED;
            refuse_if!(is_long && !merged && (mark != 0 || F_LONG_ZERO_TOO.get(entry) != 0),
                "F's long entry at {at} has unknown bits");
            at += words;
            let in_order = is_long && F_LONG_IN_ORDER.get(entry) != 0;
            let stamp = F_STAMP.get(entry) as u32;

            // 0 is a stamp too: a file that counts frames without one is refused.
            let since_end = stamp.wrapping_sub(ticks_end as u32) as i32;
            let arrival = if let Some(card) = &self.card {
                refuse_if!(since_end > early_limit,
                    "a frame of fd {fd} arrived {since_end} ns after the end of the round that took it");
                let t = card.tsc_at(ticks_end.wrapping_add_signed(since_end as i64), &mut self.hint_stamp);
                self.late_frames += (t > end) as u32; // within the clock pairs' own error
                t
            } else {
                refuse_if!(since_end > 0, "software_poll frame of fd {fd} arrived after the end of the round that took it");
                refuse_if!(since_end == i32::MIN, "ambiguous software_poll stamp for fd {fd}");
                let capture = ticks_end.checked_add_signed(since_end as i64)
                    .unwrap_or_else(|| refuse!("software_poll stamp for fd {fd} precedes clock zero"));
                refuse_if!(capture < self.taken.rounds[round].2.start,
                    "software_poll frame of fd {fd} arrived before the start of the receive");
                let t = self.taken.clocks.tsc_at(capture, &mut self.hint_stamp);
                refuse_if!(t < 0 || t > self.record.length, "software_poll stamp for fd {fd} outside the K recording");
                t
            };
            let frame = self.frame_arrival.len() as u32;
            let stored = if self.card.is_some() { arrival.min(end) } else { arrival };
            self.frame_arrival.push(stored);
            self.frame_round.push(round as u32);
            self.bounded_frame.push(false);

            if !is_long {
                let octets = (F_END.get(entry) as u16).wrapping_sub(expected as u16) as u64;
                refuse_if!(octets == 0, "fd {fd} after {accepted} octets: a frame in order brings none; the same octets were \
                    accepted twice in order, or entries are missing");
                let next = accepted + octets;
                c.accept(frame, accepted, next, next);
                continue;
            }
            let octets = F_LONG_OCTETS.get(entry);
            let offset = (F_LONG_SEQ.get(entry) as u32).wrapping_sub(expected) as i32 as i64;
            let step = (F_LONG_NEXT.get(entry) as u32).wrapping_sub(expected) as i32 as i64;
            refuse_if!(step < 0, "fd {fd}: the next expected octet went back by {}", -step);
            refuse_if!(in_order && offset < 0,
                "fd {fd} after {accepted} octets: the same octets were accepted twice in order");
            refuse_if!(!first && in_order != (offset == 0),
                "fd {fd} after {accepted} octets: a long entry's order doesn't fit, entries are missing");
            // A forward jump leaves unstamped octets. Retransmissions can start below the highest end.
            if offset > 0 && self.record.window.contains(&arrival) {
                self.out_of_order += if merged { entry[2] >> 48 } else { 1 };
            }
            let at = |offset| accepted.saturating_add_signed(offset);
            if merged {
                let (size, n) = (entry[2] >> 32 & 65535, entry[2] >> 48);
                refuse_if!(n < 2 || (n - 1) * size >= octets || n * size < octets, "incomplete merged frame");
                self.merged += n - 1;
                for j in 0..n {
                    if j != 0 {
                        self.frame_arrival.push(stored);
                        self.frame_round.push(round as u32);
                        self.bounded_frame.push(true);
                    }
                    let right = at(offset) + ((j + 1) * size).min(octets);
                    c.accept(frame + j as u32, at(offset) + j * size, right, right);
                }
            } else {
                let end = at(offset + octets as i64);
                let end = if offset <= step { end.min(at(step)) } else { end };
                c.accept(frame, at(offset), end, at(step));
            }
        }
        self.round_frame[round + 1] = self.frame_arrival.len() as u32;
    }

    /// Matches a request to its frames. Returns its connection.
    fn serve(&mut self, request: usize) -> usize {
        let word = self.record.s[request];
        let fd = S_FD.get(&[word]);
        let id = self.by_fd[fd as usize] as usize;
        refuse_if!(id == NONE as usize, "request {request} is of fd {fd}, which isn't open");
        let c = &mut self.connections[id];
        c.kept.push_back(request as u32);
        let octets = (S_END.get(&[word]) as u16).wrapping_sub(c.served as u16) as u64;
        refuse_if!(octets == 0, "request {request} of fd {fd} has no octets");
        let (begin, end) = (c.served, c.served + octets);
        c.served = end;
        refuse_if!(end > c.accepted, "a request of fd {fd} ends at octet {end}, but frames brought only {}", c.accepted);
        while c.segments.front().is_some_and(|segment| segment.end <= begin) {
            c.segments.pop_front();
        }

        // Octets without a stamp came before the frame that closed the gap in front of them.
        let arrival = |frame: u32| self.frame_arrival.get(frame as usize).copied().unwrap_or(i64::MIN);
        let n = 1 + c.segments.iter().take_while(|segment| segment.end < end).count();
        let (mut last_in, first_own) = (c.segments[0].frame, self.own_frames.len());
        for segment in c.segments.iter().take(n) {
            c.newest = c.newest.max(arrival(segment.frame));
            if arrival(segment.frame) >= arrival(last_in) {
                last_in = segment.frame;
            }
        }
        let last = &c.segments[n - 1];
        let shares = if c.inside_frame || last.end != end { SHARES_FRAME } else { 0 };
        c.inside_frame = last.end != end;
        if c.segments.iter().take(n).any(|segment| segment.frame == NONE) {
            self.without_stamp += 1; // its frame stays NONE too
            return id;
        }
        self.unaligned += c.inside_frame as u32;
        if n == 1 && last.taken == last.frame && c.newest <= arrival(last_in) {
            self.request_frame[request] = last_in | shares;
            return id;
        }
        for segment in c.segments.iter().take(n) {
            if !self.own_frames[first_own..].contains(&segment.frame) {
                self.own_frames.push(segment.frame);
            }
        }
        self.request_frame[request] = self.specials.len() as u32 | SPECIAL | shares;
        let own = first_own..self.own_frames.len();
        self.specials.push(Special { frame: last_in, taken: last.taken, own, complete: c.newest });
        id
    }

    /// The first `count` answers finished in this write. A positive send may finish none, but still counts as a
    /// write for the hand-off estimate. The oldest pending answer then includes the one being serialized.
    fn write_answers(&mut self, connection: usize, t: i64, count: usize) {
        let mut handed = NONE;
        let c = &self.connections[connection];
        let rx = &self.taken.net_rx;
        let next = rx.partition_point(|&end| end <= t);
        let held = next > 0 && c.last_write > rx[next - 1] && self.arrival_frame(c.kept[0] as usize)
            .is_some_and(|f| self.frame_arrival[f] < c.last_write);
        if held { self.held_answers += 1 } else { handed = self.pieces() as u32 }
        let c = &mut self.connections[connection];
        c.last_write = t;
        for request in c.kept.drain(..count) {
            if self.request_frame[request as usize] == NONE {
                continue; // it isn't counted: its arrival is unknown
            }
            self.written_request.push(request);
            self.written_piece.push(self.piece_what.len() as u32);
            self.handed_piece.push(handed);
        }
    }

    /// A short send leaves at least part of a reply. A growth send can finish all older replies, but never
    /// the one being serialized. A final send must cover every end on this connection, even on close.
    fn sending(&self, fd: u64, count: usize, more: bool) -> usize {
        let id = self.by_fd[fd as usize] as usize;
        refuse_if!(id == NONE as usize, "mux_send of fd {fd}, which isn't open");
        let pending = self.connections[id].kept.len();
        refuse_if!(pending == 0 || count > pending || more != (count < pending),
            "mux_send of fd {fd} has {count} completions with {pending} pending replies and continuation {more}");
        id
    }

    fn lay_out(&mut self) {
        let (s, r, length) = (self.record.s, self.record.r, self.record.length);
        let [mut requests, mut rounds] = self.record.streams();
        let (mut x_timed, mut at_word) = (0, 0);
        let mut doing = Doing::System;
        let mut turn: Option<usize> = None; // the connection of a request's turn, or whose kept answers an empty one writes
        let mut short = false; // a continuation still has older replies to finish before the turn can end
        let (mut owner, mut since) = (0, 0);
        let mut net = 0; // of the turn under way

        for round in 0..self.round_net.len() {
            let (to, end, _) = self.taken.rounds[round];
            self.take_frames(round, at_word, to, end);
            at_word = to;
        }
        refuse_if!(self.out_of_order != 0, "{} segments arrived out of order", self.out_of_order);
        loop {
            let x = self.record.x.get(x_timed).copied();
            let (ts, tr, tx) = (requests.time, rounds.time, x.map_or(NEVER, |x| self.record.since_start(X_TSC.get(x))));
            let over = ts.min(tr).min(tx) == NEVER;
            let t = if over { length } else { ts.min(tr).min(tx) };
            refuse_if!(ts != NEVER && ts == tr, "request {} begins on the clock read of round {}: its mark took the round's \
                time, not its own", requests.next, rounds.next);
            if let Some(x) = x.filter(|_| tx == t) {
                refuse_if!(X_SERVED.get(x) != requests.next as u64 || X_ROUNDS.get(x) != rounds.next as u64,
                    "rare entry {x_timed} disagrees with the order of requests and sends");
                if X_KIND.get(x) == KIND_TIME {
                    x_timed += 1;
                    continue;
                }
            }
            refuse_if!(tx == t && (tx == ts || tx == tr),
                "two entries begin at the same cycle, {t:+} from the window's start");
            refuse_if!(t > length, "an entry {} cycles after the window's end", t - length);
            let (is_request, is_round) = (t == ts, t == tr);
            let freeing = x.filter(|x| t == tx && X_KIND.get(x) == KIND_FREEING);
            let word = if is_round { r[rounds.next] } else { 0 };
            let sent = R_SEND.get(&[word]) != 0;
            let more = sent && R_SEND_MORE.get(&[word]) != 0;
            let completed = R_SEND_COUNT.get(&[word]) as usize;
            if is_round {
                let marked = R_ADMISSION.get(&[word]) != 0;
                refuse_if!(marked != sent || !sent && (R_ZERO.get(&[word]) != 0 || R_SEND_MORE.get(&[word]) != 0),
                    "Linux R entry {} has inconsistent send format", rounds.next);
            }
            let sending = sent.then(|| self.sending(R_SEND_FD.get(&[word]), completed, more));
            // A growth send or retry continues its own turn. At shutdown, draining a different fd ends a kept
            // turn just like a poll would. The other fd's send never continues that request's work.
            let interrupts = more && sending == turn || freeing.is_some();
            if !over {
                self.check_running(t);
            }

            // What went on until now.
            match doing {
                Doing::Poll => _ = self.emit(IDLE, 0, since, t),
                Doing::Turn => net += self.emit(TURN, owner, since, t),
                Doing::System => _ = self.emit(SYSTEM, 0, since, t),
            }
            refuse_if!(freeing.is_some() && doing == Doing::Poll,
                "a freeing at {t:+} cycles from the window's start is in no turn");
            if over { break }
            if doing == Doing::Turn && turn.is_some() {
                self.request_net[owner] = cycles(net);
            }
            if let Some(connection) = turn.filter(|_| !interrupts && doing != Doing::Poll) {
                if doing == Doing::Turn {
                    if let Some(detail) = self.details.get_mut(owner) { detail.work_end = t }
                }
                refuse_if!((doing == Doing::System || S_KEPT.get(&s[owner..]) == 0 || short) && sending != turn,
                    "missing mux_send return for fd {}", self.connections[connection].fd);
            }

            since = t;
            if let Some(x) = freeing {
                since = self.record.since_start(X_A.get(x));
                self.emit(FREE, 0, t, since);
                x_timed += 1;
                continue;
            }
            if !interrupts {
                net = 0;
            }
            if is_request {
                owner = requests.next;
                refuse_if!(S_FLUSHED.get(&s[owner..]) != 0, "Linux request {owner} has a flush bit");
                let id = self.serve(owner);
                (doing, turn) = (Doing::Turn, Some(id));
                if let Some(detail) = self.details.get_mut(owner) {
                    let c = &self.connections[id];
                    *detail = Detail { fd: c.fd, end: c.served, work_start: t, work_end: 0 };
                }
                requests.next += 1;
                requests.unwrap(&self.record);
                continue;
            }
            if let Some(x) = x.filter(|_| !is_round) {
                (doing, turn) = (Doing::System, None);
                if matches!(X_KIND.get(x), KIND_OPENED | KIND_CLOSED) {
                    self.follow_connection(x);
                    x_timed += 1;
                    continue;
                }
                let wrote = TURN_WROTE_KEPT.get(x) != 0;
                let fd = TURN_FD.get(x);
                let id = self.by_fd[fd as usize] as usize;
                refuse_if!(id == NONE as usize, "rare entry {x_timed} is of fd {fd}, which isn't open");
                if !self.connections[id].kept.is_empty() { turn = Some(id) }
                refuse_if!(wrote && turn.is_none(), "rare entry {x_timed} wrote kept answers of fd {fd}, which has none");
                x_timed += 1;
                continue;
            }

            rounds.next += 1;
            if let Some(id) = sending {
                // Close can flush a live FIFO without WROTE_KEPT. A short send still owns its retry.
                if turn != Some(id) { doing = Doing::System }
                self.write_answers(id, t, completed);
                short = more && self.connections[id].kept.len() > 1;
            } else {
                doing = if R_FRAMES.get(&[word]) == 0 { Doing::Poll } else { Doing::System };
            }
            // After the final send, only other requests see the rest of this turn.
            turn = if more { sending } else { None };
            rounds.unwrap(&self.record);
            refuse_if!(rounds.time == t, "Linux R entries share a timestamp at {t:+}");
        }
        self.piece_start.push(length);
        let left = self.record.f.len() - at_word;
        refuse_if!(left != 0, "{left} words of F belong to no round");
    }

    /// The last piece of each receive, and where the held answers leave: at the next NET_RX.
    fn finish_rounds(&mut self) {
        // A slot assignment alone or a receive covered entirely by a stop has no ROUND piece.
        let rounds = std::mem::take(&mut self.taken.rounds);
        for (r, (_, end, _)) in rounds.into_iter().enumerate() {
            if self.round_net[r] == 0 {
                self.round_piece[r] = self.piece_start.partition_point(|&t| t < end) as u32;
                self.round_end[r] = self.round_piece[r];
            } else {
                self.piece_what[self.round_end[r] as usize - 1] |= PIECE_LAST;
            }
        }
        let rx = &self.taken.net_rx;
        for (&p, hand) in self.written_piece.iter().zip(&mut self.handed_piece) {
            if *hand == NONE {
                let next = rx.partition_point(|&end| end <= self.piece_start[p as usize]);
                if let Some(&end) = rx.get(next) {
                    *hand = self.piece_start.partition_point(|&t| t < end) as u32;
                }
            }
        }
    }

    fn check_counts(&mut self, expected: Option<u64>) {
        let (frames, requests) = (self.frame_arrival.len() as u64, self.record.s.len() as u64);
        let values = &self.record.kernel;
        let corks = values["TCPAutoCorking"];
        refuse_if!(too_far(self.held_answers as u64, corks, requests), "{} held writes, TCPAutoCorking {corks}", self.held_answers);
        let ip: u64 = ["InNoECTPkts", "InECT0Pkts", "InECT1Pkts", "InCEPkts"].map(|key| values[key]).iter().sum();
        refuse_if!(too_far(ip, values["InReceives"] + self.merged, ip), "IP and F disagree about GRO merges");
        self.received_frames = values["skbs"] + self.merged;
        check_counter("frames with data", frames, self.record.data_frames);
        check_counter("frames received by rounds", self.received_frames, self.record.received);
        check_counter("requests", requests, self.record.requests);
        let (unaligned, late) = (self.unaligned as u64, self.late_frames as u64);
        if let Some(expected) = expected {
            refuse_if!(too_far(unaligned, expected, requests), "{unaligned} requests don't end where a frame ends, {expected} \
                are expected (more than 0.1 % of the requests off)");
        }
        refuse_if!(too_far(late, 0, frames), "{late} frames arrived after their round's end by the clock pairs");
    }
}

// ---- The order of arrival ----

impl Split<'_> {
    /// The frame whose arrival is the request's.
    fn arrival_frame(&self, request: usize) -> Option<usize> {
        let frame = self.request_frame[request];
        let place = (frame & FRAME_MASK) as usize;
        (frame != NONE).then(|| if frame & SPECIAL != 0 { self.specials[place].frame as usize } else { place })
    }

    fn order_arrivals(&mut self) {
        let arrival = &self.frame_arrival;
        let n = arrival.len();
        let by_arrival = |&frame: &u32| (arrival[frame as usize], frame);
        let mut sorted: Vec<u32> = (0..n as u32).collect();
        // One receive queue: out of order only here and there. Sort just those stretches.
        let mut i = 1;
        while i < n {
            let most = arrival[sorted[i - 1] as usize];
            let (mut from, mut to, mut least) = (i, i, arrival[i]);
            while to < n && arrival[to] < most {
                least = least.min(arrival[to]);
                to += 1;
            }
            while to > i && from > 0 && arrival[sorted[from - 1] as usize] > least {
                from -= 1;
            }
            sorted[from..to].sort_unstable_by_key(by_arrival);
            i = to.max(i + 1);
        }
        assert!(sorted.is_sorted_by_key(by_arrival), "arrivals aren't in order");

        let requests = self.record.s.len();
        let mut place = n as u32;
        let (mut frame_order, mut request_order, mut seen) = (vec![0; n], vec![0; requests], vec![0; n]);
        for request in 0..requests {
            if let Some(frame) = self.arrival_frame(request) {
                seen[frame] += 1;
            } else {
                place += 1;
                request_order[request] = place;
            }
        }
        let (from, hz) = (self.record.count_from, self.record.tsc_hz as u128);
        let bin = |t: i64| (t - from) as u128 * 100_000 / hz;
        let bins = bin(self.record.window.end);
        let window = from..from + (bins * hz).div_ceil(100_000) as i64;
        let eligible = |f: usize| window.contains(&arrival[f]) && !self.bounded_frame[f];
        let (mut last, mut count, mut total, mut squares, mut frames) = (0, 0u128, 0u128, 0u128, 0usize);
        for &frame in &sorted {
            if eligible(frame as usize) {
                let (b, hits) = (bin(arrival[frame as usize]), seen[frame as usize] as u128);
                if b != last { squares += count * count; count = 0; last = b; }
                count += hits;
                total += hits;
                frames += 1;
            }
            frame_order[frame as usize] = place;
            place += std::mem::take(&mut seen[frame as usize]);
        }
        for request in 0..requests {
            if let Some(frame) = self.arrival_frame(request) {
                seen[frame] += 1;
                request_order[request] = frame_order[frame] + seen[frame];
            }
        }
        squares += count * count;
        for (i, &frame) in sorted.iter().enumerate() { frame_order[frame as usize] = i as u32 + 1 }
        drop(sorted);
        self.arrival_variance_over_mean = (total > 0).then(|| (bins * squares - total * total) as f64 / (bins * total) as f64);
        for s in &self.specials { seen[s.frame as usize] -= 1 }
        for &f in &self.own_frames { seen[f as usize] += 1 }
        let multi = (0..n).filter(|&f| seen[f] > 1 && eligible(f)).count();
        self.multi_request_frame_share = (frames > 0).then(|| multi as f64 / frames as f64);
        (self.frame_order, self.request_order) = (frame_order, request_order);
        self.tree = vec![0; place as usize + 1];
    }

    fn add_work(&mut self, at: u32, work: u64) {
        self.tree_sum += work;
        let mut i = at as usize;
        while i < self.tree.len() {
            self.tree[i] += work;
            i += i & i.wrapping_neg();
        }
    }

    /// Work done so far for what comes behind `at` in the order.
    fn work_behind(&self, at: u32) -> u64 {
        let (mut sum, mut i) = (self.tree_sum, at as usize);
        while i > 0 {
            sum -= self.tree[i];
            i &= i - 1;
        }
        sum
    }
}

// ---- Second and third pass: each request's parts ----

const PARTS: [&str; 14] = [
    "execution.receive",
    "execution.own_turn",
    "queueing.earlier_requests",
    "queueing.batching.later_requests",
    "queueing.batching.answer_waits",
    "queueing.frames_without_data",
    "queueing.system.freeing",
    "queueing.system.other",
    "sync.poll",
    "sync.missing_octets",
    "sync.answer_held_while_idle",
    "preemption.cpu_taken",
    "preemption.machine_stopped",
    "queueing.interrupt",
];

/// Time by kind up to a moment.
#[derive(Clone, Copy, Default)]
struct Sums {
    by: [i64; KINDS],
}

struct Life {
    arrival: i64,
    complete: i64,
    end: i64,
    taken: usize, // the round after which the application could have it
    during_round: bool,
    over_frames: bool,
    waited: bool, // behind its write
    answer_wait_freeing: u64, // cycles of freeing that overlap this request's wait, already in batching.answer_waits
    total: u64,
    parts: [i64; PARTS.len()], // 1/1024 cycles
}

/// The requests whose total is in `range`.
struct Group {
    range: std::ops::RangeInclusive<u64>,
    count: u64,
    total: u128,
    parts: [u128; PARTS.len()],
}

impl Group {
    fn new(range: std::ops::RangeInclusive<u64>) -> Self {
        Group { range, count: 0, total: 0, parts: [0; PARTS.len()] }
    }

    /// Of all parts whose name begins so.
    fn share(&self, name: &str) -> f64 {
        let sum: u128 = PARTS.iter().zip(self.parts).filter(|(part, _)| part.starts_with(name)).map(|(_, sum)| sum).sum();
        sum as f64 / (1 << FRACTION) as f64 / self.total as f64
    }
}

/// Takes `amount` off three parts in proportion to their sizes, as far as they go; returns what is left.
fn take_off(amount: i64, parts: [i64; 3], taken: &mut [i64; 3]) -> i64 {
    let mut size: i64 = parts.iter().sum();
    let mut left = amount.min(size);
    let rest = amount - left;
    for i in 0..3 {
        if size > 0 {
            let part = (left as i128 * parts[i] as i128 / size as i128) as i64;
            taken[i] += part;
            left -= part;
            size -= parts[i];
        }
    }
    rest
}

impl Split<'_> {
    /// What the round did for each of its frames.
    fn share_of(&self, round: usize) -> i64 {
        ((self.round_net[round] as u64) << FRACTION).checked_div(self.data_frames_of(round).len() as u64).unwrap_or(0) as i64
    }

    fn add_piece(&self, sums: &mut Sums, p: usize) {
        sums.by[self.kind(p)] += self.length(p);
    }

    fn mark_sums(&mut self) {
        let mut now = Sums::default();
        for p in 0..self.pieces() {
            if p % 64 == 0 {
                self.marks.push(now);
            }
            self.add_piece(&mut now, p);
        }
        self.marks.push(now);
    }

    /// Everything before `t`, which lies in piece `p`.
    fn sums_at(&self, p: usize, t: i64) -> Sums {
        let mut sums = self.marks[p / 64];
        for i in p / 64 * 64..p {
            self.add_piece(&mut sums, i);
        }
        if p < self.pieces() {
            sums.by[self.kind(p)] += t - self.piece_start[p];
        }
        sums
    }

    /// The piece that `t` lies in, looked for from `near`.
    fn find_piece(&self, t: i64, near: usize) -> usize {
        let (start, mut step) = (&self.piece_start, 1);
        let (mut low, mut high) = (near, near);
        while start[low] > t {
            high = low;
            low = low.saturating_sub(step);
            step *= 2;
        }
        while low == high && high < self.pieces() && start[high + 1] <= t {
            (low, high) = (low + 1, high + 1);
        }
        low + start[low..high.max(low + 1)].partition_point(|&begin| begin <= t) - 1
    }

    /// There may be only a prefix of this receive before the answer leaves.
    fn round_before(&self, r: usize, end: usize) -> i64 {
        if self.round_end[r] as usize <= end { return self.round_net[r] as i64 }
        let start = self.round_piece[r] as usize;
        if start >= end { return 0 }
        self.sums_at(end, self.piece_start[end]).by[ROUND] - self.sums_at(start, self.piece_start[start]).by[ROUND]
    }

    fn later_frames(&self, round: usize, order: u32) -> i64 {
        self.data_frames_of(round).filter(|&f| self.frame_order[f] > order).count() as i64
    }

    /// Later turns and receives from `from` until `to` (in piece `last`), as entered in the tree.
    fn later_work_between(&self, order: u32, frame_order: u32, from: i64, to: i64, last: usize) -> (i64, i64) {
        let (mut turns, mut frames) = (0, 0);
        for p in self.find_piece(from, last)..=last.min(self.pieces() - 1) {
            if self.kind(p) == TURN && self.request_order[self.owner(p)] > order {
                turns += (self.piece_start[p + 1].min(to) - self.piece_start[p].max(from)).max(0) << FRACTION;
            }
            if let Some(round) = self.ended_round(p).filter(|_| self.piece_start[p + 1] <= to) {
                frames += self.later_frames(round, frame_order) * self.share_of(round);
            }
        }
        (turns, frames)
    }

    /// The parts of `request`, whose answer was written where the pieces summed up in `now` end, before piece `written`,
    /// and left before piece `handed`.
    fn split(&self, request: usize, written: usize, handed: usize, now: &Sums) -> Life {
        let (order, place) = (self.request_order[request], (self.request_frame[request] & FRAME_MASK) as usize);
        let special = (self.request_frame[request] & SPECIAL != 0).then(|| &self.specials[place]);
        let only = [place as u32];
        let (frame, taken, own) = match special {
            Some(s) => (s.frame, s.taken, &self.own_frames[s.own.clone()]),
            None => (only[0], only[0], &only[..]),
        };
        let arrival = self.frame_arrival[frame as usize];
        let round = self.frame_round[taken as usize] as usize;
        let round_piece = self.round_piece[round] as usize;

        // From here on it can go on.
        let from = special.map_or(arrival, |s| s.complete);
        assert!(arrival <= from && from <= self.piece_start[written], "request {request} lives backwards");
        let p = self.find_piece(from, round_piece);
        let then = self.sums_at(p, from);
        let mut by: [i64; KINDS] = std::array::from_fn(|kind| now.by[kind] - then.by[kind]);

        let end = self.piece_start[handed];
        let left = if handed == written { *now } else { self.sums_at(handed, end) };
        let through = |piece: usize| self.round_end.partition_point(|&last| last as usize <= piece);
        let first = through(p);
        let under_way = (first < self.round_piece.len() && self.round_piece[first] as usize <= p).then_some(first);
        let rounds = own.iter().map(|&f| self.frame_round[f as usize] as usize);
        let own_round = |r: usize| rounds.clone().any(|round| round == r);
        let coming = |r: &usize| under_way == Some(*r) || self.round_piece[*r] as usize > p;
        let share = |r| {
            let frames = self.data_frames_of(r).len() as i64;
            if frames == 0 { 0 } else { (self.round_before(r, handed) << FRACTION) / frames }
        };
        let mut receive = 0;
        let mut later = self.work_behind(order) as i64;
        let frame_order = self.frame_order[frame as usize];
        // All turns follow the frame range in the tree. Only PIECE_LAST enters a receive there.
        let mut interrupt = self.work_behind(frame_order) as i64 - (now.by[TURN] << FRACTION);
        // A stop can leave the last completed receive with frames stamped after this arrival.
        // Its shares are already in the tree but none of its work is in this request's life.
        let before = if arrival == from { first } else { through(self.find_piece(arrival, p)) };
        if let Some(r) = before.checked_sub(1) {
            interrupt -= self.later_frames(r, frame_order) * self.share_of(r);
        }
        // The prefix through the write is already in by[ROUND]. Add only the running suffix.
        // Hand-off is immediate or at the next NET_RX, so at most one receive still needs its shares.
        by[ROUND] += left.by[ROUND] - now.by[ROUND];
        let r = through(written);
        if r < self.round_piece.len() && (self.round_piece[r] as usize) < handed {
            interrupt += self.later_frames(r, frame_order) * share(r);
        }
        if from > arrival {
            let (turns, frames) = self.later_work_between(order, frame_order, arrival, from, p);
            later -= turns;
            interrupt -= frames;
        }
        let mut previous = None;
        for r in rounds.clone().filter(coming) {
            let part = share(r);
            receive += part;
            // In a receive that also brought our own octets, later frames count as batching.
            if previous != Some(r) {
                let behind = self.later_frames(r, frame_order) * part;
                interrupt -= behind;
                later += behind;
                previous = Some(r);
            }
        }
        let own_turn = (self.request_net[request] as i64) << FRACTION;
        let mut earlier = ((by[TURN] + by[ROUND]) << FRACTION) - own_turn - receive - later - interrupt;
        if let Some(round) = under_way {
            // It came while this round ran, and what the round had done by then isn't in its life. That was work for the
            // frames that were there already; only if the division by K makes these too small for it, for the others
            // as well.
            let first = self.round_piece[round] as usize;
            let gone = (then.by[ROUND] - self.sums_at(first, self.piece_start[first]).by[ROUND]) << FRACTION;
            let (work, frames) = (self.round_before(round, handed) << FRACTION, self.data_frames_of(round).len() as i64);
            let share = share(round);
            let (mut there, mut coming) = ([0; 3], [0; 3]); // for earlier, later, own: as in `taken_off`
            for f in self.data_frames_of(round) {
                let whose = if own.contains(&(f as u32)) { 2 } else { (self.frame_order[f] > frame_order) as usize };
                let part = if self.frame_arrival[f] < from { &mut there } else { &mut coming };
                part[whose] += share;
            }
            // What the division by K leaves over is counted with the earlier ones.
            there[0] += work - share * frames;
            let mut taken_off = [0; 3];
            let rest = take_off(gone, there, &mut taken_off);
            assert!(take_off(rest, coming, &mut taken_off) == 0, "round {round} did more than it did");
            earlier += gone - taken_off[0];
            if !own_round(round) { interrupt -= taken_off[1] }
            else { later -= taken_off[1] }
            receive -= taken_off[2];
        }

        let poll = by[IDLE] + by[ASLEEP];
        let mut system = by[SYSTEM] + by[IRQ_SYSTEM];
        // While the answer waits for a batch, interrupts still count for the work they do.
        let (mut batch, mut idle) = (0, 0);
        if handed != written {
            for kind in 0..KINDS {
                let to = match kind {
                    IRQ_SYSTEM => &mut system,
                    ROUND => continue,
                    STOPPED | TAKEN => &mut by[kind],
                    IDLE | ASLEEP => &mut idle,
                    _ => &mut batch,
                };
                *to += left.by[kind] - now.by[kind];
            }
        }
        let whole = |cycles: i64| cycles << FRACTION;
        let parts = [
            receive,
            own_turn,
            earlier,
            later,
            whole(batch),
            0, // frames without data have no entry in F: an interrupt with these alone is system work
            whole(by[FREE]),
            whole(system),
            whole(poll),
            whole(from - arrival),
            whole(idle),
            whole(by[TAKEN]),
            whole(by[STOPPED]),
            interrupt,
        ];
        assert!(parts.iter().all(|&part| part >= 0), "request {request} has a part below zero: {parts:?}");
        assert!(parts.iter().sum::<i64>() == whole(end - arrival), "the parts of request {request} don't add up");
        Life {
            arrival,
            complete: from,
            end,
            taken: round,
            during_round: under_way.is_some(),
            over_frames: own.len() > 1,
            waited: handed != written,
            answer_wait_freeing: (left.by[FREE] - now.by[FREE]) as u64,
            total: (end - arrival) as u64,
            parts,
        }
    }

    /// All requests into `groups`, each into those that take its total. The first walk also finds the totals.
    fn walk(&mut self, groups: &mut [Group], first: bool, mut out: Option<&mut BufWriter<File>>) {
        let mut now = Sums::default();
        let mut p = 0;
        self.tree.fill(0);
        self.tree_sum = 0;
        for i in 0..self.written_request.len() {
            while p < self.written_piece[i] as usize {
                self.add_piece(&mut now, p);
                if self.kind(p) == TURN {
                    self.add_work(self.request_order[self.owner(p)], (self.length(p) as u64) << FRACTION);
                }
                if let Some(round) = self.ended_round(p) {
                    let share = self.share_of(round) as u64;
                    for f in self.data_frames_of(round) {
                        self.add_work(self.frame_order[f], share);
                    }
                }
                p += 1;
            }
            let request = self.written_request[i] as usize;
            let frame = self.arrival_frame(request).expect("a written request has an arrival");
            let arrival = self.frame_arrival[frame];
            if arrival < self.record.window.start {
                self.came_before += first as u32;
                continue;
            }
            if self.handed_piece[i] == NONE || self.piece_start[self.handed_piece[i] as usize] > self.record.window.end {
                self.left_after += first as u32;
                continue;
            }
            if self.bounded_frame[frame] {
                if arrival < self.record.count_from {
                    self.before_count += first as u32;
                } else if first {
                    let longest = (self.piece_start[self.handed_piece[i] as usize] - arrival) as u64;
                    self.totals.push(longest);
                    self.bounded.push(longest);
                }
                continue;
            }
            let life = self.split(request, p, self.handed_piece[i] as usize, &now);
            let counted = life.arrival >= self.record.count_from;
            if first && counted {
                self.totals.push(life.total);
                self.during_round += life.during_round as u32;
                self.over_frames += life.over_frames as u32;
                self.shares_frame += (self.request_frame[request] & SHARES_FRAME != 0) as u32;
                self.waited += life.waited as u32;
                self.missing_octets += (life.complete > life.arrival) as u32;
                self.answer_wait_freeing += life.answer_wait_freeing as u128;
            } else if first {
                self.before_count += 1;
            }
            for group in groups.iter_mut().filter(|group| counted && group.range.contains(&life.total)) {
                group.count += 1;
                group.total += life.total as u128;
                for (sum, part) in group.parts.iter_mut().zip(life.parts) {
                    *sum += part as u128;
                }
            }
            if let Some(out) = &mut out {
                let d = &self.details[request];
                put(out, format_args!("{},{}", d.fd, d.end));
                let taken = self.piece_start[self.round_piece[life.taken] as usize];
                for time in [life.arrival, taken, d.work_start, d.work_end] {
                    put(out, format_args!(",{}", self.record.start + time as u64));
                }
                let admitted = self.piece_start[self.written_piece[i] as usize];
                put(out, format_args!(",{}", self.record.start + admitted as u64));
                put(out, format_args!(",{}", self.record.start + life.end as u64));
                for part in life.parts {
                    put(out, format_args!(",{:.3}", part as f64 / (1 << FRACTION) as f64));
                }
                put(out, format_args!("\n"));
            }
        }
    }

    /// The smallest total that at least `per_million` of all requests don't exceed.
    fn quantile(&mut self, per_million: u64) -> u64 {
        let rank = (self.totals.len() as u64 * per_million).div_ceil(1_000_000).max(1);
        *self.totals.select_nth_unstable(rank as usize - 1).1
    }
}

// ---- The table ----

// Rows of Record::readings: 0 to 5 are /proc/interrupts and 6 to 15 /proc/softirqs, by the names in EVENTS.
const READING_SWITCHES: usize = 16; // status: nonvoluntary_ctxt_switches
const READING_WAIT: usize = 17; // schedstat, ns: waited on the run queue
const READING_ON_CPU: usize = 18; // schedstat, ns: ran
const READINGS: usize = READING_ON_CPU + 1;
const EVENTS: [&str; READING_SWITCHES + 1] = [
    "interrupt.timer", "interrupt.reschedule", "interrupt.function_call", "interrupt.tlb", "interrupt.devices",
    "interrupt.other", "softirq.hi", "softirq.timer", "softirq.net_tx", "softirq.net_rx", "softirq.block",
    "softirq.irq_poll", "softirq.tasklet", "softirq.sched", "softirq.hrtimer", "softirq.rcu", "involuntary_switch",
];

/// As C's "%.12g".
fn general(value: f64) -> String {
    let scientific = format!("{value:.11e}");
    let (digits, exponent) = scientific.split_once('e').unwrap();
    let exponent: i32 = exponent.parse().unwrap();
    let trim = |s: &str| if s.contains('.') { s.trim_end_matches('0').trim_end_matches('.').to_string() } else { s.into() };
    match exponent {
        -4..12 => trim(&format!("{value:.*}", (11 - exponent) as usize)),
        _ => format!("{}e{}{:02}", trim(digits), if exponent < 0 { '-' } else { '+' }, exponent.abs()),
    }
}

fn table(split: &Split, groups: [&Group; 3], quantiles: [u64; 3], expected: Option<u64>) -> String {
    let record = &split.record;
    let ns = record.ns();
    let mut out = "name,all,around_p50,around_p99\n".to_string();
    let mut row = |name: &str, values: [String; 3]| out += &format!("{name},{}\n", values.join(","));

    row("requests", groups.map(|g| g.count.to_string()));
    row("mean_ns", groups.map(|g| format!("{:.3}", g.total as f64 / g.count as f64 * ns)));
    for (name, value) in ["p50_ns", "p99_ns", "p99.9_ns"].iter().zip(quantiles) {
        row(name, [format!("{:.3}", value as f64 * ns), String::new(), String::new()]);
    }
    let utc = record.utc;
    refuse_if!(utc[0] == 0 || utc[0] > utc[1] || utc[1] >= utc[2], "invalid UTC window {utc:?}");
    for (name, value) in ["active_start_unix_ns", "counted_start_unix_ns", "counted_end_unix_ns"].iter().zip(utc) {
        row(name, [value.to_string(), String::new(), String::new()]);
    }
    let whole = ["execution", "queueing", "sync", "preemption", "queueing.batching", "queueing.system"];
    let fine = PARTS[..PARTS.len() - 1].iter();
    for name in whole.iter().chain(&["queueing.interrupt"]).chain(fine) {
        row(&format!("share.{name}"), groups.map(|group| format!("{:.6}", group.share(name))));
    }

    let (requests, frames) = (record.s.len() as f64, split.frame_arrival.len() as f64);
    let (received, without_stamp) = (split.received_frames as f64, split.without_stamp as f64);
    for (name, value) in [
        ("window_s", (record.window.end - record.window.start) as f64 * ns / 1e9),
        ("requests_served", requests),
        ("requests_left_out_arrived_before_window", split.came_before as f64),
        (
            "requests_left_out_answered_after_window",
            split.left_after as f64 + requests - without_stamp - split.written_request.len() as f64,
        ),
        ("requests_left_out_octets_without_a_stamp", without_stamp),
        ("requests_before_count_from", split.before_count as f64),
        ("requests_off_counter", requests - record.requests as f64),
        ("data_frames", frames),
        ("data_frames_off_counter", frames - record.data_frames as f64),
        ("frames_received", received),
        ("frames_received_off_counter", received - record.received as f64),
        ("rounds", split.round_net.len() as f64),
        ("requests_not_ending_with_a_frame", split.unaligned as f64),
        ("requests_over_several_frames", split.over_frames as f64),
        ("requests_sharing_a_frame", split.shares_frame as f64),
        ("requests_that_arrived_during_a_round", split.during_round as f64),
        ("requests_with_octets_missing_in_front", split.missing_octets as f64),
        ("requests_whose_answer_waited_after_its_write", split.waited as f64),
        ("answer_wait_freeing_ns_per_request", split.answer_wait_freeing as f64 * ns / groups[0].count as f64),
        ("answers_held", split.held_answers as f64),
        ("entries_with_a_flush", 0.0), // these two are always 0: the kernel's flushes aren't recorded
        ("flushes_counted", 0.0),
        ("machine_stops", record.stops.len() as f64),
        ("machine_stop_threshold_ns", record.stop_threshold as f64 * ns),
    ] {
        row(&format!("check.{name}"), [general(value), String::new(), String::new()]);
        if name == "data_frames" { row("check.frames_without_data", [general(received - frames), String::new(), String::new()]); }
        if name == "requests_not_ending_with_a_frame" {
            let count = expected.map_or_else(|| "not_given".into(), |n| general(n as f64));
            row(&format!("check.{name}_expected"), [count, String::new(), String::new()]);
        }
    }
    if let Some(card) = &split.card {
        for (name, value) in [
            ("clock_pairs", record.pairs.len() as f64),
            ("clock_pair_half_width_max_ns", card.tolerance * ns),
            ("clock_pair_off_its_neighbours_max_ns", card.residual * ns),
            ("card_clock_off_nominal_ppm", card.deviation * 1e6),
        ] {
            row(&format!("check.{name}"), [general(value), String::new(), String::new()]);
        }
    }
    row("check.frames_after_their_round_within_clock_error", [split.late_frames.to_string(), String::new(), String::new()]);
    for (name, value) in [("arrival_variance_over_mean_10us", split.arrival_variance_over_mean),
                          ("multi_request_frame_share", split.multi_request_frame_share)] {
        row(&format!("check.{name}"), [value.map_or_else(|| "not_recorded".into(), general), String::new(), String::new()]);
    }
    let taken = &split.taken;
    let asleep: i64 = split.cuts.iter().filter(|cut| cut.kind == ASLEEP)
        .map(|cut| (cut.end.min(record.window.end) - cut.begin.max(record.window.start)).max(0)).sum();
    for (name, value) in [
        ("taken_interrupts", taken.interrupts as f64),
        ("taken_softirq_pieces", taken.softirqs as f64),
        ("taken_switches", taken.switches as f64),
        ("taken_idle_ns", asleep as f64 * ns),
        ("taken_clock_pair_half_width_max_ns", taken.clocks.tolerance * ns),
        ("mixed_net_rx_pieces", taken.mixed_net_rx_pieces as f64),
        ("mixed_net_rx_ns", taken.mixed_net_rx_cycles as f64 * ns),
    ] {
        row(&format!("check.{name}"), [general(value), String::new(), String::new()]);
    }
    let arrival = if record.software_poll { "software_poll" } else { "nic_hw" };
    for (name, evidence) in [("arrival", arrival), ("admission", "send_return"), ("handoff", "inferred"),
                             ("driver_acceptance", "not_recorded")] {
        row(&format!("evidence.{name}"), [evidence.into(), String::new(), String::new()]);
    }
    row("check.arrival_only_bounded", [split.bounded.len().to_string(), String::new(), String::new()]);
    let off = record.kernel["softnet_processed"] as i64 - record.kernel["skbs"] as i64;
    row("check.softnet_processed_minus_skbs", [off.to_string(), String::new(), String::new()]);
    // How often something else had the CPU, not whom it delayed or for how long: only T tells that.
    let mut row = |name: &str, value: String| row(&format!("kernel.{name}"), [value, String::new(), String::new()]);
    for (name, value) in &record.kernel { row(name, value.to_string()) }
    row("server_cpu", record.server_cpu.to_string());
    row("server_thread", record.server_thread.to_string());
    for (i, name) in EVENTS.iter().enumerate() {
        row(name, record.grown(i).to_string());
    }
    row("run_queue_wait_ns", record.grown(READING_WAIT).to_string());
    row("thread_on_cpu_share_of_window", format!("{:.6}", record.on_cpu_share()));
    out
}

/// A new file, so that no table of another recording is left under its name.
fn create(path: &str) -> BufWriter<File> {
    let file = File::create_new(path).unwrap_or_else(|error| fail!("{path}: {error}"));
    UNFINISHED.lock().unwrap().push(path.into());
    BufWriter::new(file)
}

fn put(out: &mut BufWriter<File>, text: Arguments) {
    out.write_fmt(text).unwrap_or_else(|error| fail!("the output couldn't be written: {error}"));
}

fn finish(mut out: BufWriter<File>) {
    out.flush().unwrap_or_else(|error| fail!("the output couldn't be written: {error}"));
}

/// CPU time in seconds and the most memory in GB that this process had so far.
fn usage() -> Option<(f64, f64)> {
    let (stat, status) = (fs::read_to_string("/proc/self/stat").ok()?, fs::read_to_string("/proc/self/status").ok()?);
    // Behind the program's name: utime and stime are the 12th and 13th field, in 1/100 s.
    let ticks = stat.rsplit(')').next()?.split_whitespace().skip(11).take(2).map(str::parse::<f64>);
    let peak: f64 = status.split("VmHWM:").nth(1)?.split_whitespace().next()?.parse().ok()?;
    Some((ticks.sum::<Result<f64, _>>().ok()? / 100.0, peak * 1024.0 / 1e9))
}

const USAGE: &str = "\
usage: stackbench-latency-split [--unaligned N] [--requests REQUESTS.csv] RECORD TABLE.csv
  --unaligned N  check the client's count of requests ending inside a frame, or omit to report the count unchecked
  --requests     every request with its times (TSC) and parts (cycles) too
Exit status: 0 the table is written, 2 the program failed, 3 the record must not be used.
";

fn wrong_usage() -> ! {
    eprint!("{USAGE}");
    std::process::exit(2)
}

fn main() {
    let (mut expected, mut requests_path, mut paths) = (None, None, Vec::new());
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        let mut value = || arguments.next().unwrap_or_else(|| wrong_usage());
        match argument.as_str() {
            "--help" => return print!("{USAGE}"),
            "--unaligned" => {
                let n = value();
                expected = Some(n.parse::<u64>().unwrap_or_else(|_| fail!("--unaligned {n}: not a count")));
            }
            "--requests" => requests_path = Some(value()),
            _ if argument.starts_with('-') => wrong_usage(),
            _ => paths.push(argument),
        }
    }
    let [record_path, table_path] = &paths[..] else { wrong_usage() };
    if Path::new(table_path).exists() {
        fail!("{table_path} exists already");
    }

    let bytes = fs::read(record_path).unwrap_or_else(|error| fail!("{record_path}: {error}"));
    let mut streams = Default::default();
    let (mut record, taken) = Record::linux(&bytes, &mut streams);
    drop(bytes);
    record.check_rare_entries();
    record.check_stops();
    let card = if record.software_poll {
        refuse_if!(!record.pairs.is_empty(), "software_poll with card clock pairs");
        None
    } else {
        Some(Clocks::new(&record, "the card's clock", &record.pairs))
    };
    let mut split = Split::new(record, card, taken, requests_path.is_some());
    split.lay_out();
    split.finish_rounds();
    split.check_counts(expected);
    split.order_arrivals();
    split.mark_sums();

    let mut requests = requests_path.map(|path| create(&path));
    if let Some(out) = &mut requests {
        put(out, format_args!("fd,end,arrival,round,work_start,work_end,admitted,handed_over,{}\n", PARTS.join(",")));
    }
    let mut all = [Group::new(0..=u64::MAX)];
    split.totals.reserve_exact(split.written_request.len());
    split.walk(&mut all, true, requests.as_mut());
    requests.map(finish);
    refuse_if!(split.totals.is_empty(), "no request both arrived since the count began and was answered in the window");
    let quantiles = [500_000, 990_000, 999_000].map(|q| split.quantile(q));
    let [low50, high50, low99, high99] = [495_000, 505_000, 989_000, 991_000].map(|q| split.quantile(q));
    let mut around = [Group::new(low50..=high50), Group::new(low99..=high99)];
    split.walk(&mut around, false, None);

    let bounded = split.bounded.len();
    refuse_if!(bounded * 1000 > split.totals.len(), "{bounded} arrivals only bounded: more than 0.1 %");
    let tail = split.bounded.iter().filter(|t| around[1].range.contains(t)).count() as u64;
    refuse_if!(tail * 100 > around[1].count + tail, "{tail} arrivals only bounded around p99: more than 1 %");
    let text = table(&split, [&all[0], &around[0], &around[1]], quantiles, expected);
    let (seconds, gigabytes) = usage().unwrap_or_else(|| fail!("/proc/self doesn't tell CPU time and memory"));
    let mut out = create(table_path);
    put(&mut out, format_args!("{text}"));
    finish(out);
    eprintln!("stackbench-latency-split: {} requests, {seconds:.1} s of CPU time, {gigabytes:.2} GB of memory at most",
        split.totals.len());
}

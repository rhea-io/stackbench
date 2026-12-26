//! Where every request's time in the server went, from the file its recorder left (deps/latency-record) and the one that
//! stackbench-linux-record wrote beside it: who else had the server's CPU (tests/trace/ebpf/linux_record.h).
//!
//! A request's time runs from the arrival of its last octet at the card to the hand-over of its answer to the card's
//! driver. Every moment of it has one name:
//!   execution   the round's share for its own frame (a round that takes K frames is divided by K), and its own turn
//!   queueing    the CPU works for others: earlier requests, by arrival; later ones, by interrupt (never here: ntcp
//!               polls) or by batching, which is work for later requests before the answer is written, and any work
//!               between the write and the moment the answer leaves; frames without data, whose arrival isn't known;
//!               or the system (freeing old values, empty rounds and turns)
//!   waiting     for a condition: the poll that finds the frame, octets missing in front of it, an idle CPU while the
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
use std::collections::VecDeque;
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
const ON_CPU_LEAST: f64 = 0.8; // of the window, by the kernel's count: a polling server never sleeps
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

// ---- The file ----

const SECTION_NAMES: [&str; ENTRY_WORDS.len()] = [
    "F (frames)", "S (requests)", "R (rounds)", "X (rare entries)", "connections at the start",
    "connections at the end", "clock pairs", "stops", "CPU taken",
];
const STREAM_NAMES: [&str; STREAMS] = ["F", "S", "R", "X", "clock pair", "stop", "CPU taken"];

#[derive(Default)]
struct Record<'a> {
    header: &'a [u64],
    f: &'a [u64],
    s: &'a [u64],
    r: &'a [u64],
    x: Vec<&'a [u64]>,
    conn_start: Vec<&'a [u64]>,
    conn_end: Vec<&'a [u64]>,
    pairs: Vec<&'a [u64]>,
    stops: Vec<&'a [u64]>,
    start: u64, // the window's, full TSC: every other time is relative to it
    length: i64,
    count_from: i64,
}

impl<'a> Record<'a> {
    fn new(words: &'a [u64], size: u64) -> Self {
        refuse_if!(size < HEADER_BYTES, "{size} bytes are less than a header");
        let header = &words[..HEADER_BYTES as usize / 8];
        refuse_if!(H_MAGIC.get(header) != MAGIC, "it doesn't start with SBLATREC");
        let (version, bytes) = (H_VERSION.get(header), H_HEADER_BYTES.get(header));
        refuse_if!(version != VERSION || bytes != HEADER_BYTES,
            "version {version} with a header of {bytes} bytes, this program reads version {VERSION} with {HEADER_BYTES}");
        let flags = H_FLAGS.get(header);
        refuse_if!(flags & !(FLAG_COUNTS | FLAG_READINGS) != 0, "unknown flags {flags:#x}");

        // In the order of their offsets the sections follow each other with at most the padding between them.
        let row = |i: usize| &header[SECTIONS_AT + 3 * i..];
        let mut order: Vec<usize> = (0..ENTRY_WORDS.len()).collect();
        order.sort_by_key(|&i| (SECTION_OFFSET.get(row(i)), SECTION_ENTRIES.get(row(i))));
        let mut at = [&words[..0]; ENTRY_WORDS.len()];
        let mut end = HEADER_BYTES;
        for i in order {
            let (name, width) = (SECTION_NAMES[i], ENTRY_WORDS[i] as u64 * 8);
            let (offset, entries) = (SECTION_OFFSET.get(row(i)), SECTION_ENTRIES.get(row(i)));
            let bytes = SECTION_ENTRY_BYTES.get(row(i));
            refuse_if!(bytes != width || SECTION_ZERO.get(row(i)) != 0,
                "section {name} has entries of {bytes} bytes, not {width}");
            let aligned = end.next_multiple_of(ALIGN);
            refuse_if!(offset != aligned, "section {name} starts at byte {offset}, not at {aligned}");
            refuse_if!(entries > OWNER_MASK as u64, "section {name} has {entries} entries, more than this program takes");
            end = offset + entries * width;
            refuse_if!(end > size, "the file is cut off: section {name} ends at byte {end} of {size}");
            at[i] = &words[offset as usize / 8..end as usize / 8];
        }
        refuse_if!(size - end >= ALIGN, "{} bytes follow the last section", size - end);
        refuse_if!(!at[SECTION_UNUSED].is_empty(), "section CPU taken has entries: they belong into a file of their own");

        let rows = |i: usize| at[i].chunks_exact(ENTRY_WORDS[i]).collect();
        let start = H_WINDOW_START.get(header);
        Record {
            header,
            f: at[SECTION_F],
            s: at[SECTION_S],
            r: at[SECTION_R],
            x: rows(SECTION_X),
            conn_start: rows(SECTION_CONN_START),
            conn_end: rows(SECTION_CONN_END),
            pairs: rows(SECTION_PAIRS),
            stops: rows(SECTION_STOPS),
            start,
            length: H_WINDOW_END.get(header).wrapping_sub(start) as i64,
            count_from: H_COUNT_FROM.get(header).wrapping_sub(start) as i64,
        }
    }

    fn since_start(&self, tsc: u64) -> i64 {
        tsc.wrapping_sub(self.start) as i64
    }

    fn has(&self, flag: u64) -> bool {
        H_FLAGS.get(self.header) & flag != 0
    }

    /// Nanoseconds in a cycle.
    fn ns(&self) -> f64 {
        1e9 / H_TSC_HZ.get(self.header) as f64
    }

    fn counted(&self, id: usize) -> u64 {
        let (start, end) = (self.header[COUNTERS_AT + 2 * id], self.header[COUNTERS_AT + 2 * id + 1]);
        end.checked_sub(start).unwrap_or_else(|| refuse!("counter {id} goes back from {start} to {end}"))
    }

    fn check_counter(&self, what: &str, entries: u64, id: usize) {
        let counted = self.counted(id);
        refuse_if!(too_far(entries, counted, counted),
            "{entries} {what} in the file, but the counter says {counted} (more than 0.1 % off)");
    }

    fn check_header(&self) {
        let h = self.header;
        let (tsc_hz, card_hz, max_data) = (H_TSC_HZ.get(h), H_CARD_HZ.get(h), H_MAX_FRAME_DATA.get(h));
        refuse_if!(!(100_000_000..=10_000_000_000).contains(&tsc_hz), "a TSC of {tsc_hz} Hz");
        refuse_if!(!(1_000_000..=10_000_000_000).contains(&card_hz), "a card's clock of {card_hz} Hz");
        let (start, end) = (self.start, H_WINDOW_END.get(h));
        refuse_if!(end <= start || end - start > 1 << 50, "the window runs from {start} to {end}");
        refuse_if!(self.count_from < 0 || self.count_from > self.length,
            "requests are counted from {}, which isn't in the window", H_COUNT_FROM.get(h));
        refuse_if!(max_data == 0 || max_data >= 0x8000, "frames of up to {max_data} octets of data");
        for (lost, stream) in h[LOST_AT..].iter().zip(STREAM_NAMES) {
            refuse_if!(*lost != 0, "the recorder lost {lost} {stream} entries");
        }
        let (dropped, unstamped) = (self.counted(COUNTER_DROPPED), self.counted(COUNTER_UNSTAMPED));
        refuse_if!(dropped != 0, "ntcp dropped {dropped} entries of its arrival log");
        refuse_if!(unstamped != 0, "{unstamped} frames had no stamp of the card");
        let (words, written) = (self.f.len() as u64, H_PLACE_END.get(h).wrapping_sub(H_PLACE_START.get(h)));
        refuse_if!(words != written, "F has {words} words, but ntcp wrote {written}");
        refuse_if!(self.s.is_empty() || self.r.is_empty(), "no requests or no rounds");
        refuse_if!(!self.has(FLAG_COUNTS), "the recorder didn't fill in its counts per stream");
        let (x, pairs, stops) = (self.x.len(), self.pairs.len(), self.stops.len());
        let entries = [self.f.len(), self.s.len(), self.r.len(), x, pairs, stops, 0];
        for ((count, entries), stream) in h[COUNTS_AT..].chunks_exact(3).zip(entries).zip(STREAM_NAMES) {
            refuse_if!(count.iter().any(|&n| n != entries as u64), "{entries} {stream} entries in the file, but {} were \
                produced, {} taken out of the buffer and {} written to disk", count[0], count[1], count[2]);
        }
    }

    /// What the kernel counted between the two readings.
    fn grown(&self, row: usize) -> u64 {
        let (first, second) = (self.header[READINGS_AT + 2 * row], self.header[READINGS_AT + 2 * row + 1]);
        second.checked_sub(first).unwrap_or_else(|| refuse!("the kernel's count {row} goes back from {first} to {second}"))
    }

    /// The server's thread, of the window.
    fn on_cpu_share(&self) -> f64 {
        self.grown(READING_ON_CPU) as f64 / (self.length as f64 * self.ns())
    }

    fn check_readings(&self) {
        refuse_if!(!self.has(FLAG_READINGS), "the recorder didn't fill in the kernel's counts");
        let (before, after) = (H_READ_BEFORE.get(self.header), H_READ_AFTER.get(self.header));
        refuse_if!(before > self.start || after < H_WINDOW_END.get(self.header),
            "the kernel's counts were read inside the window");
        (0..READINGS).for_each(|row| _ = self.grown(row));
        let share = self.on_cpu_share();
        refuse_if!(share < ON_CPU_LEAST, "by the kernel's count the server's thread ran for {:.1} % of the window: the wrong \
            thread, or the kernel doesn't count", share * 100.0);
    }

    fn check_rare_entries(&self) {
        let window_end = H_WINDOW_END.get(self.header);
        let places = H_PLACE_START.get(self.header)..=H_PLACE_END.get(self.header);
        for (i, &x) in self.x.iter().enumerate() {
            let (kind, arg, tsc, a) = (X_KIND.get(x), X_ARG.get(x), X_TSC.get(x), X_A.get(x));
            refuse_if!(!(KIND_TIME..=KIND_CLOSED).contains(&kind), "rare entry {i} has the unknown kind {kind}");
            refuse_if!(tsc < self.start || tsc > window_end, "rare entry {i} is outside the window");
            let too_many = X_SERVED.get(x) > self.s.len() as u64 || X_ROUNDS.get(x) > self.r.len() as u64;
            refuse_if!(too_many || !places.contains(&X_PLACE.get(x)), "rare entry {i} counts more entries than there are");
            let earlier = |field: &Field| i > 0 && field.get(x) < field.get(self.x[i - 1]);
            refuse_if!([X_SERVED, X_ROUNDS, X_PLACE, X_TSC].iter().any(earlier),
                "rare entries {} and {i} aren't in order", i - 1);
            refuse_if!(kind == KIND_FREEING && (a <= tsc || a > window_end),
                "the freeing at rare entry {i} doesn't end after it begins");
            refuse_if!(kind == KIND_EMPTY_TURN && TURN_ZERO.get(x) != 0, "the turn at rare entry {i} has unknown bits");
            refuse_if!(kind == KIND_ROUND_END && arg != CALL_READ && arg != CALL_WRITE,
                "the round at rare entry {i} ran in neither a read nor a write");
        }
    }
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
    fn new(record: &Record, name: &str, pairs: &[&[u64]], nominal: u64) -> Self {
        let (n, hz) = (pairs.len(), H_TSC_HZ.get(record.header) as f64);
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
        refuse_if!(c.tsc[0] > 0.0 || c.tsc[n - 1] < record.length as f64, "{name}: the clock pairs don't cover the window");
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
        c.deviation = rate / nominal as f64 - 1.0;
        refuse_if!(c.deviation.abs() > CLOCK_MAX_DEVIATION,
            "{name} runs at {rate:.0} Hz, not at {nominal}");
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
const EMPTY: usize = 6; // a round that found nothing, with the application's work behind it
const IDLE: usize = 7; // polling until a round finds something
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

/// What stackbench-linux-record wrote.
struct Taken {
    pieces: Vec<Cut>, // some lie inside others
    clocks: Clocks,
    interrupts: u32, // begun in the window, as the other two
    softirqs: u32,
    switches: u32, // from the server to another thread
}

/// Octets of the stream up to `end` came with `frame`, and could be read once `taken` was in. NONE: they have no entry,
/// as those that waited behind a gap when the window began, or it is a FIN's number.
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
    accepted0: u64, // octets accepted before its first entry here
    accepted: u64,  // full positions so far
    served: u64,
    newest: i64, // latest arrival among the octets looked at
    inside_frame: bool, // the last request ended before its frame did
    segments: VecDeque<Segment>, // not yet served
    copies: Vec<Copy>, // not yet accepted, in the order of F
    kept: Vec<u32>, // requests whose answers wait in the application's buffer
    held: u32,      // held answers after round `held_after`, writes since
    held_after: u32,
    held_writes: u32,
}

/// A request with more than one own frame, or with octets missing in front of it when it arrived.
struct Special {
    frame: u32, // its arrival's frame; the frame after which the application could have it
    taken: u32,
    own: Range<usize>,   // its frames, in own_frames
    complete: i64,       // arrival of the last octet up to its end
    before_window: bool, // it has octets of frames before the window too
}

/// For --requests only.
#[derive(Clone, Default)]
struct Detail {
    fd: u64,
    end: u64,
    work_start: i64,
    work_end: i64,
}

/// One stream's view of the open connections: which has this descriptor (S) or slot (F).
#[derive(Default)]
struct Open {
    map: Vec<u32>,
    x: usize, // the next rare entry to follow, the next connection to be opened
    next: u32,
}

#[derive(Default)]
struct Split<'a> {
    record: Record<'a>,
    clocks: Clocks,
    hint_tsc: usize,
    hint_card: usize,
    taken: Option<Taken>,
    cuts: Vec<Cut>, // disjoint and in order
    cut_at: usize,
    running_at: usize,

    piece_start: Vec<i64>, // in the end one more than there are pieces: the window's end
    piece_what: Vec<u32>,  // kind, PIECE_LAST, owner
    round_frame: Vec<u32>, // rounds: first frame (and one more: all frames), first piece, time without stops
    round_piece: Vec<u32>,
    round_net: Vec<u32>,
    last_round: u32,
    frame_arrival: Vec<i64>, // frames with data: arrival, round
    frame_round: Vec<u32>,
    request_frame: Vec<u32>, // requests: the frame whose arrival is theirs, or NONE; own turn without stops
    request_net: Vec<u32>,
    specials: Vec<Special>,
    own_frames: Vec<u32>,
    details: Vec<Detail>,

    connections: Vec<Connection>,
    by_fd: Open,
    by_slot: Open,

    // The requests in the order in which their answers were written, the piece that begins where the write ends, and
    // the one that begins when the answer left for the driver (NONE: not in the window).
    written_request: Vec<u32>,
    written_piece: Vec<u32>,
    handed_piece: Vec<u32>,
    // Written answers that haven't left, by their place there. Any flush takes the staged ones; a held one is only
    // staged by a later round.
    staged: Vec<u32>,
    held: Vec<u32>,
    held_open: u32,

    // Places in the order of arrival: each frame, then the requests whose arrival is the frame's. From 1; requests
    // that came before the window are first.
    frame_order: Vec<u32>,
    request_order: Vec<u32>,
    tree: Vec<u64>, // work done so far, by the place of the frame or request it was for
    tree_sum: u64,
    marks: Vec<Sums>, // before every 64th piece

    // For the table.
    totals: Vec<u64>,
    received_frames: u64,
    held_answers: u32,
    late_frames: u32,
    unaligned: u32,
    unknown_arrival: u32,
    without_stamp: u32,
    before_count: u32,
    flush_bits: u32,
    held_rounds: u32, // rounds that sent held answers
    came_before: u32,
    left_after: u32,
    during_round: u32,
    over_frames: u32,
    shares_frame: u32,
    waited: u32,
    missing_octets: u32,
}

// ---- Who else had the server's CPU ----

// The file is blocks of a word and a payload; a test holds these numbers against tests/trace/ebpf/linux_record.h.
const L_TAG: Field = Field(0, 0, 32);
const L_BYTES: Field = Field(0, 32, 32);
const L_PIECES: u64 = b'T' as u64; // L_PIECE_WORDS each
const L_CLOCK: u64 = b'K' as u64; // PAIR_*, with CLOCK_MONOTONIC in ns for the card's clock
const L_COUNTERS: u64 = b'C' as u64;
const L_PIECE_WORDS: usize = 3;
const L_BEGIN: Field = Field(0, 0, 64); // CLOCK_MONOTONIC, ns
const L_END: Field = Field(1, 0, 64);
const L_KIND: Field = Field(2, 0, 8);
const L_INTERRUPT: u64 = 1; // with the softirqs that follow it
const L_THREAD: u64 = 2;
const L_SOFTIRQ: u64 = 3; // in a thread's time
const L_IDLE: u64 = 5;
const L_COUNTERS_WORDS: usize = 8243;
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
const L_READ: Field = Field(35, 0, 64);
const L_FRAMES_AT: usize = 51; // from here on: counts of linux's frames

impl Taken {
    fn new(record: &Record, (words, size): (Vec<u64>, u64)) -> Self {
        let (mut entries, mut pairs, mut counters, mut rest) = (Vec::new(), Vec::new(), None, &words[..]);
        while !rest.is_empty() {
            let (tag, bytes) = (L_TAG.get(rest), L_BYTES.get(rest) as usize);
            let entry = match tag { L_PIECES => L_PIECE_WORDS, L_CLOCK => 3, L_COUNTERS => L_COUNTERS_WORDS, _ => 0 };
            let fits = entry != 0 && bytes % (8 * entry) == 0 && (tag == L_PIECES || bytes == 8 * entry);
            refuse_if!(!fits || bytes / 8 >= rest.len() || counters.is_some(), "the loader's file has a block with tag \
                {tag:#x} and {bytes} bytes at byte {}, which doesn't fit", 8 * (words.len() - rest.len()));
            let (payload, behind) = rest[1..].split_at(bytes / 8);
            match tag {
                L_PIECES => entries.extend(payload.chunks_exact(entry)),
                L_CLOCK => pairs.push(payload),
                _ => counters = Some(payload),
            }
            rest = behind;
        }
        let c = counters.filter(|_| size % 8 == 0);
        let c = c.unwrap_or_else(|| refuse!("the loader's file doesn't end with its counters: it isn't complete"));

        let (tid, cpu, port) = (L_TID.get(c), L_CPU.get(c), L_PORT.get(c));
        let (thread, server_cpu) = (H_SERVER_THREAD.get(record.header), H_SERVER_CPU.get(record.header));
        refuse_if!(tid != thread || cpu != server_cpu,
            "the loader watched thread {tid} on CPU {cpu}, the recording is of thread {thread} on CPU {server_cpu}");
        refuse_if!(port != 0, "the loader recorded the frames to port {port}, which this program doesn't read");
        refuse_if!(c[L_FRAMES_AT..].iter().any(|&n| n != 0), "the loader counted frames, but had no port");
        let (lost, too_deep, unmatched) = (L_LOST.get(c), L_TOO_DEEP.get(c), L_UNMATCHED.get(c));
        refuse_if!(lost != 0 || too_deep != 0 || unmatched > 1,
            "the loader lost {lost} pieces, {too_deep} interrupts were in two others, {unmatched} had no begin");
        let (written, read, added) = (L_WRITTEN.get(c), L_READ.get(c), (L_RUNNING.get(c) != tid) as u64);
        refuse_if!(entries.len() as u64 != written + added || read != written, "the loader's file has {} pieces, but its \
            programs wrote {written}, it read {read} and added {added}", entries.len());

        let clocks = Clocks::new(record, "CLOCK_MONOTONIC", &pairs, 1_000_000_000);
        let mut hint = 0;
        let mut at = |ns| clocks.tsc_at(ns, &mut hint);
        let (from, to) = (at(L_FROM.get(c)), at(L_TO.get(c)));
        refuse_if!(from > 0 || to < record.length, "the loader's file runs from {from:+} to {to:+} cycles from the window's \
            start, the window until {:+}", record.length);
        let (mut pieces, mut begun, mut away_until) = (Vec::with_capacity(entries.len()), [0; L_IDLE as usize + 1], 0);
        for (i, entry) in entries.iter().enumerate() {
            let (kind, begin, end) = (L_KIND.get(entry), L_BEGIN.get(entry), L_END.get(entry));
            refuse_if!(![L_INTERRUPT, L_THREAD, L_SOFTIRQ, L_IDLE].contains(&kind), "piece {i} has the unknown kind {kind}");
            refuse_if!(end < begin, "piece {i} of the loader ends before it begins");
            let piece = Cut { begin: at(begin), end: at(end), kind: if kind == L_IDLE { ASLEEP } else { TAKEN } };
            // The next thread's piece begins when the last one's ends: the server left the CPU only once.
            let goes_on = kind == L_THREAD && begin == away_until;
            begun[kind as usize] += ((0..record.length).contains(&piece.begin) && !goes_on) as u32;
            if kind == L_THREAD || kind == L_IDLE {
                away_until = end;
            }
            pieces.push(piece);
        }
        let [interrupts, softirqs, switches] = [L_INTERRUPT, L_SOFTIRQ, L_THREAD].map(|kind| begun[kind as usize]);
        Taken { pieces, clocks, interrupts, softirqs, switches }
    }
}

// ---- First pass: entries to pieces, requests to frames ----

/// The stretches without the server, disjoint and in order. They may lie inside each other or overlap: a moment counts
/// once, for the first of STOPPED, TAKEN and ASLEEP that claims it.
fn lay_out_cuts(record: &Record, taken: &[Cut]) -> Vec<Cut> {
    let mut edges = Vec::new();
    let mut claim = |begin: i64, end: i64, kind: usize| {
        edges.extend([(begin.clamp(0, record.length), kind, 1), (end.clamp(0, record.length), kind, -1)]);
    };
    for (i, &stop) in record.stops.iter().enumerate() {
        let (begin, end) = (STOP_BEGIN.get(stop), STOP_END.get(stop));
        refuse_if!(end <= begin || i > 0 && begin < STOP_END.get(record.stops[i - 1]),
            "stop {i} of the machine ends before it begins or overlaps the one before it");
        refuse_if!(end - begin < H_STOP_THRESHOLD.get(record.header), "stop {i} is shorter than the watcher's threshold");
        claim(record.since_start(begin), record.since_start(end), STOPPED);
    }
    taken.iter().for_each(|piece| claim(piece.begin, piece.end, piece.kind));
    edges.sort_unstable();

    let (mut cuts, mut claims, mut since): (Vec<Cut>, _, _) = (Vec::new(), [0i32; ASLEEP + 1], 0);
    for (at, kind, step) in edges {
        if let Some(kind) = claims.iter().position(|&n| n > 0).filter(|_| since < at) {
            match cuts.last_mut() {
                Some(cut) if cut.end == since && cut.kind == kind => cut.end = at,
                _ => cuts.push(Cut { begin: since, end: at, kind }),
            }
        }
        claims[kind] += step;
        since = at;
    }
    cuts
}

fn accepted_position(first: u64, next: u64, read: u64) -> u64 {
    let unread = (next as u32).wrapping_sub((first as u32).wrapping_add(read as u32)) as i32;
    read.wrapping_add_signed(unread as i64)
}

impl Connection {
    fn new(fd: u64, slot: u64, first: u64, next: u64, read: u64, served: u64) -> Self {
        let accepted = accepted_position(first, next, read);
        refuse_if!(S_FD.get(&[S_FD.put(fd)]) != fd || slot >= F_LONG,
            "connection fd {fd}, slot {slot} doesn't fit the entries");
        refuse_if!(served > read || read > accepted,
            "connection fd {fd} served {served} octets, read {read}, accepted {accepted}");
        let first = first as u32;
        let newest = i64::MIN;
        Connection { fd, first, accepted0: accepted, accepted, served, newest, held_after: NONE, ..Default::default() }
    }

    /// `frame` holds [begin, end) of the stream, and after it ntcp expects `next`.
    fn accept(&mut self, frame: u32, begin: u64, end: u64, next: u64) {
        // The first copy of an octet counts: of those that came early, then this frame's.
        self.copies.push(Copy { begin, end, frame });
        while self.accepted < next {
            let at = self.accepted;
            let mut segment = Segment { end: next, frame: NONE, taken: frame };
            for copy in self.copies.iter().rev() {
                if copy.begin <= at && at < copy.end {
                    (segment.end, segment.frame) = (copy.end.min(next), copy.frame);
                } else if copy.begin > at {
                    segment.end = segment.end.min(copy.begin);
                }
            }
            self.accepted = segment.end;
            self.segments.push_back(segment);
        }
        if begin <= next {
            self.copies.pop(); // ntcp kept no more of it
        }
        self.copies.retain(|copy| copy.end > next);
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
    Start,
    Round,
    Poll,
    Turn,
    System,
    BehindRead,
}

impl<'a> Split<'a> {
    fn new(record: Record<'a>, clocks: Clocks, taken: Option<Taken>, with_details: bool) -> Self {
        let (nf, ns, nr) = (record.f.len(), record.s.len(), record.r.len());
        let cuts = lay_out_cuts(&record, taken.as_ref().map_or(&[], |taken| &taken.pieces));
        let pieces = ns + nr + 3 * record.x.len() + 3 * cuts.len() + 16;
        let open = || Open { map: vec![NONE; 1 << 16], x: 0, next: record.conn_start.len() as u32 };
        let (mut by_fd, mut by_slot) = (open(), open());
        let mut connections = Vec::new();
        for (i, row) in record.conn_start.iter().enumerate() {
            let (fd, slot, first, next) = (CONN_FD.get(row), CONN_SLOT.get(row), CONN_FIRST.get(row), CONN_NEXT.get(row));
            connections.push(Connection::new(fd, slot, first, next, CONN_READ.get(row), CONN_SERVED.get(row)));
            let (of_fd, of_slot) = (&mut by_fd.map[fd as usize], &mut by_slot.map[slot as usize]);
            refuse_if!(*of_fd != NONE || *of_slot != NONE, "fd {fd} or slot {slot} is twice in the table of connections");
            (*of_fd, *of_slot) = (i as u32, i as u32);
        }
        for x in record.x.iter().filter(|x| X_KIND.get(x) == KIND_OPENED) {
            let (fd, slot, first, next) = (OPEN_FD.get(x), OPEN_SLOT.get(x), OPEN_FIRST.get(x), OPEN_NEXT.get(x));
            connections.push(Connection::new(fd, slot, first, next, X_B.get(x), X_C.get(x)));
        }
        Split {
            record,
            clocks,
            taken,
            cuts,
            connections,
            by_fd,
            by_slot,
            piece_start: Vec::with_capacity(pieces + 1),
            piece_what: Vec::with_capacity(pieces),
            round_frame: vec![0; nr + 1],
            round_piece: vec![0; nr],
            round_net: vec![0; nr],
            last_round: NONE,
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

    fn frames_of(&self, round: usize) -> u64 {
        R_FRAMES.get(&self.record.r[round..])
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

    /// Marks the last of the round's pieces, which are among those from `first` on.
    fn end_round(&mut self, first: usize) {
        if let Some(p) = (first..self.pieces()).rev().find(|&p| self.kind(p) == ROUND) {
            self.piece_what[p] |= PIECE_LAST;
        }
    }

    /// The server read its clock at `t`, so it ran.
    fn check_running(&mut self, t: i64) {
        while self.cuts.get(self.running_at).is_some_and(|cut| cut.end <= t) {
            self.running_at += 1;
        }
        if let Some(&Cut { begin, end, kind }) = self.cuts.get(self.running_at) {
            let what = ["the whole machine is said to have stood still", "its CPU is said to be taken",
                "it is said to have slept"][kind];
            // The kernel's clock is known only so well.
            let blur = self.taken.as_ref().filter(|_| kind != STOPPED).map_or(0, |taken| taken.clocks.tolerance as i64);
            refuse_if!(begin + CUT_EDGE_CYCLES + blur < t && t + CUT_EDGE_CYCLES + blur < end,
                "the server read its clock {} cycles into a stretch of {} in which {what}", t - begin, end - begin);
        }
    }

    /// Openings and closings before a request, or before a place of F.
    fn follow_openings(&mut self, requests: bool, before: u64) {
        let (open, count, key) = match requests {
            true => (&mut self.by_fd, X_SERVED, OPEN_FD),
            false => (&mut self.by_slot, X_PLACE, OPEN_SLOT),
        };
        while let Some(x) = self.record.x.get(open.x).filter(|x| count.get(x) <= before) {
            open.x += 1;
            let (fd, id) = (OPEN_FD.get(x), &mut open.map[key.get(x) as usize]);
            if X_KIND.get(x) == KIND_OPENED {
                refuse_if!(*id != NONE, "fd {fd} or its slot was opened while in use");
                *id = open.next;
                open.next += 1;
            } else if X_KIND.get(x) == KIND_CLOSED {
                refuse_if!(*id == NONE, "fd {fd} was closed, but isn't open");
                let c = &self.connections[*id as usize];
                let accepted = accepted_position(OPEN_FIRST.get(x), OPEN_NEXT.get(x), X_B.get(x));
                refuse_if!(requests && c.served != X_C.get(x), "positions of fd {fd} differ at its closing: requests");
                let fin = accepted == c.accepted + 1; // it has a number, but came without data: not in F
                refuse_if!(!requests && c.accepted != accepted && !fin, "positions of fd {fd} differ at its closing: frames");
                *id = NONE;
            }
        }
    }

    /// F's words from `from` to `to`, logged after round `round` began; the round ended at `end`.
    fn take_frames(&mut self, round: usize, from: usize, to: usize, end: i64) {
        let (f, header) = (self.record.f, self.record.header);
        let card_end = interpolate(&self.clocks.tsc, &self.clocks.ticks, end as f64, &mut self.hint_tsc);
        let ticks_end = self.clocks.first.wrapping_add_signed(card_end.round() as i64);
        let card_hz = H_CARD_HZ.get(header) as f64;
        let early_limit = (self.clocks.tolerance * (card_hz / H_TSC_HZ.get(header) as f64)) as i32 + 2;
        let max_data = H_MAX_FRAME_DATA.get(header);

        self.round_frame[round] = self.frame_arrival.len() as u32;
        let mut at = from;
        while at < to {
            let is_long = F_SLOT.get(&f[at..]) == F_LONG;
            let words = if is_long { F_LONG_WORDS } else { 1 };
            refuse_if!(to - at < words, "a long entry of F at {at} is cut by the next round");
            let entry = &f[at..at + words];
            self.follow_openings(false, H_PLACE_START.get(header) + at as u64);
            let slot = if is_long { F_LONG_SLOT } else { F_SLOT }.get(entry);
            let id = self.by_slot.map[slot as usize];
            refuse_if!(id == NONE, "F's entry at {at} names slot {slot}, which isn't open");
            let c = &mut self.connections[id as usize];
            let (fd, accepted, expected) = (c.fd, c.accepted, c.first.wrapping_add(c.accepted as u32));
            let known = !is_long || F_LONG_ZERO.get(entry) == 0 && F_LONG_ZERO_TOO.get(entry) == 0;
            refuse_if!(!known || is_long && F_LONG_OCTETS.get(entry) == 0,
                "F's long entry at {at} has unknown bits or no octets");
            at += words;
            let in_order = is_long && F_LONG_IN_ORDER.get(entry) != 0;
            let stamp = F_STAMP.get(entry) as u32;
            if is_long && F_LONG_HELD.get(entry) != 0 {
                refuse_if!(stamp != 0 || in_order || F_LONG_NEXT.get(entry) != 0,
                    "a held answer of fd {fd} with a frame's fields");
                if c.held_after != round as u32 {
                    (c.held_after, c.held, c.held_writes) = (round as u32, 0, 0);
                }
                c.held += 1;
                self.held_open += 1;
                continue;
            }

            refuse_if!(stamp == 0, "a frame of fd {fd} has no stamp of the card");
            let since_end = stamp.wrapping_sub(ticks_end as u32) as i32;
            refuse_if!(since_end > early_limit, "a frame of fd {fd} arrived {:.0} ns after the end of the round that took it",
                since_end as f64 / card_hz * 1e9);
            let arrival = self.clocks.tsc_at(ticks_end.wrapping_add_signed(since_end as i64), &mut self.hint_card);
            self.late_frames += (arrival > end) as u32; // within the clock pairs' own error
            let frame = self.frame_arrival.len() as u32;
            self.frame_arrival.push(arrival.min(end));
            self.frame_round.push(round as u32);

            if !is_long {
                let octets = (F_END.get(entry) as u16).wrapping_sub(expected as u16) as u64;
                refuse_if!(octets == 0 || octets > max_data, "fd {fd} after {accepted} octets: a frame in order ends {octets} \
                    octets on; the same octets were accepted twice in order, or entries are missing");
                c.accept(frame, accepted, accepted + octets, accepted + octets);
                continue;
            }
            let octets = F_LONG_OCTETS.get(entry);
            let offset = (F_LONG_SEQ.get(entry) as u32).wrapping_sub(expected) as i32 as i64;
            let step = (F_LONG_NEXT.get(entry) as u32).wrapping_sub(expected) as i32 as i64;
            refuse_if!(octets > max_data, "a frame of fd {fd} with {octets} octets");
            refuse_if!(step < 0, "fd {fd}: the next expected octet went back by {}", -step);
            refuse_if!(in_order && offset < 0,
                "fd {fd} after {accepted} octets: the same octets were accepted twice in order");
            refuse_if!(in_order != (offset == 0),
                "fd {fd} after {accepted} octets: a long entry's order doesn't fit, entries are missing");
            let at = |offset| accepted.saturating_add_signed(offset);
            c.accept(frame, at(offset), at(offset + octets as i64), at(step));
        }
        let (frames, first) = (self.frames_of(round), self.round_frame[round] as usize);
        let with_data = (self.frame_arrival.len() - first) as u64;
        refuse_if!(with_data > frames, "round {round} received {frames} frames, but F has {with_data} with data for it");
    }

    /// Matches a request to its frames. Returns its connection.
    fn serve(&mut self, request: usize) -> usize {
        let word = self.record.s[request];
        self.follow_openings(true, request as u64);
        let fd = S_FD.get(&[word]);
        let id = self.by_fd.map[fd as usize] as usize;
        refuse_if!(id == NONE as usize, "request {request} is of fd {fd}, which isn't open");
        let c = &mut self.connections[id];
        let octets = (S_END.get(&[word]) as u16).wrapping_sub(c.served as u16) as u64;
        refuse_if!(octets == 0, "request {request} of fd {fd} has no octets");
        let (begin, end) = (c.served, c.served + octets);
        c.served = end;
        refuse_if!(end > c.accepted, "a request of fd {fd} ends at octet {end}, but frames brought only {}", c.accepted);
        while c.segments.front().is_some_and(|segment| segment.end <= begin) {
            c.segments.pop_front();
        }
        if end <= c.accepted0 {
            self.unknown_arrival += 1; // it came before the window: its frame stays NONE
            return id;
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
        let before_window = begin < c.accepted0; // a part of it, not the last one to come
        if n == 1 && last.taken == last.frame && c.newest <= arrival(last_in) && !before_window {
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
        self.specials.push(Special { frame: last_in, taken: last.taken, own, complete: c.newest, before_window });
        id
    }

    /// The connection's kept answers left the application in one write, its last piece is laid out.
    fn write_answers(&mut self, connection: usize) {
        let c = &mut self.connections[connection];
        let is_held = c.held != 0 && c.held_after == self.last_round;
        if is_held {
            c.held_writes += 1;
            refuse_if!(c.held_writes > c.held,
                "fd {} wrote twice between two rounds, and one answer was held: which?", c.fd);
            self.held_open -= 1;
            self.held_answers += c.kept.len() as u32;
        }
        let answers = if is_held { &mut self.held } else { &mut self.staged };
        for request in c.kept.drain(..) {
            if self.request_frame[request as usize] == NONE {
                continue; // it isn't counted: its arrival is unknown
            }
            answers.push(self.written_request.len() as u32);
            self.written_request.push(request);
            self.written_piece.push(self.piece_what.len() as u32);
            self.handed_piece.push(NONE);
        }
    }

    /// The staged answers left before the next piece begins, and at a round the held ones.
    fn hand_over(&mut self, round: bool) {
        self.flush_bits += 1;
        let held = if round { self.held.len() } else { 0 };
        self.held_rounds += (held != 0) as u32;
        for at in self.staged.drain(..).chain(self.held.drain(..held)) {
            self.handed_piece[at as usize] = self.piece_what.len() as u32;
        }
    }

    fn lay_out(&mut self) {
        let (s, r, length) = (self.record.s, self.record.r, self.record.length);
        let mut requests = Stream { words: s, name: "S", tsc: S_TSC, before: X_SERVED, next: 0, x: 0, time: 0 };
        let mut rounds = Stream { words: r, name: "R", tsc: R_TSC, before: X_ROUNDS, next: 0, x: 0, time: 0 };
        let (mut x_timed, mut x_end, mut at_word, mut round_words) = (0, 0, 0, 0);
        let mut doing = Doing::Start;
        let mut turn: Option<usize> = None; // the connection of a request's turn, or whose kept answers an empty one writes
        let (mut owner, mut since, mut began) = (0, 0, 0);
        let mut net = 0; // of the turn or round under way

        requests.unwrap(&self.record);
        rounds.unwrap(&self.record);
        refuse_if!(rounds.time != 0 || R_TSC.get(r) as u32 != self.record.start as u32 || R_INSIDE.get(r) != 0,
            "the window doesn't begin with the start of a round");
        loop {
            let timed = |x: &&[u64]| matches!(X_KIND.get(x), KIND_FREEING | KIND_EMPTY_TURN);
            while self.record.x.get(x_timed).is_some_and(|x| !timed(x)) {
                x_timed += 1;
            }
            let x = self.record.x.get(x_timed).copied();
            let (ts, tr, tx) = (requests.time, rounds.time, x.map_or(NEVER, |x| self.record.since_start(X_TSC.get(x))));
            let over = ts.min(tr).min(tx) == NEVER;
            let t = if over { length } else { ts.min(tr).min(tx) };
            refuse_if!(ts != NEVER && ts == tr, "request {} begins on the clock read of round {}: its mark took the round's \
                time, not its own", requests.next, rounds.next);
            refuse_if!(tx != NEVER && (tx == ts || tx == tr),
                "two entries begin at the same cycle, {t:+} from the window's start");
            refuse_if!(t > length, "an entry {} cycles after the window's end", t - length);
            let (is_request, is_round) = (t == ts, t == tr);
            let freeing = x.filter(|x| t == tx && X_KIND.get(x) == KIND_FREEING);
            let word = if is_round { r[rounds.next] } else { 0 };
            let mut end = None; // of a round inside a call
            if R_INSIDE.get(&[word]) != 0 {
                while self.record.x.get(x_end).is_some_and(|x| X_KIND.get(x) != KIND_ROUND_END) {
                    x_end += 1;
                }
                end = self.record.x.get(x_end).copied();
                x_end += 1;
                let its = |x: &[u64]| {
                    X_ROUNDS.get(x) == rounds.next as u64 + 1 && self.record.since_start(X_TSC.get(x)) > t
                };
                refuse_if!(!end.is_some_and(its), "round {} ran inside a call, but its end isn't recorded", rounds.next);
            }
            // The turn goes on behind it.
            let interrupts = freeing.is_some() || end.is_some_and(|x| X_ARG.get(x) == CALL_WRITE);
            if !over {
                self.check_running(t);
            }

            // What went on until now.
            let first = self.pieces();
            match doing {
                Doing::Start => {}
                Doing::BehindRead => {
                    refuse_if!(t != since, "{} cycles behind a round inside a read belong to no turn", t - since)
                }
                Doing::Round => net += self.emit(ROUND, owner, since, t),
                Doing::Poll if over || is_round && end.is_none() => _ = self.emit(IDLE, 0, since, t),
                Doing::Poll => _ = self.emit(EMPTY, 0, since, t),
                Doing::Turn => net += self.emit(TURN, owner, since, t),
                Doing::System => _ = self.emit(SYSTEM, 0, since, t),
            }
            refuse_if!(interrupts && doing != Doing::Turn && doing != Doing::System,
                "{} at {t:+} cycles from the window's start is in no turn",
                if freeing.is_some() { "a freeing" } else { "a round inside a write" });
            refuse_if!(over && doing != Doing::Poll && too_far(t as u64, began as u64, length as u64), "the last step runs \
                {} cycles until the window's end and isn't idle: the steps don't add up to the window", t - began);
            if doing == Doing::Round || doing == Doing::Poll {
                let round = self.last_round as usize;
                self.end_round(first);
                self.round_net[round] = cycles(net);
                self.take_frames(round, at_word, at_word + round_words, t);
                at_word += round_words;
            }
            if doing == Doing::Turn {
                self.request_net[owner] = cycles(net);
            }
            if let Some(connection) = turn.filter(|_| !interrupts && matches!(doing, Doing::Turn | Doing::System)) {
                if doing == Doing::Turn {
                    self.connections[connection].kept.push(owner as u32);
                    if let Some(detail) = self.details.get_mut(owner) {
                        detail.work_end = t;
                    }
                }
                if doing == Doing::System || S_KEPT.get(&s[owner..]) == 0 {
                    self.write_answers(connection);
                }
            }
            if over {
                break;
            }

            since = t;
            if let Some(x) = freeing {
                since = self.record.since_start(X_A.get(x));
                self.emit(FREE, 0, t, since);
                x_timed += 1;
                continue;
            }
            if !interrupts {
                (net, began) = (0, t);
            }
            if is_request {
                owner = requests.next;
                if S_FLUSHED.get(&s[owner..]) != 0 {
                    self.hand_over(false);
                }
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
                if TURN_FLUSHED.get(x) != 0 {
                    self.hand_over(false);
                }
                (doing, turn) = (Doing::System, None);
                if TURN_WROTE_KEPT.get(x) != 0 {
                    self.follow_openings(true, requests.next as u64);
                    let (fd, kept) = (TURN_FD.get(x), |id: &usize| !self.connections[*id].kept.is_empty());
                    turn = Some(self.by_fd.map[fd as usize]).filter(|&id| id != NONE).map(|id| id as usize).filter(kept);
                    refuse_if!(turn.is_none(), "rare entry {x_timed} wrote kept answers of fd {fd}, which has none");
                }
                x_timed += 1;
                continue;
            }

            let round = rounds.next;
            rounds.next += 1;
            refuse_if!(self.held_open != 0, "{} held answers fit no write before round {round}", self.held_open);
            if R_FLUSHED.get(&[word]) != 0 {
                self.hand_over(true);
            }
            let place = R_PLACE.get(&[word]) as u16;
            refuse_if!(place != H_PLACE_START.get(self.record.header).wrapping_add(at_word as u64) as u16,
                "round {round} begins at another place of F than the round before it left");
            let left = self.record.f.len() - at_word;
            round_words = match r.get(round + 1) {
                Some(&next) => (R_PLACE.get(&[next]) as u16).wrapping_sub(place) as usize,
                None => left,
            };
            refuse_if!(round_words > left, "round {round} reaches beyond the end of F");
            self.round_piece[round] = self.pieces() as u32;
            self.last_round = round as u32;
            rounds.unwrap(&self.record);
            let frames = R_FRAMES.get(&[word]);
            let Some(x) = end else {
                owner = round;
                doing = if frames != 0 { Doing::Round } else { Doing::Poll };
                refuse_if!(frames == 0 && round_words != 0 && F_SLOT.get(&self.record.f[at_word..]) != F_LONG,
                    "round {round} received nothing, but F has frames for it");
                continue;
            };
            since = self.record.since_start(X_TSC.get(x));
            let first = self.pieces();
            let inside = self.emit(if frames != 0 { ROUND } else { EMPTY }, if frames != 0 { round } else { 0 }, t, since);
            self.round_net[round] = if frames != 0 { cycles(inside) } else { 0 };
            self.end_round(first);
            self.take_frames(round, at_word, at_word + round_words, since);
            at_word += round_words;
            if !interrupts {
                (doing, began) = (Doing::BehindRead, since);
            }
        }
        self.piece_start.push(length);
        self.round_frame[r.len()] = self.frame_arrival.len() as u32;
        refuse_if!(self.held_open != 0, "{} held answers fit no write before the window's end", self.held_open);
        let left = self.record.f.len() - at_word;
        refuse_if!(left != 0, "{left} words of F belong to no round");
    }

    fn check_positions(&mut self) {
        self.follow_openings(false, H_PLACE_END.get(self.record.header));
        self.follow_openings(true, self.record.s.len() as u64);
        let (open, rows) = (self.by_fd.map.iter().filter(|&&id| id != NONE).count(), self.record.conn_end.len());
        refuse_if!(open != rows, "{open} connections are open at the window's end, its table has {rows}");
        for row in &self.record.conn_end {
            let (fd, first) = (CONN_FD.get(row), CONN_FIRST.get(row));
            let id = self.by_fd.map.get(fd as usize).copied().unwrap_or(NONE);
            let same = id != NONE && self.by_slot.map.get(CONN_SLOT.get(row) as usize) == Some(&id);
            refuse_if!(!same || self.connections[id as usize].first as u64 != first,
                "fd {fd} of the table at the window's end isn't an open connection");
            self.by_fd.map[fd as usize] = NONE; // so that a second row for it is refused
            let Connection { accepted, served, .. } = self.connections[id as usize];
            let (says, app_says) = (accepted_position(first, CONN_NEXT.get(row), CONN_READ.get(row)), CONN_SERVED.get(row));
            refuse_if!(accepted != says, "fd {fd}: frames lead to octet {accepted} at the window's end, ntcp says {says}");
            refuse_if!(served != app_says,
                "fd {fd}: requests lead to octet {served} at the window's end, the application says {app_says}");
        }
    }

    fn check_counts(&mut self, expected: u64) {
        let (frames, requests) = (self.frame_arrival.len() as u64, self.record.s.len() as u64);
        self.received_frames = self.record.r.iter().map(|&round| R_FRAMES.get(&[round])).sum();
        self.record.check_counter("frames with data", frames, COUNTER_DATA_FRAMES);
        self.record.check_counter("frames received by rounds", self.received_frames, COUNTER_RECEIVED);
        self.record.check_counter("requests", requests, COUNTER_REQUESTS);
        let (told, flushes) = (self.flush_bits as u64, self.record.counted(COUNTER_FLUSHES));
        // An entry follows each write, so each flush has one of its own. Only a round that sends held answers may flush a
        // second time, behind what the last write flushed, and has one entry for both.
        let untold = flushes.saturating_sub(told + self.held_rounds as u64);
        refuse_if!(told > flushes || too_far(untold, 0, flushes), "{told} entries say that answers left, but ntcp counts \
            {flushes} flushes, and {} rounds sent held answers (more than 0.1 % untold)", self.held_rounds);
        let (unaligned, late) = (self.unaligned as u64, self.late_frames as u64);
        refuse_if!(too_far(unaligned, expected, requests), "{unaligned} requests don't end where a frame ends, {expected} \
            are expected (more than 0.1 % of the requests off)");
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
        let (mut frame_order, mut request_order, mut seen, mut place) = (vec![0; n], vec![0; requests], vec![0; n], 0);
        for request in 0..requests {
            if let Some(frame) = self.arrival_frame(request) {
                seen[frame] += 1;
            } else {
                place += 1;
                request_order[request] = place;
            }
        }
        for frame in sorted {
            place += 1;
            frame_order[frame as usize] = place;
            place += std::mem::take(&mut seen[frame as usize]);
        }
        for request in 0..requests {
            if let Some(frame) = self.arrival_frame(request) {
                seen[frame] += 1;
                request_order[request] = frame_order[frame] + seen[frame];
            }
        }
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

const PARTS: [&str; 13] = [
    "execution.receive",
    "execution.own_turn",
    "queueing.earlier_requests",
    "queueing.batching.later_requests",
    "queueing.batching.answer_waits",
    "queueing.frames_without_data",
    "queueing.system.freeing",
    "queueing.system.other",
    "waiting.poll",
    "waiting.missing_octets",
    "waiting.answer_held_while_idle",
    "preemption.cpu_taken",
    "preemption.machine_stopped",
];

/// Time by kind up to a moment, and the shares of frames without data in the rounds that ended by then.
#[derive(Clone, Copy, Default)]
struct Sums {
    by: [i64; KINDS],
    no_data: i64,
}

struct Life {
    arrival: i64,
    complete: i64,
    end: i64,
    taken: usize, // the round after which the application could have it
    during_round: bool,
    over_frames: bool,
    waited: bool, // behind its write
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

/// Takes `amount` off four parts in proportion to their sizes, as far as they go; returns what is left.
fn take_off(amount: i64, parts: [i64; 4], taken: &mut [i64; 4]) -> i64 {
    let mut size: i64 = parts.iter().sum();
    let mut left = amount.min(size);
    let rest = amount - left;
    for i in 0..4 {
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
        ((self.round_net[round] as u64) << FRACTION).checked_div(self.frames_of(round)).unwrap_or(0) as i64
    }

    fn add_piece(&self, sums: &mut Sums, p: usize) {
        sums.by[self.kind(p)] += self.length(p);
        if let Some(round) = self.ended_round(p) {
            sums.no_data += self.share_of(round) * (self.frames_of(round) as i64 - self.data_frames_of(round).len() as i64);
        }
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

    /// The round under way in piece `p`, stops inside it included.
    fn round_at(&self, p: usize) -> Option<usize> {
        let q = (p..self.pieces()).find(|&q| self.kind(q) > ASLEEP)?;
        (self.kind(q) == ROUND && self.round_piece[self.owner(q)] as usize <= p).then(|| self.owner(q))
    }

    /// Work for later requests that was done from `from` until `to` (in piece `last`).
    fn later_work_between(&self, order: u32, from: i64, to: i64, last: usize) -> i64 {
        let mut sum = 0;
        for p in self.find_piece(from, last)..=last.min(self.pieces() - 1) {
            if self.kind(p) == TURN && self.request_order[self.owner(p)] > order {
                sum += (self.piece_start[p + 1].min(to) - self.piece_start[p].max(from)).max(0) << FRACTION;
            }
            if let Some(round) = self.ended_round(p).filter(|_| self.piece_start[p + 1] <= to) {
                let later = self.data_frames_of(round).filter(|&f| self.frame_order[f] > order).count();
                sum += later as i64 * self.share_of(round);
            }
        }
        sum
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

        let mut later = self.work_behind(order) as i64;
        if from > arrival {
            later -= self.later_work_between(order, arrival, from, p);
        }
        let mut no_data = now.no_data - then.no_data;
        // A frame arrives before the end of the round that takes it, so that one is under way, if it had begun; a stop until
        // its end leaves none of its pieces behind the arrival to tell.
        let under_way = (round_piece <= p).then_some(round).or_else(|| self.round_at(p));
        let rounds = own.iter().map(|&f| self.frame_round[f as usize] as usize);
        let coming = |round: &usize| under_way == Some(*round) || self.round_piece[*round] as usize > p;
        let mut receive: i64 = rounds.filter(coming).map(|round| self.share_of(round)).sum();
        let own_turn = (self.request_net[request] as i64) << FRACTION;
        let mut earlier = ((by[TURN] + by[ROUND]) << FRACTION) - own_turn - receive - no_data - later;

        if let Some(round) = under_way {
            // It came while this round ran, and what the round had done by then isn't in its life. That was work for the
            // frames that were there already, those without data among them; only if the division by K makes these too
            // small for it, for the others as well.
            let mut gone = from - self.piece_start[p];
            if self.kind(p) != ROUND {
                gone = 0;
            }
            let done = (self.round_piece[round] as usize..p).filter(|&q| self.kind(q) == ROUND);
            gone += done.map(|q| self.length(q)).sum::<i64>();
            gone <<= FRACTION;
            let (share, frames) = (self.share_of(round), self.frames_of(round) as i64);
            let (mut there, mut coming) = ([0; 4], [0; 4]); // for earlier, later, no data, own: as in `taken_off`
            for f in self.data_frames_of(round) {
                let whose = if own.contains(&(f as u32)) { 3 } else { (self.frame_order[f] > order) as usize };
                let part = if self.frame_arrival[f] < from { &mut there } else { &mut coming };
                part[whose] += share;
            }
            there[2] = share * (frames - self.data_frames_of(round).len() as i64);
            // What the division by K leaves over is counted with the earlier ones.
            there[0] += ((self.round_net[round] as i64) << FRACTION) - share * frames;
            let mut taken_off = [0; 4];
            let rest = take_off(gone, there, &mut taken_off);
            assert!(take_off(rest, coming, &mut taken_off) == 0, "round {round} did more than it did");
            earlier += gone - taken_off[0];
            later -= taken_off[1];
            no_data -= taken_off[2];
            receive -= taken_off[3];
        }

        // Before the round that took it, an empty round saw nothing.
        let mut missed = 0;
        if by[EMPTY] != 0 && round_piece > p {
            missed = self.sums_at(round_piece, self.piece_start[round_piece]).by[EMPTY] - then.by[EMPTY];
        }
        let (poll, system) = (by[IDLE] + by[ASLEEP] + missed, by[SYSTEM] + by[EMPTY] - missed);
        // From the write until the answer leaves, whoever the CPU works for: its answer waits for a batch.
        let end = self.piece_start[handed];
        let (mut batch, mut idle) = (0, 0);
        if handed != written {
            let left = self.sums_at(handed, end);
            for kind in 0..KINDS {
                let to = match kind {
                    STOPPED | TAKEN => &mut by[kind],
                    IDLE | EMPTY | ASLEEP => &mut idle,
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
            no_data,
            whole(by[FREE]),
            whole(system),
            whole(poll),
            whole(from - arrival),
            whole(idle),
            whole(by[TAKEN]),
            whole(by[STOPPED]),
        ];
        assert!(parts.iter().all(|&part| part >= 0), "request {request} has a part below zero: {parts:?}");
        assert!(parts.iter().sum::<i64>() == whole(end - arrival), "the parts of request {request} don't add up");
        Life {
            arrival,
            complete: from,
            end,
            taken: round,
            during_round: under_way.is_some(),
            over_frames: own.len() > 1 || special.is_some_and(|s| s.before_window),
            waited: handed != written,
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
            if self.frame_arrival[frame] < 0 {
                self.came_before += first as u32;
                continue;
            }
            if self.handed_piece[i] == NONE {
                self.left_after += first as u32;
                continue;
            }
            let life = self.split(request, p, self.handed_piece[i] as usize, &now);
            let counted = life.arrival >= self.record.count_from;
            if first {
                if counted { self.totals.push(life.total) } else { self.before_count += 1 }
                self.during_round += life.during_round as u32;
                self.over_frames += life.over_frames as u32;
                self.shares_frame += (self.request_frame[request] & SHARES_FRAME != 0) as u32;
                self.waited += life.waited as u32;
                self.missing_octets += (life.complete > life.arrival) as u32;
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
                for time in [life.arrival, taken, d.work_start, d.work_end, life.end] {
                    put(out, format_args!(",{}", self.record.start + time as u64));
                }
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

/// The rows at READINGS_AT, up to READING_SWITCHES.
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

fn table(split: &Split, groups: [&Group; 3], quantiles: [u64; 3], expected: u64) -> String {
    let (record, clocks) = (&split.record, &split.clocks);
    let ns = record.ns();
    let mut out = "name,all,around_p50,around_p99\n".to_string();
    let mut row = |name: &str, values: [String; 3]| out += &format!("{name},{}\n", values.join(","));

    row("requests", groups.map(|g| g.count.to_string()));
    row("mean_ns", groups.map(|g| format!("{:.3}", g.total as f64 / g.count as f64 * ns)));
    for (name, value) in ["p50_ns", "p99_ns", "p99.9_ns"].iter().zip(quantiles) {
        row(name, [format!("{:.3}", value as f64 * ns), String::new(), String::new()]);
    }
    let whole = ["execution", "queueing", "waiting", "preemption", "queueing.batching", "queueing.system"];
    let fine = PARTS.iter().filter(|part| part.contains('.'));
    for name in whole.iter().chain(&["queueing.interrupt"]).chain(fine) {
        let share = |group: &Group| match *name {
            "preemption" | "preemption.cpu_taken" if split.taken.is_none() => "not_recorded".to_string(),
            // ntcp polls its card: no interrupt works for a request. A stack with interrupts needs entries of its own.
            "queueing.interrupt" => "0".to_string(),
            _ => format!("{:.6}", group.share(name)),
        };
        row(&format!("share.{name}"), groups.map(share));
    }

    let (requests, frames) = (record.s.len() as f64, split.frame_arrival.len() as f64);
    let (received, unknown) = (split.received_frames as f64, split.unknown_arrival as f64);
    let without_stamp = split.without_stamp as f64;
    let counted = |id| record.counted(id) as f64;
    for (name, value) in [
        ("window_s", record.length as f64 * ns / 1e9),
        ("requests_served", requests),
        ("requests_left_out_arrived_before_window", unknown + split.came_before as f64),
        (
            "requests_left_out_answered_after_window",
            split.left_after as f64 + requests - unknown - without_stamp - split.written_request.len() as f64,
        ),
        ("requests_left_out_octets_without_a_stamp", without_stamp),
        ("requests_before_count_from", split.before_count as f64),
        ("requests_off_counter", requests - counted(COUNTER_REQUESTS)),
        ("data_frames", frames),
        ("data_frames_off_counter", frames - counted(COUNTER_DATA_FRAMES)),
        ("frames_received", received),
        ("frames_received_off_counter", received - counted(COUNTER_RECEIVED)),
        ("rounds", record.r.len() as f64),
        ("requests_not_ending_with_a_frame", split.unaligned as f64),
        ("requests_not_ending_with_a_frame_expected", expected as f64),
        ("requests_over_several_frames", split.over_frames as f64),
        ("requests_sharing_a_frame", split.shares_frame as f64),
        ("requests_that_arrived_during_a_round", split.during_round as f64),
        ("requests_with_octets_missing_in_front", split.missing_octets as f64),
        ("requests_whose_answer_waited_after_its_write", split.waited as f64),
        ("answers_held", split.held_answers as f64),
        ("entries_with_a_flush", split.flush_bits as f64),
        ("flushes_counted", counted(COUNTER_FLUSHES)),
        ("flushes_allowed_untold_for_held_answers", split.held_rounds as f64),
        ("machine_stops", record.stops.len() as f64),
        ("machine_stop_threshold_ns", H_STOP_THRESHOLD.get(record.header) as f64 * ns),
        ("clock_pairs", record.pairs.len() as f64),
        ("clock_pair_half_width_max_ns", clocks.tolerance * ns),
        ("clock_pair_off_its_neighbours_max_ns", clocks.residual * ns),
        ("card_clock_off_nominal_ppm", clocks.deviation * 1e6),
        ("frames_after_their_round_within_clock_error", split.late_frames as f64),
    ] {
        row(&format!("check.{name}"), [general(value), String::new(), String::new()]);
    }
    if let Some(taken) = &split.taken {
        let asleep: i64 = split.cuts.iter().filter(|cut| cut.kind == ASLEEP).map(|cut| cut.end - cut.begin).sum();
        for (name, value) in [
            ("interrupts", taken.interrupts as f64),
            ("softirq_pieces", taken.softirqs as f64),
            ("switches", taken.switches as f64),
            ("idle_ns", asleep as f64 * ns),
            ("clock_pair_half_width_max_ns", taken.clocks.tolerance * ns),
        ] {
            row(&format!("check.taken_{name}"), [general(value), String::new(), String::new()]);
        }
    }
    // How often something else had the CPU, not whom it delayed or for how long: only the loader's file tells that.
    let mut row = |name: &str, value: String| row(&format!("kernel.{name}"), [value, String::new(), String::new()]);
    row("server_cpu", H_SERVER_CPU.get(record.header).to_string());
    row("server_thread", H_SERVER_THREAD.get(record.header).to_string());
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
usage: stackbench-latency-split --unaligned N [--taken TAKEN] [--requests REQUESTS.csv] RECORD TABLE.csv
  --unaligned N  requests that the client sent in one frame with a later one, so that they don't end where
                 their frame ends: the check against missing frames needs it
  --taken        what stackbench-linux-record wrote of the same server at the same time: who else had its CPU
  --requests     every request with its times (TSC) and parts (cycles) too
Exit status: 0 the table is written, 2 the program failed, 3 the record must not be used.
";

/// The whole ones, and the file's size in bytes.
fn read_words(path: &str) -> (Vec<u64>, u64) {
    let bytes = fs::read(path).unwrap_or_else(|error| fail!("{path}: {error}"));
    let words = bytes.chunks_exact(8).map(|word| u64::from_le_bytes(word.try_into().unwrap())).collect();
    (words, bytes.len() as u64)
}

fn wrong_usage() -> ! {
    eprint!("{USAGE}");
    std::process::exit(2)
}

fn main() {
    let (mut expected, mut taken_path, mut requests_path, mut paths) = (None, None, None, Vec::new());
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        let mut value = || arguments.next().unwrap_or_else(|| wrong_usage());
        match argument.as_str() {
            "--help" => return print!("{USAGE}"),
            "--unaligned" => {
                let n = value();
                expected = Some(n.parse::<u64>().unwrap_or_else(|_| fail!("--unaligned {n}: not a count")));
            }
            "--taken" => taken_path = Some(value()),
            "--requests" => requests_path = Some(value()),
            _ if argument.starts_with('-') => wrong_usage(),
            _ => paths.push(argument),
        }
    }
    let (Some(expected), [record_path, table_path]) = (expected, &paths[..]) else { wrong_usage() };
    if Path::new(table_path).exists() {
        fail!("{table_path} exists already");
    }

    let (words, size) = read_words(record_path);
    let record = Record::new(&words, size);
    record.check_header();
    record.check_readings();
    record.check_rare_entries();
    let clocks = Clocks::new(&record, "the card's clock", &record.pairs, H_CARD_HZ.get(record.header));
    let taken = taken_path.map(|path| Taken::new(&record, read_words(&path)));
    let mut split = Split::new(record, clocks, taken, requests_path.is_some());
    split.lay_out();
    split.check_positions();
    split.check_counts(expected);
    split.order_arrivals();
    split.mark_sums();

    let mut requests = requests_path.map(|path| create(&path));
    if let Some(out) = &mut requests {
        put(out, format_args!("fd,end,arrival,round,work_start,work_end,handed_over,{}\n", PARTS.join(",")));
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

    let text = table(&split, [&all[0], &around[0], &around[1]], quantiles, expected);
    let (seconds, gigabytes) = usage().unwrap_or_else(|| fail!("/proc/self doesn't tell CPU time and memory"));
    let mut out = create(table_path);
    put(&mut out, format_args!("{text}"));
    finish(out);
    eprintln!("stackbench-latency-split: {} requests, {seconds:.1} s of CPU time, {gigabytes:.2} GB of memory at most",
        split.totals.len());
}

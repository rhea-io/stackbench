//! The latency recorder (Cargo feature "latency-record", configuration key
//! "latency_record", include/ntcp_mux_record.h): for one window of time, what
//! the owner's CPU did, as deps/latency-record lays it out.
//!
//! The owner's thread (`Server`, and the application for S) stores an entry in
//! a ring and raises the ring's index, whether there is room or not. The
//! recorder's own thread (`Thread`), on a CPU of its own, copies the entries
//! out, pairs the card's clock (if used) with the TSC, watches for stops of the
//! whole machine and writes the file after the window. Anything missing or lost ends
//! the recording: no file, the reason on stderr, and the application fails.
//!
//! The window opens and closes between two rounds. The recorder's thread asks
//! (`Shared::wanted`), the application answers at its next loop pass with the
//! table of its connections (`Server::switch`, `Server::row`), and the start of
//! the round that follows is the window's edge (`Server::edge`).

use crate::engine::Engine;
use crate::owner::{cycles_of, tsc};
use ntcp_native::{Arrival, ArrivalReader, ArrivalWriter, ConnId, arrival_ring, decode};
use serde_json::Value;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU16, AtomicU32, AtomicU64, Ordering::*, fence,
};
use std::thread::JoinHandle;

#[allow(dead_code)] // the program that reads the file needs the rest
#[rustfmt::skip] // not in the sources of a build without the recorder
#[path = "../../../deps/latency-record/latency_record.rs"]
mod latency_record;
use latency_record::*;
pub use latency_record::{CALL_READ, CALL_WRITE};

const X_WORDS: usize = ENTRY_WORDS[SECTION_X];
const S_WORDS: u64 = ENTRY_WORDS[SECTION_S] as u64;
const R_WORDS: u64 = ENTRY_WORDS[SECTION_R] as u64;

/// The rings' words. S (NTCP_MUX_RECORD_S) and R last 72 ms at 900,000
/// entries a second, F as long if every frame took two words.
const RING: usize = 1 << 17;
const F_RING: usize = 1 << 17;
const X_RING: usize = X_WORDS << 12;

unsafe extern "C" {
    fn ntcp_dpdk_raw_rx(words: *mut u64, capacity_frames: u64, published_frames: *mut u64);
}

const EMPTY_NS: u64 = 100_000;
const PAIR_NS: u64 = 50_000_000;
const PAIR_TRIES: usize = 16;
/// The window begins this long before its requests count, and `window_ms` later
/// it ends.
const LEAD_NS: u64 = 1_000_000_000;
/// The shortest stop of the machine that is told. The kernel's tick, which
/// reaches all CPUs at once, takes 20 to 50 us.
const STOP_NS: u64 = 100_000;

/// struct ntcp_mux_record, `wanted` on lines of its own. The owner's thread
/// alone writes the rest, in the application's code too.
#[repr(C, align(128))]
pub struct Shared {
    pub on: AtomicU64,
    pub read_clock: AtomicU64,
    bursts: AtomicPtr<u64>,
    pub s: AtomicPtr<AtomicU64>,
    pub s_at: AtomicU64,
    r: AtomicPtr<AtomicU64>,
    /// Frames the window's drives received.
    received: AtomicU64,
    pub r_at: AtomicU64,
    pub x_at: AtomicU64,
    pub requests: AtomicU64,
    s_last: u64,
    s_fd: AtomicPtr<AtomicU16>,
    s_flushes: AtomicPtr<AtomicU16>,
    s_end: AtomicPtr<AtomicU16>,
    s_left: AtomicPtr<AtomicU16>,
    f_at: AtomicU64,
    pub wanted: AtomicU64,
}

const _: () = assert!(std::mem::offset_of!(Shared, s) == 24);
const _: () = assert!(std::mem::offset_of!(Shared, r_at) == 56);
const _: () = assert!(std::mem::offset_of!(Shared, requests) == 72);
const _: () = assert!(std::mem::offset_of!(Shared, s_fd) == 88);
const _: () = assert!(std::mem::offset_of!(Shared, f_at) == 120);
const _: () = assert!(std::mem::offset_of!(Shared, wanted) == 128);

// SAFETY: zeroes are valid integers and a null pointer.
#[allow(non_upper_case_globals)]
#[unsafe(no_mangle)]
pub static ntcp_mux_record: Shared = unsafe { std::mem::zeroed() };

/// A read call began at TSC `now`: the turn's first one begins the work on its
/// request, whose mark clears this. While nobody records nobody clears it.
#[inline(always)]
pub fn read_begins(now: u64) {
    if ntcp_mux_record.read_clock.load(Relaxed) == 0 {
        ntcp_mux_record.read_clock.store(now, Relaxed);
    }
}

/// The configuration's "latency_record" (config.rs).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Settings {
    pub file: PathBuf,
    pub cpu: usize,
    pub after_requests: u64,
    pub delay_ms: u64,
    pub window_ms: u64,
    pub max_requests: usize,
    pub interruptions: Option<(PathBuf, usize)>,
}

impl Settings {
    pub fn parse(value: &Value) -> Result<Self, String> {
        let wrong = |what: &str| format!("\"latency_record\" {what}: {value}");
        let missing = |key: &str| wrong(&format!("needs \"{key}\""));
        let file = value["file"].as_str();
        let number = |key: &str| value[key].as_u64().ok_or_else(|| missing(key));
        let some = |key: &str| match number(key)? {
            0 => Err(wrong(&format!("has 0 as \"{key}\""))),
            n => Ok(n),
        };
        let most = 6 + usize::from(value.get("interruptions").is_some());
        if value.as_object().is_some_and(|keys| keys.len() > most) {
            return Err(wrong("has an unknown key"));
        }
        let loader = &value["interruptions"];
        let interruptions = match (loader["program"].as_str(), loader["cpu"].as_u64()) {
            (Some(program), Some(cpu)) => Some((program.into(), cpu as usize)),
            _ if loader.is_null() => None,
            _ => return Err(wrong("needs \"program\" and \"cpu\" in \"interruptions\"")),
        };
        Ok(Self {
            file: file.ok_or_else(|| missing("file"))?.into(),
            cpu: number("cpu")? as usize,
            after_requests: some("after_requests")?,
            delay_ms: number("delay_ms")?,
            window_ms: some("window_ms")?,
            max_requests: some("max_requests")? as usize,
            interruptions,
        })
    }
}

/// One end of the window.
#[derive(Debug)]
struct Edge {
    tsc: u64,
    /// F's frames so far on the floor, words otherwise.
    place: u64,
    /// The same when the log was taken out, a round after the window's end.
    last: u64,
    /// By COUNTER_*.
    counters: [u64; 6],
    partial_bursts: u64,
    /// CONN_*.
    table: Vec<[u64; ENTRY_WORDS[SECTION_CONN_START]]>,
}

/// The owner changes only S at this point. F, R and X keep running.
#[derive(Debug)]
struct Middle {
    tsc: u64,
    requests: u64,
    frames: u64,
    rounds: u64,
    s: u64,
    x: usize,
}

/// What the two threads tell each other beside the rings, each once.
#[derive(Default)]
struct Link {
    floor: bool,
    raw: &'static [AtomicU64],
    middle: OnceLock<Middle>,
    edges: [OnceLock<Edge>; 2],
    /// Why the owner's side can't be used.
    fault: OnceLock<String>,
    stop: AtomicBool,
}

/// The owner's side.
pub struct Server {
    shared: &'static Shared,
    link: &'static Link,
    thread: JoinHandle<Result<(), String>>,
    log: Option<ArrivalWriter>,
    x: &'static [AtomicU64],
    /// A round with more frames than this has its entry at once, any other goes
    /// through `quiet_round`: 0 in the window, all but its edges.
    quiet: usize,
    /// `entries()` and `flushes()` after the last round that found nothing.
    empty_at: (u64, u64),
    /// Half of STOP_NS: the longest that polling goes untold.
    beat: u64,
    /// After a switch: the edge that the next round's start is.
    edge: Option<Edge>,
}

impl Server {
    #[inline(always)]
    fn place(&self, net: &dyn Engine) -> u64 {
        if self.link.floor {
            self.shared.f_at.load(Relaxed)
        } else {
            net.arrival_position()
        }
    }

    /// Before a round's first drive: F's place there.
    #[inline(always)]
    pub fn round_begins(&self, net: &dyn Engine) -> u64 {
        if self.shared.on.load(Relaxed) == 0 {
            return 0;
        }
        self.shared.read_clock.store(0, Relaxed);
        self.place(net)
    }

    /// After a round that began at TSC `now`, with F at `place`, and received
    /// `received` frames.
    #[inline(always)]
    pub fn round(&mut self, net: &mut dyn Engine, now: u64, place: u64, received: usize) {
        if received > self.quiet {
            self.tell(now, place, received);
        } else if self.quiet == 0 || self.edge.is_some() {
            self.quiet_round(net, now, place, received);
        }
    }

    /// The round's entry: ROUND_*, each stored by itself.
    #[inline(always)]
    fn tell(&self, now: u64, place: u64, received: usize) {
        let shared = self.shared;
        let at = shared.r_at.load(Relaxed);
        let flushes = self.flushes();
        // SAFETY: start() leaked R's ring of RING words, a power of two. An
        // entry has two, and the second one's parts are aligned.
        unsafe {
            let entry = shared.r.load(Relaxed).add(at as usize % RING);
            (*entry).store(now, Relaxed);
            (*entry.cast::<AtomicU32>().add(2)).store(place as u32, Relaxed);
            (*entry.cast::<AtomicU16>().add(6)).store(received as u16, Relaxed);
            (*entry.cast::<AtomicU16>().add(7)).store(flushes as u16, Relaxed);
        }
        shared.r_at.store(at + R_WORDS, Release);
        let all = shared.received.load(Relaxed) + received as u64;
        shared.received.store(all, Relaxed);
    }

    /// A round that received nothing, or any round but the window's own.
    #[inline(never)]
    fn quiet_round(&mut self, net: &mut dyn Engine, now: u64, place: u64, received: usize) {
        if let Some(edge) = self.edge.take() {
            self.edge(net, edge, now);
        }
        let shared = self.shared;
        if shared.on.load(Relaxed) == 0 {
            return;
        }
        // Of empty rounds in a row the first, and then enough of them to show
        // that this CPU ran (`stops`).
        let told = received != 0
            || (self.entries(), self.flushes()) != self.empty_at
            || now - self.last_round() >= self.beat;
        if told {
            self.tell(now, place, received);
        }
        self.empty_at = match received {
            0 => (self.entries(), self.flushes()),
            _ => (u64::MAX, 0),
        };
    }

    /// The TSC of R's last entry.
    fn last_round(&self) -> u64 {
        let at = self.shared.r_at.load(Relaxed) - R_WORDS;
        // SAFETY: as in `tell`.
        unsafe { &*self.shared.r.load(Relaxed).add(at as usize % RING) }.load(Relaxed)
    }

    /// How often staged frames went to the driver, which ntcp counts.
    #[inline(always)]
    fn flushes(&self) -> u64 {
        let bursts = self.shared.bursts.load(Relaxed);
        // SAFETY: Engine::tx_bursts told it at the switch, and the network is
        // still there; only this thread writes the counts.
        unsafe { bursts.read_volatile() - bursts.add(8).read_volatile() }
    }

    /// The entries of R so far.
    pub fn rounds(&self) -> u64 {
        self.shared.r_at.load(Relaxed)
    }

    /// A round ran inside a read or a write (`call`), which goes on: its own
    /// work begins here. `rounds()` was `before` ahead of it.
    pub fn inside(&self, net: &dyn Engine, call: u64, before: u64) {
        if self.shared.on.load(Relaxed) == 0 {
            return;
        }
        let end = tsc();
        if self.rounds() != before {
            self.rare(net, KIND_ROUND_END | X_ARG.put(call), end, [0; 3]);
        }
        if call == CALL_READ {
            self.shared.read_clock.store(end, Relaxed);
        }
    }

    #[inline(always)]
    fn entries(&self) -> u64 {
        let shared = self.shared;
        shared.s_at.load(Relaxed) + shared.r_at.load(Relaxed) + shared.x_at.load(Relaxed)
    }

    /// The first round after a switch began at TSC `now`.
    #[cold]
    #[inline(never)]
    fn edge(&mut self, net: &mut dyn Engine, mut edge: Edge, now: u64) {
        edge.tsc = now;
        let opened = self.shared.on.load(Relaxed) != 0;
        edge.last = self.place(net);
        if opened {
            self.quiet = 0;
        } else if !self.link.floor
            && let Err(e) = net.set_arrival_log(None)
        {
            // Only now: ntcp shows output it holds back in a drive.
            self.fail(format!("ntcp doesn't give the arrival log back: {e}"));
        }
        let edges = &self.link.edges;
        edges[usize::from(!opened)].set(edge).expect("one window");
    }

    /// A rare entry with the first word `what`, if the window is open.
    #[cold]
    #[inline(never)]
    pub fn rare(&self, net: &dyn Engine, what: u64, tsc: u64, [a, b, c]: [u64; 3]) {
        let shared = self.shared;
        if shared.on.load(Relaxed) == 0 {
            return;
        }
        let place = self.place(net);
        let [s, r, at] = [&shared.s_at, &shared.r_at, &shared.x_at].map(|at| at.load(Relaxed));
        let s = if self.link.floor { s } else { s / S_WORDS };
        let r = r / R_WORDS;
        let mut words: [u64; X_WORDS] = entry(&[
            (X_TSC, tsc),
            (X_PLACE, place),
            (X_SERVED, s),
            (X_ROUNDS, r),
            (X_A, a),
            (X_B, b),
            (X_C, c),
        ]);
        words[X_KIND.0] = what;
        let first = at as usize % X_RING;
        for (stored, word) in self.x[first..].iter().zip(words) {
            stored.store(word, Relaxed);
        }
        shared.x_at.store(at + X_WORDS as u64, Release);
    }

    #[cold]
    fn fail(&self, why: String) {
        let _ = self.link.fault.set(why); // the first one counts
    }

    /// The application's loop saw `wanted` differ from `on`; it has served
    /// `requests` so far, and names its connections next (`row`).
    #[cold]
    pub fn switch(&mut self, net: &mut dyn Engine, requests: u64) {
        let shared = self.shared;
        let opening = shared.wanted.load(Acquire);
        if opening == 2 {
            let middle = Middle {
                tsc: tsc(),
                requests,
                frames: shared.f_at.load(Relaxed),
                rounds: self.rounds() / R_WORDS,
                s: shared.s_at.load(Relaxed),
                x: shared.x_at.load(Relaxed) as usize,
            };
            shared.on.store(2, Relaxed);
            self.link.middle.set(middle).expect("one midpoint");
            return;
        }
        let mut counters = [0; 6];
        if self.link.floor {
            // SAFETY: the only queue's owner, between rounds. Both leaked
            // buffers live through detach. Each frame occupies two words.
            unsafe {
                if opening != 0 {
                    ntcp_dpdk_raw_rx(
                        self.link.raw.as_ptr().cast_mut().cast(),
                        (F_RING / 2) as u64,
                        shared.f_at.as_ptr(),
                    );
                } else {
                    ntcp_dpdk_raw_rx(std::ptr::null_mut(), 0, std::ptr::null_mut());
                }
            }
        } else {
            if opening != 0
                && let Err(e) = net.set_arrival_log(self.log.take())
            {
                self.fail(format!("ntcp takes no arrival log: {e}"));
            }
            let frames = net.arrival_counts();
            counters[COUNTER_DATA_FRAMES] = frames.data_frames;
            counters[COUNTER_DROPPED] = frames.dropped;
            counters[COUNTER_UNSTAMPED] = frames.unstamped;
        }
        shared.bursts.store(net.tx_bursts().cast_mut(), Relaxed);
        counters[COUNTER_RECEIVED] = shared.received.load(Relaxed);
        counters[COUNTER_REQUESTS] = requests;
        counters[COUNTER_FLUSHES] = self.flushes();
        self.edge = Some(Edge {
            tsc: 0,
            place: self.place(net),
            last: 0,
            counters,
            partial_bursts: net.tx_external().map_or(0, |tx| tx.bursts.partial_bursts),
            table: Vec::new(),
        });
        shared.read_clock.store(0, Relaxed);
        self.quiet = usize::MAX;
        self.empty_at = (u64::MAX, 0); // the window's first round is told in any case
        shared.on.store(opening, Relaxed);
    }

    /// The table's row of `fd`, whose requests ended at octet `served`.
    fn position(&self, net: &dyn Engine, fd: i32, id: Option<ConnId>, served: u64) -> [u64; 5] {
        let told = id.map(|id| net.arrival_base(id));
        let Some(Ok(base)) = told else {
            // A reset, for one, lets a connection go before its close.
            self.fail(format!(
                "ntcp doesn't tell descriptor {fd}'s positions: {told:?}"
            ));
            return [0; 5];
        };
        entry(&[
            (CONN_FD, fd as u64),
            (CONN_SLOT, base.connection.into()),
            (CONN_FIRST, base.first.into()),
            (CONN_NEXT, base.next.into()),
            (CONN_READ, base.read),
            (CONN_SERVED, served),
            (CONN_EARLY_END, base.early_end.into()),
        ])
    }

    pub fn row(&mut self, net: &dyn Engine, fd: i32, id: Option<ConnId>, served: u64) {
        let row = self.position(net, fd, id, served);
        self.edge.as_mut().expect("a switch").table.push(row);
    }

    /// The application accepted `fd`.
    pub fn opened(&self, net: &dyn Engine, fd: i32, id: Option<ConnId>) {
        if S_FD.get(&[S_FD.put(fd as u64)]) != fd as u64 {
            self.fail(format!("descriptor {fd} doesn't fit the entries"));
        }
        self.changed(net, KIND_OPENED, fd, id, 0);
    }

    /// The application is about to close `fd`.
    pub fn closed(&self, net: &dyn Engine, fd: i32, id: Option<ConnId>, served: u64) {
        // Its turn makes no entry that would take the clock of its read.
        self.shared.read_clock.store(0, Relaxed);
        self.changed(net, KIND_CLOSED, fd, id, served);
    }

    fn changed(&self, net: &dyn Engine, kind: u64, fd: i32, id: Option<ConnId>, served: u64) {
        if self.shared.on.load(Relaxed) != 0 {
            let row = self.position(net, fd, id, served);
            let what = kind | OPEN_FD.put(fd as u64) | OPEN_SLOT.put(CONN_SLOT.get(&row));
            let numbers = [CONN_FIRST.get(&row), CONN_NEXT.get(&row)];
            let a = OPEN_FIRST.put(numbers[0]) | OPEN_NEXT.put(numbers[1]);
            let c = if kind == KIND_OPENED {
                CONN_EARLY_END.get(&row)
            } else {
                served
            };
            self.rare(net, what, tsc(), [a, CONN_READ.get(&row), c]);
        }
    }

    /// Ends the recorder's thread, before the port whose clock it reads goes.
    /// The error: why there is no file.
    pub fn finish(self) -> Result<(), String> {
        self.link.stop.store(true, Release);
        self.thread.thread().unpark();
        self.thread.join().expect("the recorder's thread")
    }
}

/// S, R or X, as the recorder's thread sees it.
struct Stream {
    ring: &'static [AtomicU64],
    /// The words of an entry.
    entry: usize,
    /// The words the owner has stored.
    at: &'static AtomicU64,
    taken: u64,
    kept: Vec<u64>,
}

impl Stream {
    /// The entries that were copied out.
    fn emptied(&self) -> u64 {
        (self.kept.len() / self.entry) as u64
    }
}

/// Appends `words` to a copy past the cache: a copy that goes through it pushes
/// what the owner needs out of the L3 they share. `start` has touched the
/// copy's pages, or the kernel would zero them here, through the cache too.
fn keep(kept: &mut Vec<u64>, words: impl ExactSizeIterator<Item = u64>) {
    use core::arch::x86_64::{_mm_sfence, _mm_stream_si64};
    let len = kept.len() + words.len();
    kept.reserve(words.len());
    for (place, word) in kept.spare_capacity_mut().iter_mut().zip(words) {
        // SAFETY: the place is the copy's, and nobody looks at it before the
        // fence.
        unsafe { _mm_stream_si64(place.as_mut_ptr().cast(), word as i64) };
    }
    // SAFETY: the loop stored every word up to `len`.
    unsafe {
        _mm_sfence();
        kept.set_len(len);
    }
}

/// F's words of the window among `kept`, all that were copied out: without
/// those that came after its end. One too few or too many shows.
fn emptied_of_f(kept: usize, end: &Edge) -> u64 {
    (kept as u64).wrapping_sub(end.last - end.place)
}

/// Reads the card's clock, whose low 32 bits stamp the frames.
pub type CardClock = Box<dyn Fn() -> std::io::Result<u64> + Send>;

/// The recorder's thread.
struct Thread {
    shared: &'static Shared,
    link: &'static Link,
    settings: Settings,
    file: Option<File>,
    loader: Option<Child>,
    /// Without a card clock, ntcp stamps each nonempty poll with the TSC.
    clock: Option<CardClock>,
    hz: u64,
    mtu: u16,
    /// The owner's CPU and thread.
    server: (usize, i32),
    log: Option<ArrivalReader>,
    f: Vec<u64>,
    metadata: [&'static [AtomicU16]; 4],
    metadata_count: u64,
    metadata_sums: [u64; 4],
    /// S, R, X.
    streams: [Stream; 3],
    pairs: Vec<[u64; ENTRY_WORDS[SECTION_PAIRS]]>,
    /// The first frames' stamps match the selected clock.
    stamps_fit: bool,
    gaps: Vec<Gap>,
    kept_before: [usize; 2],
    stop: u64,
    last: u64,
    next_empty: u64,
    next_pair: u64,
}

impl Drop for Thread {
    fn drop(&mut self) {
        // The recording failed before the window closed.
        if let Some(child) = &mut self.loader {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Thread {
    fn tick(&mut self) {
        let now = tsc();
        if now - self.last >= self.stop {
            self.gaps.push(([self.last, now], self.kept_before));
        }
        self.last = now;
    }

    /// The tightest of some pairs of the card's clock and the TSC.
    fn pair(&mut self) -> Result<(), String> {
        let mut best = (u64::MAX, [0; 3]);
        for _ in 0..PAIR_TRIES {
            self.tick();
            let Some(clock) = self.clock.as_ref() else {
                return Ok(());
            };
            let before = tsc_fenced();
            let card = clock().map_err(|e| format!("read the card's clock: {e}"))?;
            let after = tsc_fenced();
            if after - before < best.0 {
                let pair = [
                    (PAIR_BEFORE, before),
                    (PAIR_CARD, card),
                    (PAIR_AFTER, after),
                ];
                best = (after - before, entry(&pair));
            }
        }
        self.pairs.push(best.1);
        self.next_pair = self.last + cycles_of(PAIR_NS, self.hz);
        Ok(())
    }

    /// The tightest clock reading happened midway between its two TSC reads.
    fn edge_ns(&mut self, edge: u64) -> Result<u64, String> {
        let clock = if self.link.floor {
            libc::CLOCK_MONOTONIC
        } else {
            libc::CLOCK_REALTIME
        };
        let mut best = (u64::MAX, 0, 0);
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        for _ in 0..4 {
            self.tick();
            let before = tsc_fenced();
            // SAFETY: a valid timespec to write.
            let result = unsafe { libc::clock_gettime(clock, &mut ts) };
            let after = tsc_fenced();
            if result != 0 {
                let e = std::io::Error::last_os_error();
                return Err(format!("clock_gettime({clock}): {e}"));
            }
            if after - before < best.0 {
                let ns = i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_nsec);
                best = (after - before, before.midpoint(after), ns);
            }
        }
        let (width, middle, ns) = best;
        if width > cycles_of(10_000, self.hz) {
            return Err(format!(
                "clock_gettime({clock}) took over 10 us ({width} cycles)"
            ));
        }
        let delta = i128::from(edge) - i128::from(middle);
        u64::try_from(ns + delta * 1_000_000_000 / i128::from(self.hz))
            .map_err(|e| format!("clock {clock} at TSC {edge}: {e}"))
    }

    /// Check the newest stamp once, when the first frames arrive.
    fn check_stamps(&mut self) -> Result<(), String> {
        let Some(stamp) = newest_stamp(&self.f) else {
            return Ok(());
        };
        let (clock, now, second) = if self.clock.is_some() {
            self.pair()?;
            let card = PAIR_CARD.get(&self.pairs[self.pairs.len() - 1]);
            ("the card's clock", card, self.card_hz(self.last))
        } else {
            // A poll may have followed `last` while we drained F.
            ("the TSC", tsc(), self.hz)
        };
        if !just_before(stamp, now, second) {
            return Err(format!(
                "a frame's stamp {stamp:#x} isn't of {clock}, {now:#x} just after it, \
                 at {second} a second"
            ));
        }
        self.stamps_fit = true;
        Ok(())
    }

    /// Takes out what is in the rings.
    fn empty(&mut self) -> Result<(), String> {
        self.kept_before = [0, 1].map(|i| self.streams[i].kept.len());
        if let Some(log) = &mut self.log {
            let mut words = [0; 1024];
            let mut count = words.len();
            while count == words.len() {
                count = log.read(&mut words);
                keep(&mut self.f, words[..count].iter().copied());
            }
            if !self.stamps_fit {
                self.check_stamps()?;
            }
        } else {
            let taken = self.f.len() / 2;
            let at = self.shared.f_at.load(Acquire) as usize;
            let new = self.f.len()..2 * at;
            let word = |i: usize| self.link.raw[i % F_RING].load(Relaxed);
            keep(&mut self.f, new.map(word));
            fence(Acquire);
            let waited = self.shared.f_at.load(Relaxed) as usize - taken;
            // The PMD may already be storing another burst (RX_BURST_MAX).
            let room = F_RING / 2 - 64;
            if waited > room {
                return Err(format!(
                    "F's ring has room for {room} frames, {waited} waited"
                ));
            }
        }
        for (name, stream) in ["S", "R", "X"].into_iter().zip(&mut self.streams) {
            let at = stream.at.load(Acquire);
            let new = stream.taken as usize..at as usize;
            let word = |i: usize| stream.ring[i % stream.ring.len()].load(Relaxed);
            keep(&mut stream.kept, new.map(word));
            // One publication covers the raw begin and, from the midpoint
            // ordinal on, all four arrays. A drain can straddle that ordinal.
            if name == "S"
                && let Some(mid) = self.link.middle.get()
            {
                let records = stream.taken.max(mid.s) as usize..at as usize;
                self.metadata_count += records.len() as u64;
                for (sum, field) in self.metadata_sums.iter_mut().zip(self.metadata) {
                    for i in records.clone() {
                        *sum += u64::from(field[i % RING].load(Relaxed));
                    }
                }
            }
            // The owner doesn't wait: what it stored meanwhile, and the entry
            // it is storing now, may lie over what was copied.
            fence(Acquire);
            let words = stream.entry as u64;
            let waited = (stream.at.load(Relaxed) - stream.taken) / words;
            let room = stream.ring.len() as u64 / words;
            if waited >= room {
                return Err(format!(
                    "{name}'s ring holds {room} entries, {waited} waited"
                ));
            }
            stream.taken = at;
        }
        self.next_empty = self.last + cycles_of(EMPTY_NS, self.hz);
        Ok(())
    }

    /// Does its work until `done`, asked with the time, has a result.
    fn until<T>(&mut self, done: impl Fn(u64) -> Option<T>) -> Result<T, String> {
        loop {
            // Before `done`, which can come true just before the stop.
            let stopped = self.link.stop.load(Acquire);
            let done = done(self.last);
            if let Some(why) = self.link.fault.get() {
                return Err(why.clone());
            }
            if let Some(done) = done {
                return Ok(done);
            }
            if stopped {
                let after = self.settings.after_requests;
                let served = self.shared.requests.load(Relaxed);
                return Err(format!(
                    "stopped before the end; it begins after {after} requests, {served} were served"
                ));
            }
            if self.clock.is_some() && self.last >= self.next_pair {
                self.pair()?;
            }
            if self.last >= self.next_empty {
                self.empty()?;
            }
            // Many looks at the clock for each at what the owner writes.
            for _ in 0..64 {
                self.tick();
            }
        }
    }

    fn run(mut self) -> Result<(), String> {
        let (link, wanted, (cpu, thread)) = (self.link, &self.shared.wanted, self.server);
        let delay = cycles_of(self.settings.delay_ms * 1_000_000, self.hz);
        let window = cycles_of(LEAD_NS + self.settings.window_ms * 1_000_000, self.hz);
        self.last = tsc();
        // Leave at least PAIR_NS to measure the card's rate. Software polling
        // needs no calibration, so next_pair stays zero.
        self.pair()?;
        let ready = self.next_pair;
        let (served, after) = (&self.shared.requests, self.settings.after_requests);
        let reached = self.until(|now| (served.load(Relaxed) >= after).then_some(now))?;
        self.until(|now| (now >= ready.max(reached + delay)).then_some(()))?;
        let taken = self.settings.file.with_file_name("taken.rec");
        if let Some((program, reader)) = &self.settings.interruptions {
            let mut cmd = Command::new(program);
            cmd.args([thread.to_string(), cpu.to_string(), reader.to_string()]);
            cmd.arg(&taken).stdout(Stdio::piped()).process_group(0);
            let child = cmd.spawn().map_err(|e| format!("start {program:?}: {e}"))?;
            let pipe = self.loader.insert(child).stdout.take().unwrap();
            let mut line = String::new();
            let read = BufReader::new(pipe).read_line(&mut line);
            if read.is_err() || line != "ready\n" {
                return Err(format!("{program:?} isn't ready: {read:?}, {line:?}"));
            }
        }
        self.pair()?;
        let first = readings("/proc", cpu, thread)?;
        let first_done = tsc();

        self.last = first_done;
        wanted.store(1, Release);
        let start = self.until(|_| link.edges[0].get())?;
        let active_start = self.edge_ns(start.tsc)?;
        let count_from = start.tsc
            + if link.floor {
                window / 2
            } else {
                cycles_of(LEAD_NS, self.hz)
            };
        self.until(|now| (now >= count_from).then_some(()))?;
        let counted_start = if link.floor {
            wanted.store(2, Release);
            let middle = self.until(|_| link.middle.get())?;
            self.edge_ns(middle.tsc)?
        } else {
            self.edge_ns(count_from)?
        };
        self.until(|now| (now >= start.tsc + window).then_some(()))?;
        wanted.store(0, Release);
        let end = self.until(|_| link.edges[1].get())?;
        let counted_end = self.edge_ns(end.tsc)?;
        self.empty()?;
        self.pair()?;

        let second_begins = tsc();
        let second = readings("/proc", cpu, thread)?;
        if let Some(mut child) = self.loader.take() {
            // SAFETY: the child hasn't been waited for.
            unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
            let status = child.wait().map_err(|e| format!("wait for loader: {e}"))?;
            let present = taken.is_file();
            if !status.success() || !present {
                return Err(format!("loader: {status}, {taken:?} present: {present}"));
            }
        }
        let times = [active_start, counted_start, counted_end];
        if let Some(middle) = link.middle.get() {
            // Keep the inactive baseline free of file writes, scans and buffer teardown.
            while !link.stop.load(Acquire) {
                std::thread::park();
            }
            return self.floor(start, middle, end, times);
        }
        check_frames(start, end)?;
        self.write(
            start,
            end,
            count_from,
            times,
            [first_done, second_begins],
            [first, second],
        )
    }

    fn floor(&self, start: &Edge, mid: &Middle, end: &Edge, times: [u64; 3]) -> Result<(), String> {
        let [s, r, x] = &self.streams;
        let s_end = s.at.load(Relaxed);
        let produced = [
            end.place - start.place,
            s_end,
            r.at.load(Relaxed) / R_WORDS,
            x.at.load(Relaxed) / X_WORDS as u64,
            s_end - mid.s,
        ];
        let drained = [
            (self.f.len() / 2) as u64,
            s.emptied(),
            r.emptied(),
            x.emptied(),
            self.metadata_count,
        ];
        if produced != drained {
            return Err(format!(
                "floor F S R X metadata produced {produced:?}, drained {drained:?}"
            ));
        }
        let [begin, switch, close] = times;
        let first = start.counters[COUNTER_REQUESTS];
        let last = end.counters[COUNTER_REQUESTS];
        if !(begin < switch
            && switch < close
            && first < mid.requests
            && mid.requests < last
            && mid.s >= mid.requests - first
            && s_end - mid.s >= last - mid.requests)
        {
            return Err(format!(
                "floor invalid edges {times:?}, requests {first} {} {last}, S {} {s_end}",
                mid.requests, mid.s
            ));
        }
        eprintln!(
            "NTCP_RECORDER_FLOOR start_ns={begin} switch_ns={switch} end_ns={close} clock=CLOCK_MONOTONIC requests_start={first} requests_switch={} requests_end={last} s_words_switch={} s_words_end={s_end}",
            mid.requests, mid.s
        );
        let (fa, fb) = self.f.split_at(2 * mid.frames as usize);
        let (xa, xb) = x.kept.split_at(mid.x);
        for (phase, requests, frames, starts, metadata, rounds, rare) in [
            ("A", mid.requests - first, fa, mid.s, 0, mid.rounds, xa),
            (
                "B",
                last - mid.requests,
                fb,
                s_end - mid.s,
                self.metadata_count,
                r.emptied() - mid.rounds,
                xb,
            ),
        ] {
            // Native x86 order: NIC time, then u32 RSS and u32 packet length.
            let mut hashes = frames
                .chunks_exact(2)
                .map(|f| f[1] as u32)
                .filter(|h| *h != 0);
            let first_hash = hashes.next().unwrap_or(0);
            let distinct = hashes.find(|&h| h != first_hash).unwrap_or(0);
            let freeing = rare
                .chunks_exact(X_WORDS)
                .filter(|entry| X_KIND.get(entry) == KIND_FREEING)
                .count();
            eprintln!(
                "NTCP_RECORDER_FLOOR phase={phase} requests={requests} f_frames={} s_entries={starts} s_metadata={metadata} r_rounds={rounds} x_entries={} freeing={freeing} freeing_per_request={:.9} rss_first_nonzero={first_hash:#x} rss_first_distinct={distinct:#x}",
                frames.len() / 2,
                rare.len() / X_WORDS,
                freeing as f64 / requests as f64
            );
        }
        let [fd, flushes, end, left] = self.metadata_sums;
        eprintln!(
            "NTCP_RECORDER_FLOOR b_fd_sum={fd} b_flushes_sum={flushes} b_end_sum={end} b_left_sum={left}"
        );
        Ok(())
    }

    /// Writes the file, which gets its name only if nothing is missing.
    fn write(
        mut self,
        start: &Edge,
        end: &Edge,
        count_from: u64,
        utc: [u64; 3],
        read_at: [u64; 2],
        readings: [[u64; READINGS]; 2],
    ) -> Result<(), String> {
        let kept = [0, 1, 2].map(|i| &self.streams[i].kept[..]);
        let stops = stops(&self.gaps, kept, [start.tsc, end.tsc], self.stop);
        let place = end.place - start.place;
        let f = emptied_of_f(self.f.len(), end);
        self.f.truncate(place as usize);
        let [s, r, x] = &self.streams;
        let mut sections: [&[u64]; ENTRY_WORDS.len()] = Default::default();
        sections[SECTION_F] = &self.f;
        sections[SECTION_S] = &s.kept;
        sections[SECTION_R] = &r.kept;
        sections[SECTION_X] = &x.kept;
        sections[SECTION_CONN_START] = start.table.as_flattened();
        sections[SECTION_CONN_END] = end.table.as_flattened();
        sections[SECTION_PAIRS] = self.pairs.as_flattened();
        sections[SECTION_STOPS] = stops.as_flattened();
        let file = self.file.as_ref().expect("recording file");
        let failed = |e| format!("write the file: {e}");
        let mut at = HEADER_BYTES;
        let mut rows = [[0; 3]; ENTRY_WORDS.len()];
        for (i, words) in sections.into_iter().enumerate() {
            let size = 8 * ENTRY_WORDS[i] as u64;
            let data = bytes(words);
            file.write_all_at(data, at).map_err(failed)?;
            let written = data.len() as u64;
            rows[i] = entry(&[
                (SECTION_OFFSET, at),
                (SECTION_ENTRIES, written / size),
                (SECTION_ENTRY_BYTES, size),
            ]);
            at = (at + written).next_multiple_of(ALIGN);
        }
        file.set_len(at).map_err(failed)?;

        let [s_at, r_at, x_at] =
            [s, r, x].map(|stream| stream.at.load(Relaxed) / stream.entry as u64);
        let [pairs, stops] = [self.pairs.len(), stops.len()].map(|n| n as u64);
        let produced = [place, s_at, r_at, x_at, pairs, stops, 0];
        let [s, r, x] = [s, r, x].map(Stream::emptied);
        let emptied = [f, s, r, x, pairs, stops, 0];
        if produced != emptied {
            return Err(format!(
                "entries are missing (F S R X pairs stops T): \
                 produced {produced:?}, emptied {emptied:?}"
            ));
        }

        let (card_hz, stamp_flag) = if self.clock.is_some() {
            (self.card_hz(start.tsc), 0)
        } else {
            (0, FLAG_SOFTWARE_POLL)
        };
        // What isn't set is 0: nothing is lost.
        let mut header: [u64; HEADER_BYTES as usize / 8] = entry(&[
            (H_MAGIC, MAGIC),
            (H_VERSION, VERSION),
            (H_PARTIAL_BURSTS, end.partial_bursts - start.partial_bursts),
            (H_HEADER_BYTES, HEADER_BYTES),
            (H_TSC_HZ, self.hz),
            (H_CARD_HZ, card_hz),
            (H_WINDOW_START, start.tsc),
            (H_WINDOW_END, end.tsc),
            (H_FLAGS, FLAG_COUNTS | FLAG_READINGS | stamp_flag),
            // Without IPv4's and TCP's headers, which have no options.
            (H_MAX_FRAME_DATA, u64::from(self.mtu) - 40),
            (H_STOP_THRESHOLD, self.stop),
            (H_PLACE_START, start.place),
            (H_PLACE_END, end.place),
            (H_SERVER_CPU, self.server.0 as u64),
            (H_SERVER_THREAD, self.server.1 as u64),
            (H_READ_BEFORE, read_at[0]),
            (H_READ_AFTER, read_at[1]),
            (H_COUNT_FROM, count_from),
        ]);
        header[SECTIONS_AT..][..3 * rows.len()].copy_from_slice(rows.as_flattened());
        beside(&mut header[COUNTERS_AT..], [start.counters, end.counters]);
        let [f, s, r, x, _, _, pairs, stops, t] = rows.map(|row| SECTION_ENTRIES.get(&row));
        let written = [f, s, r, x, pairs, stops, t];
        beside(&mut header[COUNTS_AT..], [produced, emptied, written]);
        beside(&mut header[READINGS_AT..], readings);
        header[UTC_AT..][..utc.len()].copy_from_slice(&utc);
        file.write_all_at(bytes(&header), 0).map_err(failed)?;
        let name = &self.settings.file;
        std::fs::rename(name.with_added_extension("partial"), name).map_err(failed)
    }

    /// The card's clock's rate, measured between the first pair and the last
    /// before `start`: apart from the pairs that are held against it.
    fn card_hz(&self, start: u64) -> u64 {
        let before = self
            .pairs
            .iter()
            .take_while(|pair| PAIR_AFTER.get(&pair[..]) < start);
        let (first, last) = (&self.pairs[0], before.last().expect("run()'s pair"));
        let middle = |pair: &[u64]| PAIR_BEFORE.get(pair).midpoint(PAIR_AFTER.get(pair));
        let (cycles, ticks) = (
            middle(last) - middle(first),
            PAIR_CARD.get(last) - PAIR_CARD.get(first),
        );
        (u128::from(ticks) * u128::from(self.hz) / u128::from(cycles)) as u64
    }
}

/// An error if frames came in the window whose entries are missing or wrong.
fn check_frames(start: &Edge, end: &Edge) -> Result<(), String> {
    let grown = |id: usize| end.counters[id] - start.counters[id];
    for (count, what) in [
        (
            grown(COUNTER_DROPPED),
            "entries of F were dropped, as ntcp found the ring full",
        ),
        (grown(COUNTER_UNSTAMPED), "frames came without a stamp"),
    ] {
        if count != 0 {
            return Err(format!("{count} {what}"));
        }
    }
    Ok(())
}

/// Whether `stamp`, the low half of a time, lies less than 10 ms before `now` by
/// a clock of `hz`. Another clock's does by chance once in 430 at 1 GHz.
fn just_before(stamp: u32, now: u64, hz: u64) -> bool {
    u64::from((now as u32).wrapping_sub(stamp)) < hz / 100
}

/// The newest stamp in F's `words`. Held output and prunes have none.
fn newest_stamp(mut words: &[u64]) -> Option<u32> {
    let mut newest = None;
    while let Some((arrival, length)) = decode(words) {
        if let Arrival::Short { stamp, .. } | Arrival::Long { stamp, .. } = arrival {
            newest = Some(stamp);
        }
        words = &words[length..];
    }
    newest
}

/// STOP_NS or more between two looks at the recorder's clock, with S's and R's
/// words kept before.
type Gap = ([u64; 2], [usize; 2]);

/// The stops of `least` cycles or more of the whole machine in the window.
/// In a gap the recorder's CPU alone may have stood still. The owner's ran
/// where it read a clock, so a gap's longest stretch without such a read
/// counts. `kept`: S, R, X.
fn stops(gaps: &[Gap], kept: [&[u64]; 3], window: [u64; 2], least: u64) -> Vec<[u64; 2]> {
    let mut stops = Vec::new();
    for &([begin, end], before) in gaps {
        let (begin, end) = (begin.max(window[0]), end.min(window[1]));
        if begin >= end || end - begin < least {
            continue;
        }
        let length = (end - begin) as i64;
        let mut reads = vec![0, length];
        for (words, before) in kept.iter().zip(before) {
            // REQUEST_TSC and ROUND_TSC, from shortly before the gap on.
            let times = words[before..].chunks(S_WORDS as usize);
            let times = times.map(|entry| entry[0].wrapping_sub(begin) as i64);
            reads.extend(times.take_while(|t| *t < length).filter(|t| *t > 0));
        }
        let rare = kept[2].chunks(X_WORDS);
        let times = rare.map(|x| X_TSC.get(x).wrapping_sub(begin) as i64);
        reads.extend(times.filter(|t| (1..length).contains(t)));
        reads.sort_unstable();
        let stretches = reads.windows(2).map(|w| (w[1] - w[0], w[0]));
        let (longest, from) = stretches.max().expect("the gap's two ends");
        if longest as u64 >= least {
            let from = begin + from as u64;
            stops.push(entry(&[
                (STOP_BEGIN, from),
                (STOP_END, from + longest as u64),
            ]));
        }
    }
    let (gaps, count) = (gaps.len(), stops.len());
    eprintln!("ntcp_mux: latency recorder: {gaps} gaps, {count} in the window the machine's");
    stops
}

/// The TSC, not before what precedes it nor after what follows.
fn tsc_fenced() -> u64 {
    use core::arch::x86_64::{_mm_lfence, _rdtsc};
    // SAFETY: every x86_64 CPU has both.
    unsafe {
        _mm_lfence();
        let now = _rdtsc();
        _mm_lfence();
        now
    }
}

/// `N` words with these fields; the others are 0.
fn entry<const N: usize>(values: &[(Field, u64)]) -> [u64; N] {
    let mut words = [0; N];
    for (field, value) in values {
        words[field.0] |= field.put(*value);
    }
    words
}

/// Rows of one word from each of `columns`.
fn beside<const N: usize, const M: usize>(rows: &mut [u64], columns: [[u64; N]; M]) {
    for (i, word) in rows[..N * M].iter_mut().enumerate() {
        *word = columns[i % M][i / M];
    }
}

fn bytes(words: &[u64]) -> &[u8] {
    // SAFETY: integers are initialized bytes, little-endian as the file.
    unsafe { std::slice::from_raw_parts(words.as_ptr().cast(), size_of_val(words)) }
}

/// What the kernel counted on CPU `cpu` and for its thread `thread`, in the
/// header's order: an upper bound of the time the owner was taken away.
/// `proc` is /proc.
fn readings(proc: &str, cpu: usize, thread: i32) -> Result<[u64; READINGS], String> {
    const INTERRUPTS: &[&str] = &["LOC", "RES", "CAL", "TLB"];
    const SOFTIRQS: &[&str] = &[
        "HI", "TIMER", "NET_TX", "NET_RX", "BLOCK", "IRQ_POLL", "TASKLET", "SCHED", "HRTIMER",
        "RCU",
    ];
    let read = |name: &str| {
        let text = std::fs::read_to_string(format!("{proc}/{name}"));
        text.map_err(|e| format!("cannot read {proc}/{name}: {e}"))
    };
    let mut rows = [0; READINGS];
    for (name, labels, first) in [("interrupts", INTERRUPTS, 0), ("softirqs", SOFTIRQS, 6)] {
        let text = read(name)?;
        let mut lines = text.lines();
        // By the heading: a CPU that is offline has no column.
        let mut heading = lines.next().unwrap_or_default().split_whitespace();
        let column = heading.position(|c| c == format!("CPU{cpu}"));
        let column = column.ok_or_else(|| format!("{name} has no column for CPU {cpu}"))?;
        for line in lines {
            let mut words = line.split_whitespace();
            let label = words.next().unwrap_or_default().trim_end_matches(':');
            if label == "ERR" || label == "MIS" {
                continue; // one count for all CPUs
            }
            let row = match labels.iter().position(|l| *l == label) {
                Some(row) => first + row,
                None if label.bytes().all(|b| b.is_ascii_digit()) => 4,
                None => 5,
            };
            let count = words.nth(column).and_then(|w| w.parse::<u64>().ok());
            rows[row] += count.ok_or_else(|| format!("no count for CPU {cpu} in {line:?}"))?;
        }
    }
    for (row, file, label, word) in [
        (READING_SWITCHES, "status", "nonvoluntary_ctxt_switches:", 0),
        (READING_WAIT, "schedstat", "", 1),
        (READING_ON_CPU, "schedstat", "", 0),
    ] {
        let text = read(&format!("self/task/{thread}/{file}"))?;
        let line = text.lines().find_map(|l| l.strip_prefix(label));
        let value = line.and_then(|l| l.split_whitespace().nth(word)?.parse().ok());
        rows[row] = value.ok_or_else(|| format!("no reading {row} in the thread's {file}"))?;
    }
    Ok(rows)
}

fn ring(words: usize) -> &'static [AtomicU64] {
    let words = (0..words).map(|_| AtomicU64::new(u64::MAX));
    words.collect::<Vec<_>>().leak()
}

/// Starts the recorder for the calling thread's owner, which runs on
/// `server_cpu`. All its memory is there when this returns, and on this
/// socket.
pub fn start(
    settings: &Settings,
    shared: &'static Shared,
    clock: Option<CardClock>,
    server_cpu: usize,
    hz: u64,
    mtu: u16,
    floor: bool,
) -> Result<Server, String> {
    let (cpu, name) = (settings.cpu, &settings.file);
    if cpu == server_cpu || name.exists() {
        return Err(format!(
            "CPU {cpu} is the owner's, or {name:?} is there already"
        ));
    }
    let file = (!floor)
        .then(|| File::create_new(name.with_added_extension("partial")))
        .transpose()
        .map_err(|e| format!("create {name:?}.partial: {e}"))?;
    let link = Box::leak(Box::new(Link {
        floor,
        raw: if floor { ring(F_RING) } else { &[] },
        ..Link::default()
    }));
    let (log, reader) = if floor {
        (None, None)
    } else {
        let (mut log, reader) = arrival_ring(ring(F_RING)).map_err(|e| e.to_string())?;
        if clock.is_none() {
            log = log.with_poll_clock(tsc);
        }
        (Some(log), Some(reader))
    };
    // Written once, so that the pages are there, and not with zeroes, which
    // the allocator may promise instead.
    let memory = |words| {
        let mut memory = vec![u64::MAX; words];
        memory.clear();
        memory
    };
    // At low load an empty round follows each round, and an idle owner tells
    // 20,000 a second; F has a quarter more words than requests.
    let (counted, whole) = (settings.window_ms, settings.window_ms + LEAD_NS / 1_000_000);
    let requests = settings.max_requests * whole as usize / counted as usize;
    let spare = 1 << 20;
    let stream = |entry, words, at, entries| Stream {
        ring: ring(words),
        entry,
        at,
        taken: 0,
        kept: memory(entries * entry),
    };
    let streams = [
        stream(
            if floor { 1 } else { S_WORDS as usize },
            RING,
            &shared.s_at,
            requests,
        ),
        stream(
            R_WORDS as usize,
            RING,
            &shared.r_at,
            2 * requests + 8 * spare,
        ),
        stream(X_WORDS, X_RING, &shared.x_at, spare),
    ];
    let [s, r, x] = [0, 1, 2].map(|i| streams[i].ring);
    shared.s.store(s.as_ptr().cast_mut(), Relaxed);
    shared.r.store(r.as_ptr().cast_mut(), Relaxed);
    let metadata = [
        &shared.s_fd,
        &shared.s_flushes,
        &shared.s_end,
        &shared.s_left,
    ]
    .map(|field| -> &'static [AtomicU16] {
        if !floor {
            return &[];
        }
        let ring = (0..RING)
            .map(|_| AtomicU16::new(u16::MAX))
            .collect::<Vec<_>>()
            .leak();
        field.store(ring.as_mut_ptr(), Relaxed);
        ring
    });
    let thread = Thread {
        shared,
        link,
        settings: settings.clone(),
        loader: None,
        file,
        clock,
        hz,
        mtu,
        // SAFETY: a plain system call.
        server: (server_cpu, unsafe { libc::gettid() }),
        log: reader,
        f: memory((requests + requests / 4 + spare) * if floor { 2 } else { 1 }),
        metadata,
        metadata_count: 0,
        metadata_sums: [0; 4],
        streams,
        pairs: Vec::new(),
        stamps_fit: false,
        gaps: Vec::new(),
        kept_before: [0; 2],
        stop: cycles_of(STOP_NS, hz),
        last: 0,
        next_empty: 0,
        next_pair: 0,
    };
    let run = move || {
        crate::pin(cpu).expect("pin the latency recorder");
        let result = thread.run();
        // The owner stops recording whatever became of it.
        shared.wanted.store(0, Release);
        result
    };
    let thread = std::thread::Builder::new().name("latency-record".into());
    Ok(Server {
        shared,
        link,
        thread: thread.spawn(run).map_err(|e| e.to_string())?,
        log,
        x,
        quiet: usize::MAX,
        empty_at: (0, 0),
        beat: cycles_of(STOP_NS, hz) / 2,
        edge: None,
    })
}

#[cfg(test)]
#[path = "record_tests.rs"]
mod tests;

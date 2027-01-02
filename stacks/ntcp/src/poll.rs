//! SBMARKS v3: the sole DPDK owner's productive receive drives and positive I/O calls,
//! recorded into the file SB_MARKS names. Without SB_MARKS nothing is mapped or written.
//! A drive and a write are stamped as they start, a read as it returns bytes.
//!
//! SB_EXTRA_MARKS (0, 2, 4 or 8; default 0) has the application add that many
//! marks of kind 3 per request (ntcp_mux_extra_marks), to measure what a mark
//! costs. Such a recording can only be discarded: SB_MARKS must be /dev/null.
//!
//! SB_MARK_RING=<cpu> (with SB_MARKS=/dev/null) sends words without a clock
//! through a 2^16-word ring shared with ntcp-io-dpdk; a poll thread on <cpu>
//! stamps each with lfence; rdtsc into the mapping and counts late pairs.
//! SB_BURST_TIMES=1 (without SB_MARKS) prints per-burst-size RDTSC totals.

use crate::owner::tsc;
use std::fs::File;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::IntoRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;

const PAGE: usize = 4096; // Linux x86_64
// 8 GiB, whatever SB_EXTRA_MARKS: 97.6M requests of 3 + 8 marks, 101 s at 957,938/s.
const BYTES: usize = if cfg!(test) { PAGE } else { 8 << 30 };
const SLOTS: usize = 1 << 10;

const RING_WORDS: usize = 1 << 16;
const RING_FIRST: u32 = RING_WORDS as u32; // Slot i starts with i (previous lap).
const _: () = assert!(BYTES / size_of::<u64>() < (u32::MAX - RING_FIRST) as usize);
const CLASSES: usize = 3 + 64;
const HIGH_QUIT: u32 = 3 | ((Sub::Quit as u32) << 2);
#[repr(u32)]
#[derive(Clone, Copy)]
pub(crate) enum Sub {
    RxEnd = 0,
    ReadIn = 1,
    WriteOut = 2,
    Request = 3,
    Empty = 4,
    Resume = 7,
    Serve = 8,
    Push = 9,
    TxIn = 11,
    TxResult = 12,
    Quit = 62,
    Extra = 63,
}
const CLASS_NAMES: [&str; 16] = [
    "round",
    "read",
    "write",
    "rx_end",
    "read_in",
    "write_out",
    "request",
    "empty",
    "",
    "",
    "resume",
    "serve",
    "push",
    "",
    "tx_in",
    "tx_result",
];
fn class_name(c: usize) -> &'static str {
    if c == 3 + Sub::Extra as usize {
        return "extra";
    }
    CLASS_NAMES
        .get(c)
        .copied()
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
}

/// Shared with ntcp-io-dpdk (shim.h) and ntcp_mux_extra_marks.
#[repr(C)]
pub(crate) struct MarkRing {
    words: *mut u64,
    next: u32,
    #[allow(dead_code)]
    refused: u32,
}
#[repr(C)]
struct BurstTimes {
    bursts: [u64; 65],
    ticks: [u64; 65],
    empty_gaps: [u64; 257],
    empty_start: u64,
}
#[cfg(all(feature = "dpdk", not(test)))]
fn set_dpdk(ring: *mut MarkRing, times: *mut BurstTimes) {
    unsafe extern "C" {
        static mut ntcp_dpdk_mark_ring: *mut MarkRing;
        static mut ntcp_dpdk_burst_times: *mut BurstTimes;
    }
    // SAFETY: one DPDK owner per process; set before the first poll and cleared after the last.
    unsafe {
        (&raw mut ntcp_dpdk_mark_ring).write(ring);
        (&raw mut ntcp_dpdk_burst_times).write(times);
    }
}
#[cfg(not(all(feature = "dpdk", not(test))))]
fn set_dpdk(_: *mut MarkRing, _: *mut BurstTimes) {}

struct SendPtr<T>(*mut T);
// SAFETY: transferred once to the poll thread, which follows the ring protocol.
unsafe impl<T> Send for SendPtr<T> {}
struct PollStats {
    written: usize,
    pairs: [[u64; CLASSES]; CLASSES],
    late: [[u64; CLASSES]; CLASSES],
    longest: u64,
}
type RingHandle = thread::JoinHandle<Option<Box<PollStats>>>;

#[inline(always)]
fn ring_write(ring: *mut MarkRing, high: u32) {
    // SAFETY: sole producer on the owner thread; `ring->words` has RING_WORDS aligned u64s.
    unsafe {
        let n = (*ring).next;
        (*(*ring)
            .words
            .add((n as usize) & (RING_WORDS - 1))
            .cast::<AtomicU64>())
        .store(u64::from(n) | (u64::from(high) << 32), Ordering::Release);
        (*ring).next = n.wrapping_add(1);
    }
}

fn poll_ring(ring: *const AtomicU64, mut out: *mut u64) -> Result<Box<PollStats>, (u32, u32)> {
    let (start, mut next, mut prev, mut first, mut run) =
        (out, RING_FIRST, None::<usize>, false, 0u64);
    let mut stats = Box::new(PollStats {
        written: 0,
        pairs: [[0; CLASSES]; CLASSES],
        late: [[0; CLASSES]; CLASSES],
        longest: 0,
    });
    loop {
        // SAFETY: `ring` stays live for RING_WORDS aligned u64s until this thread exits.
        let word =
            unsafe { (*ring.add((next as usize) & (RING_WORDS - 1))).load(Ordering::Acquire) };
        if word as u32 == next {
            let lo: u32;
            // SAFETY: x86_64 LFENCE/RDTSC; `out` faults on its PROT_NONE guard page at capacity.
            unsafe {
                core::arch::asm!("lfence", "rdtsc", out("eax") lo, out("edx") _, options(nostack, preserves_flags));
                core::arch::asm!("mov [{}], {}", in(reg) out, in(reg) u64::from(lo) | (word & !0xffff_ffff), options(nostack, preserves_flags));
            }
            (out, next) = (out.wrapping_add(1), next.wrapping_add(1));
            if (word >> 32) as u32 == HIGH_QUIT {
                stats.written = unsafe { out.offset_from_unsigned(start) }; // SAFETY: monotonic from start.
                return Ok(stats);
            }
            let class = match ((word >> 32) & 3) as usize {
                3 => 3 + (((word >> 34) & 63) as usize),
                k => k,
            };
            if let Some(p) = prev {
                stats.pairs[p][class] += 1;
                if first {
                    stats.late[p][class] += 1;
                    run += 1;
                    stats.longest = stats.longest.max(run);
                } else {
                    run = 0;
                }
            }
            (prev, first) = (Some(class), true);
        } else if word as u32 == next.wrapping_sub(RING_WORDS as u32) {
            first = false;
        } else {
            return Err((next, word as u32));
        }
    }
}

fn start_ring(cpu: usize, events: *mut u64) -> io::Result<(*mut MarkRing, RingHandle)> {
    // Initializing 0..RING_WORDS faults every page of the ring before spawning.
    let words = Box::into_raw(
        (0..RING_WORDS as u64)
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    )
    .cast::<u64>();
    let (tx, rx) = mpsc::sync_channel::<io::Result<()>>(1);
    let (ring_ptr, out_ptr) = (SendPtr(words.cast::<AtomicU64>()), SendPtr(events));
    let res = thread::Builder::new()
        .name("ntcp-mark-ring".into())
        .spawn(move || {
            let (ring_ptr, out_ptr): (SendPtr<_>, SendPtr<_>) = (ring_ptr, out_ptr);
            // SAFETY: zeroed cpu_set_t is empty; cpu < CPU_SETSIZE was checked.
            let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            unsafe { libc::CPU_SET(cpu, &mut set) };
            if unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set) } != 0 {
                let _ = tx.send(Err(io::Error::last_os_error()));
                return None;
            }
            let _ = tx.send(Ok(()));
            Some(
                poll_ring(ring_ptr.0.cast_const(), out_ptr.0).unwrap_or_else(|(e, s)| {
                    eprintln!("ntcp: poll-record: the ring overran the poll thread ({e} != {s})");
                    std::process::exit(1);
                }),
            )
        })
        .and_then(|h| {
            match rx
                .recv()
                .unwrap_or_else(|_| Err(io::Error::other("poll thread exited")))
            {
                Ok(()) => Ok(h),
                Err(err) => {
                    let _ = h.join();
                    Err(err)
                }
            }
        });
    match res {
        Ok(h) => Ok((
            Box::into_raw(Box::new(MarkRing {
                words,
                next: RING_FIRST,
                refused: 0,
            })),
            h,
        )),
        // SAFETY: thread did not start polling; reclaim the ring allocation.
        Err(err) => {
            drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(words, RING_WORDS)) });
            Err(err)
        }
    }
}

fn stop_ring(ring: *mut MarkRing, handle: RingHandle) -> (Box<PollStats>, usize) {
    ring_write(ring, HIGH_QUIT);
    let stats = handle
        .join()
        .expect("poll thread panicked")
        .expect("poll thread ready");
    set_dpdk(std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: poll thread exited and C pointer cleared; both came from Box::into_raw.
    let meta = unsafe { Box::from_raw(ring) };
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(meta.words, RING_WORDS)) });
    (stats, meta.next.wrapping_sub(RING_FIRST) as usize)
}

fn clocks() -> io::Result<[u64; 2]> {
    let mut real = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let before = tsc();
    // SAFETY: real is writable for one timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut real) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok([
        before.midpoint(tsc()),
        (real.tv_sec * 1_000_000_000 + real.tv_nsec) as u64,
    ])
}

// Only endpoints are in network order, padded to one word.
fn endpoint(addr: SocketAddrV4) -> u64 {
    let [a, b, c, d] = addr.ip().octets();
    let [hi, lo] = addr.port().to_be_bytes();
    u64::from_le_bytes([a, b, c, d, hi, lo, 0, 0])
}

/// Off by default: null pointers and no stream.
#[derive(Default)]
pub struct Recorder {
    /// The application's extra marks advance it too, between two calls
    /// (ntcp_mux_extra_marks). Non-null in rdtsc mode only.
    pub(crate) cursor: *mut u64,
    pub(crate) ring: *mut MarkRing, // Non-null in ring mode (shared with C and extra_marks).
    last_empty: u32,                // ring->next right after EMPTY (0 < RING_FIRST).
    stream: Option<Box<Stream>>,
    burst_times: Option<(*mut BurstTimes, u64)>,
}

struct Stream {
    ring: Option<(*mut MarkRing, RingHandle)>,
    words: *mut u64,
    bytes: usize,
    base: usize,
    peers: Vec<u64>,
    server: SocketAddrV4,
    start: [u64; 2],
    hz: u64,
    path: PathBuf,
    extra: u64,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Some((ring, handle)) = self.ring.take() {
            let _ = stop_ring(ring, handle);
        }
        // SAFETY: this stream owns the whole mapping, including the guard.
        let result = unsafe { libc::munmap(self.words.cast(), self.bytes + PAGE) };
        assert_eq!(
            result,
            0,
            "poll-record munmap: {}",
            io::Error::last_os_error()
        );
    }
}

impl Recorder {
    pub fn start(hz: u64, config: &crate::config::Config) -> io::Result<Self> {
        let extra = match std::env::var("SB_EXTRA_MARKS").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("0") => 0,
            Ok("2") => 2,
            Ok("4") => 4,
            Ok("8") => 8,
            other => {
                let why = format!("SB_EXTRA_MARKS is {other:?}, not 0, 2, 4 or 8");
                return Err(io::Error::other(why));
            }
        };
        let ring_cpu = match std::env::var("SB_MARK_RING") {
            Err(std::env::VarError::NotPresent) => None,
            Ok(v) => Some(
                v.parse::<usize>()
                    .ok()
                    .filter(|&c| c < libc::CPU_SETSIZE as usize)
                    .ok_or_else(|| {
                        io::Error::other(format!("SB_MARK_RING is {v:?}, not a CPU number"))
                    })?,
            ),
            Err(e) => return Err(io::Error::other(format!("SB_MARK_RING: {e}"))),
        };
        let burst_times = match std::env::var("SB_BURST_TIMES").as_deref() {
            Err(std::env::VarError::NotPresent) => false,
            Ok("1") => true,
            other => {
                return Err(io::Error::other(format!(
                    "SB_BURST_TIMES is {other:?}, not 1"
                )));
            }
        };
        let path = std::env::var_os("SB_MARKS");
        if burst_times && path.is_some() {
            return Err(io::Error::other(format!(
                "SB_BURST_TIMES=1 cannot be used with SB_MARKS={path:?}"
            )));
        }
        if ring_cpu.is_some() && path.as_deref() != Some("/dev/null".as_ref()) {
            return Err(io::Error::other(format!(
                "SB_MARK_RING needs SB_MARKS=/dev/null, not {path:?}"
            )));
        }
        if extra != 0 && path.as_deref() != Some("/dev/null".as_ref()) {
            let why = format!("SB_EXTRA_MARKS={extra} needs SB_MARKS=/dev/null, not {path:?}");
            return Err(io::Error::other(why));
        }
        if burst_times {
            if config.io != crate::config::Io::Dpdk || config.owners != 1 {
                return Err(io::Error::other("SB_BURST_TIMES needs one DPDK owner"));
            }
            let bt = Box::into_raw(Box::new(BurstTimes {
                bursts: [0; 65],
                ticks: [0; 65],
                empty_gaps: [0; 257],
                empty_start: 0,
            }));
            set_dpdk(std::ptr::null_mut(), bt);
            return Ok(Self {
                burst_times: Some((bt, hz)),
                ..Self::default()
            });
        }
        let Some(path) = path else {
            return Ok(Self::default());
        };
        if path.is_empty() {
            return Err(io::Error::other("SB_MARKS is empty"));
        }
        if config.io != crate::config::Io::Dpdk || config.owners != 1 {
            return Err(io::Error::other("SB_MARKS needs one DPDK owner"));
        }
        let mut recorder = Self::open(hz, config.address, path.into(), BYTES, ring_cpu)?;
        recorder.stream.as_mut().expect("a new recording").extra = extra;
        Ok(recorder)
    }

    /// SB_EXTRA_MARKS, 0 while not recording.
    pub fn extra(&self) -> u64 {
        self.stream.as_deref().map_or(0, |s| s.extra)
    }

    fn open(
        hz: u64,
        address: Ipv4Addr,
        path: PathBuf,
        bytes: usize,
        ring_cpu: Option<usize>,
    ) -> io::Result<Self> {
        // SAFETY: a fresh private anonymous mapping, initially inaccessible.
        let words = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                bytes + PAGE,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if words == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let mut stream = Box::new(Stream {
            ring: None,
            words: words.cast(),
            bytes,
            base: 0,
            peers: Vec::with_capacity(SLOTS),
            server: SocketAddrV4::new(address, 0),
            start: [0; 2],
            hz,
            path,
            extra: 0,
        });
        // SAFETY: enable and prefault exactly the event pages before the first
        // clock pair. The last page stays mapped with PROT_NONE.
        if unsafe { libc::mprotect(words, bytes, libc::PROT_READ | libc::PROT_WRITE) } != 0
            || unsafe { libc::madvise(words, bytes, libc::MADV_POPULATE_WRITE) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let (cursor, ring) = match ring_cpu {
            Some(cpu) => {
                let r = start_ring(cpu, stream.words)?;
                let ptr = r.0;
                stream.ring = Some(r);
                (std::ptr::null_mut(), ptr)
            }
            None => (stream.words, std::ptr::null_mut()),
        };
        stream.start = clocks()?;
        if !ring.is_null() {
            set_dpdk(ring, std::ptr::null_mut());
        }
        Ok(Self {
            cursor,
            ring,
            stream: Some(stream),
            ..Self::default()
        })
    }

    #[cfg(test)]
    fn new(hz: u64, address: Ipv4Addr, path: PathBuf) -> io::Result<Self> {
        Self::open(hz, address, path, BYTES, None)
    }

    pub fn accept(&mut self, fd: usize, local: SocketAddrV4, peer: SocketAddrV4) {
        let Some(s) = &mut self.stream else { return };
        if s.peers.is_empty() {
            s.base = fd;
            s.server.set_port(local.port());
        }
        assert_eq!(local, s.server, "poll-record: unexpected server endpoint");
        assert!(
            !peer.ip().is_unspecified() && peer.port() != 0,
            "poll-record: invalid peer {peer}"
        );
        assert!(s.peers.len() < SLOTS, "poll-record: accept slots exhausted");
        // Retain every peer through close. A reused fd would alias an earlier slot.
        assert_eq!(fd, s.base + s.peers.len(), "poll-record: fd gap or reuse");
        s.peers.push(endpoint(peer));
    }

    #[inline(always)]
    pub fn recording(&self) -> bool {
        !self.cursor.is_null()
    }

    #[inline(always)]
    pub fn round(&mut self, now: u64, received: usize) {
        if !self.cursor.is_null() {
            self.append(|| now, 0, 0, received);
        } else if !self.ring.is_null() {
            self.ring_mark(Sub::RxEnd, 0);
        }
    }
    #[inline(always)]
    pub fn read(&mut self, now: impl FnOnce() -> u64, fd: usize, total: usize) {
        if !self.cursor.is_null() {
            if total != 0 {
                self.append(now, 1, fd, total);
            }
        } else if !self.ring.is_null() {
            self.ring_io(1, fd, total);
        }
    }
    #[inline(always)]
    pub fn write(&mut self, now: u64, fd: usize, total: usize) {
        if !self.cursor.is_null() {
            self.append(|| now, 2, fd, total);
        } else if !self.ring.is_null() {
            assert!(
                total < (1 << 24),
                "poll-record: WRITE_OUT bytes {total} exceed 24 bits"
            );
            self.ring_mark(Sub::WriteOut, total as u32);
        }
    }
    #[inline(always)]
    pub(crate) fn ring_io(&mut self, kind: u32, fd: usize, count: usize) {
        if self.ring.is_null() {
            return;
        }
        assert!(
            count < (1 << 20),
            "poll-record: io count {count} exceeds 20 bits"
        );
        ring_write(
            self.ring,
            kind | (((fd & (SLOTS - 1)) as u32) << 2) | ((count as u32) << 12),
        );
    }
    #[inline(always)]
    pub(crate) fn ring_mark(&mut self, sub: Sub, arg: u32) {
        if self.ring.is_null() {
            return;
        }
        assert!(
            arg < (1 << 24),
            "poll-record: mark arg {arg} exceeds 24 bits"
        );
        ring_write(self.ring, 3 | ((sub as u32) << 2) | (arg << 8));
    }
    #[inline(always)]
    pub fn epoll<const EMPTY: bool>(&mut self) {
        // SAFETY: sole producer on the owner thread; ring stays valid until finish().
        if !self.ring.is_null() && unsafe { (*self.ring).next } != self.last_empty {
            self.ring_mark(
                if EMPTY { Sub::Empty } else { Sub::Request },
                if EMPTY { 0 } else { 1 << 11 },
            );
            if EMPTY {
                self.last_empty = unsafe { (*self.ring).next };
            }
        }
    }

    #[inline(always)]
    fn append(&mut self, now: impl FnOnce() -> u64, kind: u64, fd: usize, count: usize) {
        if !self.recording() {
            return;
        }
        let slot = fd & (SLOTS - 1);
        let word = now() as u32 as u64 | kind << 32 | (slot as u64) << 34 | (count as u64) << 44;
        // SAFETY: one owner advances by one aligned word per store. At capacity
        // the x86 store faults on the mapped guard before the cursor advances.
        // No Rust store requires a writable pointer into the guard.
        unsafe {
            core::arch::asm!(
                "mov [{}], {}",
                in(reg) self.cursor,
                in(reg) word,
                options(nostack, preserves_flags),
            );
        }
        self.cursor = self.cursor.wrapping_add(1);
    }

    fn recorded(&self) -> Option<(&Stream, &[u64])> {
        let s = self.stream.as_deref()?;
        // SAFETY: the cursor follows exactly the initialized prefix of this
        // mapping. Borrowing the recorder prevents another append or unmap.
        let words = unsafe {
            std::slice::from_raw_parts(s.words, self.cursor.offset_from_unsigned(s.words))
        };
        Some((s, words))
    }

    pub fn finish(&mut self, received: u64) -> io::Result<()> {
        if let Some((bt, hz)) = self.burst_times.take() {
            set_dpdk(std::ptr::null_mut(), std::ptr::null_mut());
            let bt = unsafe { Box::from_raw(bt) }; // SAFETY: C pointer cleared on sole owner thread.
            let mut frames = 0u64;
            for (n, (b, t)) in bt.bursts.iter().zip(&bt.ticks).enumerate() {
                if *b == 0 {
                    continue;
                }
                eprintln!("ntcp: burst-times frames={n} bursts={b} ticks={t}");
                frames += n as u64 * b;
            }
            // From an empty poll's start to the next one's, this mode's own two clock reads included. The last: 4096 or more.
            for (i, c) in bt.empty_gaps.iter().enumerate().filter(|&(_, &c)| c != 0) {
                eprintln!("ntcp: burst-times empty_gap_from={} count={c}", 16 * i);
            }
            eprintln!("ntcp: burst-times tsc_hz={hz} frames={frames} received={received}");
            return (frames == received).then_some(()).ok_or_else(|| {
                io::Error::other(format!(
                    "burst-times frames {frames} != received {received}"
                ))
            });
        }
        if let Some(s) = self.stream.as_mut()
            && let Some((ring, handle)) = s.ring.take()
        {
            let (stats, expected) = stop_ring(ring, handle);
            self.ring = std::ptr::null_mut();
            let stop = clocks()?;
            assert!(
                stats.written <= s.bytes / size_of::<u64>(),
                "poll-record: ring wrote past mapping"
            );
            let words = unsafe { std::slice::from_raw_parts(s.words, stats.written) }; // SAFETY: poll thread exited.
            return s
                .validate(words, stop, received, Some((expected, &stats)))
                .map(|_| ());
        }
        if self.cursor.is_null() {
            return Ok(());
        }
        let Some((s, words)) = self.recorded() else {
            return Ok(());
        };
        let header = s.header(words, clocks()?, received)?;
        let mut file = File::create(&s.path)?;
        let written = s.dump(&mut file, &header, words);
        // SAFETY: consume the file's sole descriptor. Drop would discard close errors.
        if unsafe { libc::close(file.into_raw_fd()) } != 0 {
            let close = io::Error::last_os_error();
            if let Err(write) = written {
                return Err(io::Error::other(format!("write: {write}, close: {close}")));
            }
            return Err(close);
        }
        written
    }
}

impl Stream {
    fn validate(
        &self,
        words: &[u64],
        stop: [u64; 2],
        received: u64,
        ring: Option<(usize, &PollStats)>,
    ) -> io::Result<u64> {
        let mut counts = [0u64; CLASSES];
        let (
            mut frames,
            mut read_bytes,
            mut write_bytes,
            mut tx_off,
            mut tx_acc,
            mut quits,
            mut unknown,
        ) = (0u64, 0, 0, 0, 0, 0, 0u64);
        for &w in words {
            match (w >> 32) & 3 {
                0 => {
                    counts[0] += 1;
                    frames += w >> 44;
                }
                1 => {
                    counts[1] += 1;
                    read_bytes += w >> 44;
                }
                2 => {
                    counts[2] += 1;
                    if ring.is_none() {
                        write_bytes += w >> 44;
                    }
                }
                3 if ring.is_none() => counts[3 + Sub::Extra as usize] += 1,
                3 => match ((w >> 34) & 63) as u32 {
                    s if s == Sub::WriteOut as u32 => {
                        counts[3 + s as usize] += 1;
                        write_bytes += w >> 40;
                    }
                    s if s == Sub::TxResult as u32 => {
                        counts[3 + s as usize] += 1;
                        tx_off += (w >> 40) & 0xff;
                        tx_acc += (w >> 48) & 0xff;
                    }
                    s if s == Sub::Quit as u32 => quits += 1,
                    s if class_name(3 + s as usize) != "unknown" => counts[3 + s as usize] += 1,
                    _ => unknown += 1,
                },
                _ => unreachable!(),
            }
        }
        let (rounds, reads, writes, extra) = (
            counts[0],
            counts[1],
            counts[2],
            counts[3 + Sub::Extra as usize],
        );
        let (slots, word_count, requests) = (
            self.peers.len() as u64,
            words.len() as u64,
            extra.checked_div(self.extra).unwrap_or(0),
        );
        let (base_marks, last_quit) = (
            word_count.saturating_sub(extra + quits),
            words.last().is_some_and(|&w| (w >> 32) as u32 == HIGH_QUIT),
        );
        let mut valid = rounds != 0
            && if ring.is_some() {
                read_bytes != 0
            } else {
                reads != 0
            }
            && writes != 0
            && extra == requests * self.extra
            && (requests != 0) == (self.extra != 0)
            && slots != 0
            && frames == received
            && self.hz != 0
            && self.start[0] <= stop[0];
        let mut suffix = String::new();
        if let Some((expected, _)) = ring {
            let c = |sub: Sub| counts[3 + sub as usize];
            valid &= c(Sub::RxEnd) != 0
                && c(Sub::RxEnd) <= rounds
                && c(Sub::ReadIn) == reads
                && c(Sub::WriteOut) == writes
                && c(Sub::TxIn) == c(Sub::TxResult)
                && c(Sub::TxResult) != 0
                && c(Sub::Serve) + c(Sub::Push) == c(Sub::Resume)
                && tx_acc != 0
                && tx_acc <= tx_off
                && quits == 1
                && last_quit
                && unknown == 0
                && words.len() == expected;
            if words.len() != expected {
                eprintln!(
                    "ntcp: poll-record: ring wrote {} words, expected {expected}",
                    words.len()
                );
            }
            suffix = format!(
                " ring=1 write_outs={} tx_results={} tx_accepted={tx_acc} tx_offered={tx_off}",
                c(Sub::WriteOut),
                c(Sub::TxResult)
            );
        }
        eprintln!(
            "ntcp: poll-record valid={valid} server={} slots={slots} words={word_count} \
             rounds={rounds} frames={frames} received={received} reads={reads} read_bytes={read_bytes} \
             writes={writes} write_bytes={write_bytes} \
             tsc_hz={} start_tsc={} SB_MARKS={:?} read_clock=return \
             SB_EXTRA_MARKS={} base_marks={base_marks} extra_marks={extra} extra_requests={requests}{suffix}",
            self.server, self.hz, self.start[0], self.path, self.extra,
        );
        if let Some((_, stats)) = ring {
            let (counted, pairs_sum, late_sum): (u64, u64, u64) = (
                word_count.saturating_sub(quits),
                stats.pairs.iter().flatten().sum(),
                stats.late.iter().flatten().sum(),
            );
            if quits == 1 && last_quit {
                assert_eq!(
                    pairs_sum,
                    counted.saturating_sub(1),
                    "poll-ring pairs count"
                );
            }
            assert!(
                late_sum <= pairs_sum && stats.longest <= late_sum,
                "poll-ring late stats"
            );
            eprintln!(
                "ntcp: poll-ring words={counted} late={late_sum} longest_late_run={}",
                stats.longest
            );
            for (a, row) in stats.pairs.iter().enumerate() {
                for (w, &p) in row.iter().enumerate().filter(|&(_, &p)| p != 0) {
                    eprintln!(
                        "ntcp: poll-ring after={} word={} pairs={p} late={}",
                        class_name(a),
                        class_name(w),
                        stats.late[a][w]
                    );
                }
            }
        }
        if !valid {
            return Err(io::Error::other("invalid poll recording"));
        }
        Ok(rounds)
    }

    fn header(&self, words: &[u64], stop: [u64; 2], received: u64) -> io::Result<[u64; 12]> {
        let rounds = self.validate(words, stop, received, None)?;
        let slots = self.peers.len() as u64;
        let words = words.len() as u64;
        Ok([
            u64::from_le_bytes(*b"SBMARKS\0"),
            3 | (1 << 32), // version 3, service start
            self.hz,
            self.start[0], // setup anchor for the low TSC words
            self.start[0],
            self.start[1],
            stop[0],
            stop[1],
            rounds,
            words,
            slots | (((self.base & (SLOTS - 1)) as u64) << 32),
            endpoint(self.server) | 1 << 48, // u16 at byte 94: reads stamped at return
        ])
    }

    fn dump(&self, out: &mut impl Write, header: &[u64; 12], words: &[u64]) -> io::Result<()> {
        for words in [&header[..], &self.peers[..], words] {
            // SAFETY: initialized u64s are contiguous little-endian bytes on x86_64.
            let bytes =
                unsafe { std::slice::from_raw_parts(words.as_ptr().cast(), size_of_val(words)) };
            out.write_all(bytes)?;
        }
        Ok(())
    }
}

#[test]
fn marks_v3_two_peers_and_a_split_get() {
    let server: SocketAddrV4 = "192.0.2.1:2117".parse().unwrap();
    let mut r = Recorder::new(3_000_000_000, *server.ip(), PathBuf::new()).unwrap();
    let first = (2u64 << 32) - 4;
    r.stream.as_mut().unwrap().start = [first - 1, 100];
    r.round(first, 3);
    r.accept(5, server, "192.0.2.2:4660".parse().unwrap());
    r.accept(6, server, "192.0.2.3:4661".parse().unwrap());
    r.read(|| first + 1, 5, 27);
    r.write(first + 2, 5, 9);
    r.read(|| first + 3, 6, 27);
    r.write(first + 4, 6, 9);
    r.round(first + 5, 2);
    r.read(|| first + 6, 5, 7);
    r.read(|| first + 7, 5, 12);
    r.write(first + 8, 5, 69);
    r.read(|| first + 9, 6, 85);
    r.write(first + 10, 6, 4);

    let mut data = Vec::new();
    let (stream, words) = r.recorded().unwrap();
    let header = stream.header(words, [first + 11, 200], 5).unwrap();
    stream.dump(&mut data, &header, words).unwrap();
    assert_eq!(&data[..8], b"SBMARKS\0");
    let word = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
    let fields = data[8..88].chunks_exact(8).map(word).collect::<Vec<_>>();
    assert_eq!(fields[..3], [0x100000003, 3_000_000_000, first - 1]);
    assert_eq!(fields[3..7], [first - 1, 100, first + 11, 200]);
    assert_eq!(fields[7..], [2, 11, 2 | (5 << 32)]);
    let base = fields[9] >> 32;
    assert_eq!(
        &data[88..112],
        b"\xc0\x00\x02\x01\x08\x45\x01\0\xc0\x00\x02\x02\x12\x34\0\0\xc0\x00\x02\x03\x12\x35\0\0"
    );
    assert_eq!(data.len(), 112 + 11 * 8);
    let mut requests = Vec::new();
    let mut read = [0u64; 2];
    for (i, w) in data[112..].chunks_exact(8).map(word).enumerate() {
        assert_eq!(w as u32, (first + i as u64) as u32);
        let (fd, count) = (w >> 34 & 1023, w >> 44);
        let slot = fd.wrapping_sub(base) & 1023;
        match w >> 32 & 3 {
            0 => assert_eq!((fd, count), (0, if i == 0 { 3 } else { 2 })),
            1 => read[slot as usize] += count,
            2 => requests.push((slot, std::mem::take(&mut read[slot as usize]), count)),
            _ => panic!("invalid kind"),
        }
    }
    // The first GET and REPLACE after each handshake have a one-byte sequence number.
    assert_eq!(requests, [(0, 27, 9), (1, 27, 9), (0, 19, 69), (1, 85, 4)]);
}

#[cfg(test)]
fn test_poll_cpu() -> usize {
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) },
        0
    );
    let mut cpus = (0..libc::CPU_SETSIZE as usize).filter(|&c| unsafe { libc::CPU_ISSET(c, &set) });
    let first = cpus.next().expect("no allowed CPU");
    cpus.next().unwrap_or(first)
}

#[test]
fn ring_loses_no_word_over_three_laps() {
    let (laps, server): (usize, SocketAddrV4) = (3 * RING_WORDS, "192.0.2.1:2117".parse().unwrap());
    let mut r = Recorder::open(
        crate::owner::tsc_hz(),
        *server.ip(),
        PathBuf::from("/dev/null"),
        ((laps + 1) * 8).next_multiple_of(PAGE),
        Some(test_poll_cpu()),
    )
    .unwrap();
    r.accept(5, server, "192.0.2.2:4660".parse().unwrap());
    let sub = |s: Sub, a: u32| 3 | ((s as u32) << 2) | (a << 8);
    let (tx, mut frames) = (sub(Sub::TxResult, 2 | (1 << 8)), 0u64);
    for k in 0..(laps / 16) {
        let n = (k % 7 + 1) as u32;
        frames += u64::from(n);
        r.epoll::<false>();
        r.epoll::<true>();
        r.epoll::<true>();
        r.epoll::<false>(); // dedup after EMPTY
        ring_write(r.ring, n << 12);
        r.round(123, n as usize);
        for b in [16, 0] {
            r.ring_mark(Sub::ReadIn, 0);
            r.read(|| panic!("clock"), 5, b);
        }
        r.ring_io(2, 5, 0);
        r.ring_mark(Sub::Serve, 0);
        r.ring_mark(Sub::Resume, 0);
        r.ring_mark(Sub::Push, 0);
        ring_write(r.ring, sub(Sub::TxIn, 0));
        ring_write(r.ring, tx);
        r.ring_mark(Sub::Resume, 0);
        r.write(0, 5, 32);
        if (k + 1) % (RING_WORDS / 256) == 0 {
            thread::sleep(std::time::Duration::from_millis(2));
        }
    }
    let s = r.stream.as_mut().unwrap();
    let (ring, handle) = s.ring.take().unwrap();
    let (stats, expected) = stop_ring(ring, handle);
    r.ring = std::ptr::null_mut();
    assert_eq!((stats.written, expected), (laps + 1, laps + 1));
    let words = unsafe { std::slice::from_raw_parts(s.words, stats.written) };
    let tail = [
        sub(Sub::RxEnd, 0),
        sub(Sub::ReadIn, 0),
        1 | (5 << 2) | (16 << 12),
        sub(Sub::ReadIn, 0),
        1 | (5 << 2),
        2 | (5 << 2),
        sub(Sub::Serve, 0),
        sub(Sub::Resume, 0),
        sub(Sub::Push, 0),
        sub(Sub::TxIn, 0),
        tx,
        sub(Sub::Resume, 0),
        sub(Sub::WriteOut, 32),
    ];
    for (k, chunk) in words[..laps].chunks_exact(16).enumerate() {
        let head = [
            sub(Sub::Request, 1 << 11),
            sub(Sub::Empty, 0),
            ((k % 7 + 1) as u32) << 12,
        ];
        assert!(
            chunk
                .iter()
                .zip(head.iter().chain(&tail))
                .all(|(&w, &h)| (w >> 32) as u32 == h)
        );
    }
    assert_eq!((words[laps] >> 32) as u32, HIGH_QUIT);
    assert!(
        words
            .windows(2)
            .all(|p| (p[1] as u32).wrapping_sub(p[0] as u32) < (1 << 31))
    );
    assert!(
        s.validate(words, clocks().unwrap(), frames, Some((expected, &stats)))
            .is_ok()
    );
}

#[test]
fn ring_lap_is_noticed() {
    let mut buf: Vec<u64> = (0..RING_WORDS as u64).collect();
    let mut ring = MarkRing {
        words: buf.as_mut_ptr(),
        next: RING_FIRST,
        refused: 0,
    };
    for _ in 0..=RING_WORDS {
        ring_write(&mut ring, 1 << 12);
    }
    let mut out = [0u64; 4];
    assert_eq!(
        poll_ring(buf.as_ptr().cast::<AtomicU64>(), out.as_mut_ptr()).err(),
        Some((RING_FIRST, RING_FIRST + RING_WORDS as u32))
    );
}

#[test]
fn ring_spaced_word_is_not_late() {
    let server: SocketAddrV4 = "192.0.2.1:2117".parse().unwrap();
    let mut r = Recorder::open(
        1,
        *server.ip(),
        PathBuf::from("/dev/null"),
        PAGE,
        Some(test_poll_cpu()),
    )
    .unwrap();
    r.ring_mark(Sub::ReadIn, 0);
    // Seen and timed, then long enough for a poll thread that lost its CPU to look again.
    let words = r.stream.as_ref().unwrap().words;
    while unsafe { words.read_volatile() } == 0 {
        std::hint::spin_loop();
    }
    thread::sleep(std::time::Duration::from_millis(50));
    r.read(|| panic!("clock"), 5, 16);
    let (ring, handle) = r.stream.as_mut().unwrap().ring.take().unwrap();
    let (stats, expected) = stop_ring(ring, handle);
    r.ring = std::ptr::null_mut();
    assert_eq!(
        (
            stats.written,
            expected,
            stats.longest,
            stats.pairs[4][1],
            stats.late[4][1]
        ),
        (3, 3, 0, 1, 0)
    );
    let mut buf: Vec<u64> = (0..RING_WORDS as u64).collect();
    let mut ring = MarkRing {
        words: buf.as_mut_ptr(),
        next: RING_FIRST,
        refused: 0,
    };
    for h in [
        3 | ((Sub::ReadIn as u32) << 2),
        1 | (5 << 2) | (16 << 12),
        2 | (5 << 2),
        HIGH_QUIT,
    ] {
        ring_write(&mut ring, h);
    }
    let mut out = [0u64; 4];
    let s = poll_ring(buf.as_ptr().cast::<AtomicU64>(), out.as_mut_ptr()).unwrap();
    assert_eq!(
        (s.written, s.longest, s.late[4][1], s.late[1][2]),
        (4, 2, 1, 1)
    );
}

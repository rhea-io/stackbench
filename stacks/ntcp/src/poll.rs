//! SBMARKS v3: the sole DPDK owner's productive receive drives and positive I/O calls,
//! recorded into the file SB_MARKS names. Without SB_MARKS nothing is mapped or written.
//! A drive and a write are stamped as they start, a read as it returns bytes.
//!
//! SB_EXTRA_MARKS (0, 2, 4 or 8; default 0) has the application add that many
//! marks of kind 3 per request (ntcp_mux_extra_marks), to measure what a mark
//! costs. Such a recording can only be discarded: SB_MARKS must be /dev/null.
//!
//! SB_MARK_STRETCH=<set>,<accept_us>,<tail_us>,<every_us>,<seed> (set: none, least or all;
//! with SB_MARKS=<file>, without SB_EXTRA_MARKS) writes words only during stretches of
//! accept_us + tail_us, into an SBTRIAL file (`stretch_header`). Their planned begins are
//! every_us apart from the first on, which is random within every_us of the start (seed 0:
//! the TSC). Only a service of epoll_wait begins or ends one. `none` writes no words.
//!
//! SB_MARKS_HUGE=1 (with SB_MARKS) maps the mark buffer on 2 MiB transparent huge pages,
//! prints AnonHugePages from /proc/self/smaps, and fails if the whole buffer is not huge.
//! SB_MARKS_NT=1 (with SB_MARKS_HUGE=1, without SB_MARK_STRETCH or nonzero SB_EXTRA_MARKS)
//! stages 8 words in one 64-byte line and streams each full line out with non-temporal stores.
//!
//! SB_BURST_TIMES=1 (without SB_MARKS) prints per-burst-size RDTSC totals.

use crate::owner::tsc;
use std::fs::File;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::IntoRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicPtr;

const PAGE: usize = 4096; // Linux x86_64
const HUGE_PAGE: usize = 2 << 20; // Linux x86_64 2 MiB transparent huge page
// 8 GiB, whatever SB_EXTRA_MARKS: 97.6M requests of 3 + 8 marks, 101 s at 957,938/s.
const BYTES: usize = if cfg!(test) { PAGE } else { 8 << 30 };
const SLOTS: usize = 1 << 10;
/// Three hours of stretches 42 ms apart, 10 MiB.
const STRETCH_CAP: usize = if cfg!(test) { 64 } else { 1 << 18 };

/// What `Recorder::cursor` points to where nothing is recorded: null for ever. So every mark
/// takes the same path without SB_MARKS as outside a stretch.
static NO_WORDS: AtomicPtr<u64> = AtomicPtr::new(std::ptr::null_mut());

const CLASSES: usize = 3 + 21;
const EMPTY_HIGH: u32 = 3 | ((Sub::Empty as u32) << 2);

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
    Stretch = 20,
}

const CLASS_NAMES: [&str; CLASSES] = [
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
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "stretch",
];

fn class_name(c: usize) -> &'static str {
    CLASS_NAMES
        .get(c)
        .copied()
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
enum Mode {
    #[default]
    Off = 0,
    Marks = 1,
    None = 2,
    Least = 3,
    All = 4,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
enum StretchSet {
    None = 0,
    Least = 1,
    All = 2,
}

impl StretchSet {
    fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Least => "least",
            Self::All => "all",
        }
    }

    fn mode(self) -> Mode {
        match self {
            Self::None => Mode::None,
            Self::Least => Mode::Least,
            Self::All => Mode::All,
        }
    }
}

/// One stretch in the SBTRIAL file: 5 u64s.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct StretchRecord {
    planned: u64,
    begin: u64,
    end: u64,
    first_word: u64,
    words: u64,
}

#[derive(Clone, Copy)]
struct StretchConfig {
    set: StretchSet,
    accept_us: u64,
    tail_us: u64,
    every_us: u64,
    seed: u64,
}

struct Stretch {
    set: StretchSet,
    accept_ticks: u64,
    tail_ticks: u64,
    every_us: u64,
    seed: u64,
    hz: u64,
    /// The first planned begin.
    first: u64,
    /// The planned begin to use next, counted from the first.
    next: u64,
    /// Whether epoll_wait has run a service. The planned begins before it couldn't be used.
    waited: bool,
    before_first_wait: u64,
    /// Planned begins that passed unused or found a stretch still open.
    missed: u64,
    /// Full capacity from the start, every page touched.
    records: Vec<StretchRecord>,
    /// Word index past the last completed stretch (next stretch's first word).
    committed_words: usize,
    /// Planned and actual begin of the stretch that is open, if any.
    open: Option<[u64; 2]>,
}

impl Stretch {
    /// Planned begin `k`, each from the first, so that no rounding adds up.
    fn planned(&self, k: u64) -> u64 {
        let ticks = u128::from(k) * u128::from(self.every_us) * u128::from(self.hz) / 1_000_000;
        self.first + ticks as u64
    }
}

/// A number below `limit`, each as likely, from `seed` (splitmix64's first).
fn random_below(seed: u64, limit: u64) -> u64 {
    let mut x = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    ((u128::from(x) * u128::from(limit)) >> 64) as u64
}

#[repr(C)]
struct BurstTimes {
    bursts: [u64; 65],
    ticks: [u64; 65],
    empty_gaps: [u64; 257],
    empty_start: u64,
}

#[cfg(all(feature = "dpdk", not(test)))]
fn set_dpdk(cursor: *mut *mut u64, tx_in: bool, times: *mut BurstTimes) {
    unsafe extern "C" {
        static mut ntcp_dpdk_mark_cursor: *mut *mut u64;
        static mut ntcp_dpdk_mark_tx_in: libc::c_int;
        static mut ntcp_dpdk_burst_times: *mut BurstTimes;
    }
    // SAFETY: one DPDK owner per process; set before the first poll and cleared after the last.
    unsafe {
        (&raw mut ntcp_dpdk_mark_cursor).write(cursor);
        (&raw mut ntcp_dpdk_mark_tx_in).write(libc::c_int::from(tx_in));
        (&raw mut ntcp_dpdk_burst_times).write(times);
    }
}
#[cfg(not(all(feature = "dpdk", not(test))))]
fn set_dpdk(_: *mut *mut u64, _: bool, _: *mut BurstTimes) {}

fn parse_stretch(value: &str) -> io::Result<StretchConfig> {
    let mut parts = value.split(',');
    let set = match parts.next() {
        Some("none") => StretchSet::None,
        Some("least") => StretchSet::Least,
        Some("all") => StretchSet::All,
        _ => {
            let why = format!("SB_MARK_STRETCH={value:?}: set must be none, least or all");
            return Err(io::Error::other(why));
        }
    };
    let mut next_pos = |name: &str| -> io::Result<u64> {
        let Some(s) = parts.next() else {
            return Err(io::Error::other(format!(
                "SB_MARK_STRETCH={value:?}: missing {name}"
            )));
        };
        let valid = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        // Only the seed may be 0: then the TSC is it.
        if valid
            && let Ok(n) = s.parse::<u64>()
            && (n > 0 || name == "seed")
        {
            return Ok(n);
        }
        let why = format!("SB_MARK_STRETCH={value:?}: {name} is {s:?}, not a positive integer");
        Err(io::Error::other(why))
    };
    let accept_us = next_pos("accept_us")?;
    let tail_us = next_pos("tail_us")?;
    let every_us = next_pos("every_us")?;
    let seed = next_pos("seed")?;
    if parts.next().is_some() {
        let why = format!("SB_MARK_STRETCH={value:?}: expected 5 comma-separated fields");
        return Err(io::Error::other(why));
    }
    if accept_us
        .checked_add(tail_us)
        .is_none_or(|length| every_us <= length)
    {
        let why = format!("SB_MARK_STRETCH={value:?}: every_us must exceed accept_us + tail_us");
        return Err(io::Error::other(why));
    }
    Ok(StretchConfig {
        set,
        accept_us,
        tail_us,
        every_us,
        seed,
    })
}

fn us_to_ticks(us: u64, hz: u64) -> io::Result<u64> {
    u64::try_from(u128::from(us) * u128::from(hz) / 1_000_000)
        .map_err(|_| io::Error::other(format!("SB_MARK_STRETCH: {us} us overflows TSC ticks")))
}

struct Mapping {
    words: *mut u64,
    base: *mut libc::c_void,
    len: usize,
}

fn parse_smaps_anon_huge_kb(smaps: &str, start: usize, len: usize) -> io::Result<usize> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| io::Error::other("smaps range overflow"))?;
    let mut in_range = false;
    let mut covered = 0usize;
    let mut anon_huge_kb = 0usize;
    let mut seen_field = false;
    for line in smaps.lines() {
        if let Some((range, _)) = line.split_once(' ')
            && let Some((lo, hi)) = range.split_once('-')
            && let (Ok(vma_start), Ok(vma_end)) =
                (usize::from_str_radix(lo, 16), usize::from_str_radix(hi, 16))
        {
            if vma_start < end && vma_end > start {
                if vma_start < start || vma_end > end {
                    return Err(io::Error::other(format!(
                        "smaps VMA {vma_start:#x}-{vma_end:#x} extends outside {start:#x}-{end:#x}"
                    )));
                }
                covered += vma_end - vma_start;
                in_range = true;
            } else {
                in_range = false;
            }
            continue;
        }
        if in_range && let Some(rest) = line.strip_prefix("AnonHugePages:") {
            let mut parts = rest.split_whitespace();
            let kb = parts
                .next()
                .ok_or_else(|| io::Error::other("smaps: missing AnonHugePages value"))?
                .parse::<usize>()
                .map_err(|e| io::Error::other(format!("smaps: invalid AnonHugePages: {e}")))?;
            if parts.next() != Some("kB") {
                return Err(io::Error::other("smaps: AnonHugePages unit is not kB"));
            }
            anon_huge_kb += kb;
            seen_field = true;
        }
    }
    if covered != len {
        return Err(io::Error::other(format!(
            "smaps covered {covered} of {len} bytes at {start:#x}"
        )));
    }
    if !seen_field {
        return Err(io::Error::other(format!(
            "smaps had no AnonHugePages for {start:#x}-{end:#x}"
        )));
    }
    Ok(anon_huge_kb)
}

fn map_prefaulted(bytes: usize, huge: bool) -> io::Result<Mapping> {
    if !huge {
        let total = bytes + PAGE;
        // SAFETY: private anonymous mapping; PROT_NONE until mprotect enables `bytes`.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: enable and prefault exactly `bytes`; trailing guard page stays PROT_NONE.
        if unsafe { libc::mprotect(ptr, bytes, libc::PROT_READ | libc::PROT_WRITE) } != 0
            || unsafe { libc::madvise(ptr, bytes, libc::MADV_POPULATE_WRITE) } != 0
        {
            let err = io::Error::last_os_error();
            let _ = unsafe { libc::munmap(ptr, total) };
            return Err(err);
        }
        return Ok(Mapping {
            words: ptr.cast(),
            base: ptr,
            len: total,
        });
    }
    if bytes == 0 || bytes % HUGE_PAGE != 0 {
        return Err(io::Error::other(format!(
            "SB_MARKS_HUGE=1: buffer size {bytes} is not a positive multiple of {HUGE_PAGE}"
        )));
    }
    // Over-allocate so [aligned, aligned + bytes) is 2 MiB-aligned with one PROT_NONE
    // guard page on each side (preventing VMA merges and catching buffer overflow).
    let reserve = bytes
        .checked_add(HUGE_PAGE + PAGE)
        .ok_or_else(|| io::Error::other("SB_MARKS_HUGE=1: mapping size overflow"))?;
    // SAFETY: private anonymous PROT_NONE reservation.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            reserve,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    let raw = ptr as usize;
    let aligned = (raw + PAGE + HUGE_PAGE - 1) & !(HUGE_PAGE - 1);
    let guard_start = aligned - PAGE;
    let guard_end = aligned + bytes + PAGE;
    let lead = guard_start - raw;
    let trail = (raw + reserve) - guard_end;
    let kept_len = bytes + 2 * PAGE;
    // SAFETY: trim slack outside [guard_start, guard_end) inside our reservation.
    if (lead > 0 && unsafe { libc::munmap(ptr, lead) } != 0)
        || (trail > 0 && unsafe { libc::munmap(guard_end as *mut libc::c_void, trail) } != 0)
    {
        let err = io::Error::last_os_error();
        let _ = unsafe { libc::munmap(ptr, reserve) };
        return Err(err);
    }
    let base = guard_start as *mut libc::c_void;
    let data = aligned as *mut libc::c_void;
    // SAFETY: enable, request 2 MiB THP, and prefault [aligned, aligned + bytes).
    if unsafe { libc::mprotect(data, bytes, libc::PROT_READ | libc::PROT_WRITE) } != 0
        || unsafe { libc::madvise(data, bytes, libc::MADV_HUGEPAGE) } != 0
        || unsafe { libc::madvise(data, bytes, libc::MADV_POPULATE_WRITE) } != 0
    {
        let err = io::Error::last_os_error();
        let _ = unsafe { libc::munmap(base, kept_len) };
        return Err(err);
    }
    let smaps = match std::fs::read_to_string("/proc/self/smaps")
        .and_then(|s| parse_smaps_anon_huge_kb(&s, aligned, bytes))
    {
        Ok(kb) => kb,
        Err(err) => {
            let _ = unsafe { libc::munmap(base, kept_len) };
            return Err(err);
        }
    };
    let expected_kb = bytes / 1024;
    let huge_ok = smaps == expected_kb;
    eprintln!(
        "ntcp: poll-record hugepages={huge_ok} anon_huge_pages_kb={smaps} expected_kb={expected_kb}"
    );
    if !huge_ok {
        let _ = unsafe { libc::munmap(base, kept_len) };
        return Err(io::Error::other(format!(
            "SB_MARKS_HUGE=1: AnonHugePages is {smaps} kB, expected {expected_kb} kB"
        )));
    }
    Ok(Mapping {
        words: aligned as *mut u64,
        base,
        len: kept_len,
    })
}

#[inline(always)]
fn io_word(now: u64, kind: u64, fd: usize, count: usize) -> u64 {
    assert!(
        count < (1 << 20),
        "poll-record: io count {count} exceeds 20 bits"
    );
    let slot = fd & (SLOTS - 1);
    now as u32 as u64 | kind << 32 | (slot as u64) << 34 | (count as u64) << 44
}

#[inline(always)]
fn mark_word(now: u64, sub: Sub, arg: u32) -> u64 {
    assert!(
        arg < (1 << 24),
        "poll-record: mark arg {arg} exceeds 24 bits"
    );
    now as u32 as u64 | 3u64 << 32 | (sub as u64) << 34 | u64::from(arg) << 40
}

#[inline(always)]
unsafe fn store_word(at: *mut u64, word: u64) {
    // SAFETY: one owner advances by one aligned word per store. At capacity the
    // x86 store faults on the mapped guard page before the cursor advances.
    unsafe {
        core::arch::asm!(
            "mov [{}], {}",
            in(reg) at,
            in(reg) word,
            options(nostack, preserves_flags),
        );
    }
}

#[repr(C, align(64))]
struct NtStage([u64; 8]);

#[inline(always)]
unsafe fn stream_line(to: *mut u64, from: *const u64) {
    // SAFETY: `from` is 64-byte aligned (`NtStage`), `to` is 64-byte aligned
    // (2 MiB-aligned mapping + multiples of 8 u64s, or trailing PROT_NONE guard page).
    // On AVX targets (e.g. Broadwell), use VEX-encoded 128-bit `vmovntdq` rather than
    // Rust's `_mm_stream_si128`, which emits legacy SSE `movntdq` and would stall on
    // AVX-SSE transitions in a binary that uses YMM registers.
    #[cfg(target_feature = "avx")]
    unsafe {
        core::arch::asm!(
            "vmovdqa {t0}, [{from}]",
            "vmovdqa {t1}, [{from} + 16]",
            "vmovdqa {t2}, [{from} + 32]",
            "vmovdqa {t3}, [{from} + 48]",
            "vmovntdq [{to}], {t0}",
            "vmovntdq [{to} + 16], {t1}",
            "vmovntdq [{to} + 32], {t2}",
            "vmovntdq [{to} + 48], {t3}",
            from = in(reg) from,
            to = in(reg) to,
            t0 = out(xmm_reg) _,
            t1 = out(xmm_reg) _,
            t2 = out(xmm_reg) _,
            t3 = out(xmm_reg) _,
            options(nostack, preserves_flags),
        );
    }
    #[cfg(not(target_feature = "avx"))]
    unsafe {
        use core::arch::x86_64::{__m128i, _mm_load_si128, _mm_stream_si128};
        let src = from.cast::<__m128i>();
        let dst = to.cast::<__m128i>();
        let v0 = _mm_load_si128(src);
        let v1 = _mm_load_si128(src.add(1));
        let v2 = _mm_load_si128(src.add(2));
        let v3 = _mm_load_si128(src.add(3));
        _mm_stream_si128(dst, v0);
        _mm_stream_si128(dst.add(1), v1);
        _mm_stream_si128(dst.add(2), v2);
        _mm_stream_si128(dst.add(3), v3);
    }
}

fn write_file(path: &Path, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
    let mut file = File::create(path)?;
    let written = write(&mut file);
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

/// Off by default: switch_at is u64::MAX, NO_WORDS for a cursor and no stream.
pub struct Recorder {
    /// TSC at which epoll_wait's service() begins or ends a stretch; u64::MAX otherwise.
    pub(crate) switch_at: u64,
    /// Points to the cursor, which is null outside a stretch, always in `none` and without
    /// SB_MARKS. A cell of its own on the heap: ntcp-io-dpdk and mtd advance it too, during
    /// and between calls, and its address never changes. Never null itself.
    cursor: *mut *mut u64,
    /// Points to `Stream::nt_stage` when SB_MARKS_NT=1; null otherwise.
    nt_stage: *mut u64,
    mode: Mode,
    nt_len: u8,
    stream: Option<Box<Stream>>,
    burst_times: Option<(*mut BurstTimes, u64)>,
}

impl Default for Recorder {
    fn default() -> Self {
        Self {
            switch_at: u64::MAX,
            cursor: NO_WORDS.as_ptr(),
            nt_stage: std::ptr::null_mut(),
            mode: Mode::Off,
            nt_len: 0,
            stream: None,
            burst_times: None,
        }
    }
}

struct Stream {
    cursor: *mut *mut u64,
    _nt_stage: Option<Box<NtStage>>,
    stretch: Option<Stretch>,
    words: *mut u64,
    map_base: *mut libc::c_void,
    map_len: usize,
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
        if self.stretch.is_some() {
            set_dpdk(std::ptr::null_mut(), false, std::ptr::null_mut());
        }
        if !self.cursor.is_null() {
            // SAFETY: C pointer cleared above (or never set); came from Box::into_raw.
            drop(unsafe { Box::from_raw(self.cursor) });
        }
        // SAFETY: this stream owns the whole mapping, including guard page(s).
        let result = unsafe { libc::munmap(self.map_base, self.map_len) };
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
        let extra_present = std::env::var_os("SB_EXTRA_MARKS").is_some();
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
        let stretch = match std::env::var("SB_MARK_STRETCH") {
            Err(std::env::VarError::NotPresent) => None,
            Ok(v) => Some(parse_stretch(&v)?),
            Err(e) => return Err(io::Error::other(format!("SB_MARK_STRETCH: {e}"))),
        };
        let burst_times = match std::env::var("SB_BURST_TIMES").as_deref() {
            Err(std::env::VarError::NotPresent) => false,
            Ok("1") => true,
            other => {
                let why = format!("SB_BURST_TIMES is {other:?}, not 1");
                return Err(io::Error::other(why));
            }
        };
        let huge = match std::env::var("SB_MARKS_HUGE").as_deref() {
            Err(std::env::VarError::NotPresent) => false,
            Ok("1") => true,
            other => {
                let why = format!("SB_MARKS_HUGE is {other:?}, not 1");
                return Err(io::Error::other(why));
            }
        };
        let nt = match std::env::var("SB_MARKS_NT").as_deref() {
            Err(std::env::VarError::NotPresent) => false,
            Ok("1") => true,
            other => {
                let why = format!("SB_MARKS_NT is {other:?}, not 1");
                return Err(io::Error::other(why));
            }
        };
        let path = std::env::var_os("SB_MARKS");
        if burst_times && path.is_some() {
            let why = format!("SB_BURST_TIMES=1 cannot be used with SB_MARKS={path:?}");
            return Err(io::Error::other(why));
        }
        if huge && path.is_none() {
            let why = "SB_MARKS_HUGE=1 needs SB_MARKS";
            return Err(io::Error::other(why));
        }
        if nt && !huge {
            let why = "SB_MARKS_NT=1 needs SB_MARKS_HUGE=1";
            return Err(io::Error::other(why));
        }
        if nt && stretch.is_some() {
            let why = "SB_MARKS_NT=1 cannot be used with SB_MARK_STRETCH";
            return Err(io::Error::other(why));
        }
        if nt && extra != 0 {
            let why = format!("SB_MARKS_NT=1 requires SB_EXTRA_MARKS=0, not {extra}");
            return Err(io::Error::other(why));
        }
        if stretch.is_some() && burst_times {
            let why = "SB_MARK_STRETCH cannot be used with SB_BURST_TIMES=1";
            return Err(io::Error::other(why));
        }
        if stretch.is_some() && extra_present {
            let why = "SB_MARK_STRETCH cannot be used with SB_EXTRA_MARKS";
            return Err(io::Error::other(why));
        }
        if stretch.is_some() && path.as_deref().is_none_or(|p| p.is_empty()) {
            let why = "SB_MARK_STRETCH needs SB_MARKS=<file>";
            return Err(io::Error::other(why));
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
            set_dpdk(std::ptr::null_mut(), false, bt);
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
        let mut recorder = Self::open(hz, config.address, path.into(), BYTES, stretch, huge, nt)?;
        recorder.stream.as_mut().expect("a new recording").extra = extra;
        Ok(recorder)
    }

    /// SB_EXTRA_MARKS, 0 while not recording.
    pub fn extra(&self) -> u64 {
        self.stream.as_deref().map_or(0, |s| s.extra)
    }

    /// Where ntcp_mux_extra_marks' caller finds the cursor.
    pub fn cursor_ptr(&self) -> *mut *mut u64 {
        self.cursor
    }

    /// Where mtd finds the cursor for its REQUESTs. Null for ever without SB_MARK_STRETCH:
    /// the other recordings have none.
    pub fn stretch_cursor_ptr(&self) -> *mut *mut u64 {
        if self.mode == Mode::Marks {
            NO_WORDS.as_ptr()
        } else {
            self.cursor
        }
    }

    fn open(
        hz: u64,
        address: Ipv4Addr,
        path: PathBuf,
        bytes: usize,
        stretch_cfg: Option<StretchConfig>,
        huge: bool,
        nt: bool,
    ) -> io::Result<Self> {
        let mapping = map_prefaulted(bytes, huge)?;
        let (nt_stage_box, nt_stage) = if nt {
            let mut stage = Box::new(NtStage([0; 8]));
            let ptr = stage.0.as_mut_ptr();
            assert_eq!(
                ptr as usize % 64,
                0,
                "poll-record: NtStage not 64-byte aligned"
            );
            eprintln!("ntcp: poll-record store=nt line_bytes=64");
            (Some(stage), ptr)
        } else {
            (None, std::ptr::null_mut())
        };
        let mut stream = Box::new(Stream {
            cursor: std::ptr::null_mut(),
            _nt_stage: nt_stage_box,
            stretch: None,
            words: mapping.words,
            map_base: mapping.base,
            map_len: mapping.len,
            base: 0,
            peers: Vec::with_capacity(SLOTS),
            server: SocketAddrV4::new(address, 0),
            start: [0; 2],
            hz,
            path,
            extra: 0,
        });
        let (mode, initial_cursor) = if let Some(cfg) = stretch_cfg {
            let accept_ticks = us_to_ticks(cfg.accept_us, hz)?;
            let tail_ticks = us_to_ticks(cfg.tail_us, hz)?;
            us_to_ticks(cfg.every_us, hz)?;
            let mut records = vec![StretchRecord::default(); STRETCH_CAP];
            // Zeroed pages may not be there yet: touch each.
            for record in &mut records {
                // SAFETY: an initialized record of this vector.
                unsafe { std::ptr::write_volatile(record, StretchRecord::default()) };
            }
            records.clear();
            stream.stretch = Some(Stretch {
                set: cfg.set,
                accept_ticks,
                tail_ticks,
                every_us: cfg.every_us,
                seed: cfg.seed,
                hz,
                first: 0,
                next: 0,
                waited: false,
                before_first_wait: 0,
                missed: 0,
                records,
                committed_words: 0,
                open: None,
            });
            (cfg.set.mode(), std::ptr::null_mut())
        } else {
            (Mode::Marks, stream.words)
        };
        let cursor = Box::into_raw(Box::new(initial_cursor));
        stream.cursor = cursor;
        stream.start = clocks()?;
        let switch_at = if let Some(st) = stream.stretch.as_mut() {
            if st.seed == 0 {
                st.seed = tsc();
            }
            st.first = stream.start[0] + random_below(st.seed, us_to_ticks(st.every_us, hz)?);
            set_dpdk(cursor, st.set == StretchSet::All, std::ptr::null_mut());
            0 // The first service of an epoll_wait, whenever it comes.
        } else {
            u64::MAX
        };
        Ok(Self {
            switch_at,
            cursor,
            nt_stage,
            mode,
            nt_len: 0,
            stream: Some(stream),
            burst_times: None,
        })
    }

    #[cfg(test)]
    fn new(hz: u64, address: Ipv4Addr, path: PathBuf) -> io::Result<Self> {
        Self::open(hz, address, path, BYTES, None, false, false)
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
    fn cur(&self) -> *mut u64 {
        // SAFETY: NO_WORDS, or the heap cell that stays until Stream drops.
        unsafe { *self.cursor }
    }

    #[inline(always)]
    pub fn cursor_now(&self) -> *mut u64 {
        self.cur()
    }

    #[inline(always)]
    pub fn recording(&self) -> bool {
        !self.cur().is_null()
    }

    #[inline(always)]
    fn store_at(&mut self, cur: *mut u64, word: u64) {
        // SAFETY: `cur` is the next word slot (or the PROT_NONE guard page at capacity);
        // `self.cursor` is the live heap cell owned by Stream.
        unsafe {
            store_word(cur, word);
            *self.cursor = cur.wrapping_add(1);
        }
    }

    #[inline(always)]
    fn store_nt(&mut self, cur: *mut u64, word: u64) {
        // SAFETY: `nt_stage` points to `Stream::nt_stage` (64-byte aligned, 8 u64s);
        // `nt_len < 8`; `cur` is 64-byte aligned in the 2 MiB-aligned mapping (or at
        // the trailing PROT_NONE guard page when full, where `stream_line` faults
        // before `*self.cursor` advances).
        unsafe {
            let len = usize::from(self.nt_len);
            *self.nt_stage.add(len) = word;
            let next = len + 1;
            if next == 8 {
                stream_line(cur, self.nt_stage);
                *self.cursor = cur.wrapping_add(8);
                self.nt_len = 0;
            } else {
                self.nt_len = next as u8;
            }
        }
    }

    #[inline(always)]
    fn emit_word(&mut self, cur: *mut u64, word: u64) {
        if self.nt_stage.is_null() {
            self.store_at(cur, word);
        } else {
            self.store_nt(cur, word);
        }
    }

    fn flush_nt(&mut self) {
        if self.nt_stage.is_null() {
            return;
        }
        let cur = self.cur();
        let len = usize::from(self.nt_len);
        if !cur.is_null() && len != 0 {
            // SAFETY: `cur` is the next slot (or guard page at capacity);
            // `nt_stage[..len]` holds the remaining staged words.
            unsafe {
                for i in 0..len {
                    store_word(cur.add(i), *self.nt_stage.add(i));
                }
                *self.cursor = cur.wrapping_add(len);
            }
            self.nt_len = 0;
        }
        // SAFETY: make all prior non-temporal stores visible before reading `s.words`.
        unsafe { core::arch::x86_64::_mm_sfence() };
    }

    #[inline(always)]
    fn append_word(&mut self, word: u64) {
        let cur = self.cur();
        if !cur.is_null() {
            self.store_at(cur, word);
        }
    }

    /// Insert `word` at `before`, shifting `before..cur` up by one slot so words
    /// emitted during a nested drive or service follow the opening word in time order.
    #[inline(always)]
    fn insert_at(&mut self, before: *mut u64, word: u64) {
        let cur = self.cur();
        if cur.is_null() {
            return;
        }
        assert!(
            !before.is_null() && cur >= before,
            "poll-record: cursor moved backwards across nested call"
        );
        // SAFETY: `before..cur` are initialized words in the mapping.
        let count = unsafe { cur.offset_from_unsigned(before) };
        if count == 0 {
            self.store_at(cur, word);
            return;
        }
        // Write *cur first so a full mapping faults on the guard page before shifting.
        // SAFETY: `before..cur` are valid mapped words; `*cur` is the next slot or guard.
        unsafe {
            let last = *cur.sub(1);
            store_word(cur, last);
            for i in (1..count).rev() {
                *before.add(i) = *before.add(i - 1);
            }
            *before = word;
            *self.cursor = cur.wrapping_add(1);
        }
    }

    /// Begin or end a stretch at `now`, the start of a service of epoll_wait.
    #[cold]
    #[inline(never)]
    pub fn switch(&mut self, now: u64) {
        let s = self
            .stream
            .as_mut()
            .expect("poll-record: switch without stream");
        let st = s
            .stretch
            .as_mut()
            .expect("poll-record: switch without stretch");
        if !st.waited {
            st.waited = true;
            while st.planned(st.next) < now {
                st.next += 1;
            }
            st.before_first_wait = st.next;
            self.switch_at = st.planned(st.next);
            return;
        }
        if let Some([planned, begin]) = st.open.take() {
            let first = st.committed_words;
            if st.set != StretchSet::None {
                // SAFETY: the cursor was set as the stretch began and stays within the mapping.
                let cur = unsafe { *self.cursor };
                assert!(!cur.is_null(), "poll-record: null cursor in open stretch");
                unsafe { *self.cursor = std::ptr::null_mut() };
                st.committed_words = unsafe { cur.offset_from_unsigned(s.words) };
                assert!(
                    st.committed_words > first,
                    "poll-record: stretch lost its opening word"
                );
            }
            st.records.push(StretchRecord {
                planned,
                begin,
                end: now,
                first_word: first as u64,
                words: (st.committed_words - first) as u64,
            });
            while st.planned(st.next) <= now {
                st.missed += 1;
                st.next += 1;
            }
            self.switch_at = st.planned(st.next);
        } else {
            assert!(
                st.records.len() < st.records.capacity(),
                "poll-record: no room for another stretch record"
            );
            while st.planned(st.next + 1) <= now {
                st.missed += 1;
                st.next += 1;
            }
            st.open = Some([st.planned(st.next), now]);
            st.next += 1;
            if st.set != StretchSet::None {
                let start = s.words.wrapping_add(st.committed_words);
                // SAFETY: start is the next word slot (or guard page at capacity).
                unsafe {
                    store_word(start, mark_word(now, Sub::Stretch, 0));
                    *self.cursor = start.wrapping_add(1);
                }
            }
            self.switch_at = now + st.accept_ticks + st.tail_ticks;
        }
    }

    #[inline(always)]
    pub fn round(&mut self, before: *mut u64, now: u64, received: usize) {
        let cur = self.cur();
        if cur.is_null() {
            return;
        }
        let word = io_word(now, 0, 0, received);
        if self.mode == Mode::Marks {
            self.emit_word(cur, word);
            return;
        }
        self.insert_at(before, word);
        if self.mode == Mode::All {
            self.append_word(mark_word(tsc(), Sub::RxEnd, 0));
        }
    }

    #[inline(always)]
    pub fn read_in(&mut self) {
        let cur = self.cur();
        if cur.is_null() || self.mode == Mode::Marks {
            return;
        }
        self.store_at(cur, mark_word(tsc(), Sub::ReadIn, 0));
    }

    #[inline(always)]
    pub fn read(&mut self, now: impl FnOnce() -> u64, fd: usize, total: usize) {
        let cur = self.cur();
        if cur.is_null() {
            return;
        }
        if self.mode == Mode::Marks && total == 0 {
            return;
        }
        self.emit_word(cur, io_word(now(), 1, fd, total));
    }

    #[inline(always)]
    pub fn write_in(&mut self, fd: usize) {
        let cur = self.cur();
        if cur.is_null() || self.mode != Mode::All {
            return;
        }
        self.store_at(cur, io_word(tsc(), 2, fd, 0));
    }

    #[inline(always)]
    pub fn write(&mut self, now: u64, fd: usize, bytes: Option<usize>) {
        let cur = self.cur();
        if cur.is_null() {
            return;
        }
        match self.mode {
            Mode::Marks => {
                if let Some(total) = bytes {
                    self.emit_word(cur, io_word(now, 2, fd, total));
                }
            }
            Mode::Least => {
                // One word per write with its start time, written at return: words of a TX
                // flush (or service) inside the write stand before it in the file.
                self.store_at(cur, io_word(now, 2, fd, bytes.unwrap_or(0)));
            }
            Mode::All => {
                let total = bytes.unwrap_or(0);
                assert!(
                    total < (1 << 24),
                    "poll-record: WRITE_OUT bytes {total} exceed 24 bits"
                );
                self.store_at(cur, mark_word(tsc(), Sub::WriteOut, total as u32));
            }
            Mode::Off | Mode::None => unreachable!(),
        }
    }

    #[inline(always)]
    pub fn serve_in(&mut self, now: u64) -> *mut u64 {
        let cur = self.cur();
        if cur.is_null() || self.mode == Mode::Marks {
            return std::ptr::null_mut();
        }
        if self.mode == Mode::All {
            self.store_at(cur, mark_word(now, Sub::Serve, 0));
        }
        cur
    }

    /// The service that `serve_in` began at `now` is over. `least` writes its SERVE only now and
    /// puts it before the words of the service: without any, it received and sent nothing.
    #[inline(always)]
    pub fn serve_out(&mut self, now: u64, before: *mut u64) {
        if before.is_null() {
            return;
        }
        if self.mode == Mode::Least {
            if self.cur() == before {
                return;
            }
            self.insert_at(before, mark_word(now, Sub::Serve, 0));
        }
        self.append_word(mark_word(tsc(), Sub::Resume, 0));
    }

    #[inline(always)]
    pub fn push_in(&mut self) {
        let cur = self.cur();
        if cur.is_null() || self.mode != Mode::All {
            return;
        }
        self.store_at(cur, mark_word(tsc(), Sub::Push, 0));
    }

    #[inline(always)]
    pub fn push_out(&mut self) {
        let cur = self.cur();
        if cur.is_null() || self.mode != Mode::All {
            return;
        }
        self.store_at(cur, mark_word(tsc(), Sub::Resume, 0));
    }

    #[inline(always)]
    pub fn epoll<const EMPTY: bool>(&mut self) {
        let cur = self.cur();
        if cur.is_null() || self.mode == Mode::Marks {
            return;
        }
        // SAFETY: every stretch starts with a subtype 20 word, so cur[-1] always exists.
        let last = unsafe { *cur.sub(1) };
        if ((last >> 32) & 0xff) == u64::from(EMPTY_HIGH) {
            return;
        }
        let (sub, arg) = if EMPTY {
            (Sub::Empty, 0)
        } else {
            (Sub::Request, 1 << 11)
        };
        self.store_at(cur, mark_word(tsc(), sub, arg));
    }

    fn recorded(&self) -> Option<(&Stream, &[u64])> {
        let s = self.stream.as_deref()?;
        let cur = self.cur();
        if cur.is_null() {
            return None;
        }
        // SAFETY: the cursor follows the initialized prefix of this mapping.
        let words =
            unsafe { std::slice::from_raw_parts(s.words, cur.offset_from_unsigned(s.words)) };
        Some((s, words))
    }

    /// Close any open stretch (dropping it and its words) and return the completed
    /// stretches and committed words for validation and dumping.
    fn finish_stretch_state(&mut self) -> Option<(&Stream, &Stretch, &[u64])> {
        let s = self.stream.as_mut()?;
        let st = s.stretch.as_mut()?;
        set_dpdk(std::ptr::null_mut(), false, std::ptr::null_mut());
        // SAFETY: the heap cell stays until Stream drops.
        unsafe { *self.cursor = std::ptr::null_mut() };
        self.switch_at = u64::MAX;
        st.open = None;
        let s = self.stream.as_deref()?;
        let st = s.stretch.as_ref()?;
        // SAFETY: s.words[..st.committed_words] holds all words of completed stretches.
        let words = unsafe { std::slice::from_raw_parts(s.words, st.committed_words) };
        Some((s, st, words))
    }

    pub fn finish(&mut self, received: u64) -> io::Result<()> {
        if let Some((bt, hz)) = self.burst_times.take() {
            set_dpdk(std::ptr::null_mut(), false, std::ptr::null_mut());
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
        if matches!(self.mode, Mode::None | Mode::Least | Mode::All) {
            let stop = clocks()?;
            let (s, st, words) = self.finish_stretch_state().expect("a stretch recording");
            // The file is written whatever the checks say: they must not cost a run its data.
            let checked = s.validate_stretch(st, words, stop);
            let header = s.stretch_header(st, words, stop);
            if let Err(write) = write_file(&s.path, |file| {
                s.dump_stretch(file, &header, &st.records, words)
            }) {
                if let Err(check) = &checked {
                    eprintln!("ntcp: poll-record: {check}");
                }
                return Err(write);
            }
            return checked;
        }
        self.flush_nt();
        let Some((s, words)) = self.recorded() else {
            return Ok(());
        };
        let header = s.header(words, clocks()?, received)?;
        write_file(&s.path, |file| s.dump(file, &header, words))
    }
}

impl Stream {
    fn validate(&self, words: &[u64], stop: [u64; 2], received: u64) -> io::Result<u64> {
        let mut counts = [0u64; 4];
        let (mut frames, mut read_bytes, mut write_bytes) = (0u64, 0u64, 0u64);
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
                    write_bytes += w >> 44;
                }
                3 => counts[3] += 1,
                _ => unreachable!(),
            }
        }
        let [rounds, reads, writes, extra] = counts;
        let (slots, word_count, requests) = (
            self.peers.len() as u64,
            words.len() as u64,
            extra.checked_div(self.extra).unwrap_or(0),
        );
        let base_marks = word_count.saturating_sub(extra);
        let valid = rounds != 0
            && reads != 0
            && writes != 0
            && extra == requests * self.extra
            && (requests != 0) == (self.extra != 0)
            && slots != 0
            && frames == received
            && self.hz != 0
            && self.start[0] <= stop[0];
        eprintln!(
            "ntcp: poll-record valid={valid} server={} slots={slots} words={word_count} \
             rounds={rounds} frames={frames} received={received} reads={reads} read_bytes={read_bytes} \
             writes={writes} write_bytes={write_bytes} \
             tsc_hz={} start_tsc={} SB_MARKS={:?} read_clock=return \
             SB_EXTRA_MARKS={} base_marks={base_marks} extra_marks={extra} extra_requests={requests}",
            self.server, self.hz, self.start[0], self.path, self.extra,
        );
        if !valid {
            return Err(io::Error::other("invalid poll recording"));
        }
        Ok(rounds)
    }

    fn header(&self, words: &[u64], stop: [u64; 2], received: u64) -> io::Result<[u64; 12]> {
        let rounds = self.validate(words, stop, received)?;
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

    fn validate_stretch(&self, st: &Stretch, words: &[u64], stop: [u64; 2]) -> io::Result<()> {
        let records = &st.records[..];
        let mut counts = [0u64; CLASSES];
        let (mut read_bytes, mut write_bytes, mut tx_off, mut tx_acc, mut unknown) =
            (0u64, 0u64, 0u64, 0u64, 0u64);
        let mut marked_ticks = 0u64;
        let mut stretches_with_round = 0u64;
        let mut expected_first = 0u64;
        let mut prev_end = self.start[0];
        let mut reason: Option<&'static str> = None;
        let mut faults = 0u64;
        let mut fail = |why: &'static str| {
            faults += 1;
            if reason.is_none() {
                reason = Some(why);
            }
        };

        if self.hz == 0 {
            fail("zero tsc_hz");
        }
        if self.start[0] > stop[0] {
            fail("stop TSC before start TSC");
        }
        if self.peers.is_empty() {
            fail("no accepted peers");
        }

        for r in records {
            if r.begin > r.end || prev_end > r.begin || r.end > stop[0] {
                fail("stretch bounds outside [start, stop] or overlapping");
            }
            prev_end = r.end;
            if r.planned > r.begin || st.planned(0) > r.planned {
                fail("stretch begins before it was planned");
            }
            marked_ticks = marked_ticks.saturating_add(r.end.saturating_sub(r.begin));
            if r.first_word != expected_first {
                fail("stretch first_word discontinuous");
            }
            let Some(end_word) = r.first_word.checked_add(r.words) else {
                fail("stretch word range overflow");
                continue;
            };
            if end_word > words.len() as u64 {
                fail("stretch word range exceeds word buffer");
                continue;
            }
            expected_first = end_word;

            if st.set == StretchSet::None {
                if r.words != 0 {
                    fail("none stretch has words");
                }
                continue;
            }
            if r.words == 0 {
                fail("empty stretch without opening word");
                continue;
            }
            let sw = &words[r.first_word as usize..end_word as usize];
            if sw[0] != mark_word(r.begin, Sub::Stretch, 0) {
                fail("stretch does not begin with subtype 20 at begin TSC");
            }
            counts[3 + Sub::Stretch as usize] += 1;

            let mut sc = [0u64; CLASSES];
            let mut t_max = r.begin;
            let mut write_floor = r.begin;
            let mut in_serve = false;

            for &w in &sw[1..] {
                let kind = (w >> 32) & 3;
                let mut sub = u32::MAX;
                match kind {
                    0 => {
                        if ((w >> 34) & (SLOTS as u64 - 1)) != 0 || (w >> 44) == 0 {
                            fail("malformed ROUND word");
                        }
                        sc[0] += 1;
                        counts[0] += 1;
                    }
                    1 => {
                        sc[1] += 1;
                        counts[1] += 1;
                        read_bytes += w >> 44;
                    }
                    2 => {
                        let bytes = w >> 44;
                        if st.set == StretchSet::All && bytes != 0 {
                            fail("all WRITE with nonzero count");
                        }
                        if st.set == StretchSet::Least {
                            write_bytes += bytes;
                        }
                        sc[2] += 1;
                        counts[2] += 1;
                    }
                    3 => {
                        sub = ((w >> 34) & 63) as u32;
                        let arg = w >> 40;
                        match sub {
                            s if s == Sub::RxEnd as u32 => {
                                if st.set != StretchSet::All || arg != 0 {
                                    fail("unexpected RX_END");
                                }
                                sc[3 + s as usize] += 1;
                                counts[3 + s as usize] += 1;
                            }
                            s if s == Sub::ReadIn as u32 => {
                                if arg != 0 {
                                    fail("READ_IN with nonzero arg");
                                }
                                sc[3 + s as usize] += 1;
                                counts[3 + s as usize] += 1;
                            }
                            s if s == Sub::WriteOut as u32 => {
                                if st.set != StretchSet::All {
                                    fail("unexpected WRITE_OUT");
                                }
                                write_bytes += arg;
                                sc[3 + s as usize] += 1;
                                counts[3 + s as usize] += 1;
                            }
                            s if s == Sub::Request as u32 => {
                                if arg != (1 << 11) && arg >= SLOTS as u64 {
                                    fail("malformed REQUEST arg");
                                }
                                sc[3 + s as usize] += 1;
                                counts[3 + s as usize] += 1;
                            }
                            s if s == Sub::Empty as u32 => {
                                if arg != 0 {
                                    fail("EMPTY with nonzero arg");
                                }
                                sc[3 + s as usize] += 1;
                                counts[3 + s as usize] += 1;
                            }
                            s if s == Sub::Resume as u32 => {
                                if arg != 0 {
                                    fail("RESUME with nonzero arg");
                                }
                                sc[3 + s as usize] += 1;
                                counts[3 + s as usize] += 1;
                            }
                            s if s == Sub::Serve as u32 => {
                                if arg != 0 {
                                    fail("SERVE with nonzero arg");
                                }
                                sc[3 + s as usize] += 1;
                                counts[3 + s as usize] += 1;
                            }
                            s if s == Sub::Push as u32 => {
                                if st.set != StretchSet::All || arg != 0 {
                                    fail("unexpected PUSH");
                                }
                                sc[3 + s as usize] += 1;
                                counts[3 + s as usize] += 1;
                            }
                            s if s == Sub::TxIn as u32 => {
                                if st.set != StretchSet::All || arg != 0 {
                                    fail("unexpected TX_IN");
                                }
                                sc[3 + s as usize] += 1;
                                counts[3 + s as usize] += 1;
                            }
                            s if s == Sub::TxResult as u32 => {
                                let off = arg & 0xff;
                                let acc = (arg >> 8) & 0xff;
                                let ref_before = (arg >> 16) & 0xff;
                                if acc > off || ref_before > off {
                                    fail("malformed TX_RESULT");
                                }
                                tx_off += off;
                                tx_acc += acc;
                                sc[3 + s as usize] += 1;
                                counts[3 + s as usize] += 1;
                            }
                            _ => {
                                unknown += 1;
                                fail("unknown word subtype");
                            }
                        }
                    }
                    _ => unreachable!(),
                }

                // Check word timestamp lies in [begin, end] and never goes backwards
                // except for a `least` WRITE stamped at the start of its own call.
                if st.set == StretchSet::Least && kind == 2 {
                    if in_serve {
                        fail("WRITE while SERVE open");
                    }
                    let back = (t_max as u32).wrapping_sub(w as u32);
                    if u64::from(back) > t_max - write_floor {
                        let fwd = (w as u32).wrapping_sub(t_max as u32);
                        if fwd >= (1u32 << 31) || t_max + u64::from(fwd) > r.end {
                            fail("WRITE timestamp went backwards or past stretch end");
                        } else {
                            t_max += u64::from(fwd);
                        }
                    }
                    write_floor = t_max;
                } else {
                    let fwd = (w as u32).wrapping_sub(t_max as u32);
                    if fwd >= (1u32 << 31) || t_max + u64::from(fwd) > r.end {
                        fail("word timestamp went backwards or outside [begin, end]");
                    } else {
                        t_max += u64::from(fwd);
                    }
                    if st.set == StretchSet::Least {
                        if kind == 3 && sub == Sub::Serve as u32 {
                            if in_serve {
                                fail("nested SERVE");
                            }
                            in_serve = true;
                        } else if kind == 3 && sub == Sub::Resume as u32 {
                            if !in_serve {
                                fail("RESUME without SERVE");
                            }
                            in_serve = false;
                        } else if (kind == 3 && sub == Sub::TxResult as u32)
                            || (kind == 0 && in_serve)
                        {
                            // May sit inside a write call; keep write_floor before the call.
                        } else {
                            write_floor = t_max;
                        }
                    }
                }
            }

            let c = |s: Sub| sc[3 + s as usize];
            match st.set {
                StretchSet::All => {
                    if c(Sub::ReadIn) != sc[1] {
                        fail("READ_IN != READ");
                    }
                    if sc[2] != c(Sub::WriteOut) {
                        fail("WRITE != WRITE_OUT");
                    }
                    if c(Sub::TxIn) != c(Sub::TxResult) {
                        fail("TX_IN != TX_RESULT");
                    }
                    if c(Sub::Serve) + c(Sub::Push) != c(Sub::Resume) {
                        fail("SERVE + PUSH != RESUME");
                    }
                    if c(Sub::RxEnd) != sc[0] {
                        fail("RX_END != ROUND");
                    }
                }
                StretchSet::Least => {
                    if c(Sub::ReadIn) != sc[1] {
                        fail("READ_IN != READ");
                    }
                    if c(Sub::Serve) != c(Sub::Resume) || in_serve {
                        fail("SERVE != RESUME");
                    }
                }
                StretchSet::None => unreachable!(),
            }
            if sc[0] != 0 {
                stretches_with_round += 1;
            }
        }

        if expected_first != words.len() as u64 {
            fail("stretch records and word count disagree");
        }
        if tx_acc > tx_off {
            fail("tx_accepted > tx_offered");
        }
        if st.set == StretchSet::None {
            if !words.is_empty() {
                fail("none wrote words");
            }
            if records.len() < 10 {
                fail("fewer than 10 stretches");
            }
        } else if stretches_with_round < 10 {
            fail("fewer than 10 stretches with a ROUND");
        }

        if st.missed != 0 {
            fail("planned begins passed unused or found a stretch still open");
        }
        // No service of epoll_wait has come since: how the server ended, not a fault.
        let unused_at_stop = (st.next..)
            .take_while(|&k| st.planned(k) <= stop[0])
            .count();

        let valid = reason.is_none();
        let hz = self.hz.max(1);
        let marked_us = (u128::from(marked_ticks) * 1_000_000 / u128::from(hz)) as u64;
        let recorded_us =
            (u128::from(stop[0].saturating_sub(self.start[0])) * 1_000_000 / u128::from(hz)) as u64;
        eprintln!(
            "ntcp: mark-stretch valid={valid} set={} stretches={} words={} \
             marked_us={marked_us} recorded_us={recorded_us} \
             rounds={} reads={} read_bytes={read_bytes} writes={} write_bytes={write_bytes} \
             tx_results={} tx_accepted={tx_acc} every_us={} seed={} missed={} \
             before_first_wait={} unused_at_stop={unused_at_stop}",
            st.set.name(),
            records.len(),
            words.len(),
            counts[0],
            counts[1],
            counts[2],
            counts[3 + Sub::TxResult as usize],
            st.every_us,
            st.seed,
            st.missed,
            st.before_first_wait,
        );
        for (c, &n) in counts.iter().enumerate().filter(|&(_, &n)| n != 0) {
            eprintln!("ntcp: mark-stretch class={} count={n}", class_name(c));
        }
        if unknown != 0 {
            eprintln!("ntcp: mark-stretch class=unknown count={unknown}");
        }
        if let Some(why) = reason {
            return Err(io::Error::other(format!(
                "invalid mark-stretch recording: {why} (the first of {faults} faults)"
            )));
        }
        Ok(())
    }

    fn stretch_header(&self, st: &Stretch, words: &[u64], stop: [u64; 2]) -> [u64; 13] {
        [
            u64::from_le_bytes(*b"SBTRIAL\0"),
            self.hz,
            self.start[0],
            self.start[1],
            stop[0],
            stop[1],
            st.set as u64,
            st.accept_ticks,
            st.tail_ticks,
            self.peers.len() as u64,
            self.base as u64,
            st.records.len() as u64,
            words.len() as u64,
        ]
    }

    fn dump_stretch(
        &self,
        out: &mut impl Write,
        header: &[u64; 13],
        records: &[StretchRecord],
        words: &[u64],
    ) -> io::Result<()> {
        for slice in [&header[..], &self.peers[..]] {
            // SAFETY: initialized u64s are contiguous little-endian bytes on x86_64.
            let bytes =
                unsafe { std::slice::from_raw_parts(slice.as_ptr().cast(), size_of_val(slice)) };
            out.write_all(bytes)?;
        }
        // SAFETY: #[repr(C)] StretchRecord is 5 contiguous u64s with no padding.
        let rec_bytes = unsafe {
            std::slice::from_raw_parts(records.as_ptr().cast::<u8>(), size_of_val(records))
        };
        out.write_all(rec_bytes)?;
        // SAFETY: initialized u64s are contiguous little-endian bytes on x86_64.
        let word_bytes =
            unsafe { std::slice::from_raw_parts(words.as_ptr().cast(), size_of_val(words)) };
        out.write_all(word_bytes)?;
        Ok(())
    }
}

#[test]
fn marks_v3_two_peers_and_a_split_get() {
    let server: SocketAddrV4 = "192.0.2.1:2117".parse().unwrap();
    let mut r = Recorder::new(3_000_000_000, *server.ip(), PathBuf::new()).unwrap();
    let first = (2u64 << 32) - 4;
    r.stream.as_mut().unwrap().start = [first - 1, 100];
    r.round(r.cursor_now(), first, 3);
    r.accept(5, server, "192.0.2.2:4660".parse().unwrap());
    r.accept(6, server, "192.0.2.3:4661".parse().unwrap());
    r.read(|| first + 1, 5, 27);
    r.write(first + 2, 5, Some(9));
    r.read(|| first + 3, 6, 27);
    r.write(first + 4, 6, Some(9));
    r.round(r.cursor_now(), first + 5, 2);
    r.read(|| first + 6, 5, 7);
    r.read(|| first + 7, 5, 12);
    r.write(first + 8, 5, Some(69));
    r.read(|| first + 9, 6, 85);
    r.write(first + 10, 6, Some(4));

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

/// A recording of `set` on a TSC of 1 MHz: 50 ticks marked every 1000.
#[cfg(test)]
fn test_stretch(set: StretchSet) -> Recorder {
    let config = parse_stretch(&format!("{},20,30,1000,7", set.name())).unwrap();
    test_open(1_000_000, config, PathBuf::new())
}

#[cfg(test)]
fn test_open(hz: u64, config: StretchConfig, path: PathBuf) -> Recorder {
    let server: SocketAddrV4 = "192.0.2.1:2117".parse().unwrap();
    let mut r =
        Recorder::open(hz, *server.ip(), path, PAGE * 4, Some(config), false, false).unwrap();
    r.accept(5, server, "192.0.2.2:4660".parse().unwrap());
    r
}

#[cfg(test)]
fn of(r: &Recorder) -> &Stretch {
    r.stream.as_ref().unwrap().stretch.as_ref().unwrap()
}

/// Every kind of mark once, as a call of each makes them.
#[cfg(test)]
fn mark_all(r: &mut Recorder) {
    r.epoll::<false>();
    r.epoll::<true>();
    r.round(r.cursor_now(), tsc(), 2);
    r.read_in();
    r.read(tsc, 5, 16);
    r.write_in(5);
    let (entry, before) = (tsc(), r.cursor_now());
    assert_eq!(r.serve_in(entry).is_null(), before.is_null());
    if !before.is_null() {
        if r.mode == Mode::All {
            r.append_word(mark_word(tsc(), Sub::TxIn, 0));
        }
        r.append_word(mark_word(tsc(), Sub::TxResult, 2 | 2 << 8));
    }
    r.serve_out(entry, before);
    r.push_in();
    r.push_out();
    r.write(entry, 5, Some(32));
}

#[test]
fn stretches_begin_and_end_only_at_a_switch_and_keep_their_distance() {
    assert_eq!(Recorder::default().switch_at, u64::MAX);
    let mut r = test_stretch(StretchSet::All);
    let start = r.stream.as_ref().unwrap().start[0];
    let first = of(&r).planned(0);
    assert!((start..start + 1000).contains(&first));
    // The first wait comes late: the three begins before it are no fault.
    r.switch(first + 2001);
    assert!(!r.recording());
    assert_eq!((of(&r).before_first_wait, r.switch_at), (3, first + 3000));
    let mut spans = Vec::new();
    for k in 3..15 {
        // Late by k ticks, and as late to end: the next planned begin moves with neither.
        let begin = first + 1000 * k + k;
        assert_eq!(r.switch_at, begin - k);
        r.switch(begin);
        assert!(r.recording());
        assert_eq!(r.switch_at, begin + 50);
        r.switch(begin + 50 + k);
        assert!(!r.recording());
        spans.push([begin - k, begin, begin + 50 + k]);
    }
    assert_eq!(of(&r).missed, 0);
    // One begin passes unused, the next stretch is still open at the two after it.
    r.switch(first + 16_003);
    assert_eq!(
        (of(&r).missed, of(&r).open),
        (1, Some([first + 16_000, first + 16_003]))
    );
    r.switch(first + 18_000);
    assert_eq!((of(&r).missed, r.switch_at), (3, first + 19_000));
    let (_, st, _) = r.finish_stretch_state().unwrap();
    for (record, span) in st.records.iter().zip(&spans) {
        assert_eq!([record.planned, record.begin, record.end], *span);
    }
    assert_eq!(st.records.len(), spans.len() + 1);
}

#[test]
fn planned_begins_add_up_no_rounding() {
    let mut r = test_stretch(StretchSet::None);
    let st = r.stream.as_mut().unwrap().stretch.as_mut().unwrap();
    (st.hz, st.every_us) = (2_394_454_321, 29_508);
    let exact = |k: u128| (k * 29_508 * 2_394_454_321 / 1_000_000) as u64;
    for k in [1u64, 2, 3, 1000, 2541] {
        assert_eq!(st.planned(k) - st.first, exact(u128::from(k)));
    }
    assert_eq!(random_below(7, 1000), random_below(7, 1000));
    assert!((0..1000).map(|seed| random_below(seed, 10)).any(|n| n == 9));
    for bad in [
        "all,20,30,50,1",
        "all,20,30,1000",
        "all,0,30,1000,1",
        "all,20,30,+99,1",
        "ring,20,30,1000,1",
    ] {
        assert!(parse_stretch(bad).is_err(), "{bad}");
    }
}

#[test]
fn nothing_is_written_outside_a_stretch() {
    for (set, inside) in [
        (StretchSet::None, 0),
        (StretchSet::Least, 10),
        (StretchSet::All, 15),
    ] {
        let mut r = test_stretch(set);
        mark_all(&mut r);
        r.switch(0);
        mark_all(&mut r);
        r.switch(r.switch_at);
        mark_all(&mut r);
        r.switch(r.switch_at);
        mark_all(&mut r);
        let (s, st, words) = r.finish_stretch_state().unwrap();
        assert_eq!((words.len(), st.records.len()), (inside, 1), "{set:?}");
        // SAFETY: the mapping is readable: nothing stands behind the stretch.
        assert_eq!(unsafe { *s.words.add(inside) }, 0);
    }
}

/// `n` stretches of `set` on the real TSC, 10 ms apart, each with every mark; then the
/// beginning of one more if `open`. The times are the switches'.
#[cfg(test)]
fn real(set: StretchSet, path: PathBuf, n: usize, open: bool) -> Recorder {
    let config = parse_stretch(&format!("{},20,30,10000,0", set.name())).unwrap();
    let mut r = test_open(crate::owner::tsc_hz(), config, path);
    r.switch(tsc());
    for i in 0..2 * n + usize::from(open) {
        let now = loop {
            let now = tsc();
            if now >= r.switch_at {
                break now;
            }
        };
        r.switch(now);
        if i % 2 == 0 {
            mark_all(&mut r);
            if set != StretchSet::None {
                r.append_word(mark_word(tsc(), Sub::Request, 5));
            }
        }
    }
    r
}

#[test]
fn the_file_of_all_parses_back_to_the_same_words() {
    the_file_parses_back(false);
}

#[test]
fn a_missed_begin_is_an_error_that_leaves_the_complete_file() {
    the_file_parses_back(true);
}

/// With SB_EXAMPLE=<path> the file stays there, as <path>.missed with a planned begin that
/// passed unused.
#[cfg(test)]
fn the_file_parses_back(missed: bool) {
    let suffix = if missed { ".missed" } else { "" };
    let kept = std::env::var("SB_EXAMPLE").ok();
    let path = PathBuf::from(kept.as_ref().map_or_else(
        || {
            let name = format!("ntcp-mark-stretch-{}.bin{suffix}", std::process::id());
            format!("{}/{name}", std::env::temp_dir().display())
        },
        |path| format!("{path}{suffix}"),
    ));
    let mut r = real(StretchSet::All, path.clone(), 10, !missed);
    if missed {
        // The eleventh begins where the twelfth was planned, and is open at the end too.
        let late = of(&r).planned(of(&r).next + 1);
        while tsc() < late {}
        r.switch(tsc());
    }
    assert_eq!(
        (of(&r).missed, of(&r).open.is_some()),
        (u64::from(missed), true)
    );
    let s = r.stream.as_ref().unwrap();
    let (start, hz) = (s.start, s.hz);
    // SAFETY: the words of the ten stretches, all completed.
    let words = unsafe { std::slice::from_raw_parts(s.words, of(&r).committed_words) }.to_vec();
    let records = of(&r).records.clone();
    let finished = r.finish(0);
    if missed {
        let why = finished.unwrap_err().to_string();
        assert!(why.contains("planned begins passed unused"), "{why}");
    } else {
        finished.unwrap();
    }
    let data = std::fs::read(&path).unwrap();
    if kept.is_none() {
        std::fs::remove_file(&path).unwrap();
    }
    let file: Vec<u64> = data
        .chunks_exact(8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .collect();
    assert_eq!(&data[..8], b"SBTRIAL\0");
    assert_eq!(file[1..4], [hz, start[0], start[1]]);
    assert!(file[4] >= records[9].end && file[5] > start[1]);
    let ticks = |us: u64| us_to_ticks(us, hz).unwrap();
    assert_eq!(
        file[6..13],
        [2, ticks(20), ticks(30), 1, 5, 10, words.len() as u64]
    );
    assert_eq!(&data[104..112], b"\xc0\x00\x02\x02\x12\x34\0\0");
    for (i, record) in records.iter().enumerate() {
        let want = [
            record.planned,
            record.begin,
            record.end,
            record.first_word,
            record.words,
        ];
        assert_eq!(file[14 + 5 * i..19 + 5 * i], want);
        assert_eq!(record.words, 16);
        assert_eq!(
            words[record.first_word as usize],
            mark_word(record.begin, Sub::Stretch, 0)
        );
    }
    assert_eq!(file[14 + 50..], words);
}

#[test]
fn a_stretch_open_at_finish_is_dropped_and_least_and_none_check_out() {
    for (set, each) in [(StretchSet::Least, 11), (StretchSet::None, 0)] {
        let mut r = real(set, "/dev/null".into(), 10, true);
        assert!(of(&r).open.is_some());
        let stop = clocks().unwrap();
        let (s, st, words) = r.finish_stretch_state().unwrap();
        assert_eq!((st.records.len(), words.len()), (10, 10 * each));
        s.validate_stretch(st, words, stop).unwrap();
        if set == StretchSet::Least {
            // A time that goes back is refused unless a write's own words explain it.
            let mut bad = words.to_vec();
            let write = bad.iter().position(|w| w >> 32 & 3 == 2).unwrap();
            let read = bad.iter().position(|w| w >> 32 & 3 == 1).unwrap();
            let back = (bad[write - 1] as u32).wrapping_sub(bad[write] as u32);
            assert!(0 < back && back < 1 << 31, "the service inside the write");
            bad[write] = bad[write] >> 32 << 32 | u64::from((bad[read] as u32).wrapping_sub(1));
            assert!(s.validate_stretch(st, &bad, stop).is_err());
        }
    }
}

#[test]
fn marks_huge_checks_smaps_and_keeps_identical_words() {
    let sample = "\
7f00001ff000-7f0000200000 ---p 00000000 00:00 0
Size:                  4 kB
AnonHugePages:         0 kB
7f0000200000-7f0000400000 rw-p 00000000 00:00 0
Size:               2048 kB
AnonHugePages:      2048 kB
7f0000400000-7f0000600000 rw-p 00000000 00:00 0
Size:               2048 kB
AnonHugePages:      2048 kB
7f0000600000-7f0000601000 ---p 00000000 00:00 0
Size:                  4 kB
AnonHugePages:         0 kB
";
    assert_eq!(
        parse_smaps_anon_huge_kb(sample, 0x7f00_0020_0000, 2 * HUGE_PAGE).unwrap(),
        4096
    );
    assert!(parse_smaps_anon_huge_kb(sample, 0x7f00_0020_0000, 3 * HUGE_PAGE).is_err());
    assert!(parse_smaps_anon_huge_kb(sample, 0x7f00_0020_1000, HUGE_PAGE).is_err());
    assert!(map_prefaulted(PAGE, true).is_err());

    let thp_disabled = std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled")
        .is_ok_and(|s| s.contains("[never]"));
    if thp_disabled {
        return;
    }
    let server: SocketAddrV4 = "192.0.2.1:2117".parse().unwrap();
    let peer: SocketAddrV4 = "192.0.2.2:4660".parse().unwrap();
    let mut plain = Recorder::new(3_000_000_000, *server.ip(), PathBuf::new()).unwrap();
    let mut huge = Recorder::open(
        3_000_000_000,
        *server.ip(),
        PathBuf::new(),
        2 * HUGE_PAGE,
        None,
        true,
        false,
    )
    .unwrap();
    assert_eq!(huge.stream.as_ref().unwrap().words as usize % HUGE_PAGE, 0);
    let t0 = 1_000u64;
    for r in [&mut plain, &mut huge] {
        r.stream.as_mut().unwrap().start = [t0 - 1, 100];
        r.accept(5, server, peer);
        r.round(r.cursor_now(), t0, 2);
        r.read(|| t0 + 1, 5, 27);
        r.write(t0 + 2, 5, Some(9));
    }
    let dump = |r: &Recorder| {
        let (s, w) = r.recorded().unwrap();
        let h = s.header(w, [t0 + 3, 200], 2).unwrap();
        let mut out = Vec::new();
        s.dump(&mut out, &h, w).unwrap();
        out
    };
    assert_eq!(dump(&huge), dump(&plain));
}

#[test]
fn marks_nt_streams_full_lines_and_flushes_tail_identically() {
    let thp_disabled = std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled")
        .is_ok_and(|s| s.contains("[never]"));
    if thp_disabled {
        return;
    }
    let server: SocketAddrV4 = "192.0.2.1:2117".parse().unwrap();
    let peer: SocketAddrV4 = "192.0.2.2:4660".parse().unwrap();
    // Both an exact multiple of 8 words (16) and a partial tail (19 = 2 lines + 3).
    for rounds in [5usize, 6usize] {
        let mut huge = Recorder::open(
            3_000_000_000,
            *server.ip(),
            PathBuf::new(),
            2 * HUGE_PAGE,
            None,
            true,
            false,
        )
        .unwrap();
        let mut nt = Recorder::open(
            3_000_000_000,
            *server.ip(),
            PathBuf::new(),
            2 * HUGE_PAGE,
            None,
            true,
            true,
        )
        .unwrap();
        let t0 = 10_000u64;
        for r in [&mut huge, &mut nt] {
            r.stream.as_mut().unwrap().start = [t0 - 1, 100];
            r.accept(5, server, peer);
            let mut t = t0;
            for i in 0..rounds {
                r.round(r.cursor_now(), t, 1);
                r.read(|| t + 1, 5, 20 + i);
                r.write(t + 2, 5, Some(10 + i));
                t += 3;
            }
            if rounds == 5 {
                // 5 * 3 + 1 = 16 words: exact multiple of one 64-byte line.
                r.round(r.cursor_now(), t, 1);
            } else {
                // 6 * 3 + 1 = 19 words: two full 64-byte lines plus 3 tail words.
                r.round(r.cursor_now(), t, 1);
            }
        }
        assert_eq!(nt.nt_len, if rounds == 5 { 0 } else { 3 });
        nt.flush_nt();
        assert_eq!(nt.nt_len, 0);
        let expected_frames = (rounds + 1) as u64;
        let dump = |r: &Recorder| {
            let (s, w) = r.recorded().unwrap();
            let h = s.header(w, [t0 + 100, 200], expected_frames).unwrap();
            let mut out = Vec::new();
            s.dump(&mut out, &h, w).unwrap();
            out
        };
        assert_eq!(dump(&nt), dump(&huge));
    }
}

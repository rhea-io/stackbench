//! SBMARKS v4: the sole DPDK owner's event recorder (`events_file`), enabled by
//! `SB_MARKS=<file>` or `/dev/null`. Without `SB_MARKS` nothing is mapped or written.
//! A drive and a write are stamped as they start, a read also as it returns.
//!
//! `SB_RECORD` (only with `SB_MARKS`) runs the external recorder of who else had this
//! thread's CPU, with arguments tid, `SB_SERVER`, `SB_READER` and `SB_OUT`.

use crate::events_file;
use crate::owner::tsc;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::IntoRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const PAGE: usize = 4096; // Linux x86_64
// 8 GiB, mapped with a trailing PROT_NONE guard page.
const BYTES: usize = if cfg!(test) { PAGE } else { 8 << 30 };
const SLOTS: usize = 1 << 10;

#[repr(u32)]
#[derive(Clone, Copy)]
enum Sub {
    RxEnd = 0,
    ReadIn = 1,
    Request = 3,
    Empty = 4,
    Free = 5,
    Epoch = 19,
}

fn map_prefaulted(bytes: usize) -> io::Result<*mut libc::c_void> {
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
    // SAFETY: enable and prefault exactly `bytes`; the trailing guard page stays PROT_NONE.
    if unsafe { libc::mprotect(ptr, bytes, libc::PROT_READ | libc::PROT_WRITE) } != 0
        || unsafe { libc::madvise(ptr, bytes, libc::MADV_POPULATE_WRITE) } != 0
    {
        let err = io::Error::last_os_error();
        let _ = unsafe { libc::munmap(ptr, total) };
        return Err(err);
    }
    Ok(ptr)
}

/// The high half of a ROUND, READ or WRITE. The low half of every word is the clock's.
#[inline(always)]
fn io_high(kind: u32, fd: usize, count: usize) -> u32 {
    assert!(
        count < (1 << 20),
        "poll-record: io count {count} exceeds 20 bits"
    );
    let slot = fd & (SLOTS - 1);
    kind | (slot as u32) << 2 | (count as u32) << 12
}

#[inline(always)]
fn mark_high(sub: Sub, arg: u32) -> u32 {
    assert!(
        arg < (1 << 24),
        "poll-record: mark arg {arg} exceeds 24 bits"
    );
    3 | (sub as u32) << 2 | arg << 8
}

#[inline(always)]
fn io_word(now: u64, kind: u32, fd: usize, count: usize) -> u64 {
    now as u32 as u64 | u64::from(io_high(kind, fd, count)) << 32
}

#[inline(always)]
fn mark_word(now: u64, sub: Sub, arg: u32) -> u64 {
    now as u32 as u64 | u64::from(mark_high(sub, arg)) << 32
}

#[inline(always)]
pub(crate) fn read_opening(now: u64) -> u64 {
    mark_word(now, Sub::ReadIn, 0)
}

#[inline(always)]
pub(crate) fn write_opening(now: u64, fd: usize) -> u64 {
    io_word(now, 2, fd, 0)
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

/// A word in two stores, for those of every request: a constant `high` is an immediate, and
/// the clock needs no shift. Nothing may load the word as a whole soon after.
#[inline(always)]
unsafe fn store_halves(at: *mut u64, now: u64, high: u32) {
    let half = at.cast::<u32>();
    // SAFETY: as `store_word`. Volatile keeps the two stores apart and in this order, so at
    // capacity the first one faults on the guard page.
    unsafe {
        half.write_volatile(now as u32);
        half.add(1).write_volatile(high);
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

fn current_tid() -> u32 {
    // SAFETY: SYS_gettid takes no arguments and always succeeds on Linux.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    u32::try_from(tid).expect("poll-record: tid within u32")
}

fn current_cpu() -> io::Result<u32> {
    // SAFETY: sched_getcpu takes no pointers.
    let cpu = unsafe { libc::sched_getcpu() };
    u32::try_from(cpu).map_err(|_| io::Error::last_os_error())
}

/// Start SB_RECORD on the worker's thread with an empty signal mask and wait for "ready\n".
fn spawn_taken(
    program: &OsStr,
    tid: u32,
    server: &OsStr,
    reader: &OsStr,
    out: &OsStr,
) -> io::Result<Child> {
    let mut cmd = Command::new(program);
    cmd.arg(tid.to_string())
        .arg(server)
        .arg(reader)
        .arg(out)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .process_group(0);
    // SAFETY: empty and saved are valid sigset_t values; restore the mask right after spawn.
    let spawned = unsafe {
        let mut empty = std::mem::zeroed::<libc::sigset_t>();
        let mut saved = std::mem::zeroed::<libc::sigset_t>();
        if libc::sigemptyset(&mut empty) != 0 {
            return Err(io::Error::last_os_error());
        }
        let err = libc::pthread_sigmask(libc::SIG_SETMASK, &empty, &mut saved);
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err));
        }
        let spawned = cmd.spawn();
        let restore = libc::pthread_sigmask(libc::SIG_SETMASK, &saved, std::ptr::null_mut());
        assert_eq!(restore, 0, "poll-record: restore signal mask: {restore}");
        spawned
    };
    let path = Path::new(program).display();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            let why = format!("SB_RECORD {path}: {e}");
            return Err(io::Error::new(e.kind(), why));
        }
    };
    let stdout = child.stdout.take().expect("SB_RECORD child has stdout");
    let mut line = String::new();
    let read = BufReader::new(stdout).read_line(&mut line);
    if matches!(read, Ok(_)) && line == "ready\n" {
        return Ok(child);
    }
    let _ = child.kill();
    let _ = child.wait();
    match read {
        Err(e) => {
            let why = format!("SB_RECORD {path}: read ready line: {e}");
            Err(io::Error::new(e.kind(), why))
        }
        Ok(_) => {
            let why = format!("SB_RECORD {path}: expected \"ready\\n\", got {line:?}");
            Err(io::Error::other(why))
        }
    }
}

/// Stop SB_RECORD on the worker's thread: must still be running, exit 0 on SIGTERM within 10 s.
fn stop_taken(mut child: Child) -> io::Result<()> {
    if let Some(status) = child.try_wait()? {
        let why = format!("SB_RECORD ended early ({status})");
        return Err(io::Error::other(why));
    }
    let pid = i32::try_from(child.id()).expect("poll-record: pid within i32");
    // SAFETY: child is still alive and unwaited, so its pid has not been recycled.
    if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
        let err = io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        let why = format!("SB_RECORD SIGTERM: {err}");
        return Err(io::Error::new(err.kind(), why));
    }
    // It ends at the next interrupt on this CPU, which these wakeups bring.
    for _ in 0..10_000 {
        std::thread::sleep(Duration::from_millis(1));
        if let Some(status) = child.try_wait()? {
            if status.success() {
                return Ok(());
            }
            let why = format!("SB_RECORD exited with {status}");
            return Err(io::Error::other(why));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(io::Error::other("SB_RECORD still running after 10 s"))
}

/// Off by default: null cursor and no stream.
#[derive(Default)]
pub struct Recorder {
    /// Next word slot in the mapping, or null when off. `mtd` gets this field's
    /// address after the owner is boxed and advances it between calls.
    cursor: *mut u64,
    /// Where the DPDK queue counts packets handed to the device (`watch`).
    packets: *const u64,
    sent_before: u64,
    service_start: u64,
    service_word: *mut u64,
    empty_end: *mut u64,
    /// Opening READ_IN or WRITE word held during a nested service (0: none).
    pending: u64,
    nested: bool,
    round_hi: u32,
    open_write: *mut u64,
    open_write_word: u64,
    continued: u64,
    stream: Option<Box<Stream>>,
}

struct Stream {
    words: *mut u64,
    bytes: usize,
    base: usize,
    peers: Vec<u64>,
    server: SocketAddrV4,
    start: [u64; 2],
    hz: u64,
    path: PathBuf,
    cpu: u32,
    tid: u32,
    taken: Option<Child>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Some(mut child) = self.taken.take() {
            let _ = child.kill();
            let _ = child.wait();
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
        let record_prog = std::env::var_os("SB_RECORD");
        let path = std::env::var_os("SB_MARKS");
        let Some(path) = path else {
            if record_prog.is_some() {
                return Err(io::Error::other("SB_RECORD requires SB_MARKS"));
            }
            return Ok(Self::default());
        };
        if path.is_empty() {
            return Err(io::Error::other("SB_MARKS is empty"));
        }
        if config.io != crate::config::Io::Dpdk || config.owners != 1 {
            return Err(io::Error::other("SB_MARKS needs one DPDK owner"));
        }
        let taken_args = if let Some(prog) = record_prog {
            if prog.is_empty() {
                return Err(io::Error::other("SB_RECORD is empty"));
            }
            let req = |name: &str| -> io::Result<OsString> {
                match std::env::var_os(name) {
                    Some(v) if !v.is_empty() => Ok(v),
                    _ => Err(io::Error::other(format!("SB_RECORD requires {name}"))),
                }
            };
            let server = req("SB_SERVER")?;
            let reader = req("SB_READER")?;
            let out = req("SB_OUT")?;
            Some((prog, server, reader, out))
        } else {
            None
        };
        let mut recorder = Self::open(hz, config.address, path.into(), BYTES)?;
        if let Some((prog, server, reader, out)) = taken_args {
            let tid = recorder.stream.as_ref().expect("a new recording").tid;
            let child = spawn_taken(&prog, tid, &server, &reader, &out)?;
            let s = recorder.stream.as_mut().expect("a new recording");
            s.taken = Some(child);
            let start = clocks()?;
            s.start = start;
            recorder.round_hi = (start[0] >> 32) as u32;
        }
        Ok(recorder)
    }

    /// Where mtd finds the cursor when recording; null otherwise.
    pub fn set_cursor_ptr(&mut self) -> *mut *mut u64 {
        if self.cursor.is_null() {
            std::ptr::null_mut()
        } else {
            &raw mut self.cursor
        }
    }

    fn open(hz: u64, address: Ipv4Addr, path: PathBuf, bytes: usize) -> io::Result<Self> {
        let cpu = current_cpu()?;
        let tid = current_tid();
        let words = map_prefaulted(bytes)?.cast::<u64>();
        let start = clocks()?;
        let round_hi = (start[0] >> 32) as u32;
        let stream = Box::new(Stream {
            words,
            bytes,
            base: 0,
            peers: Vec::with_capacity(SLOTS),
            server: SocketAddrV4::new(address, 0),
            start,
            hz,
            path,
            cpu,
            tid,
            taken: None,
        });
        Ok(Self {
            cursor: words,
            empty_end: words,
            round_hi,
            stream: Some(stream),
            ..Self::default()
        })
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
    fn store_at(&mut self, cur: *mut u64, word: u64) {
        // SAFETY: `cur` is the next word slot (or the PROT_NONE guard page at capacity).
        unsafe { store_word(cur, word) };
        self.cursor = cur.wrapping_add(1);
    }

    #[inline(always)]
    fn store_halves_at(&mut self, cur: *mut u64, now: u64, high: u32) {
        // SAFETY: as `store_at`.
        unsafe { store_halves(cur, now, high) };
        self.cursor = cur.wrapping_add(1);
    }

    #[cold]
    #[inline(never)]
    fn flush_pending(&mut self) {
        let word = std::mem::take(&mut self.pending);
        let cur = self.cursor;
        if ((word >> 32) & 3) == 2 {
            self.open_write = cur;
            self.open_write_word = word;
        }
        self.store_at(cur, word);
    }

    #[cold]
    #[inline(never)]
    fn record_epoch(&mut self, now: u64, hi: u32) {
        self.round_hi = hi;
        self.store_at(self.cursor, mark_word(now, Sub::Epoch, hi & 0xff_ffff));
    }

    /// Before the first call. Engine is a trait object, so asking it each time would be an
    /// indirect call in every nested service. The count stays where it is as long as the owner.
    pub fn watch(&mut self, packets: Option<&u64>) {
        if !self.cursor.is_null() {
            self.packets = packets.expect("poll-record: a DPDK queue counts its packets");
        }
    }

    #[inline(always)]
    fn packets(&self) -> u64 {
        // SAFETY: `watch` set it, and the queue lives in the owner's boxed Network. It counts on
        // this thread, never during this read.
        unsafe { self.packets.read_volatile() }
    }

    #[inline(always)]
    pub fn service_in(&mut self, now: u64) {
        let cur = self.cursor;
        if !cur.is_null() {
            self.service_start = now;
            self.service_word = cur;
        }
    }

    /// A service outside epoll_wait: `empty` is not for it.
    #[inline(always)]
    pub fn service_apart(&mut self) {
        self.service_word = std::ptr::null_mut();
    }

    /// Before epoll_wait polls again. One EMPTY per wait when no word was written since service_in.
    #[inline(always)]
    pub fn empty(&mut self) {
        let cur = self.cursor;
        if cur.is_null() || cur != self.service_word || cur == self.empty_end {
            return;
        }
        self.store_halves_at(cur, self.service_start, mark_high(Sub::Empty, 0));
        self.empty_end = self.cursor;
    }

    #[inline(always)]
    pub fn continued(&mut self) {
        self.continued += 1;
    }

    #[inline(always)]
    pub fn round(&mut self, now: u64, received: usize) {
        if self.cursor.is_null() {
            return;
        }
        if self.pending != 0 {
            self.flush_pending();
        }
        let hi = (now >> 32) as u32;
        if hi != self.round_hi {
            self.record_epoch(now, hi);
        }
        self.store_halves_at(self.cursor, now, io_high(0, 0, received));
    }

    #[inline(always)]
    pub fn read(&mut self, entry: u64, now: impl FnOnce() -> u64, fd: usize, total: usize) {
        let cur = self.cursor;
        if cur.is_null() {
            return;
        }
        if self.nested {
            self.nested = false;
            let high = io_high(1, fd, total);
            self.store_halves_at(cur, now(), high);
        } else if total != 0 {
            // Before the clock: the check in it would keep all 64 bits of `end` alive.
            let high = io_high(1, fd, total);
            let end = now();
            // SAFETY: cur and cur + 1 are the next two slots (or guard page at capacity).
            unsafe {
                store_halves(cur, entry, mark_high(Sub::ReadIn, 0));
                store_halves(cur.wrapping_add(1), end, high);
            }
            self.cursor = cur.wrapping_add(2);
        }
    }

    #[inline(always)]
    pub fn write(&mut self, now: u64, fd: usize, bytes: Option<usize>) {
        let cur = self.cursor;
        if cur.is_null() {
            return;
        }
        if self.nested {
            self.nested = false;
            let at = std::mem::replace(&mut self.open_write, std::ptr::null_mut());
            assert!(!at.is_null(), "poll-record: no open_write");
            let total = bytes.unwrap_or(0);
            assert!(
                total < (1 << 20),
                "poll-record: io count {total} exceeds 20 bits"
            );
            // SAFETY: `at` was written by flush_pending in this write call.
            unsafe { store_word(at, self.open_write_word | (total as u64) << 44) };
        } else if let Some(total) = bytes.filter(|&n| n != 0) {
            self.store_halves_at(cur, now, io_high(2, fd, total));
        }
    }

    #[inline(always)]
    pub fn serve_in(&mut self, opening: u64) -> *mut u64 {
        let cur = self.cursor;
        if cur.is_null() {
            return std::ptr::null_mut();
        }
        self.service_apart();
        if !self.nested {
            assert!(
                opening != 0,
                "poll-record: zero opening word for nested service"
            );
            self.pending = opening;
        }
        self.sent_before = self.packets();
        cur
    }

    /// A service inside a read or write call is over. If it received frames or sent packets,
    /// ensure the opening word is written and record RX_END at its end clock.
    #[inline(always)]
    pub fn serve_out(&mut self, before: *mut u64, end: impl FnOnce() -> u64) {
        if before.is_null() {
            return;
        }
        if self.cursor == before && self.packets() == self.sent_before {
            self.pending = 0;
            return;
        }
        if self.pending != 0 {
            self.flush_pending();
        }
        self.store_at(self.cursor, mark_word(end(), Sub::RxEnd, 0));
        self.nested = true;
    }

    fn recorded(&self) -> Option<(&Stream, &[u64])> {
        let s = self.stream.as_deref()?;
        let cur = self.cursor;
        if cur.is_null() {
            return None;
        }
        // SAFETY: the cursor follows the initialized prefix of this mapping.
        let words =
            unsafe { std::slice::from_raw_parts(s.words, cur.offset_from_unsigned(s.words)) };
        Some((s, words))
    }

    pub fn finish(&mut self, received: u64) -> io::Result<()> {
        if self.cursor.is_null() {
            return Ok(());
        }
        assert!(
            self.pending == 0 && !self.nested,
            "poll-record: unfinished nested call at finish"
        );
        let s = self.stream.as_mut().expect("a recording");
        let taken = s.taken.take();
        let taken_res = taken.map(stop_taken).transpose();
        let stop = clocks()?;
        let (s, words) = self.recorded().expect("a recording");
        let mut rounds = 0u64;
        let mut frames = 0u64;
        let mut reads = 0u64;
        let mut reads_with_bytes = 0u64;
        let mut read_bytes = 0u64;
        let mut read_ins = 0u64;
        let mut writes = 0u64;
        let mut write_bytes = 0u64;
        let mut requests = 0u64;
        let mut rx_ends = 0u64;
        let mut free_words = 0u64;
        let mut empties = 0u64;
        let mut epochs = 0u64;
        for &w in words {
            match (w >> 32) & 3 {
                0 => {
                    rounds += 1;
                    frames += w >> 44;
                }
                1 => {
                    let bytes = w >> 44;
                    reads += 1;
                    reads_with_bytes += u64::from(bytes != 0);
                    read_bytes += bytes;
                }
                2 => {
                    writes += 1;
                    write_bytes += w >> 44;
                }
                3 => match ((w >> 34) & 63) as u32 {
                    x if x == Sub::RxEnd as u32 => rx_ends += 1,
                    x if x == Sub::ReadIn as u32 => read_ins += 1,
                    x if x == Sub::Request as u32 => requests += 1,
                    x if x == Sub::Empty as u32 => empties += 1,
                    x if x == Sub::Free as u32 => free_words += 1,
                    x if x == Sub::Epoch as u32 => epochs += 1,
                    _ => {}
                },
                _ => unreachable!(),
            }
        }
        let frees = free_words / 2;
        let turns = reads_with_bytes + requests;
        let added_clocks = reads + requests + rx_ends + 2 * frees + self.continued;
        let word_count = words.len() as u64;
        let denom = turns as f64;
        let (words_per_turn, added_clocks_per_turn) = if turns == 0 {
            (0.0, 0.0)
        } else {
            (word_count as f64 / denom, added_clocks as f64 / denom)
        };
        let valid = frames == received;
        let continued = self.continued;
        let recording = events_file::Recording {
            hz: s.hz,
            start: s.start,
            stop,
            rounds,
            server: endpoint(s.server),
            first_fd: u32::try_from(s.base).expect("poll-record: first_fd exceeds u32"),
            peers: &s.peers,
            cpu: s.cpu,
            tid: s.tid,
            words,
        };
        let write_res = write_file(&s.path, |file| events_file::write(file, &recording));
        eprintln!(
            "ntcp: mark-set valid={valid} turns={turns} words={word_count} \
             words_per_turn={words_per_turn:.3} added_clocks={added_clocks} \
             added_clocks_per_turn={added_clocks_per_turn:.3} rounds={rounds} frames={frames} \
             received={received} reads={reads} read_bytes={read_bytes} read_ins={read_ins} \
             writes={writes} write_bytes={write_bytes} requests={requests} rx_ends={rx_ends} \
             frees={frees} empties={empties} epochs={epochs} continued={continued}"
        );
        let mut first_err = None;
        for err in [
            write_res.err(),
            taken_res.err(),
            (!valid).then(|| {
                io::Error::other(format!("mark-set frames {frames} != received {received}"))
            }),
        ]
        .into_iter()
        .flatten()
        {
            if first_err.is_none() {
                first_err = Some(err);
            } else {
                eprintln!("ntcp: poll-record: {err}");
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

#[test]
fn mark_set_words_match_every_path() {
    let mut off = Recorder::default();
    assert!(off.set_cursor_ptr().is_null());
    assert!(!off.recording());
    off.service_in(1);
    off.empty();
    assert!(off.serve_in(read_opening(2)).is_null());
    off.serve_out(std::ptr::null_mut(), || panic!("clock when off"));
    off.finish(0).unwrap();

    let server: SocketAddrV4 = "192.0.2.1:2117".parse().unwrap();
    let path = PathBuf::from("/dev/null");
    let mut r = Recorder::open(3_000_000_000, *server.ip(), path, PAGE).unwrap();
    let tx = std::cell::Cell::new(0u64);
    r.packets = tx.as_ptr();
    assert_eq!(r.set_cursor_ptr(), &raw mut r.cursor);

    // A clock that has run for more than 2^56 cycles: EPOCH has room for bits 32-55.
    let base = (1u64 << 56) + (1 << 32);
    r.stream.as_mut().unwrap().start = [base, 100];
    r.round_hi = (base >> 32) as u32;
    r.accept(5, server, "192.0.2.2:4660".parse().unwrap());

    // Empty services before any work write nothing.
    for t in [base + 1, base + 2] {
        r.service_in(t);
        r.empty();
    }
    assert!(r.recorded().unwrap().1.is_empty());

    let mut want = Vec::new();

    // Ordinary read and write.
    r.read(base + 10, || base + 15, 5, 27);
    want.extend([
        mark_word(base + 10, Sub::ReadIn, 0),
        io_word(base + 15, 1, 5, 27),
    ]);
    r.write(base + 20, 5, Some(9));
    want.push(io_word(base + 20, 2, 5, 9));

    // Read and write returning nothing write nothing and read no clock.
    r.read(base + 25, || panic!("clock on empty read"), 5, 0);
    r.write(base + 26, 5, None);
    r.write(base + 27, 5, Some(0));

    // Productive service inside a read: opening word, ROUND, RX_END, then READ.
    let before = r.serve_in(read_opening(base + 30));
    r.round(base + 30, 4);
    r.serve_out(before, || base + 35);
    r.read(base + 30, || base + 40, 5, 16);
    want.extend([
        mark_word(base + 30, Sub::ReadIn, 0),
        io_word(base + 30, 0, 0, 4),
        mark_word(base + 35, Sub::RxEnd, 0),
        io_word(base + 40, 1, 5, 16),
    ]);

    // Productive service inside a write: opening WRITE patched in place.
    let before = r.serve_in(write_opening(base + 50, 5));
    r.round(base + 50, 2);
    r.serve_out(before, || base + 55);
    r.write(base + 50, 5, Some(42));
    want.extend([
        io_word(base + 50, 2, 5, 42),
        io_word(base + 50, 0, 0, 2),
        mark_word(base + 55, Sub::RxEnd, 0),
    ]);

    // Nested service that only sends: opening word and RX_END.
    let before = r.serve_in(read_opening(base + 56));
    tx.set(tx.get() + 1);
    r.serve_out(before, || base + 57);
    r.read(base + 56, || base + 58, 5, 0);
    want.extend([
        mark_word(base + 56, Sub::ReadIn, 0),
        mark_word(base + 57, Sub::RxEnd, 0),
        io_word(base + 58, 1, 5, 0),
    ]);
    let before = r.serve_in(write_opening(base + 59, 5));
    tx.set(tx.get() + 2);
    r.serve_out(before, || base + 60);
    r.write(base + 59, 5, Some(8));
    want.extend([
        io_word(base + 59, 2, 5, 8),
        mark_word(base + 60, Sub::RxEnd, 0),
    ]);

    // Nested service that does nothing leaves the call ordinary and reads no clock.
    let before = r.serve_in(read_opening(base + 62));
    r.serve_out(before, || panic!("clock on empty service"));
    r.read(base + 62, || panic!("clock on empty read"), 5, 0);
    let before = r.serve_in(write_opening(base + 65, 5));
    r.serve_out(before, || panic!("clock on empty service"));
    r.write(base + 65, 5, Some(12));
    want.push(io_word(base + 65, 2, 5, 12));

    // EMPTY once over several empty polls.
    for t in [70, 71, 72, 73] {
        r.service_in(base + t);
        r.empty();
    }
    want.push(mark_word(base + 70, Sub::Empty, 0));
    r.read(base + 80, || base + 81, 5, 1);
    r.service_in(base + 82);
    r.empty();
    want.extend([
        mark_word(base + 80, Sub::ReadIn, 0),
        io_word(base + 81, 1, 5, 1),
        mark_word(base + 82, Sub::Empty, 0),
    ]);

    // EPOCH when the upper 32 bits change before a ROUND; none on a second ROUND in that half.
    let next_half = base + (1 << 32) + 50;
    r.service_in(next_half);
    r.round(next_half, 3);
    r.empty();
    r.round(next_half + 10, 1);
    want.extend([
        mark_word(next_half, Sub::Epoch, 2),
        io_word(next_half, 0, 0, 3),
        io_word(next_half + 10, 0, 0, 1),
    ]);

    assert_eq!(r.recorded().unwrap().1, want);
    r.finish(10).unwrap();
}

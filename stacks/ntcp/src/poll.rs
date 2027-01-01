//! SBMARKS v3: the sole DPDK owner's productive receive drives and positive I/O calls,
//! recorded into the file SB_MARKS names. Without SB_MARKS nothing is mapped or written.
//! A drive and a write are stamped as they start, a read as it returns bytes.
//!
//! SB_EXTRA_MARKS (0, 2, 4 or 8; default 0) has the application add that many
//! marks of kind 3 per request (ntcp_mux_extra_marks), to measure what a mark
//! costs. Such a recording can only be discarded: SB_MARKS must be /dev/null.

use crate::owner::tsc;
use std::fs::File;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::IntoRawFd;
use std::path::PathBuf;

const PAGE: usize = 4096; // Linux x86_64
// 8 GiB, whatever SB_EXTRA_MARKS: 97.6M requests of 3 + 8 marks, 101 s at 957,938/s.
const BYTES: usize = if cfg!(test) { PAGE } else { 8 << 30 };
const SLOTS: usize = 1 << 10;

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

/// Off by default: a null cursor and no stream.
#[derive(Default)]
pub struct Recorder {
    /// The application's extra marks advance it too, between two calls
    /// (ntcp_mux_extra_marks).
    pub(crate) cursor: *mut u64,
    stream: Option<Box<Stream>>,
}

struct Stream {
    words: *mut u64,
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
        // SAFETY: this stream owns the whole mapping, including the guard.
        let result = unsafe { libc::munmap(self.words.cast(), BYTES + PAGE) };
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
        let path = std::env::var_os("SB_MARKS");
        if extra != 0 && path.as_deref() != Some("/dev/null".as_ref()) {
            let why = format!("SB_EXTRA_MARKS={extra} needs SB_MARKS=/dev/null, not {path:?}");
            return Err(io::Error::other(why));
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
        let mut recorder = Self::new(hz, config.address, path.into())?;
        recorder.stream.as_mut().expect("a new recording").extra = extra;
        Ok(recorder)
    }

    /// SB_EXTRA_MARKS, 0 while not recording.
    pub fn extra(&self) -> u64 {
        self.stream.as_deref().map_or(0, |s| s.extra)
    }

    fn new(hz: u64, address: Ipv4Addr, path: PathBuf) -> io::Result<Self> {
        // SAFETY: a fresh private anonymous mapping, initially inaccessible.
        let words = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                BYTES + PAGE,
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
            words: words.cast(),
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
        if unsafe { libc::mprotect(words, BYTES, libc::PROT_READ | libc::PROT_WRITE) } != 0
            || unsafe { libc::madvise(words, BYTES, libc::MADV_POPULATE_WRITE) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        stream.start = clocks()?;
        Ok(Self {
            cursor: stream.words,
            stream: Some(stream),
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
    pub fn round(&mut self, now: u64, received: usize) {
        self.append(|| now, 0, 0, received);
    }

    /// `now` is called only while recording, after the read's work.
    #[inline(always)]
    pub fn read(&mut self, now: impl FnOnce() -> u64, fd: usize, total: usize) {
        self.append(now, 1, fd, total);
    }

    #[inline(always)]
    pub fn write(&mut self, now: u64, fd: usize, total: usize) {
        self.append(|| now, 2, fd, total);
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

    pub fn finish(&self, received: u64) -> io::Result<()> {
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
    fn header(&self, words: &[u64], stop: [u64; 2], received: u64) -> io::Result<[u64; 12]> {
        // All four possible kind values fit; the fourth is the extra marks'.
        let mut events = [0u64; 4];
        let mut totals = [0u64; 4];
        for &word in words {
            let kind = (word >> 32 & 3) as usize;
            events[kind] += 1;
            totals[kind] += word >> 44;
        }
        let [rounds, reads, writes, extra] = events;
        let [frames, read_bytes, write_bytes, _] = totals;
        let slots = self.peers.len() as u64;
        let words = words.len() as u64;
        // The requests with extra marks; the application prints its own count.
        let requests = extra.checked_div(self.extra).unwrap_or(0);
        let valid = !events[..3].contains(&0)
            && extra == requests * self.extra
            && (requests != 0) == (self.extra != 0)
            && slots != 0
            && frames == received
            && self.hz != 0
            && self.start[0] <= stop[0];
        eprintln!(
            "ntcp: poll-record valid={valid} server={} slots={slots} words={words} \
             rounds={rounds} frames={frames} received={received} reads={reads} read_bytes={read_bytes} \
             writes={writes} write_bytes={write_bytes} \
             tsc_hz={} start_tsc={} SB_MARKS={:?} read_clock=return \
             SB_EXTRA_MARKS={} base_marks={} extra_marks={extra} extra_requests={requests}",
            self.server,
            self.hz,
            self.start[0],
            self.path,
            self.extra,
            words - extra
        );
        if !valid {
            return Err(io::Error::other("invalid poll recording"));
        }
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

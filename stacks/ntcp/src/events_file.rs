//! The file of a marks-set recording: SBMARKS version 4 (frameworks/record/sb_events.h) with one writer, the owner,
//! which is stack and application on one thread.

use std::io::{self, Write};

pub(crate) struct Recording<'a> {
    pub hz: u64,
    /// TSC and CLOCK_REALTIME nanoseconds.
    pub start: [u64; 2],
    pub stop: [u64; 2],
    pub rounds: u64,
    /// Address and port in network order, the last 16 bits 0.
    pub server: u64,
    pub first_fd: u32,
    /// As `server`, by slot.
    pub peers: &'a [u64],
    pub cpu: u32,
    pub tid: u32,
    pub words: &'a [u64],
}

pub(crate) fn write(out: &mut impl Write, r: &Recording) -> io::Result<()> {
    let pair = |low: u32, high: u32| u64::from(low) | u64::from(high) << 32;
    let slots = u32::try_from(r.peers.len()).expect("slots within u32");
    let words = r.words.len() as u64;
    let header = [
        u64::from_le_bytes(*b"SBMARKS\0"),
        pair(4, 1), // version, writers
        r.hz,
        r.start[0], // setup
        r.start[0],
        r.start[1],
        r.stop[0],
        r.stop[1],
        r.rounds,
        words,
        pair(slots, r.first_fd),
        r.server | 1 << 48,
    ];
    let peers: Vec<u64> = r.peers.iter().flat_map(|&peer| [peer, u64::MAX]).collect();
    let writer = [
        pair(0, r.cpu),     // SB_EVENTS_ROLE_OWNER
        pair(r.tid, r.tid), // the recorded thread reads the clock itself
        words,
        r.start[0],
        r.stop[0],
    ];
    for part in [&header[..], &peers, &writer, r.words] {
        // SAFETY: initialized u64s are contiguous little-endian bytes on x86_64.
        let bytes = unsafe { std::slice::from_raw_parts(part.as_ptr().cast(), size_of_val(part)) };
        out.write_all(bytes)?;
    }
    Ok(())
}

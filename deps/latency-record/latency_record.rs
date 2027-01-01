// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
//
// The file a server's latency recorder leaves for one run: its numbers, for the recorder and for the program that reads
// it. What the application's C++ writes stands in latency_record.h too; a test compares the two.
//
// Little-endian 64-bit words: the header, then sections of fixed-size entries, each starting at a multiple of ALIGN
// bytes. Times are TSC cycles unless a name says "card" or "UTC".

/// Bits of an entry: its word, the lowest bit, the number of bits.
#[derive(Clone, Copy)]
pub struct Field(pub usize, pub u32, pub u32);

impl Field {
    #[inline(always)]
    pub const fn get(self, entry: &[u64]) -> u64 {
        entry[self.0] >> self.1 & u64::MAX >> (64 - self.2)
    }

    /// `value` at the field's place, to be or-ed into its word.
    #[inline(always)]
    pub const fn put(self, value: u64) -> u64 {
        (value & u64::MAX >> (64 - self.2)) << self.1
    }
}

// The header.
pub const MAGIC: u64 = u64::from_le_bytes(*b"SBLATREC");
pub const VERSION: u64 = 8;
pub const LINUX_VERSION: u64 = 7;
pub const HEADER_BYTES: u64 = 4096;
pub const ALIGN: u64 = 64;
pub const H_MAGIC: Field = Field(0, 0, 64);
pub const H_VERSION: Field = Field(1, 0, 32);
pub const H_HEADER_BYTES: Field = Field(1, 32, 32);
pub const H_TSC_HZ: Field = Field(2, 0, 64);
pub const H_CARD_HZ: Field = Field(3, 0, 64); // zero for software polling
pub const H_WINDOW_START: Field = Field(4, 0, 64); // both the start of a round; the first is the first R entry's
pub const H_WINDOW_END: Field = Field(5, 0, 64);
pub const H_FLAGS: Field = Field(6, 0, 32);
pub const H_MAX_FRAME_DATA: Field = Field(6, 32, 32); // most octets of data one frame can carry
pub const H_STOP_THRESHOLD: Field = Field(7, 0, 64); // shortest stop the clock watcher writes
pub const H_PLACE_START: Field = Field(8, 0, 64); // words of F that ntcp had written
pub const H_PLACE_END: Field = Field(9, 0, 64);
// Both are always set. Bit 0, the last stream and the last section are unused and 0: what else had the server's CPU is in
// a file of its own, which stackbench-linux-record writes.
pub const FLAG_COUNTS: u64 = 2; // the words from COUNTS_AT on are filled in
pub const FLAG_READINGS: u64 = 4; // the words from H_SERVER_CPU on are filled in
// F begins at software capture. No NIC clock pairs. Linux stores this flag in the optional 18th word of M.
pub const FLAG_SOFTWARE_POLL: u64 = 8;

// Counters: two words each, at the window's start and at its end.
pub const COUNTERS_AT: usize = 10;
pub const COUNTER_DATA_FRAMES: usize = 0; // ntcp's arrival_counts()
pub const COUNTER_DROPPED: usize = 1;
pub const COUNTER_UNSTAMPED: usize = 2;
pub const COUNTER_RECEIVED: usize = 3; // frames all drives received, ACKs included
pub const COUNTER_REQUESTS: usize = 4; // requests the application served
pub const COUNTER_FLUSHES: usize = 5; // times at least one staged frame went to the driver (*_FLUSHES: its low bits)

// Entries lost, a word for each stream: F, S, R, X, clock pairs, stops, unused (0).
pub const LOST_AT: usize = 22;
pub const STREAMS: usize = 7;
// Two words are unused.
pub const H_PARTIAL_BURSTS: Field = Field(31, 0, 64); // some but not all packets accepted

// Sections: three words each.
pub const SECTIONS_AT: usize = 32;
pub const SECTION_OFFSET: Field = Field(0, 0, 64); // bytes from the file's start
pub const SECTION_ENTRIES: Field = Field(1, 0, 64);
pub const SECTION_ENTRY_BYTES: Field = Field(2, 0, 32);
pub const SECTION_ZERO: Field = Field(2, 32, 32);
pub const SECTION_F: usize = 0;
pub const SECTION_S: usize = 1;
pub const SECTION_R: usize = 2;
pub const SECTION_X: usize = 3;
pub const SECTION_CONN_START: usize = 4; // every connection open at the window's start
pub const SECTION_CONN_END: usize = 5;
pub const SECTION_PAIRS: usize = 6;
pub const SECTION_STOPS: usize = 7;
pub const SECTION_UNUSED: usize = 8; // no entries

// What became of each stream's entries (F and S: words), three words each in the order of LOST_AT: produced, taken out of the
// buffer, written to disk. Each from a counter of its own; all three must be the section's number of entries.
pub const COUNTS_AT: usize = 64;

// The kernel's counts for the server's CPU and thread: how often something else had the CPU, not for how long. Read once
// before the window and once after it; a row has two words, the first and the second reading.
pub const H_SERVER_CPU: Field = Field(88, 0, 32);
pub const H_SERVER_THREAD: Field = Field(88, 32, 32);
pub const H_READ_BEFORE: Field = Field(89, 0, 64); // TSC when the first reading was complete
pub const H_READ_AFTER: Field = Field(90, 0, 64); // TSC when the second one began
// Requests that arrived from here on (TSC, in the window) are counted in the figures; the ones before it are only matched
// and split.
pub const H_COUNT_FROM: Field = Field(91, 0, 64);
pub const READINGS_AT: usize = 92;
// Rows 0 to 5, /proc/interrupts: LOC, RES, CAL, TLB, the sum of the numbered lines, the sum of the others. Rows 6 to 15,
// /proc/softirqs: its ten lines, HI to RCU.
pub const READING_SWITCHES: usize = 16; // status: nonvoluntary_ctxt_switches
pub const READING_WAIT: usize = 17; // schedstat, ns: waited on the run queue
pub const READING_ON_CPU: usize = 18; // schedstat, ns: ran
pub const READINGS: usize = READING_ON_CPU + 1;
// ntcp: active_start_unix_ns, counted_start_unix_ns, counted_end_unix_ns, each a u64 in nanoseconds since the Unix epoch.
pub const UTC_AT: usize = READINGS_AT + 2 * READINGS;
pub const ENTRY_WORDS: [usize; 9] = [1, 1, 2, 8, 5, 5, 3, 2, 3];

// F, frames with data and held answers, as ntcp's arrival log writes them. A short entry is one word; a long one has
// F_LONG for the slot and F_LONG_WORDS words.
pub const F_STAMP: Field = Field(0, 0, 32); // NIC clock, or at software capture: ntcp TSC / Linux monotonic ns
pub const F_SLOT: Field = Field(0, 32, 16); // the connection, as ntcp counts it
pub const F_OCTETS: Field = Field(0, 48, 16); // ntcp short entry: bytes of data beginning at the expected sequence number
pub const F_END: Field = Field(0, 48, 16); // Linux short entry: low bits of the sequence number after the last octet
pub const F_LONG: u64 = 0xffff;
pub const F_LONG_WORDS: usize = 3;
pub const F_LONG_OCTETS: Field = Field(0, 48, 16);
pub const F_LONG_SEQ: Field = Field(1, 0, 32); // of the first octet
pub const F_LONG_SLOT: Field = Field(1, 32, 16);
pub const F_LONG_IN_ORDER: Field = Field(1, 48, 1); // it began at the number expected; its octets may have come before
// No frame, but an answer that ntcp holds back: F_LONG_SEQ is the first octet held, in the SERVER's stream, F_LONG_OCTETS
// how many; stamp, order and F_LONG_NEXT are 0. An answer that joins it has an entry of its own: same start, more octets.
pub const F_LONG_HELD: Field = Field(1, 49, 1);
pub const F_LONG_MARK: Field = Field(1, 50, 14); // 0: all kept. Linux uses bit 50 for merged frames.
pub const F_NOTHING: u64 = 1;
pub const F_PART: u64 = 2;
pub const F_PRUNED: u64 = 4; // no frame, F_LONG_SEQ begins the discarded suffix
pub const F_LONG_NEXT: Field = Field(2, 0, 32); // the number ntcp expects after it; 0 if held
pub const F_LONG_ZERO_TOO: Field = Field(2, 32, 32);

// R, rounds recorded by ntcp.
pub const ROUND_TSC: Field = Field(0, 0, 64); // its start
pub const ROUND_PLACE: Field = Field(1, 0, 32); // words of F before it
pub const ROUND_FRAMES: Field = Field(1, 32, 16); // received, those without data included
pub const ROUND_FLUSHES: Field = Field(1, 48, 16);

// S, requests served. On disk ntcp uses bit 47 for an extra word whenever input remains, the high TSC bits changed
// since the last S (initially H_WINDOW_START), or frames went to the driver since the last S, R or KIND_EMPTY_TURN.
// Otherwise the high bits and flush count carry over and left is zero. The reader replaces S_EXT with S_FLUSHED.
pub const S_TSC: Field = Field(0, 0, 32); // start of the request's own work
pub const S_FD: Field = Field(0, 32, 14);
pub const S_KEPT: Field = Field(0, 46, 1); // input remains buffered, so the application expects to keep the answer
pub const S_EXT: Field = Field(0, 47, 1);
pub const S_END: Field = Field(0, 48, 16); // of the request's end in the stream
pub const S_HIGH: Field = Field(1, 0, 32); // high bits of the request's TSC
pub const S_LEFT: Field = Field(1, 32, 16); // octets read behind the request
pub const S_FLUSHES: Field = Field(1, 48, 16); // low bits of the cumulative flush count

// Linux and unpacked ntcp: one word for each S and R. On Linux a KIND_TIME precedes every entry that comes 2^31 cycles
// or more after the last of its own stream.
pub const S_FLUSHED: Field = Field(0, 47, 1); // staged answers went to the driver since the last S, R or KIND_EMPTY_TURN
pub const R_TSC: Field = Field(0, 0, 32); // its start
pub const R_PLACE: Field = Field(0, 32, 16); // words of F before it
pub const R_FRAMES: Field = Field(0, 48, 14); // received, those without data included
pub const R_INSIDE: Field = Field(0, 62, 1); // it ran inside a read or write call
pub const R_FLUSHED: Field = Field(0, 63, 1);

// Linux R: a poll (R_TSC, R_FRAMES), or a send return. Version 6 marked only full sends, with R_TSC and R_SEND.
// LINUX_VERSION marks every positive return, when the socket admitted bytes, including a prefix with no reply end.
pub const R_SEND_FD: Field = Field(0, 32, 14);
pub const R_SEND_COUNT: Field = Field(0, 46, 15); // FIFO reply ends crossed by this send
pub const R_SEND_MORE: Field = Field(0, 61, 1); // short send or buffer growth while serializing a reply
pub const R_SEND: Field = Field(0, 62, 1);
pub const R_ADMISSION: Field = Field(0, 63, 1);

// X, rare entries.
pub const X_KIND: Field = Field(0, 0, 32);
pub const X_ARG: Field = Field(0, 32, 32);
pub const X_TSC: Field = Field(1, 0, 64);
pub const X_PLACE: Field = Field(2, 0, 64); // words of F (as H_PLACE_START counts), S and R entries before it
pub const X_SERVED: Field = Field(3, 0, 64); // requests, including handshakes, regardless of S extensions
pub const X_ROUNDS: Field = Field(4, 0, 64);
pub const X_A: Field = Field(5, 0, 64);
pub const X_B: Field = Field(6, 0, 64);
pub const X_C: Field = Field(7, 0, 64);
pub const KIND_TIME: u64 = 1; // tsc = the time of the S or R entry that follows; Linux only
pub const KIND_ROUND_END: u64 = 2; // tsc = end of the last round, which ran inside a call; arg = CALL_READ or CALL_WRITE
pub const KIND_FREEING: u64 = 3; // tsc = begin, a = end of a freeing of old values
pub const KIND_EMPTY_TURN: u64 = 4; // tsc = begin of work that served no request, up to the next entry, a = flushes; see TURN_*
pub const KIND_OPENED: u64 = 5; // OPEN_*, b = read, c = early_end (Linux: format version) on opening, served on closing
pub const KIND_CLOSED: u64 = 6;
pub const CALL_READ: u64 = 1;
pub const CALL_WRITE: u64 = 2;
// An empty turn's reads gave no whole request, or it wrote kept answers before a read. It is written before its write.
pub const TURN_FD: Field = Field(0, 32, 16);
pub const TURN_WROTE_KEPT: Field = Field(0, 48, 1);
pub const TURN_FLUSHED: Field = Field(0, 49, 1); // set by the program that reads the file
pub const TURN_ZERO: Field = Field(0, 50, 14);
pub const OPEN_FD: Field = Field(0, 32, 16);
pub const OPEN_SLOT: Field = Field(0, 48, 16);
pub const OPEN_FIRST: Field = Field(5, 0, 32);
pub const OPEN_NEXT: Field = Field(5, 32, 32);

// The tables of connections. First, next, read: ntcp's ArrivalBase.
pub const CONN_FD: Field = Field(0, 0, 32);
pub const CONN_SLOT: Field = Field(0, 32, 32);
pub const CONN_FIRST: Field = Field(1, 0, 32);
pub const CONN_NEXT: Field = Field(1, 32, 32);
pub const CONN_READ: Field = Field(2, 0, 64);
pub const CONN_SERVED: Field = Field(3, 0, 64); // octets the application has taken out of its buffer as requests
pub const CONN_EARLY_END: Field = Field(4, 0, 32); // [next, early_end) has no known stamps, gaps included

// Clock pairs: the card's clock, read between two reads of the TSC.
pub const PAIR_BEFORE: Field = Field(0, 0, 64);
pub const PAIR_CARD: Field = Field(1, 0, 64);
pub const PAIR_AFTER: Field = Field(2, 0, 64);

// Stops of the whole machine.
pub const STOP_BEGIN: Field = Field(0, 0, 64);
pub const STOP_END: Field = Field(1, 0, 64);

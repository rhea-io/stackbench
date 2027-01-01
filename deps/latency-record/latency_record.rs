// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
//
// The entries in the file that stackbench-linux-record writes of a server's run, for the program that reads it. The
// file's blocks are in launch/record/linux_record.h. What the application's C++ writes stands in latency_record.h too;
// a test compares the two.
//
// Little-endian 64-bit words. Times are TSC cycles unless a name says "card".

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

pub const LINUX_VERSION: u64 = 7; // in KIND_OPENED
// F begins at software capture. No NIC clock pairs. In the optional 18th word of M.
pub const FLAG_SOFTWARE_POLL: u64 = 8;

// F, frames with data. A short entry is one word; a long one has F_LONG for the slot and F_LONG_WORDS words.
pub const F_STAMP: Field = Field(0, 0, 32); // NIC clock, or at software capture: monotonic ns
pub const F_SLOT: Field = Field(0, 32, 16); // the connection
pub const F_END: Field = Field(0, 48, 16); // of the sequence number after the last octet
pub const F_LONG: u64 = 0xffff;
pub const F_LONG_WORDS: usize = 3;
pub const F_LONG_OCTETS: Field = Field(0, 48, 16);
pub const F_LONG_SEQ: Field = Field(1, 0, 32); // of the first octet
pub const F_LONG_SLOT: Field = Field(1, 32, 16);
pub const F_LONG_IN_ORDER: Field = Field(1, 48, 1); // it began at the highest number reached
pub const F_LONG_MARK: Field = Field(1, 49, 15); // 0 or F_MERGED
pub const F_MERGED: u64 = 2; // several frames in one, their size and number in the upper half of the last word
pub const F_LONG_NEXT: Field = Field(2, 0, 32); // the highest number reached with it
pub const F_LONG_ZERO_TOO: Field = Field(2, 32, 32); // unless merged

// S, requests served, and R, polls and sends: one word each. The low 32 bits of a time are enough because a KIND_TIME
// entry precedes every entry that comes 2^31 cycles or more after the last of its own stream.
pub const S_TSC: Field = Field(0, 0, 32); // start of the request's own work
pub const S_FD: Field = Field(0, 32, 14);
pub const S_KEPT: Field = Field(0, 46, 1); // input remains buffered, so the application expects to keep the answer
pub const S_FLUSHED: Field = Field(0, 47, 1); // 0
pub const S_END: Field = Field(0, 48, 16); // of the request's end in the stream
// A poll.
pub const R_TSC: Field = Field(0, 0, 32); // its start
pub const R_ZERO: Field = Field(0, 32, 16);
pub const R_FRAMES: Field = Field(0, 48, 14); // events returned
// A send return. Every positive one is marked, when the socket admitted bytes, including a prefix with no reply end.
pub const R_SEND_FD: Field = Field(0, 32, 14);
pub const R_SEND_COUNT: Field = Field(0, 46, 15); // FIFO reply ends crossed by this send
pub const R_SEND_MORE: Field = Field(0, 61, 1); // short send or buffer growth while serializing a reply
pub const R_SEND: Field = Field(0, 62, 1);
pub const R_ADMISSION: Field = Field(0, 63, 1);

// X, rare entries.
pub const X_KIND: Field = Field(0, 0, 32);
pub const X_TSC: Field = Field(1, 0, 64);
pub const X_PLACE: Field = Field(2, 0, 64); // 0
pub const X_SERVED: Field = Field(3, 0, 64); // S and R entries before it
pub const X_ROUNDS: Field = Field(4, 0, 64);
pub const X_A: Field = Field(5, 0, 64);
pub const X_B: Field = Field(6, 0, 64);
pub const X_C: Field = Field(7, 0, 64);
pub const KIND_TIME: u64 = 1; // tsc = the time of the S or R entry that follows
pub const KIND_FREEING: u64 = 3; // tsc = begin, a = end of a freeing of old values
pub const KIND_EMPTY_TURN: u64 = 4; // tsc = begin of work that served no request, up to the next entry; see TURN_*
pub const KIND_OPENED: u64 = 5; // OPEN_*, a = both addresses, b = local port, c = LINUX_VERSION
pub const KIND_CLOSED: u64 = 6; // OPEN_FD, c = octets served
// An empty turn's reads gave no whole request, or it wrote kept answers before a read. It is written before its write.
pub const TURN_FD: Field = Field(0, 32, 16);
pub const TURN_WROTE_KEPT: Field = Field(0, 48, 1);
pub const TURN_ZERO: Field = Field(0, 49, 15);
pub const OPEN_FD: Field = Field(0, 32, 16);
pub const OPEN_SLOT: Field = Field(0, 48, 16); // the peer's port

// Clock pairs: the card's clock or CLOCK_MONOTONIC in ns, read between two reads of the TSC.
pub const PAIR_BEFORE: Field = Field(0, 0, 64);
pub const PAIR_CARD: Field = Field(1, 0, 64);
pub const PAIR_AFTER: Field = Field(2, 0, 64);

// Stops of the whole machine.
pub const STOP_BEGIN: Field = Field(0, 0, 64);
pub const STOP_END: Field = Field(1, 0, 64);

// Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
//! Convert ntcp's arrival log into SBARRIV v1 words and rewrite temporary ROUND marks.

use ntcp_native::{Arrival, ArrivalBase, ArrivalCounts, decode};

const SLOTS: usize = 1 << 10;
const MAX_ODD: usize = 200;
const CHECKPOINT_STRIDE: usize = 1024;
const POS_MASK: u64 = (1 << 20) - 1;
const MAX_BYTES: u32 = 1 << 20;
const MAX_DRIVE_WORDS: u64 = 1023;
const BACK_TOLERANCE: u32 = 1 << 20;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ClockPair {
    pub tsc: u64,
    pub card: u64,
    pub unix_ns: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Accepted {
    pub position: u64,
    pub base: ArrivalBase,
    pub slot: u16,
    pub unix_ns: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OddFrame {
    pub unix_us: u64,
    pub slot: u16,
    pub len: u16,
    pub added: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Summary {
    pub words: u64,
    pub short: u64,
    pub long: u64,
    pub held: u64,
    pub pruned: u64,
    pub early_connections: u64,
    pub early_frames: u64,
    pub early_bytes: u64,
    pub last_early_unix_us: u64,
    pub odd: u64,
    pub broken: u64,
    pub dropped: u64,
    pub unstamped: u64,
    pub data_frames: u64,
    pub card_hz: u64,
    pub odd_frames: Vec<OddFrame>,
}

impl Summary {
    pub(crate) fn valid(&self) -> bool {
        self.broken == 0 && self.dropped == 0 && self.unstamped == 0
    }
}

/// Temporary ROUND word while arrivals are on: low 20 bits of log position in bits 34..54,
/// frames received (< 1024) in bits 54..64.
#[inline(always)]
pub(crate) fn temp_round(now: u64, received: usize, position: u64) -> u64 {
    assert!(
        received < (1 << 10),
        "poll-record: round received {received} exceeds 10 bits"
    );
    now as u32 as u64 | ((position & POS_MASK) << 34) | ((received as u64) << 54)
}

pub(crate) fn header(words: u64, start: ClockPair, stop: ClockPair) -> [u64; 9] {
    [
        u64::from_le_bytes(*b"SBARRIV\0"),
        1,
        words,
        start.tsc,
        start.card,
        start.unix_ns,
        stop.tsc,
        stop.card,
        stop.unix_ns,
    ]
}

#[inline(always)]
fn arrival_word(stamp: u32, slot: u16, bytes: u32) -> u64 {
    assert!(
        usize::from(slot) < SLOTS,
        "arrivals: slot {slot} exceeds 10 bits"
    );
    assert!(bytes < MAX_BYTES, "arrivals: bytes {bytes} exceeds 20 bits");
    u64::from(stamp) | (u64::from(slot) << 34) | (u64::from(bytes) << 44)
}

#[inline(always)]
fn unwrap_back(after: u64, stamp: u32) -> u64 {
    let ahead = stamp.wrapping_sub(after as u32);
    if ahead <= BACK_TOLERANCE {
        after.wrapping_add(u64::from(ahead))
    } else {
        after.wrapping_sub(u64::from((after as u32).wrapping_sub(stamp)))
    }
}

fn interpolate_us(card: u64, start: ClockPair, stop: ClockPair) -> u64 {
    let num =
        (i128::from(card) - i128::from(start.card)) * i128::from(stop.unix_ns - start.unix_ns);
    let den = i128::from(stop.card - start.card);
    let unix_ns = i128::from(start.unix_ns) + num / den;
    u64::try_from(unix_ns / 1000).unwrap_or(0)
}

#[derive(Clone, Copy)]
struct ConnState {
    slot: u16,
    next: u32,
}

#[derive(Clone, Copy)]
struct PendingOdd {
    log_pos: usize,
    slot: u16,
    len: u16,
    added: u32,
}

#[derive(Default)]
struct State {
    conns: Vec<Option<ConnState>>,
    acc_idx: usize,
    log_pos: usize,
    entry_count: usize,
    truncated: bool,
    checkpoints: Vec<usize>,
    pending_odd: Vec<PendingOdd>,
    words: u64,
    short: u64,
    long: u64,
    held: u64,
    pruned: u64,
    early_connections: u64,
    early_frames: u64,
    early_bytes: u64,
    last_early_unix_us: u64,
    odd: u64,
    broken: u64,
}

impl State {
    fn apply_accept(&mut self, acc: Accepted, emit: &mut impl FnMut(u64)) {
        let idx = usize::from(acc.base.connection);
        if idx >= self.conns.len() {
            self.conns.resize(idx + 1, None);
        }
        self.conns[idx] = Some(ConnState {
            slot: acc.slot,
            next: acc.base.next,
        });
        let early = acc.base.next.wrapping_sub(acc.base.first);
        if early != 0 {
            self.early_connections += 1;
            self.early_bytes += u64::from(early);
            self.last_early_unix_us = acc.unix_ns / 1000;
            if early >= MAX_BYTES {
                self.broken += 1;
            } else {
                emit(arrival_word(0, acc.slot, early));
                self.words += 1;
            }
        }
    }

    fn step_entry(
        &mut self,
        log: &[u64],
        accepted: &[Accepted],
        trailing: bool,
        emit: &mut impl FnMut(u64),
    ) -> bool {
        let p = self.log_pos;
        while self.acc_idx < accepted.len() && accepted[self.acc_idx].position <= p as u64 {
            let acc = accepted[self.acc_idx];
            self.acc_idx += 1;
            self.apply_accept(acc, emit);
        }
        let Some((entry, step)) = decode(&log[p..]) else {
            self.truncated = true;
            self.broken += 1;
            return false;
        };
        if self.entry_count & (CHECKPOINT_STRIDE - 1) == 0 {
            self.checkpoints.push(p);
        }
        self.entry_count += 1;
        self.log_pos = p + step;
        let words_before = self.words;
        match entry {
            Arrival::Short {
                stamp,
                connection,
                end,
            } => {
                self.short += 1;
                if let Some(conn) = self
                    .conns
                    .get_mut(usize::from(connection))
                    .and_then(Option::as_mut)
                {
                    let bytes = u32::from(end.wrapping_sub(conn.next as u16));
                    conn.next = conn.next.wrapping_add(bytes);
                    emit(arrival_word(stamp, conn.slot, bytes));
                    self.words += 1;
                } else {
                    self.early_frames += 1;
                }
            }
            Arrival::Long {
                stamp,
                connection,
                len,
                in_order,
                next: after,
                ..
            } => {
                self.long += 1;
                if let Some(conn) = self
                    .conns
                    .get_mut(usize::from(connection))
                    .and_then(Option::as_mut)
                {
                    let bytes = after.wrapping_sub(conn.next);
                    conn.next = after;
                    if !(in_order && bytes == u32::from(len)) {
                        self.odd += 1;
                        if self.pending_odd.len() < MAX_ODD {
                            self.pending_odd.push(PendingOdd {
                                log_pos: p,
                                slot: conn.slot,
                                len,
                                added: bytes,
                            });
                        }
                    }
                    if bytes >= MAX_BYTES {
                        self.broken += 1;
                    } else if bytes != 0 {
                        emit(arrival_word(stamp, conn.slot, bytes));
                        self.words += 1;
                    }
                } else {
                    self.early_frames += 1;
                }
            }
            Arrival::Held { .. } => self.held += 1,
            Arrival::Pruned { .. } => self.pruned += 1,
        }
        if trailing && self.words > words_before {
            self.broken += self.words - words_before;
        }
        true
    }
}

/// Convert `log` in log order, rewriting every temporary ROUND in `marks` to its final form
/// (bits 34..44: arrival words of that drive, bits 44..64: frames received) and streaming each
/// output word to `emit`.
pub(crate) fn convert(
    log: &[u64],
    accepted: &[Accepted],
    marks: &mut [u64],
    start: ClockPair,
    stop: ClockPair,
    counts: ArrivalCounts,
    mut emit: impl FnMut(u64),
) -> Summary {
    assert!(
        accepted.windows(2).all(|w| w[0].position <= w[1].position),
        "arrivals: accepted positions went backwards"
    );
    let mut state = State::default();
    let mut prev_pos = 0u64;
    let log_len = log.len() as u64;

    for mark in marks.iter_mut() {
        if ((*mark >> 32) & 3) != 0 {
            continue;
        }
        let w = *mark;
        let low20 = (w >> 34) & POS_MASK;
        let received = w >> 54;
        let round_pos = prev_pos + (low20.wrapping_sub(prev_pos) & POS_MASK);
        prev_pos = round_pos;
        let words_before = state.words;
        if round_pos > log_len {
            state.broken += 1;
        }
        let target = round_pos.min(log_len) as usize;
        while !state.truncated && state.log_pos < target {
            if !state.step_entry(log, accepted, false, &mut emit) {
                break;
            }
        }
        if state.log_pos > target {
            // A multi-word log entry straddled the drive's position.
            state.broken += 1;
        }
        while state.acc_idx < accepted.len() && accepted[state.acc_idx].position < round_pos {
            let acc = accepted[state.acc_idx];
            state.acc_idx += 1;
            state.apply_accept(acc, &mut emit);
        }
        let drive_words = state.words - words_before;
        let stored = if drive_words > MAX_DRIVE_WORDS {
            state.broken += 1;
            MAX_DRIVE_WORDS
        } else {
            drive_words
        };
        *mark = (w & 0xffff_ffff) | (stored << 34) | (received << 44);
    }

    // Drain any entries and accepts behind the last ROUND.
    while !state.truncated && state.log_pos < log.len() {
        if !state.step_entry(log, accepted, true, &mut emit) {
            break;
        }
    }
    while state.acc_idx < accepted.len() {
        let acc = accepted[state.acc_idx];
        state.acc_idx += 1;
        state.apply_accept(acc, &mut emit);
    }
    let log_end = state.log_pos;

    let logged_frames = state.short + state.long;
    if counts.data_frames >= logged_frames {
        state.early_frames += counts.data_frames - logged_frames;
    } else {
        state.broken += 1;
    }

    let clocks_ok = stop.card > start.card && stop.unix_ns > start.unix_ns;
    let card_hz = if clocks_ok {
        (u128::from(stop.card - start.card) * 1_000_000_000
            / u128::from(stop.unix_ns - start.unix_ns)) as u64
    } else {
        state.broken += 1;
        0
    };

    let odd_frames = if state.pending_odd.is_empty() {
        Vec::new()
    } else {
        let mut resolved = vec![
            OddFrame {
                unix_us: 0,
                slot: 0,
                len: 0,
                added: 0,
            };
            state.pending_odd.len()
        ];
        let mut next_odd = state.pending_odd.len();
        let mut cur = stop.card;
        let mut block = Vec::with_capacity(CHECKPOINT_STRIDE);
        for b in (0..state.checkpoints.len()).rev() {
            let start_pos = state.checkpoints[b];
            let end_pos = state.checkpoints.get(b + 1).copied().unwrap_or(log_end);
            block.clear();
            let mut pos = start_pos;
            while pos < end_pos {
                let (entry, step) =
                    decode(&log[pos..]).expect("arrivals: valid entry in reverse pass");
                match entry {
                    Arrival::Short { stamp, .. } | Arrival::Long { stamp, .. } => {
                        block.push((pos, stamp));
                    }
                    Arrival::Held { .. } | Arrival::Pruned { .. } => {}
                }
                pos += step;
            }
            assert_eq!(pos, end_pos, "arrivals: checkpoint block misaligned");
            for &(pos, stamp) in block.iter().rev() {
                cur = unwrap_back(cur, stamp);
                if next_odd > 0 && state.pending_odd[next_odd - 1].log_pos == pos {
                    next_odd -= 1;
                    let p = state.pending_odd[next_odd];
                    let unix_us = if clocks_ok {
                        interpolate_us(cur, start, stop)
                    } else {
                        start.unix_ns / 1000
                    };
                    resolved[next_odd] = OddFrame {
                        unix_us,
                        slot: p.slot,
                        len: p.len,
                        added: p.added,
                    };
                    if next_odd == 0 {
                        break;
                    }
                }
            }
            if next_odd == 0 {
                break;
            }
        }
        assert_eq!(next_odd, 0, "arrivals: unresolved odd frames");
        resolved
    };

    Summary {
        words: state.words,
        short: state.short,
        long: state.long,
        held: state.held,
        pruned: state.pruned,
        early_connections: state.early_connections,
        early_frames: state.early_frames,
        early_bytes: state.early_bytes,
        last_early_unix_us: state.last_early_unix_us,
        odd: state.odd,
        broken: state.broken,
        dropped: counts.dropped,
        unstamped: counts.unstamped,
        data_frames: counts.data_frames,
        card_hz,
        odd_frames,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_log_rewrites_rounds_and_unwraps_odd_time_across_wrap() {
        const LONG: u16 = u16::MAX;
        const IN_ORDER: u16 = 1;
        const HELD: u16 = 2;
        const NOTHING: u16 = 4;

        let word = |low: u32, mid: u16, high: u16| {
            u64::from(low) | (u64::from(mid) << 32) | (u64::from(high) << 48)
        };
        let short = |stamp: u32, conn: u16, end: u16| word(stamp, conn, end);
        let long = |stamp: u32, conn: u16, seq: u32, len: u16, flags: u16, next: u32| {
            [
                word(stamp, LONG, len),
                word(seq, conn, flags),
                u64::from(next),
            ]
        };
        let held = |conn: u16, seq: u32, len: u16| [word(0, LONG, len), word(seq, conn, HELD), 0];

        // 1 MHz card clock straddling a 32-bit wrap: 1 tick = 1 us.
        let wrap = 1u64 << 32;
        let start = ClockPair {
            tsc: 1_000,
            card: wrap - 10_000,
            unix_ns: 1_000_000_000_000,
        };
        let stop = ClockPair {
            tsc: 2_000,
            card: wrap + 10_000,
            unix_ns: 1_000_020_000_000,
        };
        let stamp_at = |offset: i64| (wrap as i64 + offset) as u32;

        let accepted = [
            // 20 bytes arrived before accept on connection 1 (slot 5).
            Accepted {
                position: 0,
                base: ArrivalBase {
                    connection: 1,
                    first: 1000,
                    next: 1020,
                    early_end: 1020,
                    read: 0,
                },
                slot: 5,
                unix_ns: 1_000_001_000_000,
            },
            // Connection number 1 reused later with slot 9.
            Accepted {
                position: 16,
                base: ArrivalBase {
                    connection: 1,
                    first: 5000,
                    next: 5000,
                    early_end: 5000,
                    read: 0,
                },
                slot: 9,
                unix_ns: 1_000_013_000_000,
            },
        ];

        let mut log = Vec::new();
        // pos 0: short entry (+30 bytes -> 1050). Drive 1 ends at pos 1 (2 words with early data).
        log.push(short(stamp_at(-8_000), 1, 1050));
        // Drive 2 receives only frames without data: ends at pos 1 (0 words).
        // pos 1..4: held output before drive 3.
        log.extend_from_slice(&held(1, 9000, 64));
        // pos 4..7: long in order (+40 -> 1090).
        log.extend_from_slice(&long(stamp_at(-6_000), 1, 1050, 40, IN_ORDER, 1090));
        // pos 7..10: repeated frame (adds 0, odd, before the 32-bit wrap).
        log.extend_from_slice(&long(stamp_at(-4_000), 1, 1050, 40, NOTHING, 1090));
        // pos 10..13: out-of-order hole (adds 0, odd, before the wrap).
        log.extend_from_slice(&long(stamp_at(-2_000), 1, 1120, 25, 0, 1090));
        // pos 13..16: frame filling the hole (+55 -> 1145, odd, after the wrap).
        log.extend_from_slice(&long(stamp_at(2_000), 1, 1090, 30, IN_ORDER, 1145));
        // pos 16: short entry on connection 1 after second accept (slot 9, +15 -> 5015).
        log.push(short(stamp_at(5_000), 1, 5015));
        assert_eq!(log.len(), 17);

        let read_word = 150u64 | (1 << 32) | (5 << 34) | (50 << 44);
        let mut marks = [
            temp_round(100, 3, 1),
            read_word,
            temp_round(200, 2, 1),
            temp_round(300, 5, 17),
        ];
        let counts = ArrivalCounts {
            data_frames: 7, // 6 logged frames + 1 unlogged frame before accept 0
            dropped: 0,
            unstamped: 0,
        };

        let mut out = Vec::new();
        let summary = convert(&log, &accepted, &mut marks, start, stop, counts, |w| {
            out.push(w)
        });

        assert_eq!(
            marks,
            [
                100 | (2 << 34) | (3 << 44),
                read_word,
                200 | (0 << 34) | (2 << 44),
                300 | (3 << 34) | (5 << 44),
            ]
        );
        assert_eq!(
            out,
            [
                arrival_word(0, 5, 20),
                arrival_word(stamp_at(-8_000), 5, 30),
                arrival_word(stamp_at(-6_000), 5, 40),
                arrival_word(stamp_at(2_000), 5, 55),
                arrival_word(stamp_at(5_000), 9, 15),
            ]
        );
        assert!(summary.valid());
        assert_eq!(summary.words, 5);
        assert_eq!(
            (summary.short, summary.long, summary.held, summary.pruned),
            (2, 4, 1, 0)
        );
        assert_eq!(
            (
                summary.early_connections,
                summary.early_frames,
                summary.early_bytes,
                summary.last_early_unix_us,
            ),
            (1, 1, 20, 1_000_001_000)
        );
        assert_eq!(
            (summary.odd, summary.broken, summary.card_hz),
            (3, 0, 1_000_000)
        );
        assert_eq!(
            summary.odd_frames,
            [
                OddFrame {
                    unix_us: 1_000_006_000,
                    slot: 5,
                    len: 40,
                    added: 0,
                },
                OddFrame {
                    unix_us: 1_000_008_000,
                    slot: 5,
                    len: 25,
                    added: 0,
                },
                OddFrame {
                    unix_us: 1_000_012_000,
                    slot: 5,
                    len: 30,
                    added: 55,
                },
            ]
        );
    }
}

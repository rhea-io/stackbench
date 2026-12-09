//! The residence diagnostic ("residence": true in the configuration): how
//! long each request stays in its owner, from the device's RX timestamp of
//! its last byte to the drive that emits its response.
//!
//! RX. The port enables RX timestamps (dpdk.rs; the mlx5 PMD registers the
//! mbuf timestamp field at queue setup, and attach() fails without it) and
//! each Network keeps RX_RANGES timestamped ranges per connection, so that
//! a read returns its last byte's device timestamp. A request is one read,
//! or the reads before the response (masstree has one request in flight per
//! connection): the last read's stamp is the request's. Device ticks are
//! mapped to the CLOCK_MONOTONIC nanoseconds the owner gives ntcp by a
//! ClockCalibration of ntcp-io-dpdk, fed every CALIBRATION_PERIOD_NS of the
//! drives with the best bracketed of CALIBRATION_READS device clock reads
//! (none fitted, a read is uncalibrated).
//!
//! TX. The first write call after a read is the response: its writes ask
//! ntcp for a Scheduled timestamp, which a drive records when TCP output
//! first emits the segment holding the write's last byte, with the drive's
//! tick, and whose burst leaves before that drive returns. After every
//! drive the owner drains them and pairs each with its connection's oldest
//! timestamped write (the target, its last byte, must be the same). Of the
//! call's writes the last stands for the response; the others are partial.
//! A sample is then [tick - rx, drive return - rx], the residence's lower
//! and upper bound, and tick - the write's acceptance, its deferral. Each
//! falls in a histogram of BUCKET_SCHEME, and is counted by the kind of its
//! drive (flush budget or full) and, if that drive's transmit was blocked
//! (tx_blocked: an underestimate), as blocked. The owner tells of each of
//! its pushes (owner.rs, Network::push at the end of a write call) as of a
//! drive with the flush budget, of the push's tick and return: a push
//! transmits only, and emits a write call's response at once unless
//! autocorking holds it for the next drive.
//!
//! What is not a sample is counted: reads without a hardware timestamp or
//! before a fit, write calls with no read since the last (continuations),
//! writes not timestamped for want of ntcp's TX_PHASES per connection,
//! Cancelled timestamps, partial writes, writes whose timestamp came before
//! their call ended (a blocking write that drove), writes of a connection
//! closed before theirs came, and residences that came out negative.
//!
//! Pickup. The owner tells of every Readable that a full drive's arrival
//! raised (owner.rs; not one a read raised for what it left), with that
//! drive's tick: the connection's latest is its pickup, the tick of the
//! drive that received the frames of its unread data's last byte (flush
//! drives receive nothing). A sample splits its lower bound at its
//! request's pickup: the pickup wait, pickup tick - rx, and the time in the
//! owner, emitting tick - pickup tick (they sum to the lower bound). A
//! frame stamped while its pickup drive ran (after its tick, at or before
//! its return: the device took it between the tick and the drive's poll of
//! the queue) waited 0, and its time in the owner is emitting tick - rx;
//! such samples are counted stamped_in_pickup. A sample whose request had
//! no pickup (data that came before its connection was accepted), or whose
//! rx is after its pickup drive returned, or whose pickup tick is after its
//! emitting tick, is counted unsplit.
//!
//! Ahead. Each sample is an emission at its drive's tick. Of a split
//! sample, the requests served ahead are the owner's samples whose
//! emitting tick t has rx < t <= pickup tick: the responses the owner
//! emitted while the request waited to be picked up (none for a frame
//! stamped in its pickup drive). The owner keeps the
//! ticks of its last EMISSIONS emitting drives; a sample whose rx is older
//! than all of them while some were let go is counted ahead_unknown. The
//! count goes into a histogram by the sample's lower bound's bucket
//! (rows, BUCKET_SCHEME) and the count's (columns, AHEAD_COLUMNS), so that
//! those of any range of residences, a window's above its p99 among them,
//! are read from the rows.
//!
//! Drives. Every drive's duration, from its tick to a read of the clock as
//! it returns (before the timestamps are drained; the upper bound's end),
//! falls in a histogram of its kind: flush (the flush budget), rx (a full
//! drive that received a frame from the backend) or idle (a full drive
//! that received none, or failed). The longest of each kind since the owner
//! last answered a snapshot (or started) is kept with its tick; answering a
//! snapshot starts the next span. That read of the clock is the
//! diagnostic's only one per drive; it reads none per read, one per
//! timestamped write (its acceptance) and the clock pairs every
//! CALIBRATION_PERIOD_NS. None of them is in the shim's clock_reads.

use crate::engine::{Engine, RxTimestamps};
use crate::owner::{Probe, monotonic_ns};
use ntcp_io_dpdk::{ClockCalibration, ClockFit, bracketed_reading};
use ntcp_native::{
    BlockReason, ConnId, DriveReport, Error, RxReadTimestamps, TimestampClock, TimestampEvent,
    TxStreamRange, TxTimestampEvent, TxTimestampOutcome, TxTimestampRequest, TxTimestampSource,
    TxTimestampStage, WriteOptions,
};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::io;

/// Timestamped writes in flight per connection (ntcp's tx_timestamp_phases,
/// one Scheduled phase each): ntcp holds each until its event is drained.
pub const TX_PHASES: usize = 8;

/// RX timestamp ranges ntcp keeps per connection (rx_timestamp_ranges): the
/// packets of unread data whose stamps it keeps apart.
pub const RX_RANGES: usize = 8;

/// How often each owner pairs its clocks.
pub const CALIBRATION_PERIOD_NS: u64 = 100_000_000;

/// The pairs the fit spans (1.6 s of them).
pub const CALIBRATION_WINDOW: usize = 16;

/// Device clock reads per pair, of which the most tightly bracketed counts.
pub const CALIBRATION_READS: usize = 3;

/// The histograms' buckets, by nanoseconds: one per value below 16, then
/// eight per power of two, each named by its lower bound.
pub const BUCKET_SCHEME: &str = "ns: one bucket per value below 16, then 8 per power of two; \
                                 keys are lower bounds";

/// The emitting drives whose ticks and emissions each owner keeps for the
/// requests served ahead.
pub const EMISSIONS: usize = 1024;

/// The ahead histogram's columns: BUCKET_SCHEME's buckets of the count below
/// 4096, and a last one, keyed 4096, for 4096 or more.
pub const AHEAD_COLUMNS: &str = "requests: BUCKET_SCHEME's buckets below 4096, then one keyed 4096 \
                                 for 4096 or more; keys are lower bounds";

/// Events drained at a time.
const EVENT_BATCH: usize = 64;

/// BUCKET_SCHEME's buckets, of every u64 (also the poll gap's, owner.rs
/// PollGap, by TSC cycles).
pub const BUCKETS: usize = 16 + 60 * 8;

/// The column of 4096 or more (bucket(4096)).
const AHEAD_LAST: usize = 80;
const AHEAD_WIDTH: usize = AHEAD_LAST + 1;

/// The bucket of `value` nanoseconds (or cycles, the poll gap's).
pub fn bucket(value: u64) -> usize {
    if value < 16 {
        return value as usize;
    }
    let exponent = 63 - value.leading_zeros() as usize;
    16 + (exponent - 4) * 8 + ((value >> (exponent - 3)) & 7) as usize
}

/// The smallest value of bucket `index`.
pub fn lower_bound(index: usize) -> u64 {
    if index < 16 {
        return index as u64;
    }
    let (exponent, sub) = (4 + (index - 16) / 8, (index - 16) % 8);
    (8 + sub as u64) << (exponent - 3)
}

/// Counts by BUCKET_SCHEME, each only growing.
#[derive(Clone)]
struct Histogram(Box<[u64; BUCKETS]>);

impl Histogram {
    fn new() -> Self {
        Self(Box::new([0; BUCKETS]))
    }

    fn record(&mut self, value: u64) {
        self.0[bucket(value)] += 1;
    }

    /// {lower bound: count} of the buckets that counted any.
    fn to_json(&self) -> Value {
        Value::Object(
            self.0
                .iter()
                .enumerate()
                .filter(|&(_, &count)| count != 0)
                .map(|(index, &count)| (lower_bound(index).to_string(), count.into()))
                .collect(),
        )
    }
}

/// What the probe counted, each only growing (the status file's "counts").
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    /// Write calls that answered a read (wrote some after a read): the
    /// owner's responses, sampled or not.
    pub responses: u64,
    /// Responses whose residence was recorded.
    pub samples: u64,
    /// Samples whose request had no pickup, or one not between its rx and
    /// its emitting tick: no pickup wait, time in the owner or ahead.
    pub unsplit: u64,
    /// Split samples whose frame was stamped while its pickup drive ran
    /// (after its tick): a pickup wait of 0.
    pub stamped_in_pickup: u64,
    /// Split samples whose rx came before every emission the owner kept,
    /// some having been let go: no ahead count.
    pub ahead_unknown: u64,
    /// Of them, those emitted by a drive with the flush budget and by a
    /// full one.
    pub samples_flush: u64,
    pub samples_service: u64,
    /// Of them, those whose drive reported tx_blocked: their burst may not
    /// all have left, the upper bound may be below the residence.
    pub tx_blocked: u64,
    /// Reads with a hardware timestamp mapped to the monotonic clock.
    pub stamped_reads: u64,
    /// Reads without a hardware timestamp: their request has no sample.
    pub unstamped_reads: u64,
    /// Reads with one before the calibration fitted: no sample either.
    pub uncalibrated_reads: u64,
    /// Reads after a read with no write between: the later one stands for
    /// the request (a request read in parts, or a pipelined one).
    pub coalesced_reads: u64,
    /// Write calls with no read since the last: a response's continuation.
    pub continuation_writes: u64,
    /// Writes of a response not timestamped: the connection had TX_PHASES
    /// timestamped writes in flight.
    pub capacity_writes: u64,
    /// Timestamped writes of a response call but its last.
    pub partial_writes: u64,
    /// Timestamped writes whose timestamp came before their call ended (a
    /// blocking write that drove): no sample.
    pub open_writes: u64,
    /// Timestamps ntcp cancelled (the write's data was discarded): lost.
    pub cancelled: u64,
    /// Timestamped writes of a connection closed before their timestamp
    /// came, and the timestamps that came for them afterwards.
    pub closed: u64,
    pub closed_events: u64,
    /// Timestamps that named no timestamped write of their connection, or a
    /// stage or clock not asked for.
    pub unmatched: u64,
    /// Samples whose lower bound came out negative (RX after the drive's
    /// tick: a calibration error), not recorded.
    pub negative: u64,
    /// Clock pairs taken, those the calibration rejected (not monotonic)
    /// and device clock reads that failed.
    pub calibrations: u64,
    pub calibration_rejected: u64,
    pub clock_errors: u64,
}

impl Counts {
    fn to_json(self) -> Value {
        json!({
            "responses": self.responses,
            "samples": self.samples,
            "unsplit": self.unsplit,
            "stamped_in_pickup": self.stamped_in_pickup,
            "ahead_unknown": self.ahead_unknown,
            "samples_flush": self.samples_flush,
            "samples_service": self.samples_service,
            "tx_blocked": self.tx_blocked,
            "stamped_reads": self.stamped_reads,
            "unstamped_reads": self.unstamped_reads,
            "uncalibrated_reads": self.uncalibrated_reads,
            "coalesced_reads": self.coalesced_reads,
            "continuation_writes": self.continuation_writes,
            "capacity_writes": self.capacity_writes,
            "partial_writes": self.partial_writes,
            "open_writes": self.open_writes,
            "cancelled": self.cancelled,
            "closed": self.closed,
            "closed_events": self.closed_events,
            "unmatched": self.unmatched,
            "negative": self.negative,
            "calibrations": self.calibrations,
            "calibration_rejected": self.calibration_rejected,
            "clock_errors": self.clock_errors,
        })
    }
}

/// A fit as the status file names it.
fn fit_json(fit: &ClockFit, samples: usize) -> Value {
    json!({
        "rate_ns_per_tick": fit.rate(),
        "residual_rms_ns": fit.residual_rms(),
        "max_residual_ns": fit.max_residual(),
        "rate_stderr": fit.rate_stderr(),
        "inliers": fit.inliers(),
        "outliers": fit.outliers(),
        "samples": samples,
    })
}

/// The drive that picked a connection's data up: its tick, its return
/// (its tick where not known) and the owner's emissions (samples) by then.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pickup {
    tick: u64,
    end: u64,
    emitted: u64,
}

/// What a connection's last read left for its response.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Request {
    /// No read since the last write call.
    #[default]
    None,
    /// A read: its last byte's monotonic time if known, and the
    /// connection's pickup then.
    Read {
        at: Option<u64>,
        pickup: Option<Pickup>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Part {
    /// Its write call has not ended.
    Open,
    /// Not its call's last write.
    Partial,
    /// Its call's last: the request's last byte arrived at `at`, and was
    /// picked up by `pickup`.
    Last { at: u64, pickup: Option<Pickup> },
}

/// A drive's kind (Residence::drove).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriveKind {
    /// A full drive that received no frame from the backend, or failed.
    Idle = 0,
    /// A full drive that received at least one.
    Rx = 1,
    /// A drive with the flush budget.
    Flush = 2,
}

const DRIVE_KINDS: [(DriveKind, &str); 3] = [
    (DriveKind::Idle, "idle"),
    (DriveKind::Rx, "rx"),
    (DriveKind::Flush, "flush"),
];

#[derive(Clone, Copy, Debug)]
struct Pending {
    /// The stream position of the write's last byte.
    target: u64,
    /// When ntcp accepted it.
    accepted_ns: u64,
    part: Part,
}

#[derive(Default)]
struct Connection {
    request: Request,
    /// The drive that received its latest arrival.
    pickup: Option<Pickup>,
    /// Its timestamped writes whose timestamps are not drained, oldest
    /// first; those of the write call going on are the Open ones.
    pending: VecDeque<Pending>,
}

/// The bookkeeping of one owner's diagnostic over connections named by `K`
/// (ConnId; anything in tests): its calibration, requests, timestamped
/// writes, counts and histograms. Its owner reads the clocks and makes the
/// writes (Residence).
pub struct Ledger<K> {
    calibration: ClockCalibration,
    connections: HashMap<K, Connection>,
    counts: Counts,
    lower: Histogram,
    upper: Histogram,
    deferral: Histogram,
    pickup: Histogram,
    in_owner: Histogram,
    /// The requests served ahead, BUCKETS rows (the lower bound's bucket)
    /// of AHEAD_WIDTH columns.
    ahead: Box<[u64]>,
    /// The samples so far (emissions), and of the last EMISSIONS emitting
    /// drives, oldest first, each one's tick and the emissions by its end;
    /// `forgot`: some were let go.
    emitted: u64,
    emissions: VecDeque<(u64, u64)>,
    forgot: bool,
    /// Drive durations by DriveKind, the longest of each since the last
    /// snapshot (ns, tick), and the latest drive's tick and return.
    drives: [Histogram; 3],
    longest: [Option<(u64, u64)>; 3],
    tick: u64,
    end: u64,
    cookie: u64,
}

impl<K: Copy + Eq + Hash> Ledger<K> {
    pub fn new() -> Self {
        Self {
            calibration: ClockCalibration::new(CALIBRATION_WINDOW).expect("a valid window"),
            connections: HashMap::new(),
            counts: Counts::default(),
            lower: Histogram::new(),
            upper: Histogram::new(),
            deferral: Histogram::new(),
            pickup: Histogram::new(),
            in_owner: Histogram::new(),
            ahead: vec![0; BUCKETS * AHEAD_WIDTH].into_boxed_slice(),
            emitted: 0,
            emissions: VecDeque::with_capacity(EMISSIONS),
            forgot: false,
            drives: [Histogram::new(), Histogram::new(), Histogram::new()],
            longest: [None; 3],
            tick: 0,
            end: 0,
            cookie: 0,
        }
    }

    /// A full drive at `tick` received the arrival of data on `id`: its
    /// unread data's last byte was picked up then.
    pub fn arrived(&mut self, id: K, tick: u64) {
        // The latest drive's return, if it is that drive.
        let end = if tick == self.tick { self.end } else { tick };
        self.connections.entry(id).or_default().pickup = Some(Pickup {
            tick,
            end,
            emitted: self.emitted,
        });
    }

    /// A drive of `kind` at `tick` returned at `end`.
    pub fn drove(&mut self, kind: DriveKind, tick: u64, end: u64) {
        let ns = end.saturating_sub(tick);
        let kind = kind as usize;
        self.drives[kind].record(ns);
        if self.longest[kind].is_none_or(|(longest, _)| ns > longest) {
            self.longest[kind] = Some((ns, tick));
        }
        self.tick = tick;
        self.end = end.max(tick);
    }

    /// The emissions whose tick is at most `at`, None if some of them may
    /// have been let go.
    fn emitted_by(&self, at: u64) -> Option<u64> {
        let kept = self.emissions.partition_point(|&(tick, _)| tick <= at);
        match kept {
            0 if self.forgot => None,
            0 => Some(0),
            _ => Some(self.emissions[kept - 1].1),
        }
    }

    /// A sample emitted at `tick`.
    fn emitted(&mut self, tick: u64) {
        self.emitted += 1;
        match self.emissions.back_mut() {
            Some(last) if last.0 == tick => last.1 = self.emitted,
            _ => {
                if self.emissions.len() == EMISSIONS {
                    self.emissions.pop_front();
                    self.forgot = true;
                }
                self.emissions.push_back((tick, self.emitted));
            }
        }
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// A clock pair: the monotonic time `caller` of the device clock's
    /// `device` ticks.
    pub fn paired(&mut self, caller: u64, device: u64) {
        self.counts.calibrations += 1;
        if self.calibration.push(caller, device).is_err() {
            self.counts.calibration_rejected += 1;
        }
    }

    /// A device clock read failed.
    pub fn clock_failed(&mut self) {
        self.counts.clock_errors += 1;
    }

    /// A read of `id` returned data whose last byte has `timestamps`.
    pub fn read(&mut self, id: K, timestamps: Option<RxReadTimestamps>) {
        let at = match timestamps.and_then(|t| t.timestamps.hardware) {
            Some(stamp) if matches!(stamp.clock, TimestampClock::DeviceTicks { .. }) => {
                let at = self.calibration.to_caller(stamp.value);
                match at {
                    Some(_) => self.counts.stamped_reads += 1,
                    None => self.counts.uncalibrated_reads += 1,
                }
                at
            }
            _ => {
                self.counts.unstamped_reads += 1;
                None
            }
        };
        let connection = self.connections.entry(id).or_default();
        if connection.request != Request::None {
            self.counts.coalesced_reads += 1;
        }
        connection.request = Request::Read {
            at,
            pickup: connection.pickup,
        };
    }

    /// The timestamp request for the next write to `id`, None for a write
    /// with none: a write call with no read whose time is known since the
    /// last, or one for which ntcp would hold TX_PHASES of them.
    pub fn request(&mut self, id: K) -> Option<TxTimestampRequest> {
        let connection = self.connections.get(&id)?;
        if !matches!(connection.request, Request::Read { at: Some(_), .. }) {
            return None;
        }
        if connection.pending.len() >= TX_PHASES {
            self.counts.capacity_writes += 1;
            return None;
        }
        self.cookie += 1;
        Some(TxTimestampRequest {
            cookie: self.cookie,
            scheduled: true,
            ..Default::default()
        })
    }

    /// The write to `id` ntcp accepted at `accepted_ns` with the timestamp
    /// request took `range` of its stream.
    pub fn accepted(&mut self, id: K, range: TxStreamRange, accepted_ns: u64) {
        if range.end == range.start {
            return;
        }
        let connection = self.connections.get_mut(&id).expect("a requested write");
        connection.pending.push_back(Pending {
            target: range.end - 1,
            accepted_ns,
            part: Part::Open,
        });
    }

    /// ntcp refused the timestamp request of a write to `id` for want of
    /// room: it is written without.
    pub fn refused(&mut self) {
        self.counts.capacity_writes += 1;
    }

    /// The write call to `id` ended, having written some: its last
    /// timestamped write stands for the response to the read before it.
    pub fn written(&mut self, id: K) {
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        let (at, pickup) = match std::mem::take(&mut connection.request) {
            Request::None => {
                self.counts.continuation_writes += 1;
                return;
            }
            Request::Read { at, pickup } => {
                self.counts.responses += 1;
                match at {
                    None => return,
                    Some(at) => (at, pickup),
                }
            }
        };
        let mut last = Some(Part::Last { at, pickup });
        for pending in connection.pending.iter_mut().rev() {
            if pending.part != Part::Open {
                break;
            }
            pending.part = last.take().unwrap_or(Part::Partial);
        }
    }

    /// The owner closed `id`: what its writes still wait for is lost.
    pub fn closed(&mut self, id: K) {
        if let Some(connection) = self.connections.remove(&id) {
            self.counts.closed += connection.pending.len() as u64;
        }
    }

    /// A timestamp of `id` drained after a drive with the flush budget
    /// (`flush`) or the full one, whose transmit was `blocked`, and which
    /// returned at `returned`.
    pub fn observed(
        &mut self,
        id: K,
        observation: TxTimestampEvent,
        flush: bool,
        blocked: bool,
        returned: u64,
    ) {
        let Some(connection) = self.connections.get_mut(&id) else {
            self.counts.closed_events += 1;
            return;
        };
        let pending = loop {
            match connection.pending.pop_front() {
                None => break None,
                Some(pending) if pending.target == observation.target => break Some(pending),
                Some(_) => self.counts.unmatched += 1,
            }
        };
        let Some(pending) = pending else {
            self.counts.unmatched += 1;
            return;
        };
        let tick = match (observation.stage, observation.outcome) {
            (_, TxTimestampOutcome::Cancelled) => {
                self.counts.cancelled += 1;
                return;
            }
            (
                TxTimestampStage::Scheduled,
                TxTimestampOutcome::Recorded {
                    value,
                    clock: TimestampClock::CallerTicks(_),
                },
            ) => value,
            _ => {
                self.counts.unmatched += 1;
                return;
            }
        };
        let (at, pickup) = match pending.part {
            Part::Open => {
                self.counts.open_writes += 1;
                return;
            }
            Part::Partial => {
                self.counts.partial_writes += 1;
                return;
            }
            Part::Last { at, pickup } => (at, pickup),
        };
        let Some(lower) = tick.checked_sub(at) else {
            self.counts.negative += 1;
            return;
        };
        match pickup {
            Some(pickup) if at <= pickup.end && pickup.tick <= tick => {
                let picked = pickup.tick.max(at);
                if at > pickup.tick {
                    self.counts.stamped_in_pickup += 1;
                }
                self.pickup.record(picked - at);
                self.in_owner.record(tick - picked);
                // Stamped in its pickup drive, it waited behind none.
                let by_rx = if at > pickup.tick {
                    Some(pickup.emitted)
                } else {
                    self.emitted_by(at)
                };
                match by_rx {
                    Some(before) => {
                        let ahead = pickup
                            .emitted
                            .checked_sub(before)
                            .expect("emissions by the pickup include those by its rx");
                        let column = bucket(ahead).min(AHEAD_LAST);
                        self.ahead[bucket(lower) * AHEAD_WIDTH + column] += 1;
                    }
                    None => self.counts.ahead_unknown += 1,
                }
            }
            _ => self.counts.unsplit += 1,
        }
        self.emitted(tick);
        self.lower.record(lower);
        self.upper.record(returned.saturating_sub(at));
        self.deferral
            .record(tick.saturating_sub(pending.accepted_ns));
        self.counts.samples += 1;
        if flush {
            self.counts.samples_flush += 1;
        } else {
            self.counts.samples_service += 1;
        }
        self.counts.tx_blocked += u64::from(blocked);
    }

    /// The ahead histogram as the status file names it: {row's lower bound:
    /// {column's lower bound: count}}, of the rows and columns that counted
    /// any.
    fn ahead_json(&self) -> Value {
        Value::Object(
            self.ahead
                .as_chunks::<AHEAD_WIDTH>()
                .0
                .iter()
                .enumerate()
                .filter(|(_, row)| row.iter().any(|&count| count != 0))
                .map(|(index, row)| {
                    let columns = row
                        .iter()
                        .enumerate()
                        .filter(|&(_, &count)| count != 0)
                        .map(|(column, &count)| (lower_bound(column).to_string(), count.into()))
                        .collect();
                    (lower_bound(index).to_string(), Value::Object(columns))
                })
                .collect(),
        )
    }

    /// What it recorded, beside `rx_timestamps`, as the status file's
    /// shim section names it ("residence").
    pub fn to_json(&self, rx_timestamps: RxTimestamps) -> Value {
        let drives = |name: &str| {
            let (kind, _) = DRIVE_KINDS.iter().find(|(_, n)| *n == name).unwrap();
            self.drives[*kind as usize].to_json()
        };
        let longest: serde_json::Map<String, Value> = DRIVE_KINDS
            .iter()
            .map(|&(kind, name)| {
                let value = self.longest[kind as usize]
                    .map(|(ns, tick)| json!({"ns": ns, "tick_ns": tick}));
                (name.to_string(), value.unwrap_or(Value::Null))
            })
            .collect();
        json!({
            "rx_timestamps": {"supported": rx_timestamps.supported,
                              "queue_enabled": rx_timestamps.queue_enabled},
            "counts": self.counts.to_json(),
            "fit": self.calibration.fit().map(|fit| fit_json(fit, self.calibration.len())),
            "bucket_scheme": BUCKET_SCHEME,
            "tick_ns": self.tick,
            "histograms": {"lower_ns": self.lower.to_json(), "upper_ns": self.upper.to_json(),
                           "deferral_ns": self.deferral.to_json(),
                           "pickup_ns": self.pickup.to_json(),
                           "in_owner_ns": self.in_owner.to_json()},
            "ahead": {"columns": AHEAD_COLUMNS, "by_lower_ns": self.ahead_json()},
            "drives": {"idle_ns": drives("idle"), "rx_ns": drives("rx"),
                       "flush_ns": drives("flush"), "longest": longest},
        })
    }

    /// to_json() for a snapshot: the longest drives start anew after it.
    pub fn snapshot_json(&mut self, rx_timestamps: RxTimestamps) -> Value {
        let value = self.to_json(rx_timestamps);
        self.longest = [None; 3];
        value
    }
}

/// One owner's residence diagnostic on its Network: the Probe its owner
/// tells of every read, write, close and drive.
pub struct Residence {
    ledger: Ledger<ConnId>,
    rx_timestamps: RxTimestamps,
    next_calibration: u64,
    /// The drain buffer, made with the first timestamped write's connection
    /// (a TimestampEvent names one, and ntcp makes them): none before.
    events: Vec<TimestampEvent>,
}

impl Residence {
    /// The diagnostic of an owner whose Network is `net`, its first clock
    /// pair taken now (`now`, its tick): refused where the backend stamps
    /// nothing, its device does not support RX timestamps or its clock
    /// cannot be read.
    pub fn new(net: &dyn Engine, now: u64) -> Result<Self, String> {
        let rx_timestamps = net
            .rx_timestamps()
            .ok_or("the backend has no RX timestamps")?
            .map_err(|e| format!("the queue's RX timestamp status: {e}"))?;
        if !rx_timestamps.supported {
            return Err("the device does not support RX timestamps".into());
        }
        let (caller, device) =
            pair(net).map_err(|e| format!("the device clock (rte_eth_read_clock): {e}"))?;
        let mut ledger = Ledger::new();
        ledger.paired(caller, device);
        Ok(Self {
            ledger,
            rx_timestamps,
            next_calibration: now.saturating_add(CALIBRATION_PERIOD_NS),
            events: Vec::new(),
        })
    }
}

/// One clock pair of `net`: the best bracketed of CALIBRATION_READS device
/// clock reads.
fn pair(net: &dyn Engine) -> io::Result<(u64, u64)> {
    bracketed_reading(CALIBRATION_READS, monotonic_ns, || {
        net.read_device_clock()
            .unwrap_or_else(|| Err(io::Error::other("the backend has no device clock")))
    })
}

impl Probe for Residence {
    fn arrived(&mut self, id: ConnId, tick: u64) {
        self.ledger.arrived(id, tick);
    }

    fn read(&mut self, id: ConnId, timestamps: Option<RxReadTimestamps>) {
        self.ledger.read(id, timestamps);
    }

    fn write(
        &mut self,
        net: &mut dyn Engine,
        id: ConnId,
        data: &[u8],
    ) -> ntcp_native::Result<usize> {
        let Some(timestamps) = self.ledger.request(id) else {
            return net.try_write(id, data);
        };
        let accepted_ns = monotonic_ns();
        match net.try_write_with(id, data, WriteOptions { timestamps }) {
            Ok(receipt) => {
                if self.events.is_empty() {
                    let placeholder = TimestampEvent {
                        connection: id,
                        observation: TxTimestampEvent {
                            cookie: 0,
                            target: 0,
                            stage: TxTimestampStage::Scheduled,
                            source: TxTimestampSource::Software,
                            outcome: TxTimestampOutcome::Cancelled,
                        },
                    };
                    self.events = vec![placeholder; EVENT_BATCH];
                }
                self.ledger.accepted(id, receipt.range, accepted_ns);
                Ok(receipt.accepted)
            }
            Err(Error::WouldBlock(BlockReason::TimestampCapacity)) => {
                self.ledger.refused();
                net.try_write(id, data)
            }
            Err(e) => Err(e),
        }
    }

    fn written(&mut self, id: ConnId) {
        self.ledger.written(id);
    }

    fn closed(&mut self, id: ConnId) {
        self.ledger.closed(id);
    }

    fn drove(&mut self, net: &mut dyn Engine, now: u64, flush: bool, report: Option<&DriveReport>) {
        // The diagnostic's one clock read per drive: its return.
        let returned = monotonic_ns();
        let kind = if flush {
            DriveKind::Flush
        } else if report.is_some_and(|r| r.received > 0) {
            DriveKind::Rx
        } else {
            DriveKind::Idle
        };
        self.ledger.drove(kind, now, returned);
        let blocked = report.is_some_and(|r| r.tx_blocked);
        // Every drive: ntcp holds each timestamped write until drained.
        while !self.events.is_empty() {
            let drained = net.drain_timestamps(&mut self.events);
            for event in &self.events[..drained.written] {
                self.ledger.observed(
                    event.connection,
                    event.observation,
                    flush,
                    blocked,
                    returned,
                );
            }
            if !drained.more || drained.written == 0 {
                break;
            }
        }
        if now >= self.next_calibration {
            self.next_calibration = now.saturating_add(CALIBRATION_PERIOD_NS);
            match pair(net) {
                Ok((caller, device)) => self.ledger.paired(caller, device),
                Err(e) => {
                    if self.ledger.counts().clock_errors == 0 {
                        crate::diagnose("residence: the device clock (counting each)", e);
                    }
                    self.ledger.clock_failed();
                }
            }
        }
    }

    fn status(&self) -> Value {
        self.ledger.to_json(self.rx_timestamps)
    }

    fn snapshot(&mut self) -> Value {
        self.ledger.snapshot_json(self.rx_timestamps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ntcp::{CallerTimebase, RxPacketTimestamps, RxTimestamp};

    /// A fake device clock: 0.8 ns ticks from an origin of its own.
    fn ticks(ns: u64) -> u64 {
        ns + ns / 4 + 5_000
    }

    /// A ledger whose calibration fitted ticks() over pairs every 100 ms up
    /// to 1 s.
    fn calibrated() -> Ledger<u32> {
        let mut ledger = Ledger::new();
        for i in 0..=10 {
            let ns = 1_000_000_000 + i * CALIBRATION_PERIOD_NS;
            ledger.paired(ns, ticks(ns));
        }
        ledger
    }

    /// A read's last-byte timestamps of a device stamp at `ns`.
    fn stamped(ns: u64) -> Option<RxReadTimestamps> {
        Some(RxReadTimestamps {
            start: 0,
            end: 1,
            timestamps: RxPacketTimestamps {
                software: None,
                hardware: Some(RxTimestamp {
                    value: ticks(ns),
                    clock: TimestampClock::DeviceTicks {
                        identity: 1,
                        units_per_second: None,
                    },
                }),
            },
        })
    }

    fn range(start: u64, end: u64) -> TxStreamRange {
        TxStreamRange { start, end }
    }

    fn scheduled(target: u64, tick: u64) -> TxTimestampEvent {
        TxTimestampEvent {
            cookie: 0,
            target,
            stage: TxTimestampStage::Scheduled,
            source: TxTimestampSource::Software,
            outcome: TxTimestampOutcome::Recorded {
                value: tick,
                clock: TimestampClock::CallerTicks(CallerTimebase {
                    units_per_second: 1_000_000_000,
                    ..Default::default()
                }),
            },
        }
    }

    fn cancelled(target: u64) -> TxTimestampEvent {
        TxTimestampEvent {
            outcome: TxTimestampOutcome::Cancelled,
            ..scheduled(target, 0)
        }
    }

    /// A response: a read of `id` stamped at `rx`, one write call of `parts`
    /// (stream ranges) accepted at `accepted`; the requests it asked for.
    fn respond(
        ledger: &mut Ledger<u32>,
        id: u32,
        rx: u64,
        parts: &[(u64, u64)],
        accepted: u64,
    ) -> Vec<Option<TxTimestampRequest>> {
        ledger.read(id, stamped(rx));
        let requests = parts
            .iter()
            .map(|&(start, end)| {
                let request = ledger.request(id);
                if request.is_some() {
                    ledger.accepted(id, range(start, end), accepted);
                }
                request
            })
            .collect();
        ledger.written(id);
        requests
    }

    fn histogram(ledger: &Ledger<u32>, name: &str) -> Value {
        ledger.to_json(RxTimestamps {
            supported: true,
            queue_enabled: Some(true),
        })["histograms"][name]
            .clone()
    }

    #[test]
    fn buckets_are_exact_below_16_then_eight_per_power_of_two() {
        for value in 0..16 {
            assert_eq!(
                (bucket(value), lower_bound(bucket(value))),
                (value as usize, value)
            );
        }
        for (value, lower) in [
            (16, 16),
            (17, 16),
            (18, 18),
            (31, 30),
            (32, 32),
            (35, 32),
            (36, 36),
            (1000, 960),
            (1023, 960),
            (1024, 1024),
            (u64::MAX, 15 << 60),
        ] {
            assert_eq!(lower_bound(bucket(value)), lower, "{value}");
        }
        assert_eq!(bucket(u64::MAX), BUCKETS - 1);
        // Every bucket's lower bound is its own, and they ascend.
        for index in 0..BUCKETS {
            assert_eq!(bucket(lower_bound(index)), index);
            if index > 0 {
                assert!(lower_bound(index) > lower_bound(index - 1));
            }
        }
    }

    #[test]
    fn the_calibration_maps_device_ticks_to_monotonic_nanoseconds() {
        let mut ledger = Ledger::<u32>::new();
        // Not fitted from one or two pairs: the read has no time.
        ledger.paired(1_000_000_000, ticks(1_000_000_000));
        ledger.read(1, stamped(1_050_000_000));
        assert_eq!(ledger.request(1), None);
        assert_eq!(ledger.counts().uncalibrated_reads, 1);
        let mut ledger = calibrated();
        // Between and past the pairs, to the nanosecond (ticks() rounds).
        for ns in [1_000_000_123, 1_555_555_555, 2_000_000_000, 2_100_000_000] {
            let mapped = ledger.calibration.to_caller(ticks(ns)).unwrap();
            assert!(mapped.abs_diff(ns) <= 1, "{ns}: {mapped}");
        }
        let fit = ledger.to_json(RxTimestamps {
            supported: true,
            queue_enabled: None,
        })["fit"]
            .clone();
        assert!(
            (fit["rate_ns_per_tick"].as_f64().unwrap() - 0.8).abs() < 1e-9,
            "{fit}"
        );
        assert!(fit["residual_rms_ns"].as_f64().unwrap() < 1.0, "{fit}");
        assert_eq!(fit["samples"], 11);
        // A pair whose ticks go back is rejected and counted.
        ledger.paired(3_000_000_000, ticks(1_000_000_000));
        assert_eq!(
            (
                ledger.counts().calibrations,
                ledger.counts().calibration_rejected
            ),
            (12, 1)
        );
    }

    #[test]
    fn a_response_pairs_with_its_request_and_splits_the_deferral() {
        let mut ledger = calibrated();
        // RX at 2.1 s, accepted 3 us later, emitted by a drive at +10 us
        // that returned at +12 us.
        let requests = respond(&mut ledger, 7, 2_100_000_000, &[(0, 100)], 2_100_003_000);
        let request = requests[0].unwrap();
        assert!(request.scheduled);
        assert!(!request.acknowledged && !request.software_transmit && !request.hardware_transmit);
        ledger.observed(7, scheduled(99, 2_100_010_000), true, false, 2_100_012_000);
        let counts = ledger.counts();
        assert_eq!(
            (
                counts.samples,
                counts.samples_flush,
                counts.samples_service,
                counts.tx_blocked
            ),
            (1, 1, 0, 0)
        );
        assert_eq!(histogram(&ledger, "lower_ns"), json!({"9216": 1}));
        assert_eq!(histogram(&ledger, "upper_ns"), json!({"11264": 1}));
        assert_eq!(histogram(&ledger, "deferral_ns"), json!({"6656": 1}));
        assert_eq!(lower_bound(bucket(10_000)), 9216);
        assert_eq!(lower_bound(bucket(12_000)), 11264);
        assert_eq!(lower_bound(bucket(7_000)), 6656);
    }

    #[test]
    fn the_fifo_pairs_each_timestamp_with_its_write_in_order() {
        let mut ledger = calibrated();
        // Three requests answered before any drive: three timestamped
        // writes in flight, then a blocked service drive emits them all.
        for (i, rx) in [2_100_000_000u64, 2_100_001_000, 2_100_002_000]
            .into_iter()
            .enumerate()
        {
            let at = i as u64 * 10;
            respond(&mut ledger, 1, rx, &[(at, at + 10)], rx);
        }
        let returned = 2_100_005_000;
        for target in [9, 19, 29] {
            ledger.observed(1, scheduled(target, 2_100_004_000), false, true, returned);
        }
        let counts = ledger.counts();
        assert_eq!(
            (
                counts.samples,
                counts.samples_service,
                counts.tx_blocked,
                counts.unmatched
            ),
            (3, 3, 3, 0)
        );
        // 4, 3 and 2 us of residence.
        assert_eq!(
            histogram(&ledger, "lower_ns"),
            json!({"1920": 1, "2816": 1, "3840": 1})
        );
        // A timestamp of a target no write waits for is unmatched, and so
        // is one of a later target, which takes the earlier writes with it.
        respond(&mut ledger, 1, 2_100_010_000, &[(30, 40)], 2_100_010_000);
        respond(&mut ledger, 1, 2_100_011_000, &[(40, 50)], 2_100_011_000);
        ledger.observed(1, scheduled(5, 2_100_020_000), false, false, returned);
        assert_eq!(ledger.counts().unmatched, 3);
        assert_eq!(ledger.counts().samples, 3);
    }

    #[test]
    fn a_call_of_several_writes_is_one_sample_of_its_last() {
        let mut ledger = calibrated();
        let requests = respond(
            &mut ledger,
            2,
            2_100_000_000,
            &[(0, 10), (10, 20), (20, 30)],
            2_100_001_000,
        );
        assert!(requests.iter().all(Option::is_some));
        // Their cookies are each their own.
        let cookies: Vec<u64> = requests.iter().map(|r| r.unwrap().cookie).collect();
        assert_eq!(cookies.len(), 3);
        assert!(cookies.windows(2).all(|w| w[0] < w[1]));
        let returned = 2_100_009_000;
        for target in [9, 19, 29] {
            ledger.observed(2, scheduled(target, 2_100_008_000), false, false, returned);
        }
        let counts = ledger.counts();
        assert_eq!((counts.samples, counts.partial_writes), (1, 2));
        assert_eq!(histogram(&ledger, "lower_ns"), json!({"7680": 1}));
    }

    #[test]
    fn what_is_no_sample_is_counted() {
        let mut ledger = calibrated();
        let returned = 2_200_000_000;
        // A continuation: a write call with no read since the last.
        respond(&mut ledger, 3, 2_100_000_000, &[(0, 10)], 2_100_000_000);
        assert_eq!(ledger.request(3), None);
        ledger.written(3);
        assert_eq!(ledger.counts().continuation_writes, 1);
        // A cancelled timestamp is lost.
        ledger.observed(3, cancelled(9), false, false, returned);
        assert_eq!((ledger.counts().cancelled, ledger.counts().samples), (1, 0));
        // A read without a hardware stamp, and two reads before a write.
        ledger.read(3, None);
        assert_eq!(ledger.request(3), None);
        ledger.read(3, stamped(2_100_100_000));
        assert_eq!(
            (
                ledger.counts().unstamped_reads,
                ledger.counts().coalesced_reads
            ),
            (1, 1)
        );
        // A timestamp that comes before its call ended (a blocking write
        // drove): no sample.
        assert!(ledger.request(3).is_some());
        ledger.accepted(3, range(10, 20), 2_100_100_000);
        ledger.observed(3, scheduled(19, 2_100_200_000), false, false, returned);
        ledger.written(3);
        assert_eq!(ledger.counts().open_writes, 1);
        // ntcp holds TX_PHASES of them: the next is written without.
        for i in 0..TX_PHASES as u64 {
            respond(&mut ledger, 4, 2_100_000_000, &[(i, i + 1)], 2_100_000_000);
        }
        assert_eq!(
            respond(&mut ledger, 4, 2_100_000_000, &[(8, 9)], 2_100_000_000),
            [None]
        );
        assert_eq!(ledger.counts().capacity_writes, 1);
        ledger.refused();
        assert_eq!(ledger.counts().capacity_writes, 2);
        // A close loses what its writes wait for, and what comes after.
        ledger.closed(4);
        assert_eq!(ledger.counts().closed, TX_PHASES as u64);
        ledger.observed(4, scheduled(0, 2_100_000_100), false, false, returned);
        assert_eq!(ledger.counts().closed_events, 1);
        // A residence that comes out negative (a calibration error).
        respond(&mut ledger, 5, 2_100_000_000, &[(0, 1)], 2_000_000_000);
        ledger.observed(5, scheduled(0, 2_099_999_999), false, false, returned);
        assert_eq!(ledger.counts().negative, 1);
        // A stage or clock not asked for is unmatched.
        respond(&mut ledger, 5, 2_100_000_000, &[(1, 2)], 2_100_000_000);
        let mut acknowledged = scheduled(1, 2_100_000_100);
        acknowledged.stage = TxTimestampStage::Acknowledged;
        ledger.observed(5, acknowledged, false, false, returned);
        assert_eq!(ledger.counts().unmatched, 1);
        // None of these is a sample, and every histogram is empty.
        assert_eq!(ledger.counts().samples, 0);
        for name in ["lower_ns", "upper_ns", "deferral_ns"] {
            assert_eq!(histogram(&ledger, name), json!({}), "{name}");
        }
    }

    #[test]
    fn a_sample_splits_at_its_pickup_and_counts_the_responses_emitted_while_it_waited() {
        let mut ledger = calibrated();
        // Connection 9: RX at 2.099998 s, picked up 1 us later, emitted at
        // 2.1000005 s, with nothing emitted before it.
        ledger.arrived(9, 2_099_999_000);
        respond(&mut ledger, 9, 2_099_998_000, &[(0, 1)], 2_099_999_100);
        ledger.observed(9, scheduled(0, 2_100_000_500), false, false, 2_100_000_600);
        // Connection 1: RX at 2.1 s, picked up at +2 us after connection
        // 9's response left, emitted at +5 us: one served ahead.
        ledger.arrived(1, 2_100_002_000);
        respond(&mut ledger, 1, 2_100_000_000, &[(0, 1)], 2_100_002_100);
        ledger.observed(1, scheduled(0, 2_100_005_000), true, false, 2_100_005_100);
        // Connection 2: RX after connection 9's emission, picked up after
        // connection 1's: one ahead (connection 1's).
        ledger.arrived(2, 2_100_006_000);
        respond(&mut ledger, 2, 2_100_000_600, &[(0, 1)], 2_100_006_100);
        ledger.observed(2, scheduled(0, 2_100_007_000), true, false, 2_100_007_100);
        // An emission at a tick is by that tick, not after it.
        assert_eq!(ledger.emitted_by(2_100_000_500), Some(1));
        assert_eq!(ledger.emitted_by(2_100_000_499), Some(0));
        let counts = ledger.counts();
        assert_eq!(
            (
                counts.responses,
                counts.samples,
                counts.unsplit,
                counts.ahead_unknown
            ),
            (3, 3, 0, 0)
        );
        let key = |ns: u64| lower_bound(bucket(ns)).to_string();
        let pickup = histogram(&ledger, "pickup_ns");
        assert_eq!(pickup[key(1_000)], 1, "{pickup}");
        assert_eq!(pickup[key(2_000)], 1, "{pickup}");
        assert_eq!(pickup[key(5_400)], 1, "{pickup}");
        let in_owner = histogram(&ledger, "in_owner_ns");
        assert_eq!(in_owner[key(1_500)], 1, "{in_owner}");
        assert_eq!(in_owner[key(3_000)], 1, "{in_owner}");
        assert_eq!(in_owner[key(1_000)], 1, "{in_owner}");
        // Rows by the lower bound's bucket, columns by the count.
        let ahead = ledger.to_json(RxTimestamps {
            supported: true,
            queue_enabled: None,
        })["ahead"]["by_lower_ns"]
            .clone();
        let mut expected = serde_json::Map::new();
        for (lower, served) in [(2_500, "0"), (5_000, "1"), (6_400, "1")] {
            let row = expected
                .entry(key(lower))
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .unwrap();
            *row.entry(served).or_insert(json!(0)) =
                json!(row.get(served).and_then(Value::as_u64).unwrap_or(0) + 1);
        }
        assert_eq!(ahead, Value::Object(expected));
    }

    #[test]
    fn a_sample_without_a_pickup_between_its_rx_and_its_tick_is_unsplit() {
        let mut ledger = calibrated();
        // No arrival told of (data before the accept).
        respond(&mut ledger, 1, 2_100_000_000, &[(0, 1)], 2_100_000_100);
        ledger.observed(1, scheduled(0, 2_100_001_000), true, false, 2_100_001_100);
        // A pickup before the RX stamp: the arrival of earlier data.
        ledger.arrived(2, 2_099_000_000);
        respond(&mut ledger, 2, 2_100_000_000, &[(0, 1)], 2_100_000_100);
        ledger.observed(2, scheduled(0, 2_100_001_000), true, false, 2_100_001_100);
        let counts = ledger.counts();
        assert_eq!((counts.samples, counts.unsplit), (2, 2));
        assert_eq!(histogram(&ledger, "pickup_ns"), json!({}));
        assert_eq!(histogram(&ledger, "in_owner_ns"), json!({}));
        // Unstamped requests are responses, not samples.
        ledger.read(3, None);
        assert_eq!(ledger.request(3), None);
        ledger.written(3);
        assert_eq!((ledger.counts().responses, ledger.counts().samples), (3, 2));
    }

    #[test]
    fn an_rx_older_than_every_kept_emission_has_no_ahead_count() {
        let mut ledger = calibrated();
        let base = 2_100_000_000;
        // EMISSIONS + 1 emitting drives a microsecond apart: the first
        // (base + 1 us) is let go.
        for i in 0..=EMISSIONS as u64 {
            let tick = base + 1_000 * (i + 1);
            ledger.arrived(1, tick - 10);
            respond(&mut ledger, 1, tick - 20, &[(i, i + 1)], tick - 5);
            ledger.observed(1, scheduled(i, tick), false, false, tick + 1);
        }
        assert_eq!(ledger.counts().ahead_unknown, 0);
        let (rx, pickup, emitted) = (base + 2_500, base + 1_000_000_000, base + 1_000_000_100);
        // RX at base + 2.5 us, after the oldest kept emission (base + 2 us):
        // every later one (EMISSIONS - 1) was ahead.
        ledger.arrived(2, pickup);
        respond(&mut ledger, 2, rx, &[(0, 1)], pickup + 10);
        ledger.observed(2, scheduled(0, emitted), false, false, emitted + 1);
        assert_eq!(ledger.counts().ahead_unknown, 0);
        let row = |ledger: &Ledger<u32>| {
            ledger.ahead[bucket(emitted - rx) * AHEAD_WIDTH..][..AHEAD_WIDTH].to_vec()
        };
        assert_eq!(row(&ledger)[bucket(EMISSIONS as u64 - 1)], 1);
        // That emission let base + 2 us go: the same RX is now unknown.
        ledger.arrived(3, pickup);
        respond(&mut ledger, 3, rx, &[(0, 1)], pickup + 10);
        ledger.observed(3, scheduled(0, emitted), false, false, emitted + 1);
        assert_eq!(ledger.counts().ahead_unknown, 1);
        assert_eq!(ledger.counts().unsplit, 0);
        assert_eq!(row(&ledger).iter().sum::<u64>(), 1);
    }

    #[test]
    fn a_frame_stamped_while_its_pickup_drive_ran_waited_none() {
        let mut ledger = calibrated();
        let tick = 2_100_000_000;
        // The drive at `tick` returned 2 us later; the frame was stamped
        // 1 us into it.
        ledger.drove(DriveKind::Rx, tick, tick + 2_000);
        ledger.arrived(1, tick);
        respond(&mut ledger, 1, tick + 1_000, &[(0, 1)], tick + 2_500);
        ledger.observed(1, scheduled(0, tick + 5_000), true, false, tick + 5_100);
        let counts = ledger.counts();
        assert_eq!((counts.stamped_in_pickup, counts.unsplit), (1, 0));
        let key = |ns: u64| lower_bound(bucket(ns)).to_string();
        assert_eq!(histogram(&ledger, "pickup_ns"), json!({"0": 1}));
        assert_eq!(histogram(&ledger, "in_owner_ns"), json!({key(4_000): 1}));
        let ahead = ledger.to_json(RxTimestamps {
            supported: true,
            queue_enabled: None,
        })["ahead"]["by_lower_ns"]
            .clone();
        assert_eq!(ahead, json!({key(4_000): {"0": 1}}));
        // Stamped after that drive returned: not picked up by it.
        ledger.drove(DriveKind::Rx, tick + 10_000, tick + 12_000);
        ledger.arrived(2, tick + 10_000);
        respond(&mut ledger, 2, tick + 12_500, &[(0, 1)], tick + 13_000);
        ledger.observed(2, scheduled(0, tick + 15_000), true, false, tick + 15_100);
        assert_eq!(ledger.counts().unsplit, 1);
        // Told of an arrival for another drive than the latest timed one,
        // its return is unknown: its tick.
        ledger.arrived(3, tick + 20_000);
        respond(&mut ledger, 3, tick + 20_500, &[(0, 1)], tick + 21_000);
        ledger.observed(3, scheduled(0, tick + 25_000), true, false, tick + 25_100);
        assert_eq!(ledger.counts().unsplit, 2);
    }

    #[test]
    fn ahead_columns_end_with_one_for_4096_or_more() {
        assert_eq!(bucket(4095), AHEAD_LAST - 1);
        assert_eq!(bucket(4096), AHEAD_LAST);
        assert_eq!(lower_bound(AHEAD_LAST), 4096);
        assert_eq!(bucket(1 << 40).min(AHEAD_LAST), AHEAD_LAST);
    }

    #[test]
    fn drives_are_timed_by_kind_and_the_longest_starts_anew_at_each_snapshot() {
        let mut ledger = calibrated();
        ledger.drove(DriveKind::Idle, 100, 150);
        ledger.drove(DriveKind::Idle, 200, 400);
        ledger.drove(DriveKind::Rx, 500, 510);
        ledger.drove(DriveKind::Flush, 600, 620);
        // A clock read before the tick (another CPU's) is no negative time.
        ledger.drove(DriveKind::Flush, 700, 690);
        let stamps = RxTimestamps {
            supported: true,
            queue_enabled: None,
        };
        let first = ledger.snapshot_json(stamps);
        assert_eq!(first["tick_ns"], 700);
        assert_eq!(
            first["drives"]["longest"],
            json!({"idle": {"ns": 200, "tick_ns": 200}, "rx": {"ns": 10, "tick_ns": 500},
                   "flush": {"ns": 20, "tick_ns": 600}})
        );
        assert_eq!(first["drives"]["idle_ns"], json!({"48": 1, "192": 1}));
        assert_eq!(first["drives"]["rx_ns"], json!({"10": 1}));
        assert_eq!(first["drives"]["flush_ns"], json!({"0": 1, "20": 1}));
        let second = ledger.to_json(stamps);
        assert_eq!(
            second["drives"]["longest"],
            json!({"idle": null, "rx": null, "flush": null})
        );
        assert_eq!(second["drives"]["idle_ns"], first["drives"]["idle_ns"]);
        ledger.drove(DriveKind::Rx, 800, 803);
        assert_eq!(
            ledger.to_json(stamps)["drives"]["longest"]["rx"],
            json!({"ns": 3, "tick_ns": 800})
        );
    }

    #[test]
    fn the_status_names_every_count_and_histogram() {
        let ledger = calibrated();
        let status = ledger.to_json(RxTimestamps {
            supported: true,
            queue_enabled: None,
        });
        assert_eq!(
            status["rx_timestamps"],
            json!({"supported": true, "queue_enabled": null})
        );
        assert_eq!(
            status["counts"],
            Counts {
                calibrations: 11,
                ..Default::default()
            }
            .to_json()
        );
        assert_eq!(status["counts"].as_object().unwrap().len(), 24);
        assert_eq!(status["bucket_scheme"], BUCKET_SCHEME);
        assert_eq!(
            status["histograms"],
            json!({"lower_ns": {}, "upper_ns": {}, "deferral_ns": {}, "pickup_ns": {},
                   "in_owner_ns": {}})
        );
        assert_eq!(
            status["ahead"],
            json!({"columns": AHEAD_COLUMNS, "by_lower_ns": {}})
        );
        assert_eq!(
            status["drives"],
            json!({"idle_ns": {}, "rx_ns": {}, "flush_ns": {},
                   "longest": {"idle": null, "rx": null, "flush": null}})
        );
        assert_eq!(status["tick_ns"], 0);
        assert_eq!(
            Ledger::<u32>::new().to_json(RxTimestamps {
                supported: true,
                queue_enabled: Some(false),
            })["fit"],
            Value::Null
        );
    }
}

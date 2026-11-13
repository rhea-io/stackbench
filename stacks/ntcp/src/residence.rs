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
//! (tx_blocked: an underestimate), as blocked.
//!
//! What is not a sample is counted: reads without a hardware timestamp or
//! before a fit, write calls with no read since the last (continuations),
//! writes not timestamped for want of ntcp's TX_PHASES per connection,
//! Cancelled timestamps, partial writes, writes whose timestamp came before
//! their call ended (a blocking write that drove), writes of a connection
//! closed before theirs came, and residences that came out negative.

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

/// Events drained at a time.
const EVENT_BATCH: usize = 64;

const BUCKETS: usize = 16 + 60 * 8;

/// The bucket of `value` nanoseconds.
fn bucket(value: u64) -> usize {
    if value < 16 {
        return value as usize;
    }
    let exponent = 63 - value.leading_zeros() as usize;
    16 + (exponent - 4) * 8 + ((value >> (exponent - 3)) & 7) as usize
}

/// The smallest value of bucket `index`.
fn lower_bound(index: usize) -> u64 {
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
    /// Responses whose residence was recorded.
    pub samples: u64,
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
            "samples": self.samples,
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

/// What a connection's last read left for its response.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Request {
    /// No read since the last write call.
    #[default]
    None,
    /// A read, its last byte's monotonic time if known.
    Read(Option<u64>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Part {
    /// Its write call has not ended.
    Open,
    /// Not its call's last write.
    Partial,
    /// Its call's last: the request's last byte arrived at this time.
    Last(u64),
}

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
            cookie: 0,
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
        connection.request = Request::Read(at);
    }

    /// The timestamp request for the next write to `id`, None for a write
    /// with none: a write call with no read whose time is known since the
    /// last, or one for which ntcp would hold TX_PHASES of them.
    pub fn request(&mut self, id: K) -> Option<TxTimestampRequest> {
        let connection = self.connections.get(&id)?;
        if !matches!(connection.request, Request::Read(Some(_))) {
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
        let at = match std::mem::take(&mut connection.request) {
            Request::None => {
                self.counts.continuation_writes += 1;
                return;
            }
            Request::Read(None) => return,
            Request::Read(Some(at)) => at,
        };
        let mut last = Some(at);
        for pending in connection.pending.iter_mut().rev() {
            if pending.part != Part::Open {
                break;
            }
            pending.part = last.take().map_or(Part::Partial, Part::Last);
        }
    }

    /// The owner closed `id`: what its writes still wait for is lost.
    pub fn closed(&mut self, id: K) {
        if let Some(connection) = self.connections.remove(&id) {
            self.counts.closed += connection.pending.len() as u64;
        }
    }

    /// A timestamp of `id` drained after a drive with the flush budget
    /// (`flush`) or the full one, whose transmit was `blocked`; `returned`
    /// reads when that drive returned (once a drive).
    pub fn observed(
        &mut self,
        id: K,
        observation: TxTimestampEvent,
        flush: bool,
        blocked: bool,
        returned: &mut impl FnMut() -> u64,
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
        let at = match pending.part {
            Part::Open => {
                self.counts.open_writes += 1;
                return;
            }
            Part::Partial => {
                self.counts.partial_writes += 1;
                return;
            }
            Part::Last(at) => at,
        };
        let Some(lower) = tick.checked_sub(at) else {
            self.counts.negative += 1;
            return;
        };
        self.lower.record(lower);
        self.upper.record(returned().saturating_sub(at));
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

    /// What it recorded, beside `rx_timestamps`, as the status file's
    /// shim section names it ("residence").
    pub fn to_json(&self, rx_timestamps: RxTimestamps) -> Value {
        json!({
            "rx_timestamps": {"supported": rx_timestamps.supported,
                              "queue_enabled": rx_timestamps.queue_enabled},
            "counts": self.counts.to_json(),
            "fit": self.calibration.fit().map(|fit| fit_json(fit, self.calibration.len())),
            "bucket_scheme": BUCKET_SCHEME,
            "histograms": {"lower_ns": self.lower.to_json(), "upper_ns": self.upper.to_json(),
                           "deferral_ns": self.deferral.to_json()},
        })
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
        let blocked = report.is_some_and(|r| r.tx_blocked);
        let mut at = None;
        let mut returned = || *at.get_or_insert_with(monotonic_ns);
        // Every drive: ntcp holds each timestamped write until drained.
        while !self.events.is_empty() {
            let drained = net.drain_timestamps(&mut self.events);
            for event in &self.events[..drained.written] {
                self.ledger.observed(
                    event.connection,
                    event.observation,
                    flush,
                    blocked,
                    &mut returned,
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
        let mut drives = 0;
        let mut returned = || {
            drives += 1;
            2_100_012_000
        };
        ledger.observed(7, scheduled(99, 2_100_010_000), true, false, &mut returned);
        assert_eq!(drives, 1);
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
        let mut returned = || 2_100_005_000;
        for target in [9, 19, 29] {
            ledger.observed(
                1,
                scheduled(target, 2_100_004_000),
                false,
                true,
                &mut returned,
            );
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
        ledger.observed(1, scheduled(5, 2_100_020_000), false, false, &mut returned);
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
        let mut returned = || 2_100_009_000;
        for target in [9, 19, 29] {
            ledger.observed(
                2,
                scheduled(target, 2_100_008_000),
                false,
                false,
                &mut returned,
            );
        }
        let counts = ledger.counts();
        assert_eq!((counts.samples, counts.partial_writes), (1, 2));
        assert_eq!(histogram(&ledger, "lower_ns"), json!({"7680": 1}));
    }

    #[test]
    fn what_is_no_sample_is_counted() {
        let mut ledger = calibrated();
        let mut returned = || 2_200_000_000;
        // A continuation: a write call with no read since the last.
        respond(&mut ledger, 3, 2_100_000_000, &[(0, 10)], 2_100_000_000);
        assert_eq!(ledger.request(3), None);
        ledger.written(3);
        assert_eq!(ledger.counts().continuation_writes, 1);
        // A cancelled timestamp is lost.
        ledger.observed(3, cancelled(9), false, false, &mut returned);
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
        ledger.observed(3, scheduled(19, 2_100_200_000), false, false, &mut returned);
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
        ledger.observed(4, scheduled(0, 2_100_000_100), false, false, &mut returned);
        assert_eq!(ledger.counts().closed_events, 1);
        // A residence that comes out negative (a calibration error).
        respond(&mut ledger, 5, 2_100_000_000, &[(0, 1)], 2_000_000_000);
        ledger.observed(5, scheduled(0, 2_099_999_999), false, false, &mut returned);
        assert_eq!(ledger.counts().negative, 1);
        // A stage or clock not asked for is unmatched.
        respond(&mut ledger, 5, 2_100_000_000, &[(1, 2)], 2_100_000_000);
        let mut acknowledged = scheduled(1, 2_100_000_100);
        acknowledged.stage = TxTimestampStage::Acknowledged;
        ledger.observed(5, acknowledged, false, false, &mut returned);
        assert_eq!(ledger.counts().unmatched, 1);
        // None of these is a sample, and every histogram is empty.
        assert_eq!(ledger.counts().samples, 0);
        for name in ["lower_ns", "upper_ns", "deferral_ns"] {
            assert_eq!(histogram(&ledger, name), json!({}), "{name}");
        }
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
        assert_eq!(status["counts"].as_object().unwrap().len(), 20);
        assert_eq!(status["bucket_scheme"], BUCKET_SCHEME);
        assert_eq!(
            status["histograms"],
            json!({"lower_ns": {}, "upper_ns": {}, "deferral_ns": {}})
        );
        assert_eq!(
            Ledger::<u32>::new().to_json(RxTimestamps {
                supported: true,
                queue_enabled: Some(false),
            })["fit"],
            Value::Null
        );
    }
}

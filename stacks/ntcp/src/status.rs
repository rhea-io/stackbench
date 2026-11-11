//! The status file ("status" in the configuration): the stack's state for
//! whoever runs it, one JSON object rewritten whole (a temporary file
//! renamed over it) at ntcp_mux_init and whenever an owner starts, changes
//! the ports it listens on or finishes:
//!
//! {"schema": "ntcp-mux-status-v2", "address": "198.18.0.1", "owners": 2,
//!  "threads": 2, "steering": {"mode": "rss", ...},
//!  "tso": {"requested": true, "active": false},
//!  "build": {"profile": "release", "opt_level": "3", "debug": false,
//!            "debug_level": "0" | null, "debug_assertions": false},
//!  "max_connections_per_owner": 1024,
//!  "members": [{"owner": 0, "address": "198.18.0.1",
//!               "state": "waiting" | "running" | "finished",
//!               "max_buffer_bytes": null | B,
//!               "tcp_segmentation": null | {"max_aggregate_len": ..., ...},
//!               "listening": [7070], "counters": null | {...},
//!               "refusals": null | {"emfile": 0, "enomem": 0},
//!               "snapshot": null | {"token": "...", "counters": {...},
//!                                   "refusals": {...}}}, ...]}
//!
//! "listening" lists the local ports the owner listens on, ascending, each
//! once: a connection to the shared address is its hash owner's, so the
//! address serves a port only once every owner listens on it.
//! "max_buffer_bytes" (ntcp's buffer budget of the owner's max_connections
//! on its backend) and "tcp_segmentation" (the TCP segmentation its backend
//! offers ntcp, whose aggregates the budget charges; null: none, every
//! segment leaves alone) are filled in when the owner starts. "counters"
//! (ntcp's `Network::counters` of the owner) and "refusals" (the calls the
//! shim failed with EMFILE or ENOMEM on the owner) are filled in when the
//! owner finishes (ntcp_mux_thread_fini).
//!
//! "tso" tells whether the shim asked its port for TCP segmentation (DPDK
//! does, the loopback link segments nothing) and whether the port took it:
//! then every owner's queue offers it ("tcp_segmentation" of its member).
//!
//! "build" is what Cargo built the shim as (build.rs): its profile and
//! optimization level, whether it carries debug info, the debug-info level
//! the environment set for the profile (CARGO_PROFILE_<P>_DEBUG, null if
//! none did), and whether debug assertions run, in the shim as in ntcp.
//!
//! Snapshots. Whoever runs the stack can ask every owner thread for its
//! counters while all of them still run, before any stops: it writes a
//! token to "<status>.snapshot" (renamed over it whole). Each owner looks
//! for it from its drives at most every SNAPSHOT_POLL_NS and answers a
//! token it has not answered with its "snapshot": the token, its counters
//! and refusals at that moment. An owner that cannot answer says so on
//! stderr once and answers no more.

use serde_json::{Map, Value, json};
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const SCHEMA: &str = "ntcp-mux-status-v2";

/// How often an owner looks for a snapshot request: one open of a file
/// that mostly does not exist, at most every 10 ms of its drives.
pub const SNAPSHOT_POLL_NS: u64 = 10_000_000;

struct Member {
    address: Ipv4Addr,
    state: &'static str,
    max_buffer_bytes: Value,
    tcp_segmentation: Value,
    listening: Vec<u16>,
    counters: Value,
    refusals: Value,
    snapshot: Value,
}

struct State {
    header: Map<String, Value>,
    members: Vec<Member>,
}

pub struct Status {
    path: PathBuf,
    state: Mutex<State>,
}

/// An owner's ntcp counters as the status file names them. Fields a later
/// ntcp adds are left out until they are named here.
pub fn counters(counters: &ntcp_native::Counters) -> Value {
    let ntcp_native::Counters {
        received,
        transmitted,
        segmented,
        segmentation_refused,
        discarded,
        backend_backpressure,
        timestamp_metadata_lost,
        retained_input,
        arp_received,
        arp_sent,
        resolution_failures,
        handed_off,
        handoffs_received,
        handoffs_dropped,
        listen_overflows,
        listen_drops,
        time_wait_connections,
        time_wait_overflows,
        ..
    } = *counters;
    json!({
        "received": received,
        "transmitted": transmitted,
        "segmented": segmented,
        "segmentation_refused": segmentation_refused,
        "discarded": discarded,
        "backend_backpressure": backend_backpressure,
        "timestamp_metadata_lost": timestamp_metadata_lost,
        "retained_input": retained_input,
        "arp_received": arp_received,
        "arp_sent": arp_sent,
        "resolution_failures": resolution_failures,
        "handed_off": handed_off,
        "handoffs_received": handoffs_received,
        "handoffs_dropped": handoffs_dropped,
        "listen_overflows": listen_overflows,
        "listen_drops": listen_drops,
        "time_wait_connections": time_wait_connections,
        "time_wait_overflows": time_wait_overflows,
    })
}

/// An owner's refusals as the status file names them.
pub fn refusals(refusals: crate::owner::Refusals) -> Value {
    json!({"emfile": refusals.emfile, "enomem": refusals.enomem})
}

/// What Cargo built the shim as (build.rs).
pub fn build() -> Value {
    let level = env!("NTCP_MUX_DEBUG_LEVEL");
    json!({
        "profile": env!("NTCP_MUX_PROFILE"),
        "opt_level": env!("NTCP_MUX_OPT_LEVEL"),
        "debug": env!("NTCP_MUX_DEBUG") == "true",
        "debug_level": if level.is_empty() { Value::Null } else { level.into() },
        "debug_assertions": cfg!(debug_assertions),
    })
}

/// The TCP segmentation a backend offers, as the status file names it.
pub fn tcp_segmentation(capabilities: Option<ntcp_io::TcpSegmentationCapabilities>) -> Value {
    let Some(ntcp_io::TcpSegmentationCapabilities {
        max_aggregate_len,
        max_segments,
        max_wire_bytes,
        local_ip_mtu,
        allow_psh,
        allow_cwr,
    }) = capabilities
    else {
        return Value::Null;
    };
    json!({
        "max_aggregate_len": max_aggregate_len,
        "max_segments": max_segments,
        "max_wire_bytes": max_wire_bytes,
        "local_ip_mtu": local_ip_mtu,
        "allow_psh": allow_psh,
        "allow_cwr": allow_cwr,
    })
}

fn write(path: &Path, value: &Value) -> io::Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let mut text = serde_json::to_string_pretty(value).map_err(io::Error::other)?;
    text.push('\n');
    std::fs::write(&temporary, text)?;
    std::fs::rename(&temporary, path)
}

impl Status {
    /// The status of owner threads at `addresses`, written at once.
    pub fn new(
        path: PathBuf,
        header: Map<String, Value>,
        addresses: &[Ipv4Addr],
    ) -> io::Result<Self> {
        let members = addresses
            .iter()
            .map(|&address| Member {
                address,
                state: "waiting",
                max_buffer_bytes: Value::Null,
                tcp_segmentation: Value::Null,
                listening: Vec::new(),
                counters: Value::Null,
                refusals: Value::Null,
                snapshot: Value::Null,
            })
            .collect();
        let status = Self {
            path,
            state: Mutex::new(State { header, members }),
        };
        status.update(|_| {})?;
        Ok(status)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn update(&self, change: impl FnOnce(&mut State)) -> io::Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        change(&mut state);
        let members: Vec<Value> = state
            .members
            .iter()
            .enumerate()
            .map(|(owner, m)| {
                json!({
                    "owner": owner,
                    "address": m.address.to_string(),
                    "state": m.state,
                    "max_buffer_bytes": m.max_buffer_bytes,
                    "tcp_segmentation": m.tcp_segmentation,
                    "listening": m.listening,
                    "counters": m.counters,
                    "refusals": m.refusals,
                    "snapshot": m.snapshot,
                })
            })
            .collect();
        let mut value = Map::new();
        value.insert("schema".into(), SCHEMA.into());
        value.extend(state.header.clone());
        value.insert("members".into(), members.into());
        write(&self.path, &Value::Object(value))
    }

    pub fn running(
        &self,
        owner: usize,
        max_buffer_bytes: usize,
        tcp_segmentation: Value,
    ) -> io::Result<()> {
        self.update(|s| {
            let member = &mut s.members[owner];
            member.state = "running";
            member.max_buffer_bytes = max_buffer_bytes.into();
            member.tcp_segmentation = tcp_segmentation;
        })
    }

    pub fn listening(&self, owner: usize, mut ports: Vec<u16>) -> io::Result<()> {
        ports.sort_unstable();
        ports.dedup();
        self.update(|s| s.members[owner].listening = ports)
    }

    /// The file whose token requests a snapshot.
    pub fn request_path(&self) -> PathBuf {
        let mut path = self.path.as_os_str().to_owned();
        path.push(".snapshot");
        path.into()
    }

    pub fn snapshot(
        &self,
        owner: usize,
        token: &str,
        counters: Value,
        refusals: Value,
    ) -> io::Result<()> {
        self.update(|s| {
            s.members[owner].snapshot =
                json!({"token": token, "counters": counters, "refusals": refusals});
        })
    }

    pub fn finished(&self, owner: usize, counters: Value, refusals: Value) -> io::Result<()> {
        self.update(|s| {
            let member = &mut s.members[owner];
            member.state = "finished";
            member.listening.clear();
            member.counters = counters;
            member.refusals = refusals;
        })
    }
}

/// An owner thread's watch for snapshot requests.
pub struct Watch {
    status: Arc<Status>,
    owner: usize,
    request: PathBuf,
    due: u64,
    answered: Option<String>,
}

impl Watch {
    pub fn new(status: Arc<Status>, owner: usize) -> Self {
        let request = status.request_path();
        Self {
            status,
            owner,
            request,
            due: 0,
            answered: None,
        }
    }

    /// Whether to look for a request at `now`.
    pub fn due(&self, now: u64) -> bool {
        now >= self.due
    }

    /// Look for a request, and answer one not answered yet with the
    /// counters and refusals `take` gives.
    pub fn poll(&mut self, now: u64, take: impl FnOnce() -> (Value, Value)) -> io::Result<()> {
        self.due = now.saturating_add(SNAPSHOT_POLL_NS);
        let token = match std::fs::read_to_string(&self.request) {
            Ok(text) => text.trim().to_owned(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if token.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: an empty snapshot request", self.request.display()),
            ));
        }
        if self.answered.as_deref() == Some(token.as_str()) {
            return Ok(());
        }
        let (counters, refusals) = take();
        self.status
            .snapshot(self.owner, &token, counters, refusals)?;
        self.answered = Some(token);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_the_whole_file_on_every_change() {
        let path =
            std::env::temp_dir().join(format!("ntcp-mux-status-{}.json", std::process::id()));
        let mut header = Map::new();
        header.insert("owners".into(), 2.into());
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let status = Status::new(path.clone(), header, &[address, address]).unwrap();
        let read =
            || -> Value { serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() };
        let first = read();
        assert_eq!(first["schema"], SCHEMA);
        assert_eq!(first["owners"], 2);
        assert_eq!(first["members"][1]["state"], "waiting");
        assert_eq!(first["members"][1]["address"], "10.0.0.1");
        assert_eq!(first["members"][1]["max_buffer_bytes"], Value::Null);
        let tso = ntcp_io::TcpSegmentationCapabilities {
            max_aggregate_len: 65535,
            max_segments: 64,
            max_wire_bytes: 72717,
            local_ip_mtu: 1500,
            allow_psh: false,
            allow_cwr: false,
        };
        status
            .running(1, 4096, tcp_segmentation(Some(tso)))
            .unwrap();
        status.running(0, 2048, tcp_segmentation(None)).unwrap();
        status.listening(1, vec![80, 22, 80]).unwrap();
        let second = read();
        assert_eq!(second["members"][1]["state"], "running");
        assert_eq!(second["members"][1]["max_buffer_bytes"], 4096);
        assert_eq!(
            second["members"][1]["tcp_segmentation"]["max_aggregate_len"],
            65535
        );
        assert_eq!(second["members"][0]["tcp_segmentation"], Value::Null);
        assert_eq!(second["members"][1]["listening"], json!([22, 80]));
        assert_eq!(second["members"][0]["listening"], json!([]));
        let ntcp = ntcp_native::Counters {
            handoffs_dropped: 3,
            listen_drops: 2,
            time_wait_connections: 5,
            time_wait_overflows: 4,
            segmented: 6,
            segmentation_refused: 1,
            ..Default::default()
        };
        status
            .finished(1, counters(&ntcp), json!({"emfile": 1, "enomem": 0}))
            .unwrap();
        let third = read();
        assert_eq!(third["members"][1]["state"], "finished");
        assert_eq!(third["members"][1]["listening"], json!([]));
        assert_eq!(third["members"][1]["counters"]["handoffs_dropped"], 3);
        assert_eq!(third["members"][1]["counters"]["listen_drops"], 2);
        assert_eq!(third["members"][1]["counters"]["listen_overflows"], 0);
        assert_eq!(third["members"][1]["counters"]["time_wait_connections"], 5);
        assert_eq!(third["members"][1]["counters"]["time_wait_overflows"], 4);
        assert_eq!(third["members"][1]["counters"]["segmented"], 6);
        assert_eq!(third["members"][1]["counters"]["segmentation_refused"], 1);
        assert_eq!(third["members"][1]["max_buffer_bytes"], 4096);
        assert_eq!(third["members"][1]["refusals"]["emfile"], 1);
        assert_eq!(third["members"][0]["counters"], Value::Null);
        assert_eq!(third["members"][0]["snapshot"], Value::Null);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn owners_answer_each_snapshot_request_once() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-snapshot-{}.json",
            std::process::id()
        ));
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let status = Arc::new(Status::new(path.clone(), Map::new(), &[address, address]).unwrap());
        let request = status.request_path();
        assert_eq!(
            request,
            PathBuf::from(format!("{}.snapshot", path.display()))
        );
        let read =
            || -> Value { serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() };
        let mut watch = Watch::new(Arc::clone(&status), 1);
        let mut taken = 0;
        let mut take = |n: u64| {
            taken += 1;
            (
                json!({"handoffs_dropped": n}),
                json!({"emfile": 0, "enomem": 0}),
            )
        };
        // No request: nothing answered, and the next look is due later.
        assert!(watch.due(0));
        watch.poll(0, || take(1)).unwrap();
        assert!(!watch.due(SNAPSHOT_POLL_NS - 1));
        assert!(watch.due(SNAPSHOT_POLL_NS));
        assert_eq!(read()["members"][1]["snapshot"], Value::Null);
        std::fs::write(&request, "first\n").unwrap();
        watch.poll(SNAPSHOT_POLL_NS, || take(2)).unwrap();
        // The same token again is not answered again.
        watch.poll(2 * SNAPSHOT_POLL_NS, || take(3)).unwrap();
        let snapshot = &read()["members"][1]["snapshot"];
        assert_eq!(snapshot["token"], "first");
        assert_eq!(snapshot["counters"]["handoffs_dropped"], 2);
        assert_eq!(read()["members"][0]["snapshot"], Value::Null);
        std::fs::write(&request, "second").unwrap();
        watch.poll(3 * SNAPSHOT_POLL_NS, || take(4)).unwrap();
        assert_eq!(read()["members"][1]["snapshot"]["token"], "second");
        assert_eq!(
            read()["members"][1]["snapshot"]["counters"]["handoffs_dropped"],
            4
        );
        drop(take);
        assert_eq!(taken, 2);
        std::fs::write(&request, "").unwrap();
        assert!(watch.poll(4 * SNAPSHOT_POLL_NS, take_none).is_err());
        std::fs::remove_file(&request).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    fn take_none() -> (Value, Value) {
        unreachable!("an empty request is answered with nothing")
    }
}

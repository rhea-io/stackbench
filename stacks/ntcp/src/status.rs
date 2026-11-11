//! The status file ("status" in the configuration): the stack's state for
//! whoever runs it, one JSON object rewritten whole (a temporary file
//! renamed over it) at ntcp_mux_init and whenever an owner starts, changes
//! the ports it listens on or finishes:
//!
//! {"schema": "ntcp-mux-status-v1", "address": "198.18.0.1", "owners": 2,
//!  "threads": 2, "steering": {"mode": "rss", ...},
//!  "max_connections_per_owner": 1024, "max_buffer_bytes_per_owner": B,
//!  "max_buffer_bytes_total": 2 * B,
//!  "members": [{"owner": 0, "address": "198.18.0.1",
//!               "state": "waiting" | "running" | "finished",
//!               "listening": [7070], "counters": null | {...},
//!               "refusals": null | {"emfile": 0, "enomem": 0}}, ...]}
//!
//! "listening" lists the local ports the owner listens on, ascending, each
//! once: a connection to the shared address is its hash owner's, so the
//! address serves a port only once every owner listens on it. "counters"
//! (ntcp's `Network::counters` of the owner) and "refusals" (the calls the
//! shim failed with EMFILE or ENOMEM on the owner) are filled in when the
//! owner finishes (ntcp_mux_thread_fini).

use serde_json::{Map, Value, json};
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const SCHEMA: &str = "ntcp-mux-status-v1";

struct Member {
    address: Ipv4Addr,
    state: &'static str,
    listening: Vec<u16>,
    counters: Value,
    refusals: Value,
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
        ..
    } = *counters;
    json!({
        "received": received,
        "transmitted": transmitted,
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
                listening: Vec::new(),
                counters: Value::Null,
                refusals: Value::Null,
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
                    "listening": m.listening,
                    "counters": m.counters,
                    "refusals": m.refusals,
                })
            })
            .collect();
        let mut value = Map::new();
        value.insert("schema".into(), SCHEMA.into());
        value.extend(state.header.clone());
        value.insert("members".into(), members.into());
        write(&self.path, &Value::Object(value))
    }

    pub fn running(&self, owner: usize) -> io::Result<()> {
        self.update(|s| s.members[owner].state = "running")
    }

    pub fn listening(&self, owner: usize, mut ports: Vec<u16>) -> io::Result<()> {
        ports.sort_unstable();
        ports.dedup();
        self.update(|s| s.members[owner].listening = ports)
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
        status.running(1).unwrap();
        status.listening(1, vec![80, 22, 80]).unwrap();
        let second = read();
        assert_eq!(second["members"][1]["state"], "running");
        assert_eq!(second["members"][1]["listening"], json!([22, 80]));
        assert_eq!(second["members"][0]["listening"], json!([]));
        let ntcp = ntcp_native::Counters {
            handoffs_dropped: 3,
            listen_drops: 2,
            time_wait_connections: 5,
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
        assert_eq!(third["members"][1]["refusals"]["emfile"], 1);
        assert_eq!(third["members"][0]["counters"], Value::Null);
        std::fs::remove_file(&path).unwrap();
    }
}

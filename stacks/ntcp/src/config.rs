//! The JSON configuration ntcp_mux_init reads (NTCP_MUX_CONFIG):
//!
//! {"io": "dpdk" | "loopback-pair", "pci": "0000:00:03.0", "devargs": "dv_flow_en=1",
//!  "address": "198.18.0.1", "owners": 4, "peer": "198.18.0.2",
//!  "prefix_len": 24, "gateway": "198.18.0.2", "mtu": 1500, "cpus": [0, 1, 2, 3],
//!  "housekeeping_cpus": [16],
//!  "max_connections": 1024, "eal_args": [], "status": "/run/ntcp-status.json",
//!  "lcores": "main" | "owners",
//!  "rmem_max": 212992, "wmem_max": 212992,
//!  "send_capacity": 65536, "receive_capacity": 65536,
//!  "mbufs_per_queue": 16383, "residence": false, "autocorking": true}
//!
//! "io", "address", "owners", "prefix_len", "mtu" and "max_connections" are
//! required, "pci" for (and only for) dpdk, "peer"
//! for (and only for) loopback-pair; "devargs", "gateway", "cpus",
//! "housekeeping_cpus", "eal_args", "status", "lcores", "rmem_max", "wmem_max", "mbufs_per_queue",
//! "send_capacity", "receive_capacity", "residence" and "autocorking" are
//! optional. "residence" (default false), a diagnostic of a build with
//! the "dpdk" feature, has every owner
//! record how long each request stays in it (residence.rs).
//! The owners share "address": its TCP flows are divided among them by
//! hash. "max_connections" bounds each owner's connections, and its buffer
//! budget is sized for that many. "cpus", if given, has one CPU per owner
//! thread. (A "flush" mode was retired with the hybrid flush: every write
//! call is pushed, owner.rs; a configuration naming it is refused as an
//! unknown key.) "lcores" (default "main", dpdk
//! only) is which EAL lcores ntcp_mux_init starts (dpdk.rs eal_args): "main"
//! its main lcore alone, the owners joining EAL as registered threads,
//! "owners" one lcore per owner, lcore i on cpus[i] (so it needs "cpus"),
//! for an application that runs its owners on EAL's lcores (SPDK's
//! reactors): owner i must then be EAL lcore i. Unknown keys are errors, so
//! a misspelt option is not silently ignored.
//! "housekeeping_cpus", if given, is a nonempty list of CPU numbers, none of
//! them in "cpus", on which the status file's writer thread runs
//! (status.rs Writer): it pins itself to exactly that set as it starts and
//! says so on stderr. Without it the writer takes the CPUs the thread that
//! calls ntcp_mux_init may run on as that call starts (before EAL pins it)
//! less every CPU of "cpus"; ntcp_mux_init fails, naming
//! "housekeeping_cpus", if that leaves none. It only matters with "status".
//! "devargs" (dpdk only, default "dv_flow_en=1": mlx5's DV flow engine) are
//! the device arguments EAL's -a gives the "pci" device (dpdk.rs eal_args),
//! "" for none, as a PMD other than mlx5 (i40e, ixgbe) takes. No entry of
//! "eal_args" may pick devices (-a, -b, --vdev, ...): EAL probes the "pci"
//! device alone.
//! No key sizes the owners' buffer memory: ntcp works each owner's limit
//! out from "mtu", "max_connections", the largest buffers a connection can
//! have (lib.rs largest_buffers) and the backend (lib.rs build). A
//! configuration naming "memory_bytes" is refused as an unknown key (a
//! test's small cap is ntcp_mux_init_sized's, never the configuration's).
//! "rmem_max" and "wmem_max", both or neither, are the net.core.rmem_max
//! and wmem_max that SO_RCVBUF and SO_SNDBUF requests are clamped to
//! (owner.rs SocketBuffers), 1 to INT_MAX as the sysctls; without them
//! ntcp_mux_init reads the kernel's from /proc/sys/net/core.
//! "send_capacity" and "receive_capacity", both or neither, set ntcp's
//! initial and maximum payload bytes per connection, not socket memory.
//! Without them ntcp's autotuning defaults apply.
//! "mbufs_per_queue" (dpdk only) is the mbufs of each port queue's pool
//! (ntcp's PortConfig::mbufs_per_queue), a positive count that must exceed
//! the queue's ring descriptors (ntcp refuses the port otherwise); without
//! it the port takes ntcp's default, 16383 (about 40 MB of hugepages a
//! queue). The status file names the effective count.
//! "autocorking" (default true) is ntcp's tcp.autocorking (Linux's
//! net.ipv4.tcp_autocorking): whether a push (owner.rs) on a device that
//! completes frames later holds a small write while an earlier data frame
//! of its connection is still in the device. false is a diagnostic; the
//! status file names the setting.
//! With "latency-record", DPDK requires the boolean "arrival_stamps". It must
//! be true for "latency_record" (default null, off). The recorder writes "file",
//! an absolute path, from a thread alone on CPU "cpu". After "after_requests"
//! (handshakes excluded) and "delay_ms", it starts the interruptions loader if
//! requested and opens the window once ready. Requests count from 1 s
//! later on, for "window_ms", and then it closes; "max_requests", the most that
//! can come in "window_ms", sizes the memory. All six are required.

use serde_json::{Map, Value};
use std::net::Ipv4Addr;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Io {
    Dpdk,
    /// Tests only: the owners, on one address, and a peer owner on another,
    /// joined by AF_UNIX datagram pairs that carry raw IPv4 packets.
    LoopbackPair,
}

/// Which EAL lcores ntcp_mux_init starts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Lcores {
    /// The main lcore alone; each owner registers its thread with EAL.
    #[default]
    Main,
    /// Lcore i on owner i's CPU, lcore 0 the main one; owner i is lcore i.
    Owners,
}

impl Lcores {
    /// The name of the mode in the configuration and the status file.
    pub fn name(self) -> &'static str {
        match self {
            Lcores::Main => "main",
            Lcores::Owners => "owners",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub io: Io,
    pub pci: Option<String>,
    /// The device arguments of "pci" (dpdk only).
    pub devargs: String,
    /// The address the owners share.
    pub address: Ipv4Addr,
    /// Owners on `address`: queues of the DPDK port, members of its flows.
    pub owners: usize,
    /// loopback-pair's peer, owner number `owners`.
    pub peer: Option<Ipv4Addr>,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub mtu: u16,
    pub cpus: Option<Vec<usize>>,
    /// The status writer's CPUs (status.rs Writer); None: lib.rs
    /// housekeeping_cpus picks them.
    pub housekeeping_cpus: Option<Vec<usize>>,
    /// Each owner's connection limit.
    pub max_connections: usize,
    pub eal_args: Vec<String>,
    /// Where the shim keeps its status file (crate::status).
    pub status: Option<PathBuf>,
    pub lcores: Lcores,
    /// The configuration's (rmem_max, wmem_max); None: the kernel's.
    pub socket_buffer_max: Option<(u32, u32)>,
    pub capacities: Option<(usize, usize)>,
    /// The mbufs of each port queue's pool (dpdk only); None: ntcp's
    /// default.
    pub mbufs_per_queue: Option<u32>,
    /// The residence diagnostic (residence.rs).
    pub residence: bool,
    /// ntcp's tcp.autocorking.
    pub autocorking: bool,
    /// The latency recorder (record.rs); None: off.
    #[cfg(feature = "latency-record")]
    pub latency_record: Option<crate::record::Settings>,
    #[cfg(feature = "latency-record")]
    pub arrival_stamps: bool,
}

const KEYS: &[&str] = &[
    "io",
    "pci",
    "devargs",
    "address",
    "owners",
    "peer",
    "prefix_len",
    "gateway",
    "mtu",
    "cpus",
    "housekeeping_cpus",
    "max_connections",
    "eal_args",
    "status",
    "lcores",
    "mbufs_per_queue",
    "rmem_max",
    "wmem_max",
    "send_capacity",
    "receive_capacity",
    "residence",
    "autocorking",
    #[cfg(feature = "latency-record")]
    "latency_record",
    #[cfg(feature = "latency-record")]
    "arrival_stamps",
];

/// The most owners on the address: DPDK queues and the hash table's
/// members are numbered in 16 bits.
pub const MAX_OWNERS: usize = u16::MAX as usize;

fn address(value: &Value, what: &str) -> Result<Ipv4Addr, String> {
    value
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("{what} is not an IPv4 address in dotted-quad form: {value}"))
}

fn unsigned(object: &Map<String, Value>, key: &str) -> Result<u64, String> {
    let value = object
        .get(key)
        .ok_or_else(|| format!("\"{key}\" is required"))?;
    value
        .as_u64()
        .ok_or_else(|| format!("\"{key}\" is not a non-negative integer: {value}"))
}

fn array<'a>(object: &'a Map<String, Value>, key: &str) -> Result<Option<&'a Vec<Value>>, String> {
    object
        .get(key)
        .map(|v| {
            v.as_array()
                .ok_or_else(|| format!("\"{key}\" is not an array: {v}"))
        })
        .transpose()
}

impl Config {
    /// Owner threads: the owners, and loopback-pair's peer.
    pub fn threads(&self) -> usize {
        self.owners + usize::from(self.peer.is_some())
    }

    /// The address of owner thread `index`.
    pub fn address_of(&self, index: usize) -> Ipv4Addr {
        match self.peer {
            Some(peer) if index == self.owners => peer,
            _ => self.address,
        }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let value: Value = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
        let object = value
            .as_object()
            .ok_or("the configuration is not a JSON object")?;
        if let Some(key) = object.keys().find(|k| !KEYS.contains(&k.as_str())) {
            return Err(format!("unknown key \"{key}\""));
        }
        let io = match object.get("io").and_then(Value::as_str) {
            Some("dpdk") => Io::Dpdk,
            Some("loopback-pair") => Io::LoopbackPair,
            Some(other) => {
                return Err(format!(
                    "\"io\" is \"{other}\", not \"dpdk\" or \"loopback-pair\""
                ));
            }
            None => return Err("\"io\" is required: \"dpdk\" or \"loopback-pair\"".into()),
        };
        let pci = match (io, object.get("pci")) {
            (Io::Dpdk, Some(Value::String(pci))) if !pci.is_empty() && !pci.contains(',') => {
                Some(pci.clone())
            }
            (Io::Dpdk, Some(v)) => {
                return Err(format!("\"pci\" is not a PCI address without devargs: {v}"));
            }
            (Io::Dpdk, None) => return Err("\"pci\" is required with \"io\": \"dpdk\"".into()),
            (Io::LoopbackPair, Some(_)) => {
                return Err("\"pci\" is only for \"io\": \"dpdk\"".into());
            }
            (Io::LoopbackPair, None) => None,
        };
        let devargs = match (io, object.get("devargs")) {
            (Io::Dpdk, None) => DEFAULT_DEVARGS.to_owned(),
            (Io::Dpdk, Some(Value::String(args)))
                if !args.starts_with(',')
                    && !args.ends_with(',')
                    && !args.contains(char::is_whitespace) =>
            {
                args.clone()
            }
            (Io::Dpdk, Some(v)) => {
                return Err(format!("\"devargs\" is not a device argument list: {v}"));
            }
            (Io::LoopbackPair, Some(_)) => {
                return Err("\"devargs\" is only for \"io\": \"dpdk\"".into());
            }
            (Io::LoopbackPair, None) => String::new(),
        };
        let address = address(
            object.get("address").ok_or("\"address\" is required")?,
            "\"address\"",
        )?;
        let owners = unsigned(object, "owners")?;
        if !(1..=MAX_OWNERS as u64).contains(&owners) {
            return Err(format!("\"owners\" {owners} is not 1 to {MAX_OWNERS}"));
        }
        let owners = owners as usize;
        let peer = match (io, object.get("peer")) {
            (Io::LoopbackPair, Some(v)) => Some(self::address(v, "\"peer\"")?),
            (Io::LoopbackPair, None) => {
                return Err("\"peer\" is required with \"io\": \"loopback-pair\"".into());
            }
            (Io::Dpdk, Some(_)) => {
                return Err("\"peer\" is only for \"io\": \"loopback-pair\"".into());
            }
            (Io::Dpdk, None) => None,
        };
        if peer == Some(address) {
            return Err("\"peer\" is the owners' \"address\"".into());
        }
        let prefix_len = unsigned(object, "prefix_len")?;
        if !(1..=32).contains(&prefix_len) {
            return Err(format!("\"prefix_len\" {prefix_len} is not 1 to 32"));
        }
        let gateway = object
            .get("gateway")
            .map(|v| self::address(v, "\"gateway\""))
            .transpose()?;
        let mtu = unsigned(object, "mtu")?;
        if !(68..=9216).contains(&mtu) {
            return Err(format!("\"mtu\" {mtu} is not 68 to 9216"));
        }
        let cpu_list = |key: &str| {
            array(object, key)?
                .map(|cpus| {
                    cpus.iter()
                        .map(|v| {
                            v.as_u64()
                                .and_then(|c| usize::try_from(c).ok())
                                .filter(|&c| c < libc::CPU_SETSIZE as usize)
                                .ok_or_else(|| {
                                    format!("an entry of \"{key}\" is not a CPU number: {v}")
                                })
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()
        };
        let cpus = cpu_list("cpus")?;
        let housekeeping_cpus = cpu_list("housekeeping_cpus")?;
        if let Some(housekeeping) = &housekeeping_cpus {
            if housekeeping.is_empty() {
                return Err("\"housekeeping_cpus\" names no CPU".into());
            }
            if let Some(cpu) = housekeeping
                .iter()
                .find(|c| cpus.as_ref().is_some_and(|cpus| cpus.contains(c)))
            {
                return Err(format!(
                    "\"housekeeping_cpus\" names CPU {cpu}, an owner's in \"cpus\""
                ));
            }
        }
        let threads = owners + usize::from(peer.is_some());
        if let Some(cpus) = &cpus
            && cpus.len() != threads
        {
            return Err(format!(
                "\"cpus\" names {} CPUs for {threads} owner threads",
                cpus.len()
            ));
        }
        let max_connections = unsigned(object, "max_connections")?;
        if max_connections == 0 || max_connections > 1 << 20 {
            return Err(format!(
                "\"max_connections\" {max_connections} is not 1 to {}",
                1 << 20
            ));
        }
        let eal_args = array(object, "eal_args")?
            .map(|args| {
                args.iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| format!("an entry of \"eal_args\" is not a string: {v}"))
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        if io == Io::LoopbackPair && !eal_args.is_empty() {
            return Err("\"eal_args\" is only for \"io\": \"dpdk\"".into());
        }
        if let Some(arg) = eal_args.iter().find(|arg| selects_devices(arg)) {
            return Err(format!(
                "an entry of \"eal_args\" selects devices ({arg}): EAL probes \"pci\" alone"
            ));
        }
        let status = match object.get("status") {
            None => None,
            Some(Value::String(path)) if !path.is_empty() => Some(PathBuf::from(path)),
            Some(v) => return Err(format!("\"status\" is not a file path: {v}")),
        };
        let lcores = match object.get("lcores") {
            None => Lcores::Main,
            Some(Value::String(mode)) if mode == "main" => Lcores::Main,
            Some(Value::String(mode)) if mode == "owners" => Lcores::Owners,
            Some(v) => return Err(format!("\"lcores\" is not \"main\" or \"owners\": {v}")),
        };
        if lcores == Lcores::Owners {
            if io != Io::Dpdk {
                return Err("\"lcores\": \"owners\" is only for \"io\": \"dpdk\"".into());
            }
            if cpus.is_none() {
                return Err("\"lcores\": \"owners\" needs \"cpus\", one per owner's lcore".into());
            }
        }
        let mbufs_per_queue = match (io, object.get("mbufs_per_queue")) {
            (_, None) => None,
            (Io::LoopbackPair, Some(_)) => {
                return Err("\"mbufs_per_queue\" is only for \"io\": \"dpdk\"".into());
            }
            (Io::Dpdk, Some(_)) => {
                let mbufs = unsigned(object, "mbufs_per_queue")?;
                match u32::try_from(mbufs) {
                    Ok(mbufs) if mbufs > 0 => Some(mbufs),
                    _ => {
                        return Err(format!(
                            "\"mbufs_per_queue\" {mbufs} is not 1 to {}",
                            u32::MAX
                        ));
                    }
                }
            }
        };
        let limit = |key: &str| -> Result<u32, String> {
            let bytes = unsigned(object, key)?;
            u32::try_from(bytes)
                .ok()
                .filter(|&b| (1..=i32::MAX as u32).contains(&b))
                .ok_or_else(|| format!("\"{key}\" {bytes} is not 1 to {}", i32::MAX))
        };
        let socket_buffer_max = match (object.get("rmem_max"), object.get("wmem_max")) {
            (None, None) => None,
            (Some(_), Some(_)) => Some((limit("rmem_max")?, limit("wmem_max")?)),
            _ => return Err("\"rmem_max\" and \"wmem_max\" go together".into()),
        };
        // ntcp ConnectionConfig::validate: TCP sequence space and the largest scaled window.
        let capacity = |key: &str, max: u64| {
            let bytes = unsigned(object, key)?;
            if !(1..=max).contains(&bytes) {
                return Err(format!("\"{key}\" {bytes} is not 1 to {max}"));
            }
            Ok(bytes as usize)
        };
        let capacities = match (object.get("send_capacity"), object.get("receive_capacity")) {
            (None, None) => None,
            (Some(_), Some(_)) => Some((
                capacity("send_capacity", (1 << 30) - 1)?,
                capacity("receive_capacity", 65535 << 14)?,
            )),
            _ => return Err("\"send_capacity\" and \"receive_capacity\" go together".into()),
        };
        let residence = match object.get("residence") {
            None => false,
            Some(Value::Bool(on)) => *on,
            Some(v) => return Err(format!("\"residence\" is not true or false: {v}")),
        };
        if residence && !cfg!(feature = "dpdk") {
            return Err("\"residence\" needs a build with the \"dpdk\" feature".into());
        }
        let autocorking = match object.get("autocorking") {
            None => true,
            Some(Value::Bool(on)) => *on,
            Some(v) => return Err(format!("\"autocorking\" is not true or false: {v}")),
        };
        #[cfg(feature = "latency-record")]
        let arrival_stamps = io == Io::Dpdk
            && value["arrival_stamps"]
                .as_bool()
                .ok_or("\"arrival_stamps\" must be true or false")?;
        Ok(Self {
            io,
            pci,
            devargs,
            address,
            owners,
            peer,
            prefix_len: prefix_len as u8,
            gateway,
            mtu: mtu as u16,
            cpus,
            housekeeping_cpus,
            max_connections: max_connections as usize,
            eal_args,
            status,
            lcores,
            socket_buffer_max,
            capacities,
            mbufs_per_queue,
            residence,
            autocorking,
            #[cfg(feature = "latency-record")]
            arrival_stamps,
            #[cfg(feature = "latency-record")]
            latency_record: match object.get("latency_record") {
                None | Some(Value::Null) => None,
                Some(_) if !arrival_stamps => {
                    return Err("recording requires arrival_stamps".into());
                }
                Some(value) => Some(crate::record::Settings::parse(value)?),
            },
        })
    }
}

/// The device arguments of "pci" without "devargs": mlx5's DV flow engine.
pub const DEFAULT_DEVARGS: &str = "dv_flow_en=1";

/// Whether an EAL argument picks the devices EAL probes (DPDK's
/// eal_common_options.c): -a/-b/-w as short options, alone, with their
/// value attached or after EAL's argument-less -v/-h in one cluster
/// ("-va..."), or a long option getopt_long would take for --allow,
/// --block, --vdev, --no-pci or the legacy --pci-whitelist and
/// --pci-blacklist (abbreviations included).
fn selects_devices(arg: &str) -> bool {
    const LONG: [&str; 6] = [
        "allow",
        "block",
        "vdev",
        "no-pci",
        "pci-whitelist",
        "pci-blacklist",
    ];
    if let Some(long) = arg.strip_prefix("--") {
        let name = long.split('=').next().unwrap_or_default();
        return !name.is_empty() && LONG.iter().any(|option| option.starts_with(name));
    }
    match arg.strip_prefix('-') {
        Some(short) => short
            .trim_start_matches(['v', 'h'])
            .starts_with(['a', 'b', 'w']),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "latency-record")]
    const DPDK: &str = r#"{"arrival_stamps": false, "io": "dpdk", "pci": "0000:00:03.0", "address": "198.18.0.1",
        "owners": 2, "prefix_len": 24, "gateway": "198.18.0.2", "mtu": 1500, "cpus": [3, 4],
        "max_connections": 1024, "eal_args": ["--log-level=8"], "status": "/run/s.json"}"#;
    #[cfg(not(feature = "latency-record"))]
    const DPDK: &str = r#"{"io": "dpdk", "pci": "0000:00:03.0", "address": "198.18.0.1",
        "owners": 2, "prefix_len": 24, "gateway": "198.18.0.2", "mtu": 1500, "cpus": [3, 4],
        "max_connections": 1024, "eal_args": ["--log-level=8"], "status": "/run/s.json"}"#;

    #[test]
    fn arrival_stamps_belong_only_to_the_recorders_build() {
        let mut v: Value = serde_json::from_str(DPDK).unwrap();
        v["arrival_stamps"] = true.into();
        let parsed = Config::parse(&v.to_string());
        #[cfg(not(feature = "latency-record"))]
        assert!(parsed.is_err());
        #[cfg(feature = "latency-record")]
        {
            let c = parsed.unwrap();
            assert!(c.arrival_stamps && c.latency_record.is_none());
            v.as_object_mut().unwrap().remove("arrival_stamps");
            assert!(Config::parse(&v.to_string()).is_err());
            v["arrival_stamps"] = false.into();
            v["latency_record"] = serde_json::json!({"file":"/r", "cpu":5, "after_requests":1,
                "delay_ms":0, "window_ms":1, "max_requests":10});
            assert!(Config::parse(&v.to_string()).is_err());
            v["arrival_stamps"] = true.into();
            assert!(Config::parse(&v.to_string()).is_ok());
        }
    }

    #[test]
    fn parses_the_documented_dpdk_form() {
        let config = Config::parse(DPDK).unwrap();
        assert_eq!(config.io, Io::Dpdk);
        assert_eq!(config.pci.as_deref(), Some("0000:00:03.0"));
        assert_eq!(config.address, "198.18.0.1".parse::<Ipv4Addr>().unwrap());
        assert_eq!((config.owners, config.peer, config.threads()), (2, None, 2));
        assert_eq!(config.prefix_len, 24);
        assert_eq!(config.gateway, Some("198.18.0.2".parse().unwrap()));
        assert_eq!(config.mtu, 1500);
        assert_eq!(config.cpus, Some(vec![3, 4]));
        assert_eq!(config.max_connections, 1024);
        assert_eq!(config.eal_args, ["--log-level=8"]);
        assert_eq!(config.status, Some(PathBuf::from("/run/s.json")));
        assert_eq!(config.lcores, Lcores::Main);
        assert_eq!(config.socket_buffer_max, None);
        assert_eq!(config.capacities, None);
        assert_eq!(config.address_of(1), config.address);
        let limited = Config::parse(&DPDK.replace(
            "\"status\"",
            "\"rmem_max\": 212992, \"wmem_max\": 2147483647, \"status\"",
        ))
        .unwrap();
        assert_eq!(limited.socket_buffer_max, Some((212992, i32::MAX as u32)));
        let sized = Config::parse(&DPDK.replace(
            "\"status\"",
            "\"send_capacity\": 1073741823, \"receive_capacity\": 1073725440, \"status\"",
        ))
        .unwrap();
        assert_eq!(sized.capacities, Some(((1 << 30) - 1, 65535 << 14)));
        assert_eq!(config.mbufs_per_queue, None);
        let mbufs =
            Config::parse(&DPDK.replace("\"status\"", "\"mbufs_per_queue\": 4095, \"status\""))
                .unwrap();
        assert_eq!(mbufs.mbufs_per_queue, Some(4095));
    }

    #[test]
    fn memory_bytes_is_refused_as_an_unknown_key() {
        // No configuration sizes the owners' buffer memory: ntcp's formula
        // does (lib.rs build), never a host's memory passed in.
        for text in [
            DPDK.replace("\"status\"", "\"memory_bytes\": 25769803776, \"status\""),
            r#"{"io": "loopback-pair", "address": "10.0.0.1", "owners": 1, "peer": "10.0.0.2",
                "prefix_len": 24, "mtu": 1500, "max_connections": 8, "memory_bytes": 1}"#
                .to_owned(),
        ] {
            assert_eq!(
                Config::parse(&text),
                Err("unknown key \"memory_bytes\"".to_owned()),
                "{text}"
            );
        }
    }

    #[test]
    fn housekeeping_cpus_are_cpu_numbers_beside_the_owners() {
        assert_eq!(Config::parse(DPDK).unwrap().housekeeping_cpus, None);
        let with = |list: &str| {
            Config::parse(&DPDK.replace(
                "\"cpus\"",
                &format!("\"housekeeping_cpus\": {list}, \"cpus\""),
            ))
        };
        assert_eq!(
            with("[0, 16]").unwrap().housekeeping_cpus,
            Some(vec![0, 16])
        );
        assert_eq!(
            with("[]").unwrap_err(),
            "\"housekeeping_cpus\" names no CPU"
        );
        assert_eq!(
            with("[0, 4]").unwrap_err(),
            "\"housekeeping_cpus\" names CPU 4, an owner's in \"cpus\""
        );
        assert_eq!(
            with("[\"0\"]").unwrap_err(),
            "an entry of \"housekeeping_cpus\" is not a CPU number: \"0\""
        );
        assert_eq!(
            with("0").unwrap_err(),
            "\"housekeeping_cpus\" is not an array: 0"
        );
    }

    #[test]
    fn optional_keys_may_be_left_out() {
        let config = Config::parse(
            r#"{"io": "loopback-pair", "address": "10.0.0.1", "owners": 3, "peer": "10.0.0.2",
                "prefix_len": 24, "mtu": 1500, "max_connections": 8}"#,
        )
        .unwrap();
        assert_eq!(config.io, Io::LoopbackPair);
        assert_eq!(
            (&config.pci, config.gateway, &config.cpus, &config.status),
            (&None, None, &None, &None)
        );
        assert!(config.eal_args.is_empty());
        assert_eq!(config.lcores, Lcores::Main);
        // The peer is the owner thread after the owners.
        assert_eq!(config.threads(), 4);
        assert_eq!(
            config.address_of(2),
            "10.0.0.1".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(
            config.address_of(3),
            "10.0.0.2".parse::<Ipv4Addr>().unwrap()
        );
    }

    #[test]
    fn autocorking_is_on_unless_turned_off_and_a_boolean() {
        assert!(Config::parse(DPDK).unwrap().autocorking);
        for (value, on) in [("true", true), ("false", false)] {
            let text = DPDK.replace("\"mtu\"", &format!("\"autocorking\": {value}, \"mtu\""));
            assert_eq!(Config::parse(&text).unwrap().autocorking, on);
        }
        for value in ["0", "\"off\"", "null"] {
            let text = DPDK.replace("\"mtu\"", &format!("\"autocorking\": {value}, \"mtu\""));
            let error = Config::parse(&text).unwrap_err();
            assert!(
                error.contains("\"autocorking\" is not true or false"),
                "{value}: {error}"
            );
        }
    }

    #[test]
    fn residence_is_off_unless_asked_for_and_a_boolean() {
        assert!(!Config::parse(DPDK).unwrap().residence);
        for (value, on) in [("true", true), ("false", false)] {
            let text = DPDK.replace("\"mtu\"", &format!("\"residence\": {value}, \"mtu\""));
            assert_eq!(Config::parse(&text).unwrap().residence, on);
        }
        for value in ["1", "\"on\"", "null"] {
            let text = DPDK.replace("\"mtu\"", &format!("\"residence\": {value}, \"mtu\""));
            let error = Config::parse(&text).unwrap_err();
            assert!(
                error.contains("\"residence\" is not true or false"),
                "{error}"
            );
        }
    }

    #[test]
    fn lcores_names_its_mode() {
        for (mode, lcores) in [("main", Lcores::Main), ("owners", Lcores::Owners)] {
            let text = DPDK.replace("\"mtu\"", &format!("\"lcores\": \"{mode}\", \"mtu\""));
            let config = Config::parse(&text).unwrap();
            assert_eq!(config.lcores, lcores);
            assert_eq!(lcores.name(), mode);
        }
    }

    #[test]
    fn devargs_default_to_mlx5s_and_may_be_none() {
        assert_eq!(Config::parse(DPDK).unwrap().devargs, "dv_flow_en=1");
        let none = DPDK.replace(
            "\"pci\": \"0000:00:03.0\",",
            "\"pci\": \"0000:00:03.0\", \"devargs\": \"\",",
        );
        assert_eq!(Config::parse(&none).unwrap().devargs, "");
        for bad in [
            "\",dv_flow_en=1\"",
            "\"a=1,\"",
            "\"a=1 -a 0000:01:00.0\"",
            "1",
        ] {
            let text = DPDK.replace(
                "\"pci\": \"0000:00:03.0\",",
                &format!("\"pci\": \"0000:00:03.0\", \"devargs\": {bad},"),
            );
            let error = Config::parse(&text).unwrap_err();
            assert!(error.contains("\"devargs\""), "{bad}: {error}");
        }
    }

    #[test]
    fn eal_args_may_not_select_devices() {
        for arg in [
            "-a",
            "-a0000:3b:00.0",
            "-b",
            "-b0000:3b:00.0",
            "-w0000:3b:00.0",
            "-va0000:3b:00.0",
            "--allow",
            "--allow=0000:3b:00.0",
            "--al=0000:3b:00.0",
            "--block=0000:3b:00.1",
            "--vdev=net_tap0",
            "--no-pci",
            "--pci-whitelist=0000:3b:00.0",
        ] {
            let text = DPDK.replace(
                "\"--log-level=8\"",
                &format!("\"--log-level=8\", \"{arg}\""),
            );
            let error = Config::parse(&text).unwrap_err();
            assert!(error.contains("selects devices"), "{arg}: {error}");
        }
        for arg in [
            "--in-memory",
            "-d/nix/store/b-dpdk/lib",
            "-l3",
            "--log-level=lib.eal:8",
        ] {
            let text = DPDK.replace(
                "\"--log-level=8\"",
                &format!("\"--log-level=8\", \"{arg}\""),
            );
            assert!(Config::parse(&text).is_ok(), "{arg}");
        }
    }

    #[test]
    fn rejects_malformed_configurations() {
        let loopback =
            r#""io": "loopback-pair", "prefix_len": 24, "mtu": 1500, "max_connections": 8"#;
        for (text, why) in [
            ("{", "invalid JSON"),
            ("[]", "not a JSON object"),
            (r#"{"address": "10.0.0.1"}"#, "\"io\" is required"),
            (r#"{"io": "tun"}"#, "not \"dpdk\""),
            (
                &DPDK.replace("\"pci\": \"0000:00:03.0\",", ""),
                "\"pci\" is required",
            ),
            (
                &DPDK.replace("0000:00:03.0", "0000:00:03.0,x=1"),
                "without devargs",
            ),
            (&DPDK.replace("198.18.0.1", "198.18.0"), "IPv4 address"),
            (
                &DPDK.replace("\"address\": \"198.18.0.1\",", ""),
                "\"address\" is required",
            ),
            (
                &DPDK.replace(
                    "\"address\": \"198.18.0.1\"",
                    "\"addresses\": [\"198.18.0.1\"]",
                ),
                "unknown key \"addresses\"",
            ),
            (
                &DPDK.replace("\"owners\": 2,", ""),
                "\"owners\" is required",
            ),
            (
                &DPDK.replace("\"owners\": 2", "\"owners\": 0"),
                "\"owners\" 0 is not 1",
            ),
            (
                &DPDK.replace("\"owners\": 2", "\"owners\": 65536"),
                "not 1 to 65535",
            ),
            (
                &DPDK.replace("\"owners\": 2", "\"owners\": 2, \"peer\": \"198.18.0.3\""),
                "\"peer\" is only for",
            ),
            (
                &DPDK.replace("\"prefix_len\": 24", "\"prefix_len\": 33"),
                "1 to 32",
            ),
            (
                &DPDK.replace("\"mtu\": 1500", "\"mtu\": -1"),
                "non-negative",
            ),
            (&DPDK.replace("[3, 4]", "[3]"), "1 CPUs for 2 owner threads"),
            (
                &DPDK.replace("\"max_connections\": 1024", "\"max_connections\": 0"),
                "1 to",
            ),
            (&DPDK.replace("eal_args", "eal_arg"), "unknown key"),
            (
                &DPDK.replace("\"mtu\"", "\"mbufs_per_queue\": 0, \"mtu\""),
                "\"mbufs_per_queue\" 0 is not 1 to",
            ),
            (
                &DPDK.replace("\"mtu\"", "\"mbufs_per_queue\": 4294967296, \"mtu\""),
                "\"mbufs_per_queue\" 4294967296 is not 1 to",
            ),
            (
                &DPDK.replace("\"mtu\"", "\"mbufs_per_queue\": \"4095\", \"mtu\""),
                "\"mbufs_per_queue\" is not a non-negative integer",
            ),
            (&DPDK.replace("\"/run/s.json\"", "\"\""), "not a file path"),
            (&DPDK.replace("\"/run/s.json\"", "7"), "not a file path"),
            // The hybrid flush's mode is retired: an unknown key.
            (
                &DPDK.replace("\"mtu\"", "\"flush\": \"deferred\", \"mtu\""),
                "unknown key",
            ),
            (
                &DPDK.replace("\"mtu\"", "\"lcores\": \"all\", \"mtu\""),
                "\"lcores\" is not \"main\" or \"owners\"",
            ),
            (
                &DPDK.replace("\"mtu\"", "\"lcores\": 2, \"mtu\""),
                "\"lcores\" is not",
            ),
            (
                &DPDK.replace("\"cpus\": [3, 4],", "\"lcores\": \"owners\","),
                "needs \"cpus\"",
            ),
            (
                &format!(r#"{{{loopback}, "address": "10.0.0.1", "owners": 1}}"#),
                "\"peer\" is required",
            ),
            (
                &format!(
                    r#"{{{loopback}, "address": "10.0.0.1", "owners": 1, "peer": "10.0.0.2",
                        "cpus": [0, 1], "lcores": "owners"}}"#
                ),
                "\"lcores\": \"owners\" is only for",
            ),
            (
                &format!(
                    r#"{{{loopback}, "address": "10.0.0.1", "owners": 1, "peer": "10.0.0.1"}}"#
                ),
                "\"peer\" is the owners'",
            ),
            (
                &format!(
                    r#"{{{loopback}, "address": "10.0.0.1", "owners": 1, "peer": "10.0.0.2",
                        "pci": "x"}}"#
                ),
                "only for",
            ),
            (
                &format!(
                    r#"{{{loopback}, "address": "10.0.0.1", "owners": 1, "peer": "10.0.0.2",
                        "mbufs_per_queue": 4095}}"#
                ),
                "\"mbufs_per_queue\" is only for \"io\": \"dpdk\"",
            ),
            (
                &format!(
                    r#"{{{loopback}, "address": "10.0.0.1", "owners": 2, "peer": "10.0.0.2",
                        "cpus": [0, 1]}}"#
                ),
                "2 CPUs for 3 owner threads",
            ),
            (
                &DPDK.replace("\"status\"", "\"rmem_max\": 212992, \"status\""),
                "\"rmem_max\" and \"wmem_max\" go together",
            ),
            (
                &DPDK.replace("\"status\"", "\"wmem_max\": 212992, \"status\""),
                "\"rmem_max\" and \"wmem_max\" go together",
            ),
            (
                &DPDK.replace("\"status\"", "\"send_capacity\": 65536, \"status\""),
                "\"send_capacity\" and \"receive_capacity\" go together",
            ),
            (
                &DPDK.replace("\"status\"", "\"receive_capacity\": 65536, \"status\""),
                "\"send_capacity\" and \"receive_capacity\" go together",
            ),
            (
                &DPDK.replace(
                    "\"status\"",
                    "\"send_capacity\": 0, \"receive_capacity\": 65536, \"status\"",
                ),
                "\"send_capacity\" 0 is not 1 to",
            ),
            (
                &DPDK.replace(
                    "\"status\"",
                    "\"send_capacity\": 65536, \"receive_capacity\": 1073725441, \"status\"",
                ),
                "\"receive_capacity\" 1073725441 is not 1 to",
            ),
            (
                &DPDK.replace(
                    "\"status\"",
                    "\"rmem_max\": 0, \"wmem_max\": 212992, \"status\"",
                ),
                "\"rmem_max\" 0 is not 1 to 2147483647",
            ),
            (
                &DPDK.replace(
                    "\"status\"",
                    "\"rmem_max\": 212992, \"wmem_max\": 2147483648, \"status\"",
                ),
                "\"wmem_max\" 2147483648 is not 1 to 2147483647",
            ),
            (
                &DPDK.replace(
                    "\"status\"",
                    "\"rmem_max\": -1, \"wmem_max\": 212992, \"status\"",
                ),
                "\"rmem_max\" is not a non-negative integer",
            ),
        ] {
            let error = Config::parse(text).unwrap_err();
            assert!(error.contains(why), "{text}: {error}");
        }
    }
}

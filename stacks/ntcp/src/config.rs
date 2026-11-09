//! The JSON configuration ntcp_mux_init reads (NTCP_MUX_CONFIG):
//!
//! {"io": "dpdk" | "loopback-pair", "pci": "0000:00:03.0",
//!  "addresses": ["198.18.0.1"], "prefix_len": 24, "gateway": "198.18.0.2",
//!  "mtu": 1500, "cpus": [0], "max_connections": 1024, "eal_args": []}
//!
//! "io", "addresses", "prefix_len", "mtu" and "max_connections" are
//! required, "pci" for (and only for) dpdk; "gateway", "cpus" and
//! "eal_args" are optional. One owner per address; "cpus", if given, has
//! one CPU per owner. Unknown keys are errors, so a misspelt option is not
//! silently ignored.

use serde_json::{Map, Value};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Io {
    Dpdk,
    /// Tests only: two owners joined by an AF_UNIX datagram pair that
    /// carries raw IPv4 packets.
    LoopbackPair,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub io: Io,
    pub pci: Option<String>,
    pub addresses: Vec<Ipv4Addr>,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub mtu: u16,
    pub cpus: Option<Vec<usize>>,
    pub max_connections: usize,
    pub eal_args: Vec<String>,
}

const KEYS: [&str; 9] = [
    "io",
    "pci",
    "addresses",
    "prefix_len",
    "gateway",
    "mtu",
    "cpus",
    "max_connections",
    "eal_args",
];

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
        let addresses = array(object, "addresses")?
            .ok_or("\"addresses\" is required")?
            .iter()
            .map(|v| address(v, "an entry of \"addresses\""))
            .collect::<Result<Vec<_>, _>>()?;
        if addresses.is_empty() || addresses.len() > usize::from(u16::MAX) {
            return Err(format!(
                "\"addresses\" names {} owners, not 1 to {}",
                addresses.len(),
                u16::MAX
            ));
        }
        if (1..addresses.len()).any(|i| addresses[..i].contains(&addresses[i])) {
            return Err("\"addresses\" names an address twice".into());
        }
        if io == Io::LoopbackPair && addresses.len() != 2 {
            return Err(format!(
                "\"io\": \"loopback-pair\" joins exactly two owners, \"addresses\" names {}",
                addresses.len()
            ));
        }
        let prefix_len = unsigned(object, "prefix_len")?;
        if !(1..=32).contains(&prefix_len) {
            return Err(format!("\"prefix_len\" {prefix_len} is not 1 to 32"));
        }
        let gateway = object
            .get("gateway")
            .map(|v| address(v, "\"gateway\""))
            .transpose()?;
        let mtu = unsigned(object, "mtu")?;
        if !(68..=9216).contains(&mtu) {
            return Err(format!("\"mtu\" {mtu} is not 68 to 9216"));
        }
        let cpus = array(object, "cpus")?
            .map(|cpus| {
                cpus.iter()
                    .map(|v| {
                        v.as_u64()
                            .and_then(|c| usize::try_from(c).ok())
                            .filter(|&c| c < libc::CPU_SETSIZE as usize)
                            .ok_or_else(|| format!("an entry of \"cpus\" is not a CPU number: {v}"))
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        if let Some(cpus) = &cpus
            && cpus.len() != addresses.len()
        {
            return Err(format!(
                "\"cpus\" names {} CPUs for {} owners",
                cpus.len(),
                addresses.len()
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
        Ok(Self {
            io,
            pci,
            addresses,
            prefix_len: prefix_len as u8,
            gateway,
            mtu: mtu as u16,
            cpus,
            max_connections: max_connections as usize,
            eal_args,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DPDK: &str = r#"{"io": "dpdk", "pci": "0000:00:03.0", "addresses": ["198.18.0.1"],
        "prefix_len": 24, "gateway": "198.18.0.2", "mtu": 1500, "cpus": [3],
        "max_connections": 1024, "eal_args": ["--log-level=8"]}"#;

    #[test]
    fn parses_the_documented_dpdk_form() {
        let config = Config::parse(DPDK).unwrap();
        assert_eq!(config.io, Io::Dpdk);
        assert_eq!(config.pci.as_deref(), Some("0000:00:03.0"));
        assert_eq!(
            config.addresses,
            ["198.18.0.1".parse::<Ipv4Addr>().unwrap()]
        );
        assert_eq!(config.prefix_len, 24);
        assert_eq!(config.gateway, Some("198.18.0.2".parse().unwrap()));
        assert_eq!(config.mtu, 1500);
        assert_eq!(config.cpus, Some(vec![3]));
        assert_eq!(config.max_connections, 1024);
        assert_eq!(config.eal_args, ["--log-level=8"]);
    }

    #[test]
    fn optional_keys_may_be_left_out() {
        let config = Config::parse(
            r#"{"io": "loopback-pair", "addresses": ["10.0.0.1", "10.0.0.2"],
                "prefix_len": 24, "mtu": 1500, "max_connections": 8}"#,
        )
        .unwrap();
        assert_eq!(config.io, Io::LoopbackPair);
        assert_eq!(
            (config.pci, config.gateway, config.cpus),
            (None, None, None)
        );
        assert!(config.eal_args.is_empty());
    }

    #[test]
    fn rejects_malformed_configurations() {
        let loopback =
            r#""io": "loopback-pair", "prefix_len": 24, "mtu": 1500, "max_connections": 8"#;
        for (text, why) in [
            ("{", "invalid JSON"),
            ("[]", "not a JSON object"),
            (r#"{"addresses": ["10.0.0.1"]}"#, "\"io\" is required"),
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
                &DPDK.replace("\"prefix_len\": 24", "\"prefix_len\": 33"),
                "1 to 32",
            ),
            (
                &DPDK.replace("\"mtu\": 1500", "\"mtu\": -1"),
                "non-negative",
            ),
            (&DPDK.replace("[3]", "[3, 4]"), "2 CPUs for 1 owners"),
            (
                &DPDK.replace("\"max_connections\": 1024", "\"max_connections\": 0"),
                "1 to",
            ),
            (&DPDK.replace("eal_args", "eal_arg"), "unknown key"),
            (
                &format!(r#"{{{loopback}, "addresses": ["10.0.0.1"]}}"#),
                "exactly two",
            ),
            (
                &format!(r#"{{{loopback}, "addresses": ["10.0.0.1", "10.0.0.1"]}}"#),
                "twice",
            ),
            (
                &format!(r#"{{{loopback}, "addresses": ["10.0.0.1", "10.0.0.2"], "pci": "x"}}"#),
                "only for",
            ),
        ] {
            let error = Config::parse(text).unwrap_err();
            assert!(error.contains(why), "{text}: {error}");
        }
    }
}

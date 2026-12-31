//! DPDK bring-up on the thread that calls ntcp_mux_init: EAL, one port
//! with a queue pair per owner, the ownership of the shared address's flows
//! and one ARP neighbor table shared by the owners.
//!
//! Steering. The port is not isolated and has no flow rules: a rule for the
//! address would take its traffic away from RSS. With one owner its one
//! queue receives everything. With more, the port spreads by RSS and the
//! owners' ownership (FlowOwnership::Hash) mirrors the key and redirection
//! table read back from the device after start, each entry's queue naming
//! its owner, so a TCP segment arrives at the owner of its flow; what lands
//! elsewhere (ICMP errors, fragments) is handed off. A device whose RSS
//! cannot be mirrored fails ntcp_mux_init: spreading by RSS with another
//! hash would hand off most segments. Traffic RSS does not hash, ARP
//! included, lands on queue 0, whose owner hands ARP to the shared table.
//!
//! TCP segmentation. The port asks for TSO (PortConfig::tcp_segmentation):
//! ntcp enables it where the device offers TCP_TSO, TCP_CKSUM and
//! IPV4_CKSUM and every queue passes its check, and then opts each queue
//! in when its owner attaches it, before the owner's buffer budget and
//! Network read the queue's capabilities. A device without it starts
//! without it, and every segment leaves alone (Started::tcp_segmentation
//! and the status file tell). Up to an MTU of 1500 the mbufs keep ntcp's
//! defaults, as its dpdk_echo does: 2048 octets of data room after the
//! headroom (above the 74 an aggregate's headers need in its first mbuf)
//! and 16383 per queue
//! (PortConfig::mbufs_per_queue, about 40 MB of hugepages a queue; the
//! status file names it), of which the rings hold 2048; an aggregate of up
//! to 64 KiB is a chain of at most 32 of them until the device sent it, so
//! about 447 aggregates fit in flight per queue beyond the rings, and one
//! the pool cannot hold waits (WouldBlock) until the ring drains: a failed
//! allocation counts in the owner's tx_nombuf, the port's receive
//! shortages in rx_nombuf and rx_missed.
//!
//! Jumbo frames. Above an MTU of 1500 each mbuf's data room holds a whole
//! frame, so that the port receives without RX scatter (ntcp-io-dpdk
//! enables it where the MTU and the device's L2 overhead exceed the room)
//! and ntcp may hold what it receives by reference, which it never does
//! with a scatter chain: the MTU and 26 octets (Ethernet's header, two VLAN
//! tags, the FCS; mlx5's overhead is 22) rounded up to a KiB (mbuf_room),
//! 9216 at 9000. The count per queue stays, so a queue's pool grows with
//! the room: 16383 mbufs of 9536 octets (64 object header, 128 rte_mbuf,
//! 128 headroom, 9216 data) are 156.2 MB, 157.3 MB with the pool's caches
//! and ring, against 40.0 MB at 2048. A port whose room cannot hold the
//! MTU and Ethernet's 18 octets of header and FCS does not start
//! (check_room).
//!
//! TCP checksums. The port asks for checksum offload
//! (PortConfig::checksum_offload, PortConfig::new's default, set here as
//! TSO is): ntcp enables RX TCP checksum verification where rx_offload_capa
//! has it, then trusts only the device's Good verdict (Bad and Unknown are
//! verified in software), and TX TCP checksum offload of scalar segments
//! where tx_offload_capa has it, each only where every queue passes its
//! check. Started::rx_checksum and tx_checksum (Port::rx_checksum,
//! Port::tx_checksum) and the status file tell which is in use.
//!
//! EAL pins the calling thread to the main lcore's CPU; the caller's
//! affinity is restored afterwards. Each owner pins its own thread before it
//! attaches its queue, which registers the thread with EAL on its CPU set.
//! With "lcores": "owners" EAL also starts a worker lcore on each further
//! owner's CPU, idle until the application launches work on it (SPDK its
//! reactors), and owner i must be EAL lcore i (lcore_index): its thread is
//! already pinned there and attaches its queue without registering.

use crate::config::{Config, Lcores};
use ntcp_io_dpdk::{Eal, Port, PortConfig, QueueHandle, Rss, RssAlgorithm};
use ntcp_native::{DEFAULT_FLOW_KEY, FlowOwnership, SharedNeighborLimits, SharedNeighbors};
use serde_json::{Value, json};
use std::io;
use std::sync::Arc;

/// Dynamic ARP entries of the port's shared table.
const NEIGHBOR_ENTRIES: usize = 64;

/// ARP replies the shared table queues for transmission.
const NEIGHBOR_REPLIES: usize = 16;

/// The started port; kept until ntcp_mux_fini, after every owner.
pub struct Started {
    pub neighbors: SharedNeighbors,
    /// Each RX ring's descriptors: the packets an owner's handoff inbox
    /// holds, as many as its ring would have.
    pub rx_desc: u16,
    /// Whether the port segments TCP: every attached queue takes aggregates.
    pub tcp_segmentation: bool,
    /// Whether every attached queue reports the device's TCP checksum
    /// verdict of what it receives.
    pub rx_checksum: bool,
    /// Whether every attached queue leaves its segments' TCP checksums to
    /// the device.
    pub tx_checksum: bool,
    /// Whether the recorder's frames carry timestamps from the card.
    #[cfg(feature = "latency-record")]
    pub hardware_stamps: bool,
    /// The mbufs of each queue's pool (PortConfig::mbufs_per_queue).
    pub mbufs_per_queue: u32,
    /// The arguments EAL was initialized with (eal_args), as the status
    /// file's header names them.
    pub eal_args: Vec<String>,
    /// The ethdev driver serving the port (Port::driver_name: mlx5_pci,
    /// net_i40e, ...).
    pub driver: String,
    /// The port, shared with the status writer, which reads its device
    /// counters (Port::device_counters) off the owners.
    pub port: Arc<Port>,
}

/// How the owners divide the address's flows, and what the status file
/// tells of it.
pub struct Steering {
    pub ownership: FlowOwnership,
    pub description: Value,
}

fn affinity() -> io::Result<libc::cpu_set_t> {
    // SAFETY: an all-zero cpu_set_t is the empty set.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: writes at most size_of::<cpu_set_t>() bytes into `set`.
    if unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(set)
}

pub fn set_affinity(set: &libc::cpu_set_t) -> io::Result<()> {
    // SAFETY: reads size_of::<cpu_set_t>() bytes of `set`; 0 is this thread.
    if unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), set) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn first_cpu(set: &libc::cpu_set_t) -> Option<usize> {
    // SAFETY: every index is below CPU_SETSIZE.
    (0..libc::CPU_SETSIZE as usize).find(|&cpu| unsafe { libc::CPU_ISSET(cpu, set) })
}

fn failed(context: String, e: io::Error) -> (i32, String) {
    (
        e.raw_os_error().unwrap_or(libc::EIO),
        format!("{context}: {e}"),
    )
}

/// The EAL arguments: the device with its "devargs" (by default mlx5's DV
/// flow engine; none when empty), no shared hugepage files, the lcores, then the configured extras. With "lcores":
/// "main" one lcore on `cpu`; with "owners" lcore i on cpus[i], which
/// Config::parse requires.
pub fn eal_args(config: &Config, cpu: usize) -> Vec<String> {
    let lcores = match config.lcores {
        Lcores::Main => format!("0@{cpu}"),
        Lcores::Owners => config
            .cpus
            .as_ref()
            .expect("\"lcores\": \"owners\" names cpus")
            .iter()
            .enumerate()
            .map(|(lcore, cpu)| format!("{lcore}@{cpu}"))
            .collect::<Vec<_>>()
            .join(","),
    };
    let pci = config.pci.as_deref().unwrap_or_default();
    let device = if config.devargs.is_empty() {
        pci.to_owned()
    } else {
        format!("{pci},{}", config.devargs)
    };
    let mut args = vec![
        "-a".to_owned(),
        device,
        "--in-memory".to_owned(),
        format!("--lcores={lcores}"),
    ];
    args.extend(config.eal_args.iter().cloned());
    args
}

/// The configuration's mbufs per queue, if it names them, over ntcp's
/// default; Port::start refuses a count that does not exceed the rings.
fn mbufs(port_config: &mut PortConfig, config: &Config) {
    if let Some(mbufs) = config.mbufs_per_queue {
        port_config.mbufs_per_queue = mbufs;
    }
}

/// The L2 octets an mbuf's data room holds beside a jumbo MTU of IP packet:
/// Ethernet's header, two VLAN tags and the FCS, at least the overhead a
/// device reports (max_rx_pktlen - max_mtu: mlx5's MLX5_ETH_OVERHEAD, 22).
const JUMBO_L2_OVERHEAD: u32 = 26;

/// Ethernet's header and FCS: a frame of `mtu` of IP packet fits one mbuf
/// only in a data room of at least `mtu` and these.
const ETHERNET_OVERHEAD: u32 = 18;

/// Above Ethernet's MTU, mbufs whose data room holds a whole frame:
/// the MTU and JUMBO_L2_OVERHEAD rounded up to a KiB. Up to it, ntcp's
/// default (2048), untouched.
fn mbuf_room(port_config: &mut PortConfig, config: &Config) {
    if config.mtu > crate::ETHERNET_MTU {
        let room = (u32::from(config.mtu) + JUMBO_L2_OVERHEAD).next_multiple_of(1024);
        port_config.mbuf_data_size =
            u16::try_from(room).expect("Config::parse bounds \"mtu\" at 9216");
    }
}

/// Whether the port's mbufs hold a frame of its MTU whole; an error naming
/// the room it needs and the room it has otherwise.
fn check_room(port_config: &PortConfig) -> Result<(), String> {
    let needed = u32::from(port_config.mtu) + ETHERNET_OVERHEAD;
    if u32::from(port_config.mbuf_data_size) < needed {
        return Err(format!(
            "mtu {} needs mbufs of at least {needed} octets of data room (the MTU, \
             Ethernet's header and FCS) to receive a frame in one mbuf without RX \
             scatter, but the port's mbuf_data_size is {}",
            port_config.mtu, port_config.mbuf_data_size
        ));
    }
    Ok(())
}

unsafe extern "C" {
    // DPDK's EAL (lib/eal/common/eal_common_lcore.c), linked with
    // ntcp-io-dpdk's: the index of an lcore among EAL's enabled lcores, of
    // the calling thread's for -1; -1 for a thread that is no EAL lcore.
    fn rte_lcore_index(lcore_id: libc::c_int) -> libc::c_int;
}

/// The calling thread's index among EAL's lcores, if it is one: with
/// "lcores": "owners", lcore i's is i.
pub fn lcore_index() -> Option<usize> {
    // SAFETY: EAL is initialized (a port was started); reads the calling
    // thread's lcore id and EAL's lcore table.
    usize::try_from(unsafe { rte_lcore_index(-1) }).ok()
}

/// The owners' ownership mirroring the device's RSS: Toeplitz over IPv4
/// TCP addresses and ports, a key that covers them, and a table of a
/// power-of-two length that names every owner's queue and no other.
pub fn mirror(rss: &Rss, owners: usize) -> Result<Steering, String> {
    match rss.algorithm {
        RssAlgorithm::Toeplitz => {}
        // A device may not report its function (mlx5 does not; its default
        // is Toeplitz); the handoff counters show a wrong guess.
        RssAlgorithm::Default => crate::diagnose(
            "RSS",
            "the device does not report its hash function: assuming Toeplitz, \
             the PMD's default; handed_off in the status file shows a wrong guess",
        ),
        other => return Err(format!("the device hashes with {other:?}, not Toeplitz")),
    }
    if !rss.ipv4_tcp {
        return Err("the device does not hash IPv4 TCP ports".into());
    }
    if rss.key.len() < 16 {
        return Err(format!("the RSS key has only {} octets", rss.key.len()));
    }
    if !rss.reta.len().is_power_of_two() {
        return Err(format!(
            "the redirection table has {} entries",
            rss.reta.len()
        ));
    }
    if rss.reta.iter().any(|&queue| usize::from(queue) >= owners) {
        return Err("the redirection table names a queue no owner drives".into());
    }
    if let Some(owner) = (0..owners).find(|&o| !rss.reta.iter().any(|&q| usize::from(q) == o)) {
        return Err(format!(
            "the redirection table never names owner {owner}'s queue"
        ));
    }
    Ok(Steering {
        ownership: FlowOwnership::Hash {
            key: rss.key.clone(),
            table: rss.reta.iter().map(|&q| usize::from(q)).collect(),
        },
        description: json!({
            "mode": "rss",
            "algorithm": format!("{:?}", rss.algorithm),
            "key_octets": rss.key.len(),
            "key": rss.key,
            "table": rss.reta,
        }),
    })
}

/// Start the port of `config`, take each owner's queue and fix the
/// ownership of the address's flows.
pub fn start(config: &Config) -> Result<(Started, Vec<QueueHandle>, Steering), (i32, String)> {
    let owners = config.owners;
    let original = affinity().map_err(|e| failed("sched_getaffinity".into(), e))?;
    let cpu = match &config.cpus {
        Some(cpus) => cpus[0],
        None => first_cpu(&original).ok_or((
            libc::EINVAL,
            "the calling thread may run on no CPU".to_owned(),
        ))?,
    };
    let args = eal_args(config, cpu);
    let eal = Eal::init(args.clone());
    // rte_eal_init pinned this thread to the main lcore's CPU.
    let restored = set_affinity(&original);
    let eal =
        eal.map_err(|e| failed(format!("DPDK EAL initialization ({})", args.join(" ")), e))?;
    restored.map_err(|e| failed("restore the CPU affinity after EAL".into(), e))?;

    let device = args[1].clone();
    let mut port_config = PortConfig::new(device.clone());
    mbufs(&mut port_config, config);
    port_config.queues = owners as u16;
    port_config.mtu = config.mtu;
    mbuf_room(&mut port_config, config);
    // ntcp answers ARP itself: unmatched traffic reaches queue 0.
    port_config.isolate = false;
    port_config.rss = owners > 1;
    // Where the device offers it; Port::tcp_segmentation tells. Fixed for
    // the port's life, as its MTU and pools are.
    port_config.tcp_segmentation = true;
    // Likewise, per direction (Port::rx_checksum, Port::tx_checksum).
    port_config.checksum_offload = true;
    // The residence diagnostic's: a device without them fails Port::start
    // (ENOTSUP), and the mlx5 PMD registers the mbuf timestamp field at
    // queue setup, which each queue's attach() looks up.
    port_config.rx_timestamps = config.residence;
    // Only a recording can fall back to poll time. Measuring stamps with
    // the recorder off requires them, and residence requests its own.
    #[cfg(feature = "latency-record")]
    if config.arrival_stamps && !config.residence {
        port_config.arrival_stamps = config.latency_record.is_none()
            || eal
                .supports_arrival_stamps(&device)
                .map_err(|e| failed(format!("probe arrival stamps on DPDK port {device}"), e))?;
    }
    check_room(&port_config).map_err(|why| (libc::EINVAL, format!("DPDK port {device}: {why}")))?;
    let port = Port::start(eal, port_config.clone())
        .map_err(|e| failed(format!("start DPDK port {device}"), e))?;
    let mac = port
        .mac_address()
        .map_err(|e| failed("read the port's MAC address".into(), e))?;
    let driver = port
        .driver_name()
        .map_err(|e| failed("read the port's driver".into(), e))?;
    // Fixed before any owner joins, for the port's life.
    let steering = if owners == 1 {
        Steering {
            ownership: FlowOwnership::Hash {
                key: DEFAULT_FLOW_KEY.to_vec(),
                table: vec![0],
            },
            description: json!({"mode": "single-queue"}),
        }
    } else {
        let rss = port
            .rss()
            .map_err(|e| failed("read the port's RSS state".into(), e))?
            .ok_or((
                libc::ENOTSUP,
                format!("DPDK port {device} spreads nothing by RSS over {owners} queues"),
            ))?;
        mirror(&rss, owners).map_err(|why| {
            (
                libc::ENOTSUP,
                format!(
                    "the RSS of DPDK port {device} cannot be mirrored by {owners} owners: {why}"
                ),
            )
        })?
    };
    let neighbors = SharedNeighbors::new(
        mac,
        1_000_000_000,
        SharedNeighborLimits {
            members: owners,
            entries: NEIGHBOR_ENTRIES,
            // Each owner reserves max_connections + 1 output owners.
            held: owners * (config.max_connections + 1),
            replies: NEIGHBOR_REPLIES,
        },
    )
    .map_err(|e| (libc::EINVAL, format!("ntcp shared neighbor table: {e}")))?;
    let queues = (0..owners as u16)
        .map(|queue| {
            port.take_queue(queue)
                .map_err(|e| failed(format!("take DPDK queue {queue}"), e))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((
        Started {
            neighbors,
            rx_desc: port_config.rx_desc,
            tcp_segmentation: port.tcp_segmentation(),
            rx_checksum: port.rx_checksum(),
            tx_checksum: port.tx_checksum(),
            #[cfg(feature = "latency-record")]
            hardware_stamps: port_config.rx_timestamps || port_config.arrival_stamps,
            mbufs_per_queue: port_config.mbufs_per_queue,
            eal_args: args,
            driver,
            port: Arc::new(port),
        },
        queues,
        steering,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "latency-record")]
    const STAMPS: &str = r#""arrival_stamps": false, "#;
    #[cfg(not(feature = "latency-record"))]
    const STAMPS: &str = "";

    #[test]
    fn eal_gets_an_lcore_per_owner_on_its_cpu_with_lcores_owners() {
        let config = Config::parse(&format!(
            r#"{{{STAMPS}"io": "dpdk", "pci": "0000:00:03.0", "address": "198.18.0.1", "owners": 4,
                "prefix_len": 24, "mtu": 1500, "max_connections": 4, "cpus": [0, 2, 1, 6],
                "lcores": "owners", "eal_args": ["--log-level=8"]}}"#
        ))
        .unwrap();
        assert_eq!(
            eal_args(&config, 0),
            [
                "-a",
                "0000:00:03.0,dv_flow_en=1",
                "--in-memory",
                "--lcores=0@0,1@2,2@1,3@6",
                "--log-level=8"
            ]
        );
    }

    #[test]
    fn eal_gets_the_device_without_devargs_when_they_are_empty() {
        let config = Config::parse(&format!(
            r#"{{{STAMPS}"io": "dpdk", "pci": "0000:5e:00.0", "devargs": "", "address": "10.10.1.2", "owners": 1,
                "prefix_len": 24, "mtu": 1500, "max_connections": 4}}"#
        ))
        .unwrap();
        assert_eq!(
            eal_args(&config, 5),
            ["-a", "0000:5e:00.0", "--in-memory", "--lcores=0@5"]
        );
    }

    #[test]
    fn a_port_takes_the_configurations_mbufs_per_queue_or_ntcps_default() {
        let dpdk = r#""io": "dpdk", "pci": "0000:00:03.0", "address": "198.18.0.1", "owners": 1,
            "prefix_len": 24, "mtu": 1500, "max_connections": 4"#;
        let port = |extra: &str| {
            let config = Config::parse(&format!("{{{STAMPS}{dpdk}{extra}}}")).unwrap();
            let mut port_config = PortConfig::new("0000:00:03.0,dv_flow_en=1".to_owned());
            mbufs(&mut port_config, &config);
            port_config.mbufs_per_queue
        };
        assert_eq!(port(""), PortConfig::new(String::new()).mbufs_per_queue);
        assert_eq!(port(""), 16383);
        assert_eq!(port(r#", "mbufs_per_queue": 4095"#), 4095);
    }

    /// The port configuration start() hands Port::start at `mtu` (with
    /// `extra` configuration), as far as its mbufs go.
    fn port_at(mtu: u16, extra: &str) -> PortConfig {
        let config = Config::parse(&format!(
            r#"{{{STAMPS}"io": "dpdk", "pci": "0000:00:03.0", "address": "198.18.0.1", "owners": 1,
                "prefix_len": 24, "mtu": {mtu}, "max_connections": 4{extra}}}"#
        ))
        .unwrap();
        let mut port_config = PortConfig::new("0000:00:03.0,dv_flow_en=1".to_owned());
        mbufs(&mut port_config, &config);
        port_config.mtu = config.mtu;
        mbuf_room(&mut port_config, &config);
        port_config
    }

    /// Whether ntcp-io-dpdk enables RX scatter on a device of `overhead`
    /// L2 octets for `port_config` (ntcp_dpdk_port_configure, shim.c at
    /// ntcp 948f4d8b: mtu + overhead > mbuf_data_size).
    fn scatters(port_config: &PortConfig, overhead: u32) -> bool {
        u32::from(port_config.mtu) + overhead > u32::from(port_config.mbuf_data_size)
    }

    #[test]
    fn up_to_mtu_1500_a_port_keeps_ntcps_2048_octet_mbufs() {
        let default = PortConfig::new(String::new());
        for mtu in [576, 1500] {
            let port = port_at(mtu, "");
            assert_eq!(port.mbuf_data_size, 2048, "mtu {mtu}");
            assert_eq!(port.mbuf_data_size, default.mbuf_data_size);
            assert_eq!(port.mbufs_per_queue, 16383);
            assert_eq!(check_room(&port), Ok(()));
            assert!(!scatters(&port, 22), "mtu {mtu}");
        }
        assert_eq!(
            port_at(1500, r#", "mbufs_per_queue": 4095"#).mbuf_data_size,
            2048
        );
    }

    #[test]
    fn at_mtu_9000_a_frame_fits_one_mbuf_without_rx_scatter() {
        let port = port_at(9000, "");
        assert_eq!(port.mbuf_data_size, 9216);
        assert!(port.mbuf_data_size >= 9018);
        // As many as at 1500: 16383 of 9536 octets, 156.2 MB a queue.
        assert_eq!(port.mbufs_per_queue, 16383);
        assert_eq!(check_room(&port), Ok(()));
        // Ethernet's overhead, mlx5's (a VLAN tag more), two VLAN tags'.
        for overhead in [18, 22, 26] {
            assert!(!scatters(&port, overhead), "overhead {overhead}");
        }
        // Negative control: ntcp's default room would scatter.
        assert!(scatters(
            &PortConfig {
                mtu: 9000,
                ..PortConfig::new(String::new())
            },
            18
        ));
        // The configured count stays the configured count.
        assert_eq!(
            port_at(9000, r#", "mbufs_per_queue": 4095"#).mbufs_per_queue,
            4095
        );
        // The largest MTU Config::parse takes.
        assert_eq!(port_at(9216, "").mbuf_data_size, 10240);
    }

    #[test]
    fn a_port_whose_mbufs_cannot_hold_a_frame_of_its_mtu_does_not_start() {
        // What start() would hand Port::start at 9000 without mbuf_room.
        let small = PortConfig {
            mtu: 9000,
            ..PortConfig::new(String::new())
        };
        let refused = check_room(&small).unwrap_err();
        assert!(
            refused.contains("mtu 9000 needs mbufs of at least 9018 octets")
                && refused.contains("mbuf_data_size is 2048"),
            "{refused}"
        );
        let edge = |mbuf_data_size| PortConfig {
            mbuf_data_size,
            ..small.clone()
        };
        assert!(check_room(&edge(9017)).unwrap_err().contains("is 9017"));
        assert_eq!(check_room(&edge(9018)), Ok(()));
    }

    #[test]
    fn eal_gets_the_device_in_memory_and_one_lcore() {
        let config = Config::parse(&format!(
            r#"{{{STAMPS}"io": "dpdk", "pci": "0000:00:03.0", "address": "198.18.0.1", "owners": 1,
                "prefix_len": 24, "mtu": 1500, "max_connections": 4,
                "eal_args": ["--log-level=8"]}}"#
        ))
        .unwrap();
        assert_eq!(
            eal_args(&config, 5),
            [
                "-a",
                "0000:00:03.0,dv_flow_en=1",
                "--in-memory",
                "--lcores=0@5",
                "--log-level=8"
            ]
        );
    }

    fn rss(algorithm: RssAlgorithm, reta: Vec<u16>) -> Rss {
        Rss {
            key: (0..40).collect(),
            algorithm,
            ipv4_tcp: true,
            ipv4: true,
            ipv4_fragments: true,
            reta,
        }
    }

    #[test]
    fn ownership_mirrors_the_device_key_and_table() {
        let steering = mirror(
            &rss(RssAlgorithm::Toeplitz, vec![0, 1, 2, 3, 0, 1, 2, 3]),
            4,
        )
        .unwrap();
        assert_eq!(
            steering.ownership,
            FlowOwnership::Hash {
                key: (0..40).collect(),
                table: vec![0, 1, 2, 3, 0, 1, 2, 3],
            }
        );
        assert_eq!(steering.description["mode"], "rss");
        assert_eq!(steering.description["key_octets"], 40);
        assert_eq!(
            steering.description["key"],
            json!((0..40).collect::<Vec<u8>>())
        );
        // mlx5 reports no function: assumed Toeplitz.
        assert!(mirror(&rss(RssAlgorithm::Default, vec![0, 1]), 2).is_ok());
    }

    #[test]
    fn rss_that_cannot_be_mirrored_is_refused() {
        let mut short = rss(RssAlgorithm::Toeplitz, vec![0, 1]);
        short.key.truncate(8);
        let mut ports = rss(RssAlgorithm::Toeplitz, vec![0, 1]);
        ports.ipv4_tcp = false;
        for (state, owners, why) in [
            (rss(RssAlgorithm::SimpleXor, vec![0, 1]), 2, "not Toeplitz"),
            (ports, 2, "IPv4 TCP"),
            (short, 2, "8 octets"),
            (rss(RssAlgorithm::Toeplitz, vec![0, 1, 0]), 2, "3 entries"),
            (
                rss(RssAlgorithm::Toeplitz, vec![0, 1, 2, 3]),
                2,
                "no owner drives",
            ),
            (rss(RssAlgorithm::Toeplitz, vec![0, 0, 1, 1]), 4, "owner 2"),
        ] {
            let error = mirror(&state, owners).err().unwrap();
            assert!(error.contains(why), "{why}: {error}");
        }
    }
}

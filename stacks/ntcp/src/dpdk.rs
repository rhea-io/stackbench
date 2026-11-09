//! DPDK bring-up on the thread that calls ntcp_mux_init: EAL, one port
//! with a queue pair per owner, each owner's IPv4 address steered to its
//! queue, and one ARP neighbor table shared by the owners.
//!
//! The port is not isolated: traffic no flow matches, ARP included, lands
//! on queue 0, whose owner hands ARP to the shared table. EAL pins the
//! calling thread to the main lcore's CPU; the caller's affinity is
//! restored afterwards. Each owner pins its own thread before it attaches
//! its queue, which registers the thread with EAL on its CPU set.

use crate::config::Config;
use ntcp_io_dpdk::{Eal, Flow, Port, PortConfig, QueueHandle};
use ntcp_native::{SharedNeighborLimits, SharedNeighbors};
use std::io;
use std::sync::Mutex;

/// Dynamic ARP entries of the port's shared table.
const NEIGHBOR_ENTRIES: usize = 64;

/// ARP replies the shared table queues for transmission.
const NEIGHBOR_REPLIES: usize = 16;

/// The started port; kept until ntcp_mux_fini, after every owner.
pub struct Started {
    pub neighbors: SharedNeighbors,
    _flows: Mutex<Vec<Flow>>,
    _port: Port,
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

/// The EAL arguments: the device with mlx5's DV flow engine, no shared
/// hugepage files, one lcore on `cpu`, then the configured extras.
pub fn eal_args(config: &Config, cpu: usize) -> Vec<String> {
    let mut args = vec![
        "-a".to_owned(),
        format!("{},dv_flow_en=1", config.pci.as_deref().unwrap_or_default()),
        "--in-memory".to_owned(),
        format!("--lcores=0@{cpu}"),
    ];
    args.extend(config.eal_args.iter().cloned());
    args
}

/// Start the port of `config` and take each owner's queue.
pub fn start(config: &Config) -> Result<(Started, Vec<QueueHandle>), (i32, String)> {
    let owners = config.addresses.len();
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
    port_config.queues = owners as u16;
    port_config.mtu = config.mtu;
    // ntcp answers ARP itself: unmatched traffic reaches queue 0.
    port_config.isolate = false;
    let port = Port::start(eal, port_config)
        .map_err(|e| failed(format!("start DPDK port {device}"), e))?;
    let mac = port
        .mac_address()
        .map_err(|e| failed("read the port's MAC address".into(), e))?;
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
    let mut flows = Vec::with_capacity(owners);
    for (queue, &address) in config.addresses.iter().enumerate() {
        match port.steer_ipv4(address, queue as u16) {
            Ok(flow) => flows.push(flow),
            // Without isolation a single queue receives everything.
            Err(_) if owners == 1 => {}
            Err(e) => return Err(failed(format!("steer {address} to queue {queue}"), e)),
        }
    }
    let queues = (0..owners as u16)
        .map(|queue| {
            port.take_queue(queue)
                .map_err(|e| failed(format!("take DPDK queue {queue}"), e))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((
        Started {
            neighbors,
            _flows: Mutex::new(flows),
            _port: port,
        },
        queues,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eal_gets_the_device_in_memory_and_one_lcore() {
        let config = Config::parse(
            r#"{"io": "dpdk", "pci": "0000:00:03.0", "addresses": ["198.18.0.1"],
                "prefix_len": 24, "mtu": 1500, "max_connections": 4,
                "eal_args": ["--log-level=8"]}"#,
        )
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
}

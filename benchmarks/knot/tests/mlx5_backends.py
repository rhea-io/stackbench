"""Knot-specific native backend configuration for the fixed 17-vCPU guest."""
from pathlib import Path

from mlx5_common import require

PCI = "0000:00:03.0"
MODULE_HASHES = {
    "rdma-kernel-modules.tar": "25a75968773c0f557d96e97ccc805f0137d1cc5e9f65bd5ab650585395f43f35",
    "ksched-proof.json": "0d9ed30bd5fe8e9bafd3cb274c13375652c2e5598e0a5aa2bb6551c1dd541a85",
    "ksched.ko": "041a91033b7176873cc32eba59b571cac3608ab4bb6a6290cd3217b1b4da1137",
    "fake_idle.ko": "b80a27502eef40db902b612c6576b8464e841e21c6938020f1b9508c96a632cd",
}


def roles(backend, workers):
    target = list(range(2, workers + 2)) if backend == "caladan" else list(range(1, workers + 1)) if backend == "tas" else list(range(workers))
    helper = [0, 1] if backend == "caladan" else [0, *range(5, 5 + workers)] if backend == "tas" else [4, *range(5, 5 + workers)] if backend == "vpp" else []
    return dict(target=target, helper=helper, peer=list(range(9, 16)), observer=[16])


def configure(backend, workers, out, build):
    require(workers in (1, 2), "only one or two owners supported by Knot")
    require(backend not in ("fstack", "demikernel") or workers == 1,
            f"unsupported owner count: {backend} requires exactly 1 native EAL owner")
    runtime = build["backendLibs"]
    cpus = ",".join(map(str, roles(backend, workers)["target"]))
    extra, env, daemon = [], {}, None
    if backend == "ix":
        config = out / "ix.cfg"
        config.write_text(f'''host_addr="198.18.0.1/24"
gateway_addr="198.18.0.2"
port=5353
devices="{PCI}"
cpu=[{cpus}]
batch=64
loader_path="/lib64/ld-linux-x86-64.so.2"
send_buffer=524288
recv_buffer=524288
mtu=1500
rx_descriptor=1024
tx_descriptor=1024
maximum_flow=1024
''')
        extra = ["--config", str(config)]
    elif backend == "mtcp":
        config = out / "mtcp.conf"
        config.write_text(f'''io = dpdk
num_cores = {workers}
core_mask = {(1 << workers) - 1:04x}
num_mem_ch = 4
port = data0
max_concurrency = 256
max_num_buffers = 256
rcvbuf = 1048576
sndbuf = 1048576
mtu = 1500
rx_descriptor = 2048
tx_descriptor = 2048
tcp_timeout = -1
tcp_timewait = 0
stat_print = data0
''')
        extra = ["--mtcp-config", str(config)]
    elif backend == "iip":
        extra = ["-l", cpus, "--main-lcore", "0", "-a", PCI, "--iova-mode", "pa",
                 "--", "-a", "0,198.18.0.1", "-e", "0"]
    elif backend == "seastar":
        pmd = Path(build["custom_dpdk"]) / "lib/librte_net_mlx5.so"
        require(pmd.is_file(), "matching Seastar mlx5 PMD missing")
        env["LD_PRELOAD"] = str(pmd)
        extra = ["--reactor-backend", "epoll", "--network-stack", "native", "--dpdk-pmd", "--dhcp", "0",
                 "--host-ipv4-addr", "198.18.0.1", "--gw-ipv4-addr", "198.18.0.2",
                 "--netmask-ipv4-addr", "255.255.255.0", "--smp", str(workers), "--cpuset", cpus,
                 "--memory", "1G", "--hugepages", "/dev/hugepages", "--hw-fc", "off"]
    elif backend == "fstack":
        config = out / "fstack.ini"
        config.write_text(f'''[dpdk]
lcore_mask=1
port_list=0
idle_sleep=0
allow={PCI}
[kni]
enable=0
[port0]
addr=198.18.0.1
netmask=255.255.255.0
broadcast=198.18.0.255
gateway=198.18.0.2
''')
        extra = ["--conf=" + str(config), "--proc-id=0", "--proc-type=primary"]
    elif backend == "demikernel":
        config = out / "catnip.yaml"
        config.write_text('catnip:\n  my_ipv4_addr: "198.18.0.1"\ndpdk:\n  eal_init: '
                          f'["knot", "-l", "0", "-n", "4", "-a", "{PCI}", '
                          f'"--proc-type=primary", "--huge-dir=/dev/hugepages", "--file-prefix={out.name}"]\n')
        env.update(LIBOS="catnip", CONFIG_PATH=str(config), MTU="1500", MSS="1460")
    elif backend == "gvisor":
        env.update(GOMAXPROCS=str(workers), GVISOR_INTERFACE="enp0s3",
                   GVISOR_ADDRESS="198.18.0.1/24", GVISOR_GATEWAY="198.18.0.2")
    elif backend == "tas":
        daemon = [runtime + "/bin/tas-dp", "--ip-addr=198.18.0.1/24", f"--fp-cores-max={workers}",
                  "--fp-no-autoscale", "--fp-no-ints", "--fp-no-xsumoffload", "--shm-len=4294967296",
                  "--dpdk-extra=-a", "--dpdk-extra=" + PCI, "--dpdk-extra=--socket-mem=1024",
                  "--dpdk-extra=-l", "--dpdk-extra=0," + ",".join(map(str, range(5, 5 + workers))),
                  "--dpdk-extra=--main-lcore=0"]
    elif backend == "caladan":
        config = out / "runtime.config"
        config.write_text("host_addr 198.18.0.1\nhost_netmask 255.255.255.0\nhost_gateway 198.18.0.2\n" +
                          "".join(f"{key} {workers}\n" for key in ("runtime_kthreads", "runtime_guaranteed_kthreads", "runtime_spinning_kthreads")) +
                          "runtime_priority lc\nlog_level 5\n")
        extra = ["--config", str(config)]
        daemon = [runtime + "/bin/iokerneld", "ias", "noht", f"0-{workers + 1}", "nicpci", PCI]
    elif backend == "vpp":
        startup = out / "startup.conf"
        startup.write_text(f'''unix {{ nodaemon runtime-dir /run/vpp log {out}/vpp.log cli-listen {out}/cli.sock }}
cpu {{ main-core 4 corelist-workers {','.join(map(str, range(5, 5 + workers)))} }}
plugins {{ path {runtime}/lib/vpp_plugins plugin default {{ disable }} plugin dpdk_plugin.so {{ enable }} }}
dpdk {{ dev {PCI} {{ name native0 num-rx-queues {workers} num-tx-queues {workers} }} }}
session {{ enable use-app-socket-api }}
''')
        config = out / "vcl.conf"
        config.write_text("vcl {\n  app-socket-api /run/vpp/app_ns_sockets/default\n}\n")
        env["VCL_CONFIG"] = str(config)
        daemon = [runtime + "/bin/vpp", "-c", str(startup)]
    else:
        require(backend == "linux", "unknown backend")
    return env, extra, daemon

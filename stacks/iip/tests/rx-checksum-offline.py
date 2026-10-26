#!/usr/bin/env python3
"""Compile extracted production RX callbacks against SDK headers; no EAL/link libs."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--dpdk-sdk", type=Path, default=Path(
    "/nix/store/f4hf6srld3f96i7z49vrw125pyd2qk2s-dpdk"))
parser.add_argument("--sanitize", action="store_true")
args = parser.parse_args()
tests = Path(__file__).resolve().parent
source = (tests.parent / "main.c").read_text()
start = source.index("static const struct rte_ipv4_hdr *iip_dpdk_rx_ipv4_header(")
end = source.index("static inline void iip_dpdk_tx_ipv4_metadata(", start)
# Keep the real production includes as well as the complete callback/helper block.
includes = "\n".join(line for line in source.splitlines()
                     if line.startswith("#include <rte_"))
with tempfile.TemporaryDirectory(prefix="iip-rx-checksum-") as tmp:
    tmp = Path(tmp)
    (tmp / "rx-checksum-callbacks.h").write_text(includes + "\n" + source[start:end])
    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-include", "rte_config.h", "-march=native", "-mrtm",
        "-I" + str(args.dpdk_sdk / "include"), "-I" + str(tmp),
        str(tests / "rx-checksum-offline.c"), "-o", str(tmp / "test")]
    if args.sanitize:
        command += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    subprocess.run(command, check=True)
    subprocess.run([str(tmp / "test")], check=True)
    subprocess.run([str(tmp / "test"), "--valid-unknown-syn"], check=True)

    # Historical GOOD-only callbacks must reject the same valid UNKNOWN SYN.
    # Compile them against the identical fixture and real DPDK headers.
    old_callbacks = """
static uint8_t iip_ops_nic_offload_ip4_rx_checksum(void *m, void *opaque __attribute__((unused)))
{
    return ((((struct rte_mbuf *) m)->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_GOOD) ? 1 : 0);
}
static uint8_t iip_ops_nic_offload_tcp_rx_checksum(void *m, void *opaque __attribute__((unused)))
{
    return ((((struct rte_mbuf *) m)->ol_flags & RTE_MBUF_F_RX_L4_CKSUM_GOOD) ? 1 : 0);
}
static uint8_t iip_ops_nic_offload_udp_rx_checksum(void *m, void *opaque)
{
    return iip_ops_nic_offload_tcp_rx_checksum(m, opaque);
}
"""
    (tmp / "rx-checksum-callbacks.h").write_text(includes + "\n" + old_callbacks)
    subprocess.run(command, check=True)
    control = subprocess.run([str(tmp / "test"), "--valid-unknown-syn"],
                             capture_output=True, text=True)
    expected = "REJECT: valid UNKNOWN TCP SYN (IPv4=0, TCP=0)\n"
    if control.returncode != 1 or control.stdout != expected or control.stderr:
        raise RuntimeError(f"unexpected negative control result: {control}")
    print("PASS: old GOOD-only predicate negative control rejects valid UNKNOWN SYN",
          flush=True)

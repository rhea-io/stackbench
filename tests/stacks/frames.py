"""Each stack's own frames in a flamegraph of a server on it (and of its daemon).

A plugin's flamegraph verdict requires every Frame of its stack beside its own
(the benchmark's engine and libraries) in enough samples of the folded stacks
(profiling.count in the guest agent). A Frame with kernel=False counts only in
the user-space part of a stack, before its first kernel entry: the guest
kernel's own frames (e.g. its TCP receive path under the client VF's
interrupts) never count for a userspace stack. Kernel frames see the whole
stack. Linux's own frames are the kernel's socket and epoll paths; every other
stack's are its library's in the server and, for the stacks with a daemon
(TAS, VPP, Caladan), the daemon's dataplane loop; DPDK alone is no stack's own.
Moved from benchmarks/tensorflow-serving/tests/tfs_live.py (NATIVE,
DATAPLANE_FRAMES) at fd8ed93c, as matched by the run's live oracle.
"""
from dataclasses import dataclass

from stacks import STACKS, known


@dataclass(frozen=True)
class Frame:
    label: str
    pattern: str
    kernel: bool = False


# The guest kernel's socket, epoll and system-call frames.
KERNEL = (r"\b(tcp_sendmsg|tcp_recvmsg|tcp_v4_rcv|tcp_v4_do_rcv|ep_poll|do_epoll_wait|__x64_sys_[a-z_]+|"
          r"entry_SYSCALL_64[a-z_]*)\b")

# Caladan's runtime functions (tcp_, thread_, softirq_, net_rx_, net_tx_ defined in
# stacks/caladan/runtime/*.c and runtime/net/*.c), less every name the guest kernel
# also defines (tcp_abort, tcp_close, tcp_parse_options, tcp_shutdown).
CALADAN_NAMES = """
net_rx_alloc_mbuf net_rx_arp net_rx_batch net_rx_icmp net_rx_icmp_echo net_rx_icmp_echo_reply
net_rx_one net_rx_send_completion net_rx_trans net_tx_alloc_mbuf net_tx_alloc_mbuf_small net_tx_drain_overflow
net_tx_eth net_tx_icmp net_tx_iokernel net_tx_ip net_tx_local_loopback net_tx_raw
net_tx_release_mbuf softirq_iokernel_pending softirq_pending softirq_run softirq_run_locked softirq_timer_pending
tcp_accept tcp_conn_ack tcp_conn_alloc tcp_conn_attach tcp_conn_destroy tcp_conn_err
tcp_conn_fail tcp_conn_release tcp_conn_release_ref tcp_conn_set_state tcp_conn_shutdown_rx tcp_conn_shutdown_tx
tcp_debug_egress_pkt tcp_debug_ingress_pkt tcp_debug_state_change tcp_dial_affinity tcp_dial_conn_affinity tcp_dump_pkt
tcp_exclusive_finish tcp_flags_to_str tcp_free_rx_bufs tcp_get_input_bytes tcp_get_status tcp_handle_timeouts
tcp_hdr_chksum tcp_headroom tcp_init_late tcp_local_addr tcp_poll_install_cb tcp_put_options
tcp_qclose tcp_qshutdown tcp_queue_recv tcp_queue_release tcp_queue_release_ref tcp_read2
tcp_read_finish tcp_read_finish_peek tcp_read_peek tcp_read_wait tcp_read_wait_peek tcp_readv2
tcp_readv_peek tcp_remote_addr tcp_retransmit tcp_rx_append_text tcp_rx_closed tcp_rx_conn
tcp_rx_listener tcp_rx_text tcp_scale_window tcp_set_default_window tcp_set_nonblocking tcp_timer_update
tcp_tx_ack tcp_tx_ctl tcp_tx_fast_retransmit_finish tcp_tx_fast_retransmit_start tcp_tx_probe_window tcp_tx_raw_rst
tcp_tx_raw_rst_ack tcp_tx_release_mbuf tcp_tx_retransmit tcp_tx_retransmit_one tcp_tx_send tcp_wait_rx
tcp_worker tcp_write3 tcp_write_finish tcp_write_wait tcp_writev2 thread_cede
thread_create thread_create_with_buf thread_exit thread_finish_cede thread_finish_exit thread_finish_yield
thread_free thread_get_total_cycles thread_park_and_preempt_enable thread_park_and_unlock_np thread_ready thread_ready_head
thread_ready_head_locked thread_ready_locked thread_ready_prepare thread_self thread_set_fsbase thread_spawn
thread_spawn_main thread_yield
""".split()

NATIVE = {
    "linux": (Frame("linux kernel sockets", KERNEL, kernel=True),),
    "gvisor": (Frame("gvisor netstack", r"\bgvisor_[a-z_]+|gvisor\.dev/gvisor|/tcpip"),),
    # IX's socket layer, batched system calls and Dune: lwIP's TCP alone is not IX's own.
    "ix": (Frame("ix", r"\bix_[a-z_]+|\bbsys_[a-z_]+|\bdune_[a-z_]+"),),
    # mTCP's API and its per-core run loop.
    "mtcp": (Frame("mtcp", r"\bmtcp_[A-Za-z_]+|MTCPRunThread|RunMainLoop"),),
    # TAS's application library in the server, then its fast path in the daemon.
    "tas": (Frame("tas library", r"\btas_[a-z_]+|\bflextcp_[a-z_]+"),
            Frame("tas dataplane", r"\bfast_(flows|appctx|actx|kernel)_[a-z_]+|\bdataplane_loop\b")),
    # Caladan's runtime in the server (its TCP, softirqs and green threads), then
    # iokerneld's dataplane loop, NIC receive and runtime queues.
    "caladan": (Frame("caladan runtime", r"\b(" + "|".join(CALADAN_NAMES) + r")\b"),
                Frame("caladan iokernel", r"\bdataplane_loop\b|\bdp_clients_[a-z_]+|\brx_burst\b|\bcommands_rx\b")),
    # Seastar's reactor, network stack and futures.
    "seastar": (Frame("seastar", r"seastar::"),),
    # VPP's communications library in the server, then VPP's graph, TCP and session layers.
    "vpp": (Frame("vpp library", r"\bvppcom_[a-z_]+|\bvls_[a-z_]+"),
            Frame("vpp dataplane", r"\bvlib_[a-z_]+|\bdispatch_node\b|\btcp4_[a-z_]+|\bsession_[a-z_]+")),
    # IIP's run loop and its packet, TCP and ARP operations.
    "iip": (Frame("iip", r"\biip_[a-z_]+"),),
    # F-Stack's API and its run loop: FreeBSD's TCP alone is not F-Stack's own.
    "fstack": (Frame("fstack", r"\bff_[a-z_]+"),),
    # Demikernel's API and its Rust crate (Catnip, its inetstack).
    "demikernel": (Frame("demikernel", r"\bdemi_[a-z_]+|demikernel|catnip"),),
    # The shim's C ABI and its Rust crate, then ntcp's own crates (its TCP, its
    # Network and its packet I/O over DPDK): DPDK's mlx5 PMD alone is not ntcp's own.
    "ntcp": (Frame("ntcp", r"\bntcp_mux_[a-z_]+|\bntcp(?:_mux|_native|_io|_io_dpdk)?::"),),
}
assert set(NATIVE) == set(STACKS)


def native(stack):
    """The stack's own frames a flamegraph of a server on it must show."""
    return NATIVE[known(stack)]

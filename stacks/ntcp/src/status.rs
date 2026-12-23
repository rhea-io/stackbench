//! The status file ("status" in the configuration): the stack's state for
//! whoever runs it, one JSON object rewritten whole (a temporary file
//! renamed over it) at ntcp_mux_init and whenever an owner starts, changes
//! the ports it listens on or finishes (by that owner's thread), and when
//! the status writer writes snapshot answers (below):
//!
//! {"schema": "ntcp-mux-status-v5", "address": "198.18.0.1", "owners": 2,
//!  "threads": 2, "steering": {"mode": "rss", ...},
//!  "tso": {"requested": true, "active": false},
//!  "fast_path": {"supported": true, "active": true},
//!  "checksum_offload": {"requested": true, "rx": true, "tx": true},
//!  "mbufs_per_queue": 16383 | null,
//!  "eal_args": ["-a", "0000:00:03.0,dv_flow_en=1", "--in-memory", ...] | null,
//!  "driver": "mlx5_pci" | "net_i40e" | ... | null,
//!  "build": {"profile": "release", "opt_level": "3", "debug": false,
//!            "debug_level": "0" | null, "debug_assertions": false,
//!            "rust_target_features": {"sse4.2": true, "avx2": true,
//!                                     "avx512f": true, "avx512bw": true,
//!                                     "avx512vl": true, "bmi2": true},
//!            "c_shim_build_info": "optimized=1 opt_size=0 ... cc_ver=14.3.0"},
//!  "port": null | {"since_start": {
//!              "snapshot": null | {"token": "...", "rx_nombuf": 0,
//!                                  "rx_missed": 0 | null,
//!                                  "rx_missed_unmeasured": "..."},
//!              "finish": null | {"owner": 0, "rx_nombuf": 0,
//!                                "rx_missed": 0 | null,
//!                                "rx_missed_unmeasured": "...",
//!                                "device_counters_error": {"owner": 0,
//!                                                          "error": "..."}}}},
//!  "lcores": "main" | "owners",
//!  "autocorking": true | false,
//!  "timer_wheel": {"preset": "datacenter", "tick_ns": 1024, "slots": 64,
//!                  "levels": 13, "coverage_ns": N},
//!  "max_connections_per_owner": 1024,
//!  "memory_bytes": 16777216 | null, "memory_source": "test" | "ntcp",
//!  "buffer_memory": {"low": B, "pressure": B, "max": B, "batch_bytes": B},
//!  "socket_buffers": {"rmem_max": 212992, "wmem_max": 212992,
//!                     "source": "proc" | "config", "min_rcvbuf": 2304,
//!                     "min_sndbuf": 4608, "scaling_ratio": 128},
//!  "members": [{"owner": 0, "address": "198.18.0.1",
//!               "state": "waiting" | "running" | "finished",
//!               "max_buffer_bytes": null | B,
//!               "buffer_floor": null | B,
//!               "buffers": null | {"send": {"min": B, "initial": B, "max": B,
//!                                          "tuned": true},
//!                                "receive": {"min": B, "initial": B, "max": B,
//!                                             "tuned": true},
//!                                "window_scale": 10},
//!               "tcp_segmentation": null | {"max_aggregate_len": ..., ...},
//!               "rx_frame_budget": null | F,
//!               "listening": [7070], "backlogs": {"7070": 128},
//!               "counters": null | {...},
//!               "refusals": null | {"emfile": 0, "enomem": 0,
//!                                   "eaddrnotavail": 0},
//!               "shim": null | {"epoll_waits": 0, "empty_epoll_waits": 0,
//!                               "events_per_wait": {"1": 0, "2": 0, "3": 0,
//!                                                   "4": 0, "5-8": 0,
//!                                                   "9-16": 0, "17+": 0},
//!                               "aborts": 0,
//!                               "wait_ns": 0, "spin_ns": 0,
//!                               "clock_reads": 0,
//!                               "drives_flush": 0, "drives_service": 0,
//!                               "polls_empty": 0,
//!                               "received_per_drive": {"0": 0, "1": 0,
//!                                                      "2-3": 0, "4-7": 0,
//!                                                      "8-15": 0, "16-31": 0,
//!                                                      "32-64": 0},
//!                               "send_buffer_locks": 0,
//!                               "receive_buffer_locks": 0,
//!                               "buffer_refusals": 0,
//!                               "readable_after_flush_only": 0,
//!                               "accepted_nodelay": 0, "accepted_nagle": 0,
//!                               "connected_nodelay": 0, "connected_nagle": 0,
//!                               "nodelay_calls": 0, "nodelay_failures": 0,
//!                               "transmitted_per_flush_drive": {"0": 0,
//!                                   "1": 0, ..., "8": 0, "9-16": 0,
//!                                   "17-32": 0, "33-64": 0, "65-128": 0,
//!                                   "129+": 0},
//!                               "transmitted_per_service_drive": {...},
//!                               "write_bytes": {"0": 0, "1-1": 0,
//!                                   "2-3": 0, ..., "524288-1048575": 0,
//!                                   "1048576+": 0},
//!                               "write_slices": {"0": 0, "1": 0, "2": 0,
//!                                   "3": 0, "4": 0, "5-8": 0, "9-16": 0,
//!                                   "17+": 0},
//!                               "run_ns": 0,
//!                               "connections": {"open": 0, "nagle": 0,
//!                                               "listed": [...]},
//!                               "tx": {"zero_copy": true, "external": 0,
//!                                      "copied": {"head_room": {"packets": 0,
//!                                                               "bytes": 0},
//!                                                 "segment_limit": {...},
//!                                                 "not_dma_backed": {...}},
//!                                      "flush_attempts": 0, ...}},
//!               "poll_gap": null | {"unit": "tsc_cycles", "tsc_hz": 2100000000,
//!                                   "bucket_scheme": "...", "count": 0,
//!                                   "sum": 0, "buckets": {"<lower bound>": 0},
//!                                   "max_since_read": null | 0,
//!                                   "snapshot_copy_count": 0,
//!                                   "snapshot_copy_sum": 0,
//!                                   "snapshot_copy_max_since_read": null | 0,
//!                                   "long": {"threshold_us": 1000, "count": 0,
//!                                            "baseline": null | {...},
//!                                            "first": [{...}]}},
//!               "snapshot": null | {"token": "...", "unix_us": 0,
//!                                   "counters": {...},
//!                                   "refusals": {...}, "shim": {...},
//!                                   "poll_gap": {...}}},
//!  ...]}
//!
//! "listening" lists the local ports the owner listens on, ascending, each
//! once: a connection to the shared address is its hash owner's, so the
//! address serves a port only once every owner listens on it. "backlogs"
//! names each of those ports' listener's backlog as ntcp took it: listen()'s
//! after the clamp of Linux's __sys_listen (compared as unsigned against
//! somaxconn, 4096, so a negative one is the largest and 0 stays 0) and to
//! the owner's max_connections. ntcp's listener holds up to backlog + 1
//! half-open connections and backlog + 1 established ones not yet accepted.
//! "memory_bytes" is a test's cap the owners' TCP buffers are sized from
//! (lib.rs ntcp_mux_init_sized, "memory_source": "test"), null otherwise, as
//! with every configuration (config.rs refuses "memory_bytes"): the owners
//! keep ntcp's default buffer memory ("ntcp"). "buffer_memory" is each
//! owner's thresholds (lib.rs GroupMemory): "low" and "pressure" (where
//! memory pressure ends and begins) and "max" (the owner's cap), ntcp's
//! defaults or what ntcp's memory_cap_for, after Linux's tcp_init_mem,
//! gives "memory_bytes", and "batch_bytes", the charge each owner publishes
//! to the group the owners share at a time. That group has the same
//! thresholds when "memory_bytes" sized them, else (ntcp's default) their
//! sum over the owners present. loopback-pair's peer is a group of its own
//! with the same.
//! "max_buffer_bytes" (the owner's tcp.max_buffer_bytes, "buffer_memory"'s
//! "max"), "buffer_floor" (ntcp's buffer_budget of the owner's
//! max_connections on its backend, which admits them at their open charge
//! and leaves no room to write: "max" holds it for every owner of a sized
//! group, its own of a summed one), "buffers"
//! (the buffer sizes in bytes the owner's Network was built with, ntcp's
//! tcp.buffers(), Linux's tcp_wmem and tcp_rmem: each connection's send
//! limit and receive window open at "initial", autotuning grows a "tuned"
//! direction ("max" above "initial") up to "max" and memory pressure
//! moderates it down to "min"; "window_scale" is the shift every SYN and
//! SYN-ACK of the owner offers, which ntcp takes from the receive "max" as
//! Linux's tcp_select_initial_window from tcp_rmem[2]) and
//! "tcp_segmentation" (the TCP segmentation its backend offers ntcp, whose
//! aggregates the budget charges; null: none, every segment leaves alone) and
//! "rx_frame_budget" (F, the received frames the owner's Network may hold by
//! reference, ntcp's PacketIo::rx_frame_budget of its backend: a DPDK queue's
//! mbufs_per_queue less its rings and the lcore caches, lib.rs
//! held_frame_budget, which refuses an owner with none; null on the loopback
//! link, whose frames are copied) are filled in when the owner starts. "counters" (ntcp's `Network::counters`
//! of the owner; "memory_throttled_writes" counts the writes that took fewer
//! bytes than offered, or none, because the budget refused their send
//! storage, "memory_refused_opens" the opens it refused, "memory_refused_
//! growths" the storage growths, "ledger_split_refusals" the SACK splits of
//! a RACK ledger entry refused (Linux's TCPWQUEUETOOBIG: the entry stays
//! whole), "memory_pressures" the entries into memory
//! pressure and "memory_pressure_us" the time in it; "buffer_bytes", the bytes
//! the owner charged now, and "memory_pressure", under pressure now, are
//! levels. The three pressure fields are the group's, the same in every
//! owner when read at the same moment, never to be summed; the others are
//! the owner's own) and
//! "refusals" (the calls the shim failed for room on the owner:
//! EMFILE for a full table, ENOMEM for an open or setter the budget refused,
//! EADDRNOTAVAIL for a connect with no ephemeral port left to its peer) are
//! filled in when the
//! owner finishes (ntcp_mux_thread_fini), as is "shim", the shim's own
//! counts (owner.rs `Shim`), each only growing: "epoll_waits" returned
//! events, "events_per_wait" splits them by how many they returned (the
//! buckets name the counts they hold), "empty_epoll_waits" returned none;
//! "aborts" are closes
//! that aborted their connection (SO_LINGER on with a zero time: a reset,
//! no TIME-WAIT); "wait_ns" is the time inside epoll_waits (from the tick
//! of its first service drive, no clock read marking the entry, to the tick
//! of the drive that ended it: the same span as "spin_ns")
//! and "spin_ns" the part of it in which nothing was ready (from the tick of
//! an epoll_wait's first service drive to the tick of the one that found
//! what it returned, or of the first at or past its timeout; on a
//! busy-polled backend all of it runs, on one with a descriptor it includes
//! the sleeps); "clock_reads" counts the owner's reads of CLOCK_MONOTONIC
//! (owner.rs `Shim::clock_reads`: one per drive and per push, one per sleep
//! on a backend's descriptor and a lingering close's);
//! "drives_flush" are the drives with
//! the flush budget (transmit only), "drives_service" the full ones, and
//! "polls_empty" those full drives that received no packet from the
//! backend; "received_per_drive" splits the full drives that returned a
//! report by how many frames they received from the backend (the buckets
//! name the counts they hold; at most 64, the drive's receive budget), so
//! that "0" is "polls_empty", and the counter "received" over the drives of
//! the other buckets is the mean of those that received any;
//! "send_buffer_locks" and "receive_buffer_locks" count the sockets whose
//! direction SO_SNDBUF or SO_RCVBUF locked (set on the socket, or on the
//! listener it was accepted from), each once, and
//! "buffer_refusals" the SO_SNDBUF and SO_RCVBUF settings ntcp's buffer
//! budget refused with ENOMEM, which Linux never refuses (also in
//! "refusals"' "enomem"; 0 since ntcp 239fc292, whose setters allocate
//! nothing); "readable_after_flush_only" counts the arrivals'
//! Readables a drain handed out with no full drive since the last drain,
//! which a flush drive raised (owner.rs module docs, Probe): up to ntcp
//! cad8b1b as it released the connection's output reservation; since
//! 911b4d7, where data stays readable under a reservation, 0 by
//! construction, a nonzero count a broken ntcp guarantee; "accepted_nodelay" and
//! "accepted_nagle" count
//! the connections accepted with TCP_NODELAY on (taken from their listener)
//! and off, "connected_nodelay" and "connected_nagle" the connects
//! established with it on and off, "nodelay_calls" the calls of ntcp's
//! set_nodelay (setsockopt TCP_NODELAY on a connection, and applying it at
//! accept or establishment) and "nodelay_failures" those ntcp refused (an
//! accept or connect whose TCP_NODELAY ntcp refuses fails with the errno);
//! "transmitted_per_flush_drive" and "transmitted_per_service_drive" split
//! the drives with the flush budget and the full drives that returned a
//! report by the frames each transmitted (ntcp's DriveReport::transmitted,
//! a TSO aggregate counted by its segments: owner.rs TRANSMIT_BUCKETS, each
//! count to 8, then powers of two), so that the output a write's flush
//! drive left for a later drive shows; "write_bytes" and "write_slices"
//! split the write calls on a socket (write, send, writev, sendmsg) by the
//! bytes they asked to write (powers of two, "0" and "1048576+" at the
//! ends) and by their non-empty slices;
//! "run_ns" is the owner thread's CPU time when the counts were
//! taken, so that its growth less spin_ns's is the owner's work on a
//! busy-polled backend: at the finish CLOCK_THREAD_CPUTIME_ID, read then by
//! the owner; in a snapshot the owner thread's CPU clock
//! (pthread_getcpuclockid) read by the status writer as it collects the
//! answer, not by the owner, so it also holds the owner's run from its copy
//! to that collection (the writer is woken by the answer, or collects it at
//! the end of its wait, ANSWER_WAIT_NS), and if the owner ended between,
//! its CPU time as it ended.
//! "connections" is the owner's established connections when the counts
//! were taken (those the application holds and that have not ended): "open"
//! of them, "nagle" of those with TCP_NODELAY off, and "listed", the first
//! CONNECTIONS_LISTED (owner.rs) by descriptor, each {"local": "a.b.c.d:p",
//! "peer": "a.b.c.d:p", "nodelay": true, "tcp": {...}, "fast_path": {...},
//! "send_progress": {...}, "bytes_read": 0}, so that a capture's
//! connection can be matched to its option by its tuple. "tcp" is its TCP
//! state from ntcp's Network::transport_info when the counts were taken
//! (transport(): state, cwnd, ssthresh, mss, unacked, sacked, lost,
//! retransmitted, total_retrans, srtt/min_rtt/rttvar/rto in microseconds,
//! notsent_bytes, send and receive use and capacity, buffer_charge, the
//! busy, rwnd-limited and sndbuf-limited microseconds, delivered_segments),
//! or {"error": "..."} where ntcp refused to read it (InvalidHandle: the
//! shim lists a connection ntcp no longer has, which the harness fails). It
//! is no count. "fast_path" is its fast-path state then, every field of
//! ntcp's Network::connection_fast_path_state (fast_path()): among them
//! "pending_rx_bytes", received on the fast path and not read (also in
//! "tcp"'s "receive_used"), and "handoff_pending"; and "send_progress" how
//! far its output is acknowledged, ntcp's Network::send_progress:
//! "unacknowledged_sequence" is SND.UNA, the peer's last acknowledgment.
//! Each is {"error": "..."} where ntcp refused to read it. ntcp gives no
//! RCV.NXT and no split of "receive_used" into in-order and out-of-order
//! bytes: "bytes_read" is the shim's own count of the payload bytes the
//! application's reads took since the connection opened, so the peer's
//! stream was received in order at least that far.
//! "tx", on an owner of a DPDK queue alone, is that queue's TX when the
//! counts were taken (engine.rs TxExternal): "zero_copy", whether it sends
//! payload by extbuf (ntcp-io-dpdk's zero_copy_error is none);
//! "external", the packets it sent so (ntcp's count, only growing);
//! "copied", the packets with payload above its tx_copybreak that it copied
//! although zero-copy TX was on (ntcp-io-dpdk's tx_copy_refusals), each
//! under the first reason the payload could not go by extbuf:
//! "head_room" (the header did not fit the head mbuf), "segment_limit"
//! (the head, one descriptor per payload part and any pad exceeded the
//! queue's segment or TSO limit) and "not_dma_backed" (a payload part in
//! memory the device cannot address), each with its "packets" and their
//! payload "bytes" (the header not included), only growing; and its
//! bursts and flushes (TxBursts, ntcp-io-dpdk's TxQueueStats), each only
//! growing: "flush_attempts" (flush_transmit calls) and "empty_flushes"
//! (those with nothing staged), "burst_calls" (rte_eth_tx_burst calls with
//! a nonempty offer), "packets_offered" and "packets_accepted" over them
//! (an mbuf chain, a TSO chain, is one), "accepted_per_burst" (33 bins, bin
//! n the bursts that accepted n), "partial_bursts" (some accepted, not
//! all), "zero_bursts" (none, bin 0), "completion_cleanup_calls" and
//! "completion_descriptor_status_calls" (completion-only polls by
//! rte_eth_tx_done_cleanup and by rte_eth_tx_descriptor_status). The bins
//! sum to burst_calls, and n times each to packets_accepted.
//!
//! "poll_gap", beside "shim" in a snapshot and in the member when the owner
//! finishes, is the time from the start of each of the owner's services to
//! the start of its next (owner.rs PollGap): every service after the
//! owner's first, over its whole run whatever its connections (setup,
//! warm-up and the sleeps of a backend with a descriptor included), one per
//! pass of epoll_wait's loop, per sync and per step of a blocking call or a
//! lingering close. The owner's copies of its counts for snapshot answers
//! are taken out of the gap they fall in (each timed by one TSC pair, the
//! gap's clock moved on by its cycles) and counted apart:
//! "snapshot_copy_count" (the copies; one per answer, and another for each
//! retry of an answer whose slot the writer held) and "snapshot_copy_sum"
//! (their cycles) only grow, "snapshot_copy_max_since_read" is the longest
//! copy since the previous read, null if none. A copy reads the poll gap
//! before it ends, so a read holds the copies up to the previous read's: a
//! snapshot's answer the previous answer's copy, the finish the last
//! answer's. A service reads the TSC once, nothing else; "unit" is
//! "tsc_cycles" and "tsc_hz" the TSC's cycles per second, measured once per
//! process against CLOCK_MONOTONIC over 10 ms when the first owner was made
//! (cycles / tsc_hz = seconds). "count" (the gaps), "sum" (their cycles) and
//! "buckets" only grow: {"<lower bound>": gaps} of the buckets that counted
//! any (a bucket counted none is left out, read as 0), by "bucket_scheme":
//! one bucket per value below 16 cycles, then 8 per power of two up to
//! u64::MAX (residence.rs bucket), so that no gap overflows; a bucket
//! holds [its lower bound, the next bucket's lower bound): below 16 the
//! value itself, from 2^e (e >= 4) on the 8 bounds (8 + k) * 2^(e-3),
//! k = 0..7, each bucket at most 1/8 of its lower bound wide. A window's
//! gaps are the end snapshot's minus the start's, per bucket: its max lies
//! in the highest bucket whose count grew, its p99 in the bucket where the
//! grown counts, summed from the lowest, first reach 99% of the grown
//! "count"; the mean is the grown "sum" over the grown "count". There is no
//! lifetime max or percentile. "max_since_read" is the longest gap, in
//! cycles, exact, since the owner's previous snapshot answer (or its start),
//! null if there was none: it starts anew at each answer and at the finish,
//! the only reads of it, so a snapshot series shows each interval's worst
//! gap, snapshot copies left out. "long" are the gaps of "threshold_us" or
//! more: their "count" and the "first" 64, which no read clears, each with
//! its end's wall clock ("unix_us"), its length ("gap_us"), the "services"
//! before the one that ended it and the owner thread's ru_minflt,
//! ru_majflt, ru_nvcsw and ru_nivcsw at its end (getrusage RUSAGE_THREAD,
//! totals since the thread began) and "flow_marks_installed" then (as in
//! "counters"' "fast_path"), and "baseline" the same clock and totals at the
//! owner's first service, null before it.
//!
//! "socket_buffers" is how SO_SNDBUF and SO_RCVBUF are taken (owner.rs
//! SocketBuffers): Linux's net.core.rmem_max and wmem_max, which a request
//! is clamped to before it is doubled, read from /proc/sys/net/core at
//! ntcp_mux_init ("source": "proc") or the configuration's ("config");
//! Linux's floors of the doubled size, SOCK_MIN_RCVBUF and SOCK_MIN_SNDBUF
//! ("min_rcvbuf", "min_sndbuf"); and the scaling ratio, of 256, at which
//! a receive buffer of socket memory allows a window (Linux's default,
//! TCP_DEFAULT_SCALING_RATIO): ntcp's receive window is the memory times it
//! over 256, its send limit the memory itself, and getsockopt reports
//! ntcp's live sizes as that memory again (owner.rs size_from_memory).
//!
//! "lcores" is the
//! configuration's EAL lcores (config.rs Lcores): "main", the default, or
//! "owners", an EAL lcore per owner on which each owner runs.
//! "autocorking" is the configuration's (config.rs; ntcp's
//! tcp.autocorking): true, the default, or false, a diagnostic under which
//! no push holds a write (the owners' "autocorked" stays 0).
//! "timer_wheel" is the owners' timer wheel (ntcp's
//! EndpointConfig::timer_wheel, lib.rs TIMER_WHEEL): its preset and the
//! geometry ntcp resolves it to in the owners' nanosecond timebase, level
//! 0's granule ("tick_ns", a power of two), the slots of each level, the
//! levels and the longest delay a timer can be filed for ("coverage_ns").
//!
//! With "residence" in the configuration (a diagnostic, residence.rs) the
//! header's "residence" names its settings ({"tx_timestamp_phases",
//! "rx_timestamp_ranges", "calibration_period_ns", "calibration_window",
//! "calibration_reads", "emissions"}), and every "shim" section, a
//! snapshot's and the final one, holds what the owner recorded as
//! "residence":
//! {"rx_timestamps": {"supported": true, "queue_enabled": true | null},
//!  "counts": {"responses": 0, "samples": 0, ...}, "fit": null |
//!  {"rate_ns_per_tick": 0.8, "residual_rms_ns": ..., "max_residual_ns": ...,
//!  "rate_stderr": ..., "inliers": 16, "outliers": 0, "samples": 16},
//!  "bucket_scheme": "...", "tick_ns": ...,
//!  "histograms": {"lower_ns": {"<lower bound>": n}, "upper_ns": {...},
//!  "deferral_ns": {...}, "pickup_ns": {...}, "in_owner_ns": {...}},
//!  "ahead": {"columns": "...", "by_lower_ns": {"<lower bound>":
//!  {"<requests' lower bound>": n}}},
//!  "drives": {"idle_ns": {...}, "rx_ns": {...}, "flush_ns": {...},
//!  "longest": {"idle": null | {"ns": ..., "tick_ns": ...}, "rx": ...,
//!  "flush": ...}}}: the counts (residence.rs Counts) and histograms only
//! grow, the fit is the calibration's latest, "tick_ns" the latest drive's
//! tick (a snapshot is answered after the drive of that tick), and
//! "longest" the longest drive of each kind since the owner last answered
//! a snapshot (or started).
//! Without it neither key is there.
//!
//! "tso" tells whether the shim asked its port for TCP segmentation (DPDK
//! does, the loopback link segments nothing) and whether the port took it:
//! then every owner's queue offers it ("tcp_segmentation" of its member).
//!
//! "fast_path" tells whether ntcp's fast path can run on every owner that
//! started ("supported", ntcp's Network::fast_path_supported: since ntcp
//! 5d36da54 it is always on where the Network supports it, which takes a
//! DPDK port and no receive timestamps, so never with the residence
//! diagnostic, never on the loopback link, and false until an owner starts)
//! and whether any owner's latest counters found a connection on it
//! ("active", the owners' "active").
//!
//! Every "counters" also holds "fast_path", the owner's: "supported" as
//! above, "active" whether a connection is on the fast path now
//! (Network::fast_path_active_flows() > 0, ntcp 8033cd72; not
//! Network::fast_path_active, which stays true once a flow graduated, after
//! the last one left too) and "active_flows" that count, then
//! ntcp_native::FastPathStats under its field names, its per-reason arrays
//! as objects of one count per reason name(): "rx_fallbacks" and
//! "tx_fallbacks" the core's fallbacks (ntcp's FastPathRxFallbackReason and
//! FastPathTxFallbackReason), "exits" the flows that left the fast path
//! (FastPathExitReason) and "graduate_rejects" the graduations it refused
//! (FastPathGraduateRejectReason). "graduations" counts the flows that
//! entered it: active_flows plus the sum of "exits". "retx_ring_slots",
//! "retx_ring_peak_slots", "retx_ring_live", "chunk_retx_live" (ntcp
//! 5ccc9744: flights held in the chunk retransmit table), "active_flows" and
//! "sync_pending_flows" (connections parked for memory to resync their fast
//! path state) are levels, the rest only grow; "tx_retx_ring_full" is also
//! in tx_fallbacks' "retx_ring_full". All are 0 where the fast path is not supported. They are read with the counters, at a
//! snapshot and when the owner finishes, never on a drive's path.
//!
//! "checksum_offload" tells whether the shim asked its port for TCP
//! checksum offload (DPDK does, the loopback link offers none) and, per
//! direction, whether the port took it (ntcp's Port::rx_checksum and
//! Port::tx_checksum): "rx", every owner's queue reports the device's
//! verdict and ntcp verifies in software only what the device did not find
//! good; "tx", every owner's TCP segments leave with their checksum for the
//! device to complete. Without, ntcp checksums in software. The owners'
//! counters "tcp_checksum_errors" (segments discarded for a wrong TCP
//! checksum, Linux's Tcp InCsumErrors) and "ip_header_errors" (IPv4 packets
//! and fragments discarded for their header, Linux's Ip InHdrErrors) are
//! each also in "discarded".
//!
//! Every "counters" (an owner's final ones and its snapshot's) holds
//! "drops", ntcp's discards by reason (ntcp_native::Counters::drops, Linux's
//! per-reason kfree_skb counts): {"ADDRESS_POLICY": 0, ..., "NO_SOCKET": 0,
//! ..., "TCP_RESET": 0, ...}, one count per ntcp::DropReason under its
//! name() (Linux's SKB_DROP_REASON_* name without the prefix), each only
//! growing. "discarded" is their sum
//! (ntcp fb2ae25: every frame, datagram and segment discarded, received or
//! to be sent, wider than the received-only count before). The shim never
//! enables ntcp's per-discard feed, so "drop_events_lost" (discards a full
//! feed could not report) stays 0.
//!
//! The packet buffers the port ran short of (ntcp_io::DeviceCounters), none
//! of them in "drops" or "discarded", are the port's, read once for the
//! whole port and so in "port"'s "since_start", never in an owner's
//! "counters" (where a copy per owner would be summed): "rx_nombuf", the
//! port's receive buffer allocation failures, and "rx_missed", the packets
//! the device dropped with no receive buffer posted (DPDK imissed), both
//! since the port started and only growing. A port that does not measure
//! rx_missed (ntcp_io::Measurement::Unmeasured, ntcp 6ca0f79a: an mlx5 port
//! started without its DevX q-counter) has "rx_missed" null and
//! "rx_missed_unmeasured" the reason ntcp gives, never 0 or another
//! source's count; a measured one has no "rx_missed_unmeasured". Every "counters" holds
//! "tx_nombuf", the owner's own transmit attempts that found its queue's
//! pool empty (also in "backend_backpressure"), only growing, 0 on the
//! loopback link. The owner's counters are the stack's
//! (Network::stack_counters, its queue's memory alone), never a device
//! read: rx_nombuf and rx_missed are read from the port (ntcp's
//! Port::device_counters, a DPDK port's statistics call) once per write of
//! snapshot answers by the status writer, into "snapshot" with the token of
//! the latest request at that write (the owners' answers to it are in the
//! same write or an earlier one), and once at each owner's finish, into
//! "finish" with that owner: each read replaces the one before of its
//! kind, so a snapshot's stays after the owners finish. Without a port (the
//! loopback link) "port" is null; with one that has no device counters
//! (ErrorKind::Unsupported) a read leaves them out, never 0. A snapshot's
//! read that failed fails the snapshot (the writer aborts the process); a
//! finish's leaves them out and puts its error and owner in "finish"'s
//! "device_counters_error", which the later finishes keep.
//!
//! The optional DPDK `rx-poll-window` build adds queue-local `rx_full_bursts`
//! (cumulative, including a full first poll) and `rx_max_poll_gap_ns` to the
//! snapshot and final counters. Each distinct snapshot token closes a window.
//! The max covers adjacent hardware poll starts entirely within that window,
//! including empty polls. Null means fewer than two polls. The final counters
//! cover the interval after the last snapshot. Unsupported backends omit both.
//!
//! Every "counters" also holds ntcp's autocorking counts (ntcp aa41627),
//! after Linux's MIB: "autocorked" (TCPAutoCorking), the pushes that began
//! holding a connection's small write while its last data frame was still
//! in the device, and "out_segments" (Tcp OutSegs), the TCP segments the
//! backend took that carried no retransmitted sequence space, an
//! aggregate's counted one by one. Both only grow; "autocorked" stays 0 on
//! the loopback link (its ends complete at send) and while the shim never
//! pushes.
//!
//! Every "counters" also holds ntcp's receive memory counts (ntcp 239fc292,
//! n0bw stage 1), by Linux's TcpExt names: "prune_called" (PruneCalled),
//! the segments that found their connection's receive memory past its
//! limit or the budget without room and started a prune; "rcv_pruned"
//! (RcvPruned), the prunes that could not bring the queue within its
//! limit; "ofo_pruned" (OfoPruned), the prunes that dropped out-of-order
//! data and reset SACK (those frames are drops' TCP_OFO_QUEUE_PRUNE);
//! "rcv_collapsed" (TCPRcvCollapsed), received frames freed by copying them
//! into 4 KiB frames; "rcv_queue_drops" (TCPRcvQDrop), in-order segments
//! refused for memory with unread data queued, each answered by a
//! zero-window ACK; and "ofo_drops" (TCPOFODrop), out-of-order segments
//! refused for memory (both of those drops' PROTO_MEM). Each is the owner's
//! own and only grows.
//!
//! Every "counters" also holds ntcp's received-frame counts (ntcp 26a5e79a,
//! n0bw stage 1b), the owner's own: "rx_frames_held", a level, the frames of
//! its DPDK queue's pool handed to ntcp and not yet given back (unread in a
//! receive queue, retained input, a handoff in another owner's inbox: read
//! from the queue when the counters are taken); "rx_frames_copied", arrivals
//! taken in as heap copies instead of held (past 3/4 of "rx_frame_budget"
//! frames out, or a scatter chain the device received into); and
//! "rx_frames_collapsed", held frames copied into heap frames and given back
//! past 3/4 of it, to bring the frames out down to 1/2. Both only grow; on
//! the loopback link all three stay 0.
//!
//! Every "counters" also holds ntcp's ICMP output counts (ntcp 401e56c4,
//! Network::icmp_counters: the ICMP messages the owner's Network originates
//! within Linux's rate limits), each the owner's own and only growing:
//! "icmp_echo_replies", Echo Replies queued for answered Echo Requests;
//! "icmp_errors", errors queued (Port and Protocol Unreachables, reassembly
//! Time Exceeded, IPv6 Parameter Problems); "icmp_dropped", messages not
//! queued for a full queue or a message larger than a slot;
//! "icmp_unauthorized_routes", Echo Requests not answered because their
//! reversed source route is not authorized; "icmp_unsent", queued messages
//! discarded at the drain (no route or source, too large for the path, no
//! identifier or neighbor, refused by the backend, or displaced); and
//! "icmp_rate_limited_global" and "icmp_rate_limited_host", messages the
//! rate limits refused (Linux's Icmp RateLimitGlobal and RateLimitHost).
//!
//! "mbufs_per_queue" is the mbufs of each port queue's pool
//! (PortConfig::mbufs_per_queue), null on the loopback link.
//!
//! "eal_args" are the arguments EAL was initialized with (dpdk.rs
//! eal_args), null on the loopback link: whoever runs the stack can check
//! which devices EAL may probe (the one -a of "pci" and "devargs").
//! "driver" is the ethdev driver serving the port (null on the loopback
//! link): what it offers beside, e.g. PSH on TCP aggregates, each member's
//! "tcp_segmentation" names.
//!
//! "build" is what Cargo built the shim as (build.rs): its profile and
//! optimization level, whether it carries debug info, the debug-info level
//! the environment set for the profile (CARGO_PROFILE_<P>_DEBUG, null if
//! none did), and whether debug assertions run, in the shim as in ntcp;
//! "rust_target_features", whether the shim's Rust (with ntcp's, under
//! fat LTO) was compiled for each x86 target feature (cfg!(target_feature),
//! from RUSTFLAGS' target-cpu), and "c_shim_build_info", ntcp-io-dpdk's
//! shim.c's C compiler's predefined macros as compiled
//! (ntcp_io_dpdk::shim_build_info, ntcp 16f5710c), verbatim. A build
//! without the feature "dpdk", which compiles no shim.c, has "unread" there
//! and its reason in "c_shim_build_info_unread".
//!
//! Snapshots. Whoever runs the stack can ask every owner thread for its
//! counters while all of them still run, before any stops: it writes a
//! token to "<status>.snapshot" (renamed over it whole). Each owner answers
//! a token it has not answered with its "snapshot": the token, its counters,
//! refusals, shim counts and poll gap at that moment, and "unix_us", the
//! wall clock then (CLOCK_REALTIME, microseconds since 1970), read by the
//! owner right before it collects its connections' states.
//!
//! The owners do no more of it than copy their counts: the status writer,
//! one thread per process started with the status file, does the rest. It
//! watches the status file's directory with inotify for the request file
//! being renamed into place or closed after a write (IN_MOVED_TO,
//! IN_CLOSE_WRITE), reading the request file only at its first look and
//! after such an event of it (or a queue overflow), and blocks in poll(2)
//! between them: it never spins. A missing request file, or one empty or
//! only whitespace (a write in place truncated it and has not written yet;
//! its close is the next event), requests nothing and leaves the latest
//! request as it was; one not UTF-8 is malformed. A token not the latest
//! request's is a new
//! request: the writer numbers it and stores the number in an atomic every
//! owner loads, relaxed, in each drive (Answerer::due), and closes the
//! request file after that (an IN_CLOSE_NOWRITE of it tells a watcher the
//! owners can see the request). An owner that finds a number it has not
//! answered copies its counts as plain data (Raw: ntcp's counters and
//! fast-path stats, its refusals, shim counts, connections, TX and poll gap)
//! into an answer of its own and swaps it into its slot, a mutex it only
//! try_locks and the writer holds only for its own swap: no shared lock, no
//! I/O, no JSON (owner.rs Owner::answer; a slot the writer holds is tried
//! again at the next drive). The answer that leaves no owner that was
//! running at the request unanswered, and every answer after the writer
//! wrote that request's answers, signals the writer's eventfd (one
//! write(2)); the others make no syscall. The writer collects the answers,
//! makes them into the status file's values and writes them once every
//! running owner answered, or ANSWER_WAIT_NS after the request with the
//! answers it has, then each later answer as it comes: an owner that is
//! waiting or finished holds no answer up, as a reader waits for the
//! owners' tokens itself. The writer takes the state's lock to put the
//! answers in and copy the state, and releases it before it serializes and
//! writes it; an owner's start, change of listeners and finish write the
//! file from the owner's thread the same way, and of two writes that end
//! out of order the earlier state is not renamed over the later. A writer
//! that cannot answer (a malformed request, a failed read of the request
//! file, inotify, poll(2) or a write of the status file) says so on stderr
//! and aborts the process, as readers would wait for its answers forever.
//! An answer to a request older than the 16 whose tokens the writer keeps
//! (TOKENS_KEPT: an answer filled while the writer held the slot, put in
//! at the owner's next drive after that many requests) is dropped, not
//! written and no abort: the owner answers the latest at its next drive.
//! Such an answer counts toward no request's outstanding owners.
//!
//! The writer runs on the configuration's "housekeeping_cpus", else on the
//! CPUs the thread that called ntcp_mux_init could run on as it began, less
//! every owner's CPU (lib.rs housekeeping_cpus; none left fails
//! ntcp_mux_init): it pins itself to exactly them as it starts, which it
//! tells on stderr, and a pin the kernel refuses (a cpuset cgroup that
//! forbids them) fails ntcp_mux_init with the errno, so that the writer
//! never runs on an owner's CPU.

use serde_json::{Map, Value, json};
use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

pub const SCHEMA: &str = "ntcp-mux-status-v5";

/// How long the status writer waits for every running owner to answer a
/// snapshot request before it writes the answers it has; each answer after
/// is written as it comes. An owner inside a call drives at least every
/// 10 ms (owner.rs MAX_IDLE_NS).
pub const ANSWER_WAIT_NS: u64 = 20_000_000;

/// The requests the writer keeps the tokens of: an answer names its
/// request by number, at most a few behind the latest.
const TOKENS_KEPT: usize = 16;

struct Member {
    address: Ipv4Addr,
    state: &'static str,
    max_buffer_bytes: Value,
    buffer_floor: Value,
    buffers: Value,
    tcp_segmentation: Value,
    rx_frame_budget: Value,
    // The owner's Network's, for the header's "fast_path": its
    // fast_path_supported once it started, its "active" as its latest
    // counters found it.
    fast_path_supported: bool,
    fast_path_active: bool,
    listening: Vec<u16>,
    backlogs: Map<String, Value>,
    counters: Value,
    refusals: Value,
    shim: Value,
    poll_gap: Value,
    snapshot: Value,
}

struct State {
    header: Map<String, Value>,
    members: Vec<Member>,
    /// The port's device counters as last read, none without a port.
    port: Option<PortReads>,
    /// The writes made of it so far, numbered as made: a write is renamed
    /// over the status file only if no later one was (Shared::publish).
    version: u64,
}

/// The port's device counters, read once for the whole port (never per
/// owner): "port"'s "since_start".
#[derive(Default)]
struct PortReads {
    /// The latest write of snapshot answers' read, with that write's latest
    /// request's token; null before the first.
    snapshot: Value,
    /// The latest owner's finish's read, with that owner; null before the
    /// first finish.
    finish: Value,
}

impl State {
    /// The status file's whole value.
    fn value(&self) -> Value {
        let members: Vec<Value> = self
            .members
            .iter()
            .enumerate()
            .map(|(owner, m)| {
                json!({
                    "owner": owner,
                    "address": m.address.to_string(),
                    "state": m.state,
                    "max_buffer_bytes": m.max_buffer_bytes,
                    "buffer_floor": m.buffer_floor,
                    "buffers": m.buffers,
                    "tcp_segmentation": m.tcp_segmentation,
                    "rx_frame_budget": m.rx_frame_budget,
                    "listening": m.listening,
                    "backlogs": m.backlogs,
                    "counters": m.counters,
                    "refusals": m.refusals,
                    "shim": m.shim,
                    "poll_gap": m.poll_gap,
                    "snapshot": m.snapshot,
                })
            })
            .collect();
        let mut value = Map::new();
        value.insert("schema".into(), SCHEMA.into());
        value.extend(self.header.clone());
        let port = self.port.as_ref().map_or(
            Value::Null,
            |port| json!({"since_start": {"snapshot": port.snapshot, "finish": port.finish}}),
        );
        value.insert("port".into(), port);
        value.insert("members".into(), members.into());
        Value::Object(value)
    }

    /// Take `owner`'s "active" from its latest `counters` into the
    /// header's "fast_path".
    fn sync_fast_path_active(&mut self, owner: usize, counters: &Value) {
        if let Some(active) = counters["fast_path"]["active"].as_bool() {
            self.members[owner].fast_path_active = active;
            if let Some(Value::Object(header_fast_path)) = self.header.get_mut("fast_path") {
                let any_active = self.members.iter().any(|m| m.fast_path_active);
                header_fast_path.insert("active".into(), any_active.into());
            }
        }
    }
}

/// What the owners and the status writer share.
struct Shared {
    path: PathBuf,
    state: Mutex<State>,
    /// The version (State::version) of the last write renamed over the
    /// status file.
    renamed: Mutex<u64>,
    /// The latest snapshot request's number, 0 for none: each owner's
    /// drive loads it (Answerer::due).
    requested: AtomicU64,
    /// The running owners that had not answered the latest request when
    /// the writer made it, less the answers to the request each drive
    /// found since (Answerer::answer): the answer that brings it to 0 wakes
    /// the writer.
    outstanding: AtomicI64,
    /// The writer wrote the latest request's answers, or stopped waiting
    /// for all of them: every answer after wakes it.
    late: AtomicBool,
    /// The eventfd an answer wakes the writer with.
    wake: OwnedFd,
    slots: Vec<Slot>,
    /// The port's device counters, read once per write of snapshot
    /// answers (Writer::flush) and once per owner's finish
    /// (Status::finished); none without a port.
    device: Option<DeviceReader>,
    #[cfg(test)]
    hooks: tests::Hooks,
}

/// The CPU clock of a slot whose owner never started.
const NO_CLOCK: i64 = i64::MIN;
/// The CPU time of a slot whose owner has not ended.
const NO_TIME: u64 = u64::MAX;

/// An owner's answer as the writer collects it.
struct Slot {
    /// The owner's latest answer: the owner only try_locks it, to swap its
    /// filled answer in; the writer locks it to swap a spare in. Neither
    /// holds it for more than the swap of two pointers.
    raw: Mutex<Box<Raw>>,
    /// The request the answer in `raw` answers, 0 for none.
    answered: AtomicU64,
    /// The owner thread's CPU clock (pthread_getcpuclockid), NO_CLOCK before
    /// the owner started.
    clock: AtomicI64,
    /// The owner thread's CPU time when its answerer went (the owner ended),
    /// NO_TIME before.
    end_cpu_ns: AtomicU64,
}

impl Slot {
    /// The owner thread's CPU time now, or when the owner ended.
    fn cpu_ns(&self) -> io::Result<u64> {
        let end = self.end_cpu_ns.load(Ordering::SeqCst);
        if end != NO_TIME {
            return Ok(end);
        }
        let clock = self.clock.load(Ordering::SeqCst);
        if clock == NO_CLOCK {
            return Err(io::Error::other("an answer of an owner with no CPU clock"));
        }
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: a valid timespec to write.
        if unsafe { libc::clock_gettime(clock as libc::clockid_t, &mut ts) } == 0 {
            return Ok(ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64);
        }
        let e = io::Error::last_os_error();
        // The thread ended since the first look: its answerer recorded it.
        match self.end_cpu_ns.load(Ordering::SeqCst) {
            NO_TIME => Err(io::Error::new(
                e.kind(),
                format!("an owner thread's CPU clock: {e}"),
            )),
            end => Ok(end),
        }
    }
}

/// An eventfd, nonblocking.
fn eventfd() -> io::Result<OwnedFd> {
    // SAFETY: no pointers.
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a descriptor eventfd just returned, owned here alone.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Signal eventfd `fd` once.
fn signal(fd: &OwnedFd) {
    let one = 1u64;
    // SAFETY: writes the 8 bytes of `one`. It fails only past u64::MAX - 1
    // signals unread.
    unsafe { libc::write(fd.as_raw_fd(), (&raw const one).cast(), 8) };
}

/// Take eventfd `fd`'s signals.
fn drain(fd: &OwnedFd) {
    let mut count = 0u64;
    // SAFETY: reads 8 bytes into `count`; EAGAIN when there are none.
    unsafe { libc::read(fd.as_raw_fd(), (&raw mut count).cast(), 8) };
}

/// The CPUs the calling thread may run on.
pub fn affinity_cpus() -> io::Result<Vec<usize>> {
    // SAFETY: an all-zero cpu_set_t is the empty set.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: writes size_of::<cpu_set_t>() bytes of `set`; 0 is this thread.
    if unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((0..libc::CPU_SETSIZE as usize)
        // SAFETY: cpu < CPU_SETSIZE.
        .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) })
        .collect())
}

/// Pin the calling thread to exactly `cpus`; the CPUs it may run on then.
fn pin(cpus: &[usize]) -> io::Result<Vec<usize>> {
    // SAFETY: an all-zero cpu_set_t is the empty set.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    for &cpu in cpus {
        if cpu >= libc::CPU_SETSIZE as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("CPU {cpu} is past CPU_SETSIZE"),
            ));
        }
        // SAFETY: cpu < CPU_SETSIZE.
        unsafe { libc::CPU_SET(cpu, &mut set) };
    }
    // SAFETY: reads size_of::<cpu_set_t>() bytes of `set`; 0 is this thread.
    if unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set) } != 0 {
        return Err(io::Error::last_os_error());
    }
    affinity_cpus()
}

/// `path` with `suffix` appended.
fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut path = path.as_os_str().to_owned();
    path.push(suffix);
    path.into()
}

impl Shared {
    /// Write `value`, the state at `version`, to `temporary` and rename it
    /// over the status file unless a later version was: a write of each
    /// caller may end in either order. Only the rename is under a lock.
    fn publish(&self, version: u64, value: &Value, temporary: &Path) -> io::Result<()> {
        let mut text = serde_json::to_string_pretty(value).map_err(io::Error::other)?;
        text.push('\n');
        std::fs::write(temporary, text)?;
        let mut renamed = self.renamed.lock().unwrap_or_else(|e| e.into_inner());
        if version > *renamed {
            std::fs::rename(temporary, &self.path)?;
            *renamed = version;
            Ok(())
        } else {
            std::fs::remove_file(temporary)
        }
    }

    /// Change the state and write it at once, from the calling thread: an
    /// owner's start, change of listeners and finish. The lock is held for
    /// the change and the copy of the state, not for the write.
    fn update(&self, change: impl FnOnce(&mut State)) -> io::Result<()> {
        let (version, value) = {
            let mut state = self.lock();
            change(&mut state);
            state.version += 1;
            (state.version, state.value())
        };
        // SAFETY: no pointers.
        let thread = unsafe { libc::gettid() };
        self.publish(
            version,
            &value,
            &suffixed(&self.path, &format!(".{thread}.tmp")),
        )
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The status file and its writer thread.
pub struct Status {
    shared: Arc<Shared>,
    /// The eventfd that stops the writer.
    stop: OwnedFd,
    writer: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Status {
    fn drop(&mut self) {
        if let Some(writer) = self.writer.take() {
            signal(&self.stop);
            // A writer that panicked said so on stderr.
            let _ = writer.join();
        }
    }
}

/// Close the queue diagnostic window only when publishing an owner snapshot or final status.
/// The counters are the stack's (Engine::stack_counters): the port's
/// rx_nombuf and rx_missed are Status::finished's to read.
pub fn take_counters(net: &dyn crate::engine::Engine) -> Value {
    counters_value(
        &net.stack_counters(),
        &net.icmp_counters(),
        net.take_rx_poll_window(),
        &FastPath::of(net),
    )
}

/// An owner's "counters" from what take_counters reads of its Network.
fn counters_value(
    counters_: &ntcp_native::Counters,
    icmp: &ntcp_native::IcmpOutputCounters,
    window: Option<ntcp_io::RxPollWindow>,
    fast_path: &FastPath,
) -> Value {
    let mut value = counters(counters_, icmp);
    if let Some(window) = window {
        value["rx_full_bursts"] = window.full_bursts.into();
        value["rx_max_poll_gap_ns"] = window.max_gap_ns.into();
    }
    value["fast_path"] = fast_path.value();
    value
}

/// An owner's fast path as its Network tells it: plain data.
#[derive(Clone, Copy, Default)]
pub struct FastPath {
    pub supported: bool,
    pub active_flows: usize,
    pub stats: ntcp_native::FastPathStats,
}

impl FastPath {
    fn of(net: &dyn crate::engine::Engine) -> Self {
        Self {
            supported: net.fast_path_supported(),
            active_flows: net.fast_path_active_flows(),
            stats: net.fast_path_stats(),
        }
    }

    /// The fast path's state and counts as "counters"'s "fast_path" names
    /// them: ntcp_native::FastPathStats under its field names, its
    /// per-reason counts by their reason's name(). FastPathStats is named
    /// whole, so that a later field of it fails the build until it is named.
    fn value(&self) -> Value {
        let ntcp_native::FastPathStats {
            retx_ring_evictions,
            pto_promotions,
            delack_promotions,
            fast_immediate_acks,
            flow_marks_installed,
            flow_mark_failures,
            rx_fallbacks,
            tx_fallbacks,
            rx_native_non_fast,
            rx_slot_fallback,
            tx_payload_too_large,
            tx_egress_not_ready,
            tx_slow_queue_busy,
            tx_ring_would_block,
            tx_retx_ring_full,
            retx_ring_slots,
            retx_ring_peak_slots,
            retx_ring_live,
            chunk_retx_live,
            tx_fast_writes,
            tx_fast_wire_packets,
            active_flows,
            sync_pending_flows,
            graduations,
            exits,
            graduate_rejects,
        } = self.stats;
        let rx_fallbacks: Map<String, Value> = ntcp_native::FastPathRxFallbackReason::ALL
            .into_iter()
            .map(|reason| {
                (
                    reason.name().to_owned(),
                    rx_fallbacks[reason.index()].into(),
                )
            })
            .collect();
        let tx_fallbacks: Map<String, Value> = ntcp_native::FastPathTxFallbackReason::ALL
            .into_iter()
            .map(|reason| {
                (
                    reason.name().to_owned(),
                    tx_fallbacks[reason.index()].into(),
                )
            })
            .collect();
        let exits: Map<String, Value> = ntcp_native::FastPathExitReason::ALL
            .into_iter()
            .map(|reason| (reason.name().to_owned(), exits[reason.index()].into()))
            .collect();
        let graduate_rejects: Map<String, Value> = ntcp_native::FastPathGraduateRejectReason::ALL
            .into_iter()
            .map(|reason| {
                (
                    reason.name().to_owned(),
                    graduate_rejects[reason.index()].into(),
                )
            })
            .collect();
        json!({
            "supported": self.supported,
            "active": self.active_flows > 0,
            "active_flows": active_flows,
            "sync_pending_flows": sync_pending_flows,
            "graduations": graduations,
            "exits": exits,
            "graduate_rejects": graduate_rejects,
            "retx_ring_evictions": retx_ring_evictions,
            "pto_promotions": pto_promotions,
            "delack_promotions": delack_promotions,
            "fast_immediate_acks": fast_immediate_acks,
            "flow_marks_installed": flow_marks_installed,
            "flow_mark_failures": flow_mark_failures,
            "rx_fallbacks": rx_fallbacks,
            "tx_fallbacks": tx_fallbacks,
            "rx_native_non_fast": rx_native_non_fast,
            "rx_slot_fallback": rx_slot_fallback,
            "tx_payload_too_large": tx_payload_too_large,
            "tx_egress_not_ready": tx_egress_not_ready,
            "tx_slow_queue_busy": tx_slow_queue_busy,
            "tx_ring_would_block": tx_ring_would_block,
            "tx_retx_ring_full": tx_retx_ring_full,
            "retx_ring_slots": retx_ring_slots,
            "retx_ring_peak_slots": retx_ring_peak_slots,
            "retx_ring_live": retx_ring_live,
            "chunk_retx_live": chunk_retx_live,
            "tx_fast_writes": tx_fast_writes,
            "tx_fast_wire_packets": tx_fast_wire_packets,
        })
    }
}

/// An owner's ntcp counters as the status file names them, with its ICMP
/// output counters `icmp` (Network::icmp_counters) as "icmp_<field>".
/// Fields a later ntcp adds to Counters are left out until they are named
/// here; IcmpOutputCounters is named whole, so that a later field of it
/// fails the build until it is named.
pub fn counters(counters: &ntcp_native::Counters, icmp: &ntcp_native::IcmpOutputCounters) -> Value {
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
        redirected,
        redirects_dropped,
        listen_overflows,
        listen_drops,
        tcp_checksum_errors,
        ip_header_errors,
        time_wait_connections,
        time_wait_overflows,
        retransmitted_segments,
        timeout_retransmitted_segments,
        timeouts,
        loss_probes,
        loss_probe_recoveries,
        sack_recoveries,
        reno_recoveries,
        dsack_received,
        memory_throttled_writes,
        buffer_bytes,
        memory_pressure,
        memory_pressures,
        memory_pressure_us,
        memory_refused_opens,
        memory_refused_growths,
        ledger_split_refusals,
        drops,
        drop_events_lost,
        // The port's, which the owner's stack counters hold as 0: the
        // status writer reads them (read_device), never written from here.
        rx_nombuf: _,
        rx_missed: _,
        tx_nombuf,
        autocorked,
        out_segments,
        prune_called,
        rcv_pruned,
        ofo_pruned,
        rcv_collapsed,
        rcv_queue_drops,
        ofo_drops,
        rx_frames_held,
        rx_frames_copied,
        rx_frames_collapsed,
        ..
    } = *counters;
    let drops: Map<String, Value> = drops
        .iter()
        .map(|(reason, count)| (reason.name().to_owned(), count.into()))
        .collect();
    let mut value = json!({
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
        "redirected": redirected,
        "redirects_dropped": redirects_dropped,
        "listen_overflows": listen_overflows,
        "listen_drops": listen_drops,
        "tcp_checksum_errors": tcp_checksum_errors,
        "ip_header_errors": ip_header_errors,
        "time_wait_connections": time_wait_connections,
        "time_wait_overflows": time_wait_overflows,
        "retransmitted_segments": retransmitted_segments,
        "timeout_retransmitted_segments": timeout_retransmitted_segments,
        "timeouts": timeouts,
        "loss_probes": loss_probes,
        "loss_probe_recoveries": loss_probe_recoveries,
        "sack_recoveries": sack_recoveries,
        "reno_recoveries": reno_recoveries,
        "dsack_received": dsack_received,
        "memory_throttled_writes": memory_throttled_writes,
        "buffer_bytes": buffer_bytes,
        "memory_pressure": memory_pressure,
        "memory_pressures": memory_pressures,
        "memory_pressure_us": memory_pressure_us,
        "memory_refused_opens": memory_refused_opens,
        "memory_refused_growths": memory_refused_growths,
        "ledger_split_refusals": ledger_split_refusals,
        "drops": drops,
        "drop_events_lost": drop_events_lost,
    });
    // Beside json!'s: one macro of them all passes its recursion limit.
    value["tx_nombuf"] = tx_nombuf.into();
    value["autocorked"] = autocorked.into();
    value["out_segments"] = out_segments.into();
    value["prune_called"] = prune_called.into();
    value["rcv_pruned"] = rcv_pruned.into();
    value["ofo_pruned"] = ofo_pruned.into();
    value["rcv_collapsed"] = rcv_collapsed.into();
    value["rcv_queue_drops"] = rcv_queue_drops.into();
    value["ofo_drops"] = ofo_drops.into();
    value["rx_frames_held"] = rx_frames_held.into();
    value["rx_frames_copied"] = rx_frames_copied.into();
    value["rx_frames_collapsed"] = rx_frames_collapsed.into();
    let ntcp_native::IcmpOutputCounters {
        echo_replies,
        errors,
        dropped,
        unauthorized_routes,
        unsent,
        rate_limited_global,
        rate_limited_host,
    } = *icmp;
    value["icmp_echo_replies"] = echo_replies.into();
    value["icmp_errors"] = errors.into();
    value["icmp_dropped"] = dropped.into();
    value["icmp_unauthorized_routes"] = unauthorized_routes.into();
    value["icmp_unsent"] = unsent.into();
    value["icmp_rate_limited_global"] = rate_limited_global.into();
    value["icmp_rate_limited_host"] = rate_limited_host.into();
    value
}

/// An owner's refusals as the status file names them.
pub fn refusals(refusals: crate::owner::Refusals) -> Value {
    json!({
        "emfile": refusals.emfile,
        "enomem": refusals.enomem,
        "eaddrnotavail": refusals.eaddrnotavail,
    })
}

/// An owner's shim counts as the status file names them, with `run_ns`,
/// its thread's CPU time when they were taken.
pub fn shim(shim: crate::owner::Shim, run_ns: u64) -> Value {
    let events: Map<String, Value> = crate::owner::EVENT_BUCKETS
        .iter()
        .zip(shim.events_per_wait)
        .map(|(&(_, name), count)| (name.to_owned(), count.into()))
        .collect();
    let received: Map<String, Value> = crate::owner::RECEIVE_BUCKETS
        .iter()
        .zip(shim.received_per_drive)
        .map(|(&(_, name), count)| (name.to_owned(), count.into()))
        .collect();
    let transmitted = |counts: [u64; crate::owner::TRANSMIT_BUCKETS.len()]| -> Map<String, Value> {
        crate::owner::TRANSMIT_BUCKETS
            .iter()
            .zip(counts)
            .map(|(&(_, name), count)| (name.to_owned(), count.into()))
            .collect()
    };
    let bytes: Map<String, Value> = (0..crate::owner::WRITE_BYTE_BUCKETS)
        .zip(shim.write_bytes)
        .map(|(index, count)| (crate::owner::write_byte_bucket_name(index), count.into()))
        .collect();
    let slices: Map<String, Value> = crate::owner::WRITE_SLICE_BUCKETS
        .iter()
        .zip(shim.write_slices)
        .map(|(&(_, name), count)| (name.to_owned(), count.into()))
        .collect();
    json!({
        "epoll_waits": shim.epoll_waits(),
        "empty_epoll_waits": shim.empty_epoll_waits,
        "events_per_wait": events,
        "aborts": shim.aborts,
        "wait_ns": shim.wait_ns,
        "spin_ns": shim.spin_ns,
        "clock_reads": shim.clock_reads,
        "drives_flush": shim.drives_flush,
        "drives_service": shim.drives_service,
        "polls_empty": shim.polls_empty(),
        "received_per_drive": received,
        "transmitted_per_flush_drive": transmitted(shim.transmitted_per_flush_drive),
        "transmitted_per_service_drive": transmitted(shim.transmitted_per_service_drive),
        "write_bytes": bytes,
        "write_slices": slices,
        "send_buffer_locks": shim.send_locks,
        "receive_buffer_locks": shim.receive_locks,
        "buffer_refusals": shim.buffer_refusals,
        "readable_after_flush_only": shim.readable_after_flush_only,
        "accepted_nodelay": shim.accepted_nodelay,
        "accepted_nagle": shim.accepted_nagle,
        "connected_nodelay": shim.connected_nodelay,
        "connected_nagle": shim.connected_nagle,
        "nodelay_calls": shim.nodelay_calls,
        "nodelay_failures": shim.nodelay_failures,
        "run_ns": run_ns,
    })
}

/// What ntcp told of a listed connection, each the answer or the name of the
/// error it refused it with, and the payload bytes read from it.
pub struct ConnectionState {
    pub tcp: Result<ntcp::TransportInfo, String>,
    pub fast_path: Result<ntcp_native::FastPathConnState, String>,
    pub send_progress: Result<ntcp::SendProgress, String>,
    pub bytes_read: u64,
}

/// A listed connection (Connections): its tuple, whether TCP_NODELAY is
/// on, and its state as ntcp gave it (none: not asked).
pub struct Listed {
    local: Option<SocketAddrV4>,
    peer: Option<SocketAddrV4>,
    nodelay: bool,
    state: Option<ConnectionState>,
}

/// An owner's established connections as plain data: how many, how many
/// with TCP_NODELAY off, and the first few (Listed).
#[derive(Default)]
pub struct Connections {
    open: u64,
    nagle: u64,
    listed: Vec<Listed>,
}

impl Connections {
    /// Room for `listed` listed connections: fill() of as many allocates
    /// nothing.
    pub fn with_capacity(listed: usize) -> Self {
        Self {
            listed: Vec::with_capacity(listed),
            ..Self::default()
        }
    }

    /// Take `established`, each (local, peer, TCP_NODELAY, handle), in
    /// place of what it held: their count, those with TCP_NODELAY off and
    /// the first `listed`, each with what `state` gives of its handle.
    pub fn fill<I>(
        &mut self,
        established: impl Iterator<Item = (Option<SocketAddrV4>, Option<SocketAddrV4>, bool, I)>,
        listed: usize,
        mut state: impl FnMut(I) -> Option<ConnectionState>,
    ) {
        (self.open, self.nagle) = (0, 0);
        self.listed.clear();
        for (local, peer, nodelay, handle) in established {
            self.open += 1;
            self.nagle += u64::from(!nodelay);
            if self.listed.len() < listed {
                self.listed.push(Listed {
                    local,
                    peer,
                    nodelay,
                    state: state(handle),
                });
            }
        }
    }

    /// The shim section's "connections": "open", "nagle" and "listed",
    /// each listed connection with its state as "tcp" (transport()),
    /// "fast_path" (fast_path()) and "send_progress" (send_progress()), each
    /// {"error": ...} where ntcp refused it, and "bytes_read", if it was
    /// asked for.
    pub fn value(&self) -> Value {
        let named: Vec<Value> = self
            .listed
            .iter()
            .map(|c| {
                let mut entry = json!({"local": c.local.map(|a| a.to_string()),
                                       "peer": c.peer.map(|a| a.to_string()),
                                       "nodelay": c.nodelay});
                if let Some(state) = &c.state {
                    entry["tcp"] = answered(&state.tcp, transport);
                    entry["fast_path"] = answered(&state.fast_path, fast_path);
                    entry["send_progress"] = answered(&state.send_progress, send_progress);
                    entry["bytes_read"] = state.bytes_read.into();
                }
                entry
            })
            .collect();
        json!({"open": self.open, "nagle": self.nagle, "listed": named})
    }
}

/// An owner's established connections as the shim section's "connections"
/// names them (Connections::fill and value).
#[cfg(test)]
pub fn connections<I>(
    established: impl Iterator<Item = (Option<SocketAddrV4>, Option<SocketAddrV4>, bool, I)>,
    listed: usize,
    state: impl FnMut(I) -> Option<ConnectionState>,
) -> Value {
    let mut connections = Connections::default();
    connections.fill(established, listed, state);
    connections.value()
}

/// `answer` as `value` names it, or the error as {"error": ...}.
fn answered<T>(answer: &Result<T, String>, value: impl FnOnce(&T) -> Value) -> Value {
    match answer {
        Ok(answer) => value(answer),
        Err(error) => json!({"error": error}),
    }
}

/// A connection's fast-path state (ntcp's FastPathConnState) as a listed
/// connection's "fast_path" names it: every field under ntcp's name, the
/// handle by its parts and a reason by ntcp's name of it, null for none.
pub fn fast_path(state: &ntcp_native::FastPathConnState) -> Value {
    let ntcp_native::FastPathConnState {
        conn_id,
        local,
        peer,
        fast_ok,
        sync_pending,
        handoff_pending,
        has_flight,
        pipe_mode,
        egress_armed,
        in_flight_segs,
        flight_bytes,
        pending_tx_bytes,
        pending_rx_bytes,
        graduations,
        exits,
        graduate_rejects,
        last_exit_reason,
        last_graduate_reject,
    } = *state;
    json!({
        "conn_id": conn_id.map(|id| json!({"instance": id.instance(), "slot": id.slot(),
                                           "generation": id.generation()})),
        "local": local.map(|a| a.to_string()),
        "peer": peer.map(|a| a.to_string()),
        "fast_ok": fast_ok,
        "sync_pending": sync_pending,
        "handoff_pending": handoff_pending,
        "has_flight": has_flight,
        "pipe_mode": pipe_mode,
        "egress_armed": egress_armed,
        "in_flight_segs": in_flight_segs,
        "flight_bytes": flight_bytes,
        "pending_tx_bytes": pending_tx_bytes,
        "pending_rx_bytes": pending_rx_bytes,
        "graduations": graduations,
        "exits": exits,
        "graduate_rejects": graduate_rejects,
        "last_exit_reason": last_exit_reason.map(|r| r.name()),
        "last_graduate_reject": last_graduate_reject.map(|r| r.name()),
    })
}

/// How far a connection's output is (ntcp's SendProgress) as a listed
/// connection's "send_progress" names it: "acknowledged" and "queued_end"
/// count payload bytes since the start, the sequence numbers are the wire's.
pub fn send_progress(progress: &ntcp::SendProgress) -> Value {
    let ntcp::SendProgress {
        acknowledged,
        queued_end,
        unacknowledged_sequence,
        next_write_sequence,
    } = *progress;
    json!({
        "acknowledged": acknowledged,
        "queued_end": queued_end,
        "unacknowledged_sequence": unacknowledged_sequence,
        "next_write_sequence": next_write_sequence,
    })
}

/// A connection's TCP state (ntcp's TransportInfo, getsockopt(TCP_INFO)'s
/// analogue) as a listed connection's "tcp" names it: bytes, microseconds
/// and segment counts as ntcp gives them; "state" as ntcp names it; an RTT
/// without a sample is null.
pub fn transport(info: &ntcp::TransportInfo) -> Value {
    json!({
        "state": format!("{:?}", info.state),
        "recovery": info.recovery,
        "loss": info.loss,
        "cwnd": info.cwnd,
        "ssthresh": info.ssthresh,
        "mss": info.mss,
        "max_send_window": info.max_send_window,
        "unacked": info.unacked,
        "sacked": info.sacked,
        "lost": info.lost,
        "retransmitted": info.retransmitted,
        "total_retrans": info.total_retrans,
        "reordering_events": info.reordering_events,
        "rto_backoff": info.rto_backoff,
        "rtt_us": info.rtt_us,
        "min_rtt_us": info.min_rtt_us,
        "rttvar_us": info.rttvar_us,
        "rto_us": info.rto_us,
        "notsent_bytes": info.notsent_bytes,
        "send_used": info.send_used,
        "send_capacity": info.send_capacity,
        "send_space": info.send_space,
        "receive_used": info.receive_used,
        "receive_capacity": info.receive_capacity,
        "buffer_charge": info.buffer_charge,
        "busy_time_us": info.busy_time_us,
        "rwnd_limited_us": info.rwnd_limited_us,
        "sndbuf_limited_us": info.sndbuf_limited_us,
        "delivered_segments": info.delivered_segments,
        "delivered_segments_valid": info.delivered_segments_valid,
    })
}

/// SO_SNDBUF and SO_RCVBUF's limits and conversion (owner.rs
/// SocketBuffers), as the status file names them, with where the limits
/// came from: the configuration or /proc/sys/net/core.
pub fn socket_buffers(rmem_max: u32, wmem_max: u32, source: &str) -> Value {
    json!({
        "rmem_max": rmem_max,
        "wmem_max": wmem_max,
        "source": source,
        "min_rcvbuf": crate::owner::SOCK_MIN_RCVBUF,
        "min_sndbuf": crate::owner::SOCK_MIN_SNDBUF,
        "scaling_ratio": crate::owner::TCP_DEFAULT_SCALING_RATIO,
    })
}

/// The port's TCP checksum offload as the status file names it: whether
/// the shim asked for it, and whether the port verifies received TCP
/// checksums (`rx`) and completes transmitted ones (`tx`).
pub fn checksum_offload(requested: bool, rx: bool, tx: bool) -> Value {
    json!({"requested": requested, "rx": rx, "tx": tx})
}

/// A DPDK queue's TX as the status file names it ("tx", module docs).
pub fn tx(tx: &crate::engine::TxExternal) -> Value {
    let s = &tx.bursts;
    json!({
        "zero_copy": tx.zero_copy,
        "external": tx.packets,
        "copied": tx_copied(&tx.copied),
        "flush_attempts": s.empty_flushes.wrapping_add(s.nonempty_flushes),
        "empty_flushes": s.empty_flushes,
        "burst_calls": s.bursts,
        "packets_offered": s.packets.wrapping_add(s.unaccepted_packets),
        "packets_accepted": s.packets,
        "accepted_per_burst": &s.accepted_per_burst[..],
        "partial_bursts": s.partial_bursts,
        "zero_bursts": s.accepted_per_burst[0],
        "completion_cleanup_calls": s.cleanup_polls,
        "completion_descriptor_status_calls": s.descriptor_status_polls,
    })
}

/// A DPDK queue's copy refusals as "tx"'s "copied" names them (module
/// docs).
pub fn tx_copied(copied: &crate::engine::TxCopyRefusals) -> Value {
    let reason = |c: &crate::engine::TxCopied| json!({"packets": c.packets, "bytes": c.bytes});
    json!({
        "head_room": reason(&copied.head_room),
        "segment_limit": reason(&copied.segment_limit),
        "not_dma_backed": reason(&copied.not_dma_backed),
    })
}

/// What Cargo built the shim as (build.rs), the x86 target features the
/// shim's Rust was compiled with, and ntcp-io-dpdk's shim.c's own
/// (ntcp_io_dpdk::shim_build_info, verbatim).
pub fn build() -> Value {
    let level = env!("NTCP_MUX_DEBUG_LEVEL");
    let mut value = json!({
        "profile": env!("NTCP_MUX_PROFILE"),
        "opt_level": env!("NTCP_MUX_OPT_LEVEL"),
        "debug": env!("NTCP_MUX_DEBUG") == "true",
        "debug_level": if level.is_empty() { Value::Null } else { level.into() },
        "debug_assertions": cfg!(debug_assertions),
        "rust_target_features": {
            "sse4.2": cfg!(target_feature = "sse4.2"),
            "avx2": cfg!(target_feature = "avx2"),
            "avx512f": cfg!(target_feature = "avx512f"),
            "avx512bw": cfg!(target_feature = "avx512bw"),
            "avx512vl": cfg!(target_feature = "avx512vl"),
            "bmi2": cfg!(target_feature = "bmi2"),
        },
    });
    // Cargo.toml enables ntcp-io-dpdk's "native" wherever it links the
    // crate, under which shim.c is compiled and the info is Some.
    #[cfg(feature = "dpdk")]
    {
        value["c_shim_build_info"] = ntcp_io_dpdk::shim_build_info()
            .expect("ntcp-io-dpdk is built with its feature \"native\" (Cargo.toml)")
            .into();
    }
    #[cfg(not(feature = "dpdk"))]
    {
        value["c_shim_build_info"] = "unread".into();
        value["c_shim_build_info_unread"] =
            "built without the feature \"dpdk\": no ntcp-io-dpdk, no shim.c".into();
    }
    value
}

/// The window scale a SYN offers for a receive maximum of `max` bytes, as
/// ntcp's (connection.rs window_scale, private): the smallest shift whose
/// largest window holds it, at most 14 (RFC 7323 section 2.3).
pub fn window_scale(max: usize) -> u8 {
    (0..=14)
        .find(|&shift| max <= (65535usize << shift))
        .unwrap_or(14)
}

/// An owner's buffer sizes, `buffers` (its Network's tcp.buffers()), as the
/// status file names them.
pub fn buffers(buffers: ntcp::Buffers) -> Value {
    let direction = |sizes: ntcp::BufferSizes| {
        json!({
            "min": sizes.min,
            "initial": sizes.initial,
            "max": sizes.max,
            "tuned": sizes.max > sizes.initial,
        })
    };
    json!({
        "send": direction(buffers.send),
        "receive": direction(buffers.receive),
        "window_scale": window_scale(buffers.receive.max),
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

impl Status {
    /// The status of owner threads at `addresses`, written at once, and its
    /// writer thread on exactly `housekeeping`, the CPUs it pins itself to
    /// (refused if it cannot), which it tells on stderr; `device` reads the
    /// port's device counters for the snapshots (none without a port).
    pub fn new(
        path: PathBuf,
        header: Map<String, Value>,
        addresses: &[Ipv4Addr],
        housekeeping: &[usize],
        device: Option<DeviceReader>,
    ) -> io::Result<Self> {
        let (mut status, writer) = Self::unstarted(path, header, addresses, device)?;
        let (started, start) = std::sync::mpsc::channel();
        let cpus = housekeeping.to_vec();
        let stop = status.stop.try_clone()?;
        let thread = std::thread::Builder::new()
            .name("ntcp-status".into())
            .spawn(move || {
                let pinned = pin(&cpus);
                let ok = pinned.is_ok();
                let _ = started.send(pinned);
                if ok {
                    writer.run(stop);
                }
            })?;
        let pinned = start
            .recv()
            .map_err(|_| io::Error::other("the status writer ended as it started"))
            .and_then(|pinned| pinned);
        match pinned {
            Ok(cpus) => {
                eprintln!(
                    "ntcp_mux: the status writer runs on CPUs {cpus:?} (asked for {housekeeping:?})"
                );
                status.writer = Some(thread);
                Ok(status)
            }
            Err(e) => {
                let _ = thread.join();
                // Told here, the errno kept for ntcp_mux_init's caller.
                crate::diagnose(
                    &format!("pin the status writer to CPUs {housekeeping:?}"),
                    &e,
                );
                Err(e)
            }
        }
    }

    /// The status, written, and its writer, not started; `device` as new's.
    pub(crate) fn unstarted(
        path: PathBuf,
        header: Map<String, Value>,
        addresses: &[Ipv4Addr],
        device: Option<DeviceReader>,
    ) -> io::Result<(Self, Writer)> {
        let members = addresses
            .iter()
            .map(|&address| Member {
                address,
                state: "waiting",
                max_buffer_bytes: Value::Null,
                buffer_floor: Value::Null,
                buffers: Value::Null,
                tcp_segmentation: Value::Null,
                rx_frame_budget: Value::Null,
                fast_path_supported: false,
                fast_path_active: false,
                listening: Vec::new(),
                backlogs: Map::new(),
                counters: Value::Null,
                refusals: Value::Null,
                shim: Value::Null,
                poll_gap: Value::Null,
                snapshot: Value::Null,
            })
            .collect();
        let slots = addresses
            .iter()
            .map(|_| Slot {
                raw: Mutex::new(Raw::new()),
                answered: AtomicU64::new(0),
                clock: AtomicI64::new(NO_CLOCK),
                end_cpu_ns: AtomicU64::new(NO_TIME),
            })
            .collect();
        let shared = Arc::new(Shared {
            path,
            state: Mutex::new(State {
                header,
                members,
                port: device.as_ref().map(|_| PortReads::default()),
                version: 0,
            }),
            renamed: Mutex::new(0),
            requested: AtomicU64::new(0),
            outstanding: AtomicI64::new(0),
            late: AtomicBool::new(false),
            wake: eventfd()?,
            slots,
            device,
            #[cfg(test)]
            hooks: Default::default(),
        });
        shared.update(|_| {})?;
        let writer = Writer {
            watch: RequestWatch::new(suffixed(&shared.path, ".snapshot"))?,
            tokens: VecDeque::new(),
            collected: vec![0; addresses.len()],
            pending: Vec::new(),
            deadline: None,
            spare: Raw::new(),
            dropped: 0,
            shared: Arc::clone(&shared),
        };
        let status = Self {
            shared,
            stop: eventfd()?,
            writer: None,
        };
        Ok((status, writer))
    }

    pub fn path(&self) -> &Path {
        &self.shared.path
    }

    #[allow(clippy::too_many_arguments)]
    pub fn running(
        &self,
        owner: usize,
        floor: usize,
        max_buffer_bytes: usize,
        tcp_segmentation: Value,
        buffers: Value,
        rx_frame_budget: Option<usize>,
        fast_path_supported: bool,
    ) -> io::Result<()> {
        self.shared.update(|s| {
            let member = &mut s.members[owner];
            member.state = "running";
            member.max_buffer_bytes = max_buffer_bytes.into();
            member.buffer_floor = floor.into();
            member.buffers = buffers;
            member.tcp_segmentation = tcp_segmentation;
            member.rx_frame_budget = rx_frame_budget.into();
            member.fast_path_supported = fast_path_supported;
            if let Some(Value::Object(header_fast_path)) = s.header.get_mut("fast_path") {
                let supported = s
                    .members
                    .iter()
                    .filter(|m| m.state != "waiting")
                    .all(|m| m.fast_path_supported);
                header_fast_path.insert("supported".into(), supported.into());
            }
        })
    }

    /// The `(port, backlog)` of each listener of `owner`.
    pub fn listening(&self, owner: usize, listeners: Vec<(u16, usize)>) -> io::Result<()> {
        let mut ports: Vec<u16> = listeners.iter().map(|&(port, _)| port).collect();
        ports.sort_unstable();
        ports.dedup();
        let backlogs = listeners
            .into_iter()
            .map(|(port, backlog)| (port.to_string(), backlog.into()))
            .collect();
        self.shared.update(|s| {
            let member = &mut s.members[owner];
            member.listening = ports;
            member.backlogs = backlogs;
        })
    }

    /// The file whose token requests a snapshot.
    #[cfg(test)]
    pub fn request_path(&self) -> PathBuf {
        suffixed(&self.shared.path, ".snapshot")
    }

    /// Record `owner`'s finish with its final counts, the port's rx_nombuf
    /// and rx_missed read here into "port"'s "since_start" "finish". A port
    /// with no device counters (Unsupported) leaves them out, told at INFO;
    /// a read that failed leaves them out too and puts its error in
    /// "device_counters_error" (kept by the finishes after), told at ERROR.
    /// Neither fails the finish.
    pub fn finished(
        &self,
        owner: usize,
        (counters, refusals, shim, poll_gap): (Value, Value, Value, Value),
    ) -> io::Result<()> {
        let device = self.shared.device.as_ref().map(read_device);
        match &device {
            Some(Ok(None)) => eprintln!("ntcp_mux: INFO: owner {owner}: device counters unread"),
            Some(Err(e)) => eprintln!(
                "ntcp_mux: ERROR: owner {owner}: device counters: {e} \
                 (in the status's port, without rx_nombuf and rx_missed)"
            ),
            Some(Ok(Some(_))) | None => {}
        }
        self.shared.update(|s| {
            if let (Some(port), Some(device)) = (&mut s.port, &device) {
                let error = port.finish.get("device_counters_error").cloned();
                let mut read = Map::new();
                read.insert("owner".into(), owner.into());
                match device {
                    Ok(device) => put_device(&mut read, device.as_ref()),
                    Err(e) => {
                        read.insert(
                            "device_counters_error".into(),
                            json!({"owner": owner, "error": e.to_string()}),
                        );
                    }
                }
                if let Some(error) = error {
                    read.entry("device_counters_error").or_insert(error);
                }
                port.finish = Value::Object(read);
            }
            s.sync_fast_path_active(owner, &counters);
            let member = &mut s.members[owner];
            member.state = "finished";
            member.listening.clear();
            member.backlogs.clear();
            member.counters = counters;
            member.refusals = refusals;
            member.shim = shim;
            member.poll_gap = poll_gap;
        })
    }

    /// The snapshot answerer of `owner`, made on its thread, whose CPU
    /// clock the writer reads for its answers' "run_ns".
    pub fn answerer(&self, owner: usize) -> io::Result<Answerer> {
        let mut clock: libc::clockid_t = 0;
        // SAFETY: the calling thread's id and a clockid_t to write.
        let error = unsafe { libc::pthread_getcpuclockid(libc::pthread_self(), &mut clock) };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error));
        }
        let slot = &self.shared.slots[owner];
        slot.clock.store(i64::from(clock), Ordering::SeqCst);
        Ok(Answerer {
            shared: Arc::clone(&self.shared),
            owner,
            answered: 0,
            raw: Raw::new(),
            filled: None,
        })
    }
}

/// The wall clock in microseconds since 1970 (CLOCK_REALTIME).
pub fn unix_us() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.expect("a clock after 1970").as_micros() as u64
}

/// An owner's counts as its snapshot answer copies them (owner.rs
/// Owner::answer): plain data, which the status writer names as the status
/// file does (answer_values).
pub struct Raw {
    /// The request answered.
    seq: u64,
    /// unix_us() as the connections' states were collected.
    pub unix_us: u64,
    pub counters: ntcp_native::Counters,
    pub icmp: ntcp_native::IcmpOutputCounters,
    pub rx_poll_window: Option<ntcp_io::RxPollWindow>,
    pub fast_path: FastPath,
    pub refusals: crate::owner::Refusals,
    pub shim: crate::owner::Shim,
    pub connections: Connections,
    pub tx: Option<crate::engine::TxExternal>,
    /// The residence diagnostic's record (owner.rs Probe::snapshot).
    pub probe: Option<Value>,
    pub poll_gap: crate::owner::PollGapRead,
}

impl Raw {
    fn new() -> Box<Self> {
        Box::new(Self {
            seq: 0,
            unix_us: 0,
            counters: Default::default(),
            icmp: Default::default(),
            rx_poll_window: None,
            fast_path: FastPath::default(),
            refusals: Default::default(),
            shim: Default::default(),
            connections: Connections::with_capacity(crate::owner::CONNECTIONS_LISTED),
            tx: None,
            probe: None,
            poll_gap: Default::default(),
        })
    }
}

/// An owner's answer `raw` as the status file names it, with `run_ns`, its
/// thread's CPU time: its time, counters, refusals, shim counts and poll gap.
fn answer_values(raw: &mut Raw, run_ns: u64) -> [Value; 5] {
    [
        raw.unix_us.into(),
        counters_value(&raw.counters, &raw.icmp, raw.rx_poll_window, &raw.fast_path),
        refusals(raw.refusals),
        crate::owner::shim_value(raw.shim, run_ns, &raw.connections, raw.probe.take(), raw.tx),
        raw.poll_gap.value(),
    ]
}

/// An owner's end of the snapshots: it loads the latest request's number
/// in each drive (`due`), and answers a new one by filling an answer of its
/// own and swapping it into its slot (`answer`).
pub struct Answerer {
    shared: Arc<Shared>,
    owner: usize,
    /// The latest request answered, 0 for none.
    answered: u64,
    raw: Box<Raw>,
    /// `raw` holds the answer to this request, not in the slot yet: the
    /// writer held the slot.
    filled: Option<u64>,
}

impl Answerer {
    /// A request not answered yet, if there is one: one relaxed load.
    #[inline(always)]
    pub fn due(&self) -> Option<u64> {
        let requested = self.shared.requested.load(Ordering::Relaxed);
        (requested != self.answered).then_some(requested)
    }

    /// Answer request `seq` with what `fill` copies into the answer, unless
    /// an answer filled before is still to go into the slot: then that one
    /// goes (and the next drive answers the latest). The slot is only
    /// try_locked, held for a swap of two pointers; whether the answer went
    /// in (if not, the writer held it: the next drive tries again, filling
    /// nothing). The answer that leaves no running owner outstanding, or any
    /// after the writer wrote the request's answers, signals the writer's
    /// eventfd: else no syscall.
    pub fn answer(&mut self, seq: u64, fill: impl FnOnce(&mut Raw)) -> bool {
        let filled = *self.filled.get_or_insert_with(|| {
            fill(&mut self.raw);
            self.raw.seq = seq;
            seq
        });
        let slot = &self.shared.slots[self.owner];
        let mut held = match slot.raw.try_lock() {
            Ok(held) => held,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return false,
        };
        std::mem::swap(&mut *held, &mut self.raw);
        drop(held);
        self.filled = None;
        self.answered = filled;
        slot.answered.store(filled, Ordering::SeqCst);
        // An answer filled for an earlier request than `seq` answers none
        // the writer counts: it would take another owner's place.
        let last = filled == seq && self.shared.outstanding.fetch_sub(1, Ordering::SeqCst) == 1;
        if last || self.shared.late.load(Ordering::SeqCst) {
            signal(&self.shared.wake);
        }
        true
    }
}

impl Drop for Answerer {
    /// The owner ends: its thread's CPU time for the answers the writer
    /// collects after (its clock goes with the thread).
    fn drop(&mut self) {
        self.shared.slots[self.owner]
            .end_cpu_ns
            .store(crate::owner::thread_cpu_ns(), Ordering::SeqCst);
    }
}

/// The writer's watch of the request file.
struct RequestWatch {
    request: PathBuf,
    /// The inotify descriptor watching the status file's directory.
    inotify: OwnedFd,
    /// The request file's name in that directory.
    name: Vec<u8>,
    /// The request file may have changed since it was last read: read it
    /// at the next look (the first look reads it).
    changed: bool,
    /// The request file's reads (open and read_to_string), for tests.
    reads: u64,
}

/// What the inotify watch reports of the request file.
const WATCHED: u32 = libc::IN_MOVED_TO | libc::IN_CLOSE_WRITE;

impl RequestWatch {
    /// The watch of `request`: refused if inotify cannot watch its
    /// directory.
    fn new(request: PathBuf) -> io::Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        let directory = request
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = request
            .file_name()
            .expect("a request file name")
            .as_bytes()
            .to_vec();
        // SAFETY: no pointers.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a descriptor inotify_init1 just returned, owned here alone.
        let inotify = unsafe { OwnedFd::from_raw_fd(fd) };
        let path = std::ffi::CString::new(directory.as_os_str().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // SAFETY: a valid descriptor and NUL-terminated path.
        if unsafe { libc::inotify_add_watch(fd, path.as_ptr(), WATCHED) } < 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(
                e.kind(),
                format!("inotify on {}: {e}", directory.display()),
            ));
        }
        Ok(Self {
            request,
            inotify,
            name,
            changed: true,
            reads: 0,
        })
    }

    /// Take what inotify queued: whether the request file was renamed into
    /// place or written, or the queue overflowed (anything may have).
    fn take_events(&mut self) -> io::Result<bool> {
        const HEADER: usize = std::mem::size_of::<libc::inotify_event>();
        // Room for a few events with names; aligned for inotify_event.
        #[repr(C, align(8))]
        struct Buffer([u8; 4096]);
        let mut buffer = Buffer([0; 4096]);
        let mut changed = false;
        loop {
            // SAFETY: reads into `buffer`, which outlives the call.
            let n = unsafe {
                libc::read(
                    self.inotify.as_raw_fd(),
                    buffer.0.as_mut_ptr().cast(),
                    buffer.0.len(),
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                return match e.kind() {
                    io::ErrorKind::WouldBlock => Ok(changed),
                    io::ErrorKind::Interrupted => continue,
                    _ => Err(e),
                };
            }
            let (n, mut at) = (n as usize, 0);
            while at + HEADER <= n {
                // SAFETY: the kernel wrote a whole event at `at`, aligned
                // (events are padded to the header's alignment).
                let event = unsafe { &*buffer.0.as_ptr().add(at).cast::<libc::inotify_event>() };
                let len = event.len as usize;
                let name = &buffer.0[at + HEADER..at + HEADER + len];
                let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(len)];
                changed |= event.mask & libc::IN_Q_OVERFLOW != 0
                    || (event.mask & WATCHED != 0 && name == self.name.as_slice());
                at += HEADER + len;
            }
        }
    }

    /// Look for a request: the request file's token if inotify says it
    /// changed since the last read (or at the first look), else none; with
    /// the file still open, for the caller to close once it acted on it.
    /// A missing file and an unwritten one (request_token) are none; one
    /// not UTF-8 is an error.
    fn look(&mut self) -> io::Result<Option<(String, std::fs::File)>> {
        use std::io::Read;
        // Before the file is read: a change after that read is the next
        // look's.
        self.changed |= self.take_events()?;
        if !std::mem::take(&mut self.changed) {
            return Ok(None);
        }
        self.reads += 1;
        let mut bytes = Vec::new();
        let file = match std::fs::File::open(&self.request)
            .and_then(|mut file| file.read_to_end(&mut bytes).map(|_| file))
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        match request_token(&bytes) {
            Ok(token) => Ok(token.map(|token| (token.to_owned(), file))),
            Err(e) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}: a snapshot request not UTF-8: {e}",
                    self.request.display()
                ),
            )),
        }
    }
}

/// The token the request file's `bytes` hold: none if they are empty or
/// only whitespace, as an in-place write leaves the file between its
/// truncation and its write (that write's close, IN_CLOSE_WRITE, makes the
/// writer read it again); malformed if they are not UTF-8.
fn request_token(bytes: &[u8]) -> Result<Option<&str>, std::str::Utf8Error> {
    let token = std::str::from_utf8(bytes)?.trim();
    Ok((!token.is_empty()).then_some(token))
}

/// The status writer: one thread per Status, on the housekeeping CPUs, that
/// watches the request file, tells the owners of each new request, collects
/// their answers and writes them into the status file. It blocks in poll(2)
/// on the request file's inotify descriptor, the answers' eventfd and its
/// stop eventfd, with a timeout only while it waits for a request's answers
/// (ANSWER_WAIT_NS); it never spins.
pub(crate) struct Writer {
    shared: Arc<Shared>,
    watch: RequestWatch,
    /// The latest requests, latest last: (number, token).
    tokens: VecDeque<(u64, String)>,
    /// Per owner, the request its latest collected answer answers.
    collected: Vec<u64>,
    /// The answers collected and not written yet: (owner, token, values).
    pending: Vec<(usize, String, [Value; 5])>,
    /// When the writer stops waiting for every running owner to answer the
    /// latest request (CLOCK_MONOTONIC ns); none once it wrote them or
    /// stopped waiting.
    deadline: Option<u64>,
    /// An answer to swap into a slot for the one it holds.
    spare: Box<Raw>,
    /// The answers collected that named a request older than the tokens
    /// kept, dropped unwritten.
    dropped: u64,
}

/// The status's read of the port's device counters (ntcp's
/// Port::device_counters), off the owners' drives.
pub type DeviceReader = Box<dyn Fn() -> io::Result<ntcp_io::DeviceCounters> + Send + Sync>;

/// The port's device counters read with `read`: None for a port without
/// them (ErrorKind::Unsupported), which the status leaves out rather than
/// telling 0; any other error the read's.
fn read_device(read: &DeviceReader) -> io::Result<Option<ntcp_io::DeviceCounters>> {
    match read() {
        Ok(device) => Ok(Some(device)),
        Err(e) if e.kind() == io::ErrorKind::Unsupported => Ok(None),
        Err(e) => Err(e),
    }
}

/// The port's shortages of `device` in a read of "port"'s "since_start",
/// none for a port without device counters; an unmeasured rx_missed is
/// null with its reason in "rx_missed_unmeasured". Its tx_nombuf is no
/// port's: each owner's "counters" hold their own (Backend::tx_nombuf).
fn put_device(read: &mut Map<String, Value>, device: Option<&ntcp_io::DeviceCounters>) {
    if let Some(ntcp_io::DeviceCounters {
        rx_nombuf,
        rx_missed,
        tx_nombuf: _,
    }) = device
    {
        read.insert("rx_nombuf".into(), (*rx_nombuf).into());
        match rx_missed {
            ntcp_io::Measurement::Measured(missed) => {
                read.insert("rx_missed".into(), (*missed).into());
            }
            ntcp_io::Measurement::Unmeasured(reason) => {
                read.insert("rx_missed".into(), Value::Null);
                read.insert("rx_missed_unmeasured".into(), reason.as_ref().into());
            }
        }
    }
}

impl Writer {
    /// Look at the request file (RequestWatch::look) at `now`: a token not
    /// the latest request's is a new request, which every owner answers.
    /// The request file is closed once the owners can see the request
    /// (inotify's IN_CLOSE_NOWRITE of it tells a watcher so).
    fn look(&mut self, now: u64) -> io::Result<()> {
        let Some((token, _file)) = self.watch.look()? else {
            return Ok(());
        };
        if self
            .tokens
            .back()
            .is_some_and(|(_, latest)| *latest == token)
        {
            return Ok(());
        }
        let seq = self.tokens.back().map_or(0, |&(seq, _)| seq) + 1;
        if self.tokens.len() == TOKENS_KEPT {
            self.tokens.pop_front();
        }
        self.tokens.push_back((seq, token));
        let running = self
            .shared
            .lock()
            .members
            .iter()
            .filter(|m| m.state == "running")
            .count();
        self.shared.late.store(false, Ordering::SeqCst);
        self.shared
            .outstanding
            .store(running as i64, Ordering::SeqCst);
        self.shared.requested.store(seq, Ordering::SeqCst);
        self.deadline = Some(now.saturating_add(ANSWER_WAIT_NS));
        #[cfg(test)]
        self.shared.hooks.requested();
        Ok(())
    }

    /// Take every slot's answer not collected yet, and name it as the
    /// status file does, off the owners.
    fn collect(&mut self) -> io::Result<()> {
        for owner in 0..self.collected.len() {
            let slot = &self.shared.slots[owner];
            if slot.answered.load(Ordering::SeqCst) <= self.collected[owner] {
                continue;
            }
            // The owner holds the slot at most for its swap.
            std::mem::swap(
                &mut *slot.raw.lock().unwrap_or_else(|e| e.into_inner()),
                &mut self.spare,
            );
            let raw = &mut *self.spare;
            self.collected[owner] = raw.seq;
            // An answer filled before the writer held the slot, put in at
            // the owner's next drive after more than TOKENS_KEPT requests:
            // dropped, as that drive left the owner to answer the latest.
            let Some((_, token)) = self.tokens.iter().find(|&&(seq, _)| seq == raw.seq) else {
                self.dropped += 1;
                continue;
            };
            let values = answer_values(raw, slot.cpu_ns()?);
            // A later answer of the owner's in place of one not written.
            self.pending.retain(|&(answered, ..)| answered != owner);
            self.pending.push((owner, token.clone(), values));
        }
        Ok(())
    }

    /// Write the collected answers if, at `now`, every running owner
    /// answered the latest request or the writer waits for them no more:
    /// whether it wrote. The port's device counters are read once for the
    /// write, with the state unlocked, into "port"'s "since_start"
    /// "snapshot" under the latest request's token. The state is locked to
    /// take them in and copy it, then released before the copy is
    /// serialized and written.
    fn flush(&mut self, now: u64) -> io::Result<bool> {
        let Some((seq, latest)) = self.tokens.back() else {
            return Ok(false);
        };
        let (seq, latest) = (*seq, latest.clone());
        let waited = self.deadline.is_none_or(|deadline| now >= deadline);
        if self.pending.is_empty() {
            if !waited || self.deadline.take().is_none() {
                return Ok(false);
            }
            #[cfg(test)]
            self.shared.hooks.waited();
            self.shared.late.store(true, Ordering::SeqCst);
            // An answer between the collect and `late` signalled nothing
            // (neither the last nor late), and the writer waits with no
            // timeout now: take it here, as every later answer signals.
            self.collect()?;
            if self.pending.is_empty() {
                return Ok(false);
            }
        }
        let answered = self
            .shared
            .lock()
            .members
            .iter()
            .zip(&self.collected)
            .all(|(member, &collected)| member.state != "running" || collected == seq);
        if !answered && !waited {
            return Ok(false);
        }
        // A port without device counters leaves them out of its read; a
        // read that failed fails the snapshot, and the writer with it (fail).
        let device = match &self.shared.device {
            Some(read) => Some(read_device(read).map_err(|e| {
                io::Error::new(e.kind(), format!("read the port's device counters: {e}"))
            })?),
            None => None,
        };
        let (version, value) = {
            let mut state = self.shared.lock();
            if let (Some(port), Some(device)) = (&mut state.port, &device) {
                let mut read = Map::new();
                read.insert("token".into(), latest.into());
                put_device(&mut read, device.as_ref());
                port.snapshot = Value::Object(read);
            }
            for (owner, token, [unix_us, counters, refusals, shim, poll_gap]) in
                self.pending.drain(..)
            {
                state.sync_fast_path_active(owner, &counters);
                state.members[owner].snapshot = json!({"token": token, "unix_us": unix_us,
                                                       "counters": counters,
                                                       "refusals": refusals, "shim": shim,
                                                       "poll_gap": poll_gap});
            }
            state.version += 1;
            (state.version, state.value())
        };
        #[cfg(test)]
        self.shared.hooks.stall();
        self.shared
            .publish(version, &value, &suffixed(&self.shared.path, ".tmp"))?;
        self.deadline = None;
        self.shared.late.store(true, Ordering::SeqCst);
        #[cfg(test)]
        self.shared.hooks.wrote();
        Ok(true)
    }

    /// One pass at `now`: look at the request file if `look`, collect,
    /// write if it is time; whether it wrote.
    pub(crate) fn step(&mut self, look: bool, now: u64) -> io::Result<bool> {
        if look {
            self.look(now)?;
        }
        self.collect()?;
        self.flush(now)
    }

    /// A writer that cannot answer: told on stderr, it aborts the process,
    /// as readers would wait for answers forever.
    fn fail(&self, e: io::Error) -> ! {
        crate::diagnose(
            &format!(
                "counter snapshot of {} (aborting)",
                self.shared.path.display()
            ),
            e,
        );
        std::process::abort()
    }

    /// Serve requests until `stop` is signalled; an error aborts the
    /// process (`fail`).
    fn run(mut self, stop: OwnedFd) {
        let mut look = true;
        loop {
            let now = crate::owner::monotonic_ns();
            match self.step(look, now) {
                Err(e) => self.fail(e),
                // Answers that came before `late` was set signalled nothing.
                Ok(true) => {
                    look = false;
                    continue;
                }
                Ok(false) => {}
            }
            let timeout = self.deadline.map_or(-1, |deadline| {
                let ns = deadline.saturating_sub(now);
                i32::try_from(ns.div_ceil(1_000_000)).unwrap_or(i32::MAX)
            });
            let mut fds = [
                self.watch.inotify.as_raw_fd(),
                self.shared.wake.as_raw_fd(),
                stop.as_raw_fd(),
            ]
            .map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            // SAFETY: polls the three descriptors of `fds`, which outlives
            // the call.
            if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) } < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    look = false;
                    continue;
                }
                self.fail(e);
            }
            if fds[2].revents != 0 {
                return;
            }
            if fds[1].revents != 0 {
                drain(&self.shared.wake);
            }
            look = fds[0].revents != 0;
        }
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
        header.insert(
            "fast_path".into(),
            json!({"supported": false, "active": false}),
        );
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let status = started(path.clone(), header, &[address, address]);
        let read =
            || -> Value { serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() };
        let first = read();
        assert_eq!(first["schema"], SCHEMA);
        assert_eq!(first["owners"], 2);
        assert_eq!(
            first["fast_path"],
            json!({"supported": false, "active": false})
        );
        assert_eq!(first["members"][1]["state"], "waiting");
        assert_eq!(first["members"][1]["address"], "10.0.0.1");
        assert_eq!(first["members"][1]["max_buffer_bytes"], Value::Null);
        assert_eq!(first["members"][1]["buffer_floor"], Value::Null);
        assert_eq!(first["members"][1]["buffers"], Value::Null);
        assert_eq!(first["members"][1]["rx_frame_budget"], Value::Null);
        assert!(first["members"][1].get("fast_path").is_none());
        let tso = ntcp_io::TcpSegmentationCapabilities {
            max_aggregate_len: 65535,
            max_segments: 64,
            max_wire_bytes: 72717,
            local_ip_mtu: 1500,
            allow_psh: false,
            allow_cwr: false,
        };
        status
            .running(
                1,
                1024,
                4096,
                tcp_segmentation(Some(tso)),
                json!({"window_scale": 1}),
                Some(11_775),
                true,
            )
            .unwrap();
        let after_one = read();
        assert_eq!(
            after_one["fast_path"],
            json!({"supported": true, "active": false})
        );
        assert!(after_one["members"][1].get("fast_path").is_none());
        status
            .running(
                0,
                2048,
                4096,
                tcp_segmentation(None),
                json!({"window_scale": 2}),
                None,
                false,
            )
            .unwrap();
        status.listening(1, vec![(80, 0), (22, 4096)]).unwrap();
        let second = read();
        assert_eq!(
            second["fast_path"],
            json!({"supported": false, "active": false})
        );
        assert_eq!(second["members"][1]["state"], "running");
        assert_eq!(second["members"][1]["max_buffer_bytes"], 4096);
        assert_eq!(second["members"][1]["buffer_floor"], 1024);
        assert_eq!(second["members"][0]["buffer_floor"], 2048);
        assert_eq!(second["members"][0]["max_buffer_bytes"], 4096);
        assert_eq!(second["members"][1]["buffers"], json!({"window_scale": 1}));
        assert_eq!(second["members"][0]["buffers"], json!({"window_scale": 2}));
        assert_eq!(
            second["members"][1]["tcp_segmentation"]["max_aggregate_len"],
            65535
        );
        assert_eq!(second["members"][0]["tcp_segmentation"], Value::Null);
        assert_eq!(second["members"][1]["rx_frame_budget"], 11_775);
        assert_eq!(second["members"][0]["rx_frame_budget"], Value::Null);
        assert_eq!(second["members"][1]["listening"], json!([22, 80]));
        assert_eq!(second["members"][0]["listening"], json!([]));
        assert_eq!(
            second["members"][1]["backlogs"],
            json!({"22": 4096, "80": 0})
        );
        assert_eq!(second["members"][0]["backlogs"], json!({}));
        let mut drops = ntcp::DropRecorder::new();
        for reason in [
            ntcp::DropReason::NoSocket,
            ntcp::DropReason::TcpReset,
            ntcp::DropReason::TcpReset,
        ] {
            drops.record(reason, 0, 60, || ntcp::DropSubject::Unknown);
        }
        let ntcp = ntcp_native::Counters {
            drops: drops.counts(),
            drop_events_lost: 21,
            handoffs_dropped: 3,
            listen_drops: 2,
            time_wait_connections: 5,
            time_wait_overflows: 4,
            segmented: 6,
            segmentation_refused: 1,
            redirected: 8,
            redirects_dropped: 9,
            retransmitted_segments: 10,
            dsack_received: 11,
            memory_throttled_writes: 12,
            buffer_bytes: 13,
            memory_pressure: true,
            memory_pressures: 14,
            memory_pressure_us: 15,
            memory_refused_opens: 16,
            memory_refused_growths: 17,
            ledger_split_refusals: 18,
            tcp_checksum_errors: 19,
            ip_header_errors: 20,
            rx_nombuf: 22,
            rx_missed: ntcp_io::Measurement::Measured(23),
            tx_nombuf: 24,
            autocorked: 25,
            out_segments: 26,
            prune_called: 27,
            rcv_pruned: 28,
            ofo_pruned: 29,
            rcv_collapsed: 30,
            rcv_queue_drops: 31,
            ofo_drops: 32,
            rx_frames_held: 33,
            rx_frames_copied: 34,
            rx_frames_collapsed: 35,
            ..Default::default()
        };
        let counts = crate::owner::Shim {
            events_per_wait: [5, 4, 0, 1, 2, 0, 3],
            empty_epoll_waits: 6,
            aborts: 8,
            wait_ns: 900,
            spin_ns: 400,
            clock_reads: 17,
            drives_flush: 12,
            drives_service: 13,
            received_per_drive: [10, 1, 0, 0, 1, 0, 1],
            send_locks: 14,
            receive_locks: 15,
            buffer_refusals: 16,
            readable_after_flush_only: 23,
            accepted_nodelay: 17,
            accepted_nagle: 18,
            connected_nodelay: 19,
            connected_nagle: 20,
            nodelay_calls: 21,
            nodelay_failures: 22,
            transmitted_per_flush_drive: [1, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3],
            transmitted_per_service_drive: [4, 1, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0],
            write_bytes: {
                let mut bytes = [0; crate::owner::WRITE_BYTE_BUCKETS];
                bytes[5] = 6;
                bytes[13] = 7;
                bytes[21] = 1;
                bytes
            },
            write_slices: [0, 8, 9, 0, 0, 0, 0, 1],
        };
        let mut finished_counters = counters(
            &ntcp,
            &ntcp_native::IcmpOutputCounters {
                echo_replies: 36,
                errors: 37,
                dropped: 38,
                unauthorized_routes: 39,
                unsent: 40,
                rate_limited_global: 41,
                rate_limited_host: 42,
            },
        );
        finished_counters["fast_path"] = json!({"active": true});
        status
            .finished(
                1,
                (
                    finished_counters,
                    refusals(crate::owner::Refusals {
                        emfile: 1,
                        enomem: 0,
                        eaddrnotavail: 2,
                    }),
                    shim(counts, 1000),
                    json!({"count": 7}),
                ),
            )
            .unwrap();
        let third = read();
        assert_eq!(
            third["fast_path"],
            json!({"supported": false, "active": true})
        );
        assert_eq!(third["members"][1]["state"], "finished");
        assert_eq!(third["members"][1]["listening"], json!([]));
        assert_eq!(third["members"][1]["backlogs"], json!({}));
        assert_eq!(third["members"][1]["counters"]["handoffs_dropped"], 3);
        assert_eq!(third["members"][1]["counters"]["listen_drops"], 2);
        assert_eq!(third["members"][1]["counters"]["listen_overflows"], 0);
        assert_eq!(third["members"][1]["counters"]["time_wait_connections"], 5);
        assert_eq!(third["members"][1]["counters"]["time_wait_overflows"], 4);
        assert_eq!(third["members"][1]["counters"]["segmented"], 6);
        assert_eq!(third["members"][1]["counters"]["segmentation_refused"], 1);
        assert_eq!(third["members"][1]["counters"]["redirected"], 8);
        assert_eq!(third["members"][1]["counters"]["redirects_dropped"], 9);
        assert_eq!(
            third["members"][1]["counters"]["retransmitted_segments"],
            10
        );
        assert_eq!(third["members"][1]["counters"]["dsack_received"], 11);
        assert_eq!(
            third["members"][1]["counters"]["memory_throttled_writes"],
            12
        );
        for (name, value) in [
            ("buffer_bytes", json!(13)),
            ("memory_pressure", json!(true)),
            ("memory_pressures", json!(14)),
            ("memory_pressure_us", json!(15)),
            ("memory_refused_opens", json!(16)),
            ("memory_refused_growths", json!(17)),
            ("ledger_split_refusals", json!(18)),
            ("tcp_checksum_errors", json!(19)),
            ("ip_header_errors", json!(20)),
            ("drop_events_lost", json!(21)),
            ("tx_nombuf", json!(24)),
            ("autocorked", json!(25)),
            ("out_segments", json!(26)),
            ("prune_called", json!(27)),
            ("rcv_pruned", json!(28)),
            ("ofo_pruned", json!(29)),
            ("rcv_collapsed", json!(30)),
            ("rcv_queue_drops", json!(31)),
            ("ofo_drops", json!(32)),
            ("rx_frames_held", json!(33)),
            ("rx_frames_copied", json!(34)),
            ("rx_frames_collapsed", json!(35)),
            ("icmp_echo_replies", json!(36)),
            ("icmp_errors", json!(37)),
            ("icmp_dropped", json!(38)),
            ("icmp_unauthorized_routes", json!(39)),
            ("icmp_unsent", json!(40)),
            ("icmp_rate_limited_global", json!(41)),
            ("icmp_rate_limited_host", json!(42)),
        ] {
            assert_eq!(third["members"][1]["counters"][name], value, "{name}");
        }
        // The port's shortages are a device read's (read_device), never
        // the owner's counters', though these held 22 and 23.
        for name in ["rx_nombuf", "rx_missed", "rx_missed_unmeasured"] {
            assert_eq!(third["members"][1]["counters"].get(name), None, "{name}");
        }
        // Every reason under its name, each reason once.
        let named = third["members"][1]["counters"]["drops"]
            .as_object()
            .unwrap();
        assert_eq!(named.len(), ntcp::DropReason::COUNT);
        assert_eq!(named["NO_SOCKET"], 1);
        assert_eq!(named["TCP_RESET"], 2);
        assert_eq!(named["TCP_CLOSE"], 0);
        assert_eq!(named.values().map(|v| v.as_u64().unwrap()).sum::<u64>(), 3);
        assert_eq!(third["members"][1]["counters"]["timeouts"], 0);
        assert_eq!(third["members"][1]["max_buffer_bytes"], 4096);
        assert_eq!(
            third["members"][1]["refusals"],
            json!({"emfile": 1, "enomem": 0, "eaddrnotavail": 2})
        );
        assert_eq!(third["members"][1]["buffer_floor"], 1024);
        assert_eq!(third["members"][1]["rx_frame_budget"], 11_775);
        let mut shim = third["members"][1]["shim"].clone();
        let histograms: Map<String, Value> = [
            "transmitted_per_flush_drive",
            "transmitted_per_service_drive",
            "write_bytes",
            "write_slices",
        ]
        .into_iter()
        .map(|name| {
            (
                name.to_owned(),
                shim.as_object_mut().unwrap().remove(name).unwrap(),
            )
        })
        .collect();
        assert_eq!(
            shim,
            json!({"epoll_waits": 15, "empty_epoll_waits": 6,
                   "events_per_wait": {"1": 5, "2": 4, "3": 0, "4": 1, "5-8": 2,
                                       "9-16": 0, "17+": 3},
                   "aborts": 8,
                   "wait_ns": 900, "spin_ns": 400, "clock_reads": 17,
                   "drives_flush": 12,
                   "drives_service": 13, "polls_empty": 10,
                   "received_per_drive": {"0": 10, "1": 1, "2-3": 0, "4-7": 0,
                                          "8-15": 1, "16-31": 0, "32-64": 1},
                   "send_buffer_locks": 14, "receive_buffer_locks": 15,
                   "buffer_refusals": 16, "readable_after_flush_only": 23,
                   "accepted_nodelay": 17,
                   "accepted_nagle": 18, "connected_nodelay": 19,
                   "connected_nagle": 20, "nodelay_calls": 21,
                   "nodelay_failures": 22, "run_ns": 1000})
        );
        assert_eq!(
            Value::Object(histograms),
            json!({"transmitted_per_flush_drive": {"0": 1, "1": 0, "2": 0, "3": 2, "4": 0,
                       "5": 0, "6": 0, "7": 0, "8": 0, "9-16": 0, "17-32": 0, "33-64": 0,
                       "65-128": 0, "129+": 3},
                   "transmitted_per_service_drive": {"0": 4, "1": 1, "2": 0, "3": 0, "4": 0,
                       "5": 0, "6": 0, "7": 0, "8": 0, "9-16": 5, "17-32": 0, "33-64": 0,
                       "65-128": 0, "129+": 0},
                   "write_bytes": {"0": 0, "1-1": 0, "2-3": 0, "4-7": 0, "8-15": 0,
                       "16-31": 6, "32-63": 0, "64-127": 0, "128-255": 0, "256-511": 0,
                       "512-1023": 0, "1024-2047": 0, "2048-4095": 0, "4096-8191": 7,
                       "8192-16383": 0, "16384-32767": 0, "32768-65535": 0,
                       "65536-131071": 0, "131072-262143": 0, "262144-524287": 0,
                       "524288-1048575": 0, "1048576+": 1},
                   "write_slices": {"0": 0, "1": 8, "2": 9, "3": 0, "4": 0, "5-8": 0,
                       "9-16": 0, "17+": 1}})
        );
        assert_eq!(third["members"][0]["counters"], Value::Null);
        assert_eq!(third["members"][1]["poll_gap"], json!({"count": 7}));
        assert_eq!(third["members"][0]["shim"], Value::Null);
        assert_eq!(third["members"][0]["poll_gap"], Value::Null);
        assert_eq!(third["members"][0]["snapshot"], Value::Null);
        std::fs::remove_file(&path).unwrap();
    }

    /// A status of owner threads at `addresses` with its writer started on
    /// the CPUs the test may run on.
    fn started(path: PathBuf, header: Map<String, Value>, addresses: &[Ipv4Addr]) -> Status {
        Status::new(path, header, addresses, &affinity_cpus().unwrap(), None).unwrap()
    }

    /// Request a snapshot of `status` with `token` as the harness does,
    /// renamed into place whole: a started writer's first look reads the
    /// request file with no event of it, and so can read a write in place
    /// truncated and not written yet (an empty request, which requests
    /// nothing until the write's close).
    fn request(status: &Status, token: &str) {
        let request = status.request_path();
        let staged = suffixed(&request, ".tmp");
        std::fs::write(&staged, token).unwrap();
        std::fs::rename(&staged, &request).unwrap();
    }

    /// One round of an unstarted writer and `answerer`: the writer looks
    /// at the request file, the owner answers what is due with what `fill`
    /// copies, the writer collects and writes.
    fn round(writer: &mut Writer, answerer: &mut Answerer, fill: impl FnOnce(&mut Raw)) {
        writer.step(true, 0).unwrap();
        if let Some(seq) = answerer.due() {
            assert!(answerer.answer(seq, fill));
        }
        writer.step(false, 0).unwrap();
    }

    #[test]
    fn owners_answer_each_snapshot_request_once() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-snapshot-{}.json",
            std::process::id()
        ));
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let (status, mut writer) =
            Status::unstarted(path.clone(), Map::new(), &[address, address], None).unwrap();
        let request = status.request_path();
        assert_eq!(
            request,
            PathBuf::from(format!("{}.snapshot", path.display()))
        );
        let read =
            || -> Value { serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() };
        let mut answerer = status.answerer(1).unwrap();
        let taken = std::cell::Cell::new(0);
        let take = |n: u64| {
            let taken = &taken;
            move |raw: &mut Raw| {
                taken.set(taken.get() + 1);
                raw.counters.handoffs_dropped = n;
                raw.shim.aborts = n;
                raw.poll_gap = crate::owner::PollGapRead::counted(n);
            }
        };
        // No request: nothing due, nothing answered.
        round(&mut writer, &mut answerer, take(1));
        assert_eq!(answerer.due(), None);
        assert_eq!(read()["members"][1]["snapshot"], Value::Null);
        std::fs::write(&request, "first\n").unwrap();
        round(&mut writer, &mut answerer, take(2));
        // The same token again is not answered again.
        std::fs::write(&request, "first").unwrap();
        round(&mut writer, &mut answerer, take(3));
        let snapshot = &read()["members"][1]["snapshot"];
        assert_eq!(snapshot["token"], "first");
        assert_eq!(snapshot["counters"]["handoffs_dropped"], 2);
        assert_eq!(snapshot["shim"]["aborts"], 2);
        assert_eq!(snapshot["poll_gap"]["count"], 2);
        assert_eq!(read()["members"][0]["snapshot"], Value::Null);
        std::fs::write(&request, "second").unwrap();
        round(&mut writer, &mut answerer, take(4));
        assert_eq!(read()["members"][1]["snapshot"]["token"], "second");
        assert_eq!(
            read()["members"][1]["snapshot"]["counters"]["handoffs_dropped"],
            4
        );
        assert_eq!(taken.get(), 2);
        // Empty, as a write in place leaves it truncated: nothing due, the
        // previous answer intact; a token written after is answered.
        std::fs::write(&request, "").unwrap();
        round(&mut writer, &mut answerer, take(5));
        assert_eq!(answerer.due(), None);
        assert_eq!(read()["members"][1]["snapshot"]["token"], "second");
        assert_eq!(
            read()["members"][1]["snapshot"]["counters"]["handoffs_dropped"],
            4
        );
        assert_eq!(taken.get(), 2);
        std::fs::write(&request, "third").unwrap();
        round(&mut writer, &mut answerer, take(6));
        assert_eq!(read()["members"][1]["snapshot"]["token"], "third");
        assert_eq!(
            read()["members"][1]["snapshot"]["counters"]["handoffs_dropped"],
            6
        );
        assert_eq!(taken.get(), 3);
        std::fs::remove_file(&request).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_request_written_in_place_is_answered_once_at_its_close() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-in-place-{}.json",
            std::process::id()
        ));
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let request = PathBuf::from(format!("{}.snapshot", path.display()));
        let read =
            || -> Value { serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() };
        let taken = std::cell::Cell::new(0);
        let take = |raw: &mut Raw| {
            taken.set(taken.get() + 1);
            raw.counters.handoffs_dropped = 7;
        };
        // Truncated (made empty) and held open, not written yet.
        let mut writing = std::fs::File::create(&request).unwrap();
        let (status, mut writer) =
            Status::unstarted(path.clone(), Map::new(), &[address], None).unwrap();
        let mut answerer = status.answerer(0).unwrap();
        // The first look reads it empty: nothing requested.
        round(&mut writer, &mut answerer, take);
        assert_eq!((answerer.due(), writer.watch.reads), (None, 1));
        assert_eq!(read()["members"][0]["snapshot"], Value::Null);
        // Written, not closed: no event the watch takes (IN_MODIFY is
        // not), so no read of a write that may not be whole.
        writing.write_all(b"token\n").unwrap();
        round(&mut writer, &mut answerer, take);
        assert_eq!((answerer.due(), writer.watch.reads), (None, 1));
        // Closed (IN_CLOSE_WRITE): read and answered.
        drop(writing);
        round(&mut writer, &mut answerer, take);
        assert_eq!(writer.watch.reads, 2);
        assert_eq!(read()["members"][0]["snapshot"]["token"], "token");
        assert_eq!(
            read()["members"][0]["snapshot"]["counters"]["handoffs_dropped"],
            7
        );
        // Once.
        round(&mut writer, &mut answerer, take);
        assert_eq!(
            (answerer.due(), writer.watch.reads, taken.get()),
            (None, 2, 1)
        );
        std::fs::remove_file(&request).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_request_is_unwritten_when_empty_and_malformed_when_not_utf8() {
        assert_eq!(request_token(b""), Ok(None));
        assert_eq!(request_token(b" \n\t\r\n"), Ok(None));
        assert_eq!(request_token(b"first\n"), Ok(Some("first")));
        assert_eq!(request_token(b" a b \n"), Ok(Some("a b")));
        assert!(request_token(b"\xff").is_err());
        // A multibyte character cut short is malformed too.
        assert!(request_token(b"token\xe2\x82").is_err());
    }

    #[test]
    fn a_look_reads_the_request_only_once_it_was_renamed_into_place_or_written() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-inotify-{}.json",
            std::process::id()
        ));
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let request = PathBuf::from(format!("{}.snapshot", path.display()));
        let token = |path: &Path| -> Value {
            serde_json::from_str::<Value>(&std::fs::read_to_string(path).unwrap()).unwrap()
                ["members"][0]["snapshot"]["token"]
                .clone()
        };
        let take = |_: &mut Raw| {};
        // A request made before the watch: the first look reads it.
        std::fs::write(&request, "early").unwrap();
        let (status, mut writer) =
            Status::unstarted(path.clone(), Map::new(), &[address], None).unwrap();
        let mut answerer = status.answerer(0).unwrap();
        round(&mut writer, &mut answerer, take);
        assert_eq!((token(&path), writer.watch.reads), (json!("early"), 1));
        // Nothing changed: no read, however many looks; the status file's
        // own rewrites (renamed into the same directory) are not the
        // request's.
        for i in 1..=5 {
            status.listening(0, vec![(7000 + i as u16, 1)]).unwrap();
            round(&mut writer, &mut answerer, take);
        }
        assert_eq!(writer.watch.reads, 1);
        // A path no look reads without an event: a directory in its place
        // (made without one, as removing the file is) would fail a read.
        std::fs::remove_file(&request).unwrap();
        std::fs::create_dir(&request).unwrap();
        round(&mut writer, &mut answerer, take);
        assert_eq!(writer.watch.reads, 1);
        std::fs::remove_dir(&request).unwrap();
        // Renamed into place, as the harness requests: read and answered.
        let staged = PathBuf::from(format!("{}.tmp", request.display()));
        std::fs::write(&staged, "renamed\n").unwrap();
        std::fs::rename(&staged, &request).unwrap();
        round(&mut writer, &mut answerer, take);
        assert_eq!((token(&path), writer.watch.reads), (json!("renamed"), 2));
        // Written in place: read once it is closed.
        std::fs::write(&request, "written").unwrap();
        round(&mut writer, &mut answerer, take);
        assert_eq!((token(&path), writer.watch.reads), (json!("written"), 3));
        round(&mut writer, &mut answerer, take);
        assert_eq!(writer.watch.reads, 3);
        std::fs::remove_file(&request).unwrap();
        std::fs::remove_file(&path).unwrap();
        // A directory inotify cannot watch (none) is refused.
        let missing = std::env::temp_dir().join(format!("ntcp-mux-no-dir-{}", std::process::id()));
        assert!(RequestWatch::new(missing.join("status.json.snapshot")).is_err());
    }

    /// The writer's snapshot writes and its stall (Hooks::stall), which a
    /// test arms.
    #[derive(Clone, Copy, Debug, Default)]
    pub(super) struct Events {
        requests: u64,
        writes: u64,
        armed: bool,
        stalled: bool,
    }

    /// What a test sees of the writer.
    #[derive(Default)]
    pub(super) struct Hooks {
        events: Mutex<Events>,
        changed: std::sync::Condvar,
        /// What a test runs where the writer stopped waiting (Hooks::waited).
        at_waited: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl Hooks {
        /// Where the writer released the state and has not serialized it:
        /// hold it there while a test armed the stall.
        pub(super) fn stall(&self) {
            let mut events = self.events.lock().unwrap();
            if events.armed {
                events.stalled = true;
                self.changed.notify_all();
                events = self.changed.wait_while(events, |e| e.armed).unwrap();
                events.stalled = false;
            }
        }

        /// Where the writer stopped waiting for a request's answers with
        /// none collected and has not set `late`: run what a test put there.
        pub(super) fn waited(&self) {
            if let Some(run) = self.at_waited.lock().unwrap().take() {
                run();
            }
        }

        /// The writer told the owners of a request.
        pub(super) fn requested(&self) {
            self.set(|e| e.requests += 1);
        }

        /// The writer wrote answers into the status file.
        pub(super) fn wrote(&self) {
            self.events.lock().unwrap().writes += 1;
            self.changed.notify_all();
        }

        fn set(&self, change: impl FnOnce(&mut Events)) {
            change(&mut self.events.lock().unwrap());
            self.changed.notify_all();
        }

        /// Wait until `done` holds of the events.
        fn wait(&self, done: impl Fn(&Events) -> bool) -> Events {
            *self
                .changed
                .wait_while(self.events.lock().unwrap(), |e| !done(e))
                .unwrap()
        }
    }

    /// Owner `owner` of `status` running, as its thread_init tells it.
    fn run(status: &Status, owner: usize) {
        status
            .running(owner, 0, 0, Value::Null, Value::Null, None, false)
            .unwrap();
    }

    #[test]
    fn an_owner_answers_and_starts_while_the_writer_is_stalled_mid_serialization() {
        let path =
            std::env::temp_dir().join(format!("ntcp-mux-status-stall-{}.json", std::process::id()));
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let read =
            || -> Value { serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() };
        let status = started(path.clone(), Map::new(), &[address, address]);
        let hooks = &status.shared.hooks;
        let (mut first, mut second) = (status.answerer(0).unwrap(), status.answerer(1).unwrap());
        run(&status, 0);
        hooks.set(|e| e.armed = true);
        request(&status, "one");
        // The writer tells the owners of the request; the only running
        // owner's answer wakes it, and it stalls in that answer's write.
        hooks.wait(|e| e.requests == 1);
        let seq = first.due().unwrap();
        assert!(first.answer(seq, |raw| raw.counters.handoffs_dropped = 1));
        hooks.wait(|e| e.stalled);
        // Owner 1 answers and starts while the writer holds that write:
        // its answer takes only its own slot, its start the state for a
        // moment and the rename lock, neither of which the writer holds.
        assert_eq!(second.due(), Some(seq));
        assert!(second.answer(seq, |raw| raw.counters.handoffs_dropped = 2));
        assert_eq!(second.due(), None);
        run(&status, 1);
        assert_eq!(read()["members"][1]["state"], "running");
        assert_eq!(read()["members"][1]["snapshot"], Value::Null);
        assert_eq!(hooks.wait(|_| true).writes, 0);
        hooks.set(|e| e.armed = false);
        // The stalled write, then owner 1's answer, which came before the
        // writer waited for no more and so is collected after that write.
        assert_eq!(hooks.wait(|e| e.writes == 2).writes, 2);
        let after = read();
        assert_eq!(after["members"][0]["snapshot"]["token"], "one");
        assert_eq!(
            after["members"][0]["snapshot"]["counters"]["handoffs_dropped"],
            1
        );
        assert_eq!(after["members"][1]["snapshot"]["token"], "one");
        assert_eq!(
            after["members"][1]["snapshot"]["counters"]["handoffs_dropped"],
            2
        );
        assert_eq!(after["members"][1]["state"], "running");
        drop(status);
        std::fs::remove_file(path.with_extension("json.snapshot")).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn an_owner_never_waits_for_its_slot_and_fills_its_answer_once() {
        let path =
            std::env::temp_dir().join(format!("ntcp-mux-status-slot-{}.json", std::process::id()));
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let (status, mut writer) =
            Status::unstarted(path.clone(), Map::new(), &[address], None).unwrap();
        let mut answerer = status.answerer(0).unwrap();
        std::fs::write(status.request_path(), "one").unwrap();
        writer.step(true, 0).unwrap();
        let seq = answerer.due().unwrap();
        let mut fills = 0;
        // The writer holds the slot: the answer does not wait, and stays
        // due.
        let held = status.shared.slots[0].raw.lock().unwrap();
        assert!(!answerer.answer(seq, |raw| {
            fills += 1;
            raw.counters.handoffs_dropped = 7;
        }));
        assert_eq!(answerer.due(), Some(seq));
        drop(held);
        // The next drive puts the answer filled before in, filling nothing.
        assert!(answerer.answer(seq, |_| fills += 1));
        assert_eq!((fills, answerer.due()), (1, None));
        assert!(writer.step(false, 0).unwrap());
        let value: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            value["members"][0]["snapshot"]["counters"]["handoffs_dropped"],
            7
        );
        std::fs::remove_file(status.request_path()).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn an_answer_put_in_after_its_token_went_is_dropped_and_counts_toward_no_request() {
        let path =
            std::env::temp_dir().join(format!("ntcp-mux-status-stale-{}.json", std::process::id()));
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let read =
            || -> Value { serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() };
        let (status, mut writer) =
            Status::unstarted(path.clone(), Map::new(), &[address, address], None).unwrap();
        let (mut first, mut second) = (status.answerer(0).unwrap(), status.answerer(1).unwrap());
        run(&status, 0);
        run(&status, 1);
        let shared = Arc::clone(&status.shared);
        let outstanding = || shared.outstanding.load(Ordering::SeqCst);
        let writes = || shared.hooks.wait(|_| true).writes;
        let signals = || {
            let mut signals = 0u64;
            // SAFETY: reads 8 bytes into `signals`; EAGAIN when there are none.
            let n = unsafe { libc::read(shared.wake.as_raw_fd(), (&raw mut signals).cast(), 8) };
            (n, signals)
        };
        std::fs::write(status.request_path(), "stale").unwrap();
        assert!(!writer.step(true, 0).unwrap());
        let stale = first.due().unwrap();
        // Owner 0 fills its answer while the writer holds its slot.
        let held = status.shared.slots[0].raw.lock().unwrap();
        let mut fills = 0;
        assert!(!first.answer(stale, |raw| {
            fills += 1;
            raw.counters.handoffs_dropped = 7;
        }));
        drop(held);
        // More requests than the writer keeps the tokens of, owner 0 making
        // no drive in them.
        for i in 1..=TOKENS_KEPT + 1 {
            std::fs::write(status.request_path(), format!("r{i}")).unwrap();
            assert!(!writer.step(true, 0).unwrap());
        }
        let latest = stale + TOKENS_KEPT as u64 + 1;
        assert_eq!(
            writer.tokens.front().unwrap().0,
            latest - TOKENS_KEPT as u64 + 1
        );
        assert_eq!((first.due(), outstanding()), (Some(latest), 2));
        // Owner 0's next drive puts the stale fill in, filling nothing: it
        // answers no request the writer counts, and leaves the latest due.
        assert!(first.answer(latest, |_| fills += 1));
        assert_eq!((fills, first.due(), outstanding()), (1, Some(latest), 2));
        assert_eq!(signals().0, -1);
        // The writer drops it: no error, nothing written.
        assert!(!writer.step(false, 0).unwrap());
        assert_eq!((writer.dropped, writer.collected[0]), (1, stale));
        assert!(writer.pending.is_empty());
        assert_eq!(writes(), 0);
        assert_eq!(read()["members"][0]["snapshot"], Value::Null);
        // Owner 0 answers the latest, then owner 1, whose answer is the
        // last and wakes the writer, which writes both.
        assert!(first.answer(latest, |raw| raw.counters.handoffs_dropped = 9));
        assert_eq!((first.due(), outstanding()), (None, 1));
        assert_eq!(signals().0, -1);
        assert!(second.answer(latest, |raw| raw.counters.handoffs_dropped = 11));
        assert_eq!((outstanding(), signals()), (0, (8, 1)));
        assert!(writer.step(false, 0).unwrap());
        assert_eq!((writes(), writer.dropped), (1, 1));
        let value = read();
        let token = format!("r{}", TOKENS_KEPT + 1);
        for (owner, n) in [(0, 9), (1, 11)] {
            let snapshot = &value["members"][owner]["snapshot"];
            assert_eq!(snapshot["token"], json!(token), "{owner}");
            assert_eq!(snapshot["counters"]["handoffs_dropped"], n, "{owner}");
        }
        std::fs::remove_file(status.request_path()).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn the_writer_writes_every_running_owners_answer_under_one_token_at_once() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-coalesce-{}.json",
            std::process::id()
        ));
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let read =
            || -> Value { serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() };
        let tokens = || -> Vec<Value> {
            let value = read();
            (0..3)
                .map(|i| value["members"][i]["snapshot"]["token"].clone())
                .collect()
        };
        let (status, mut writer) =
            Status::unstarted(path.clone(), Map::new(), &[address, address, address], None)
                .unwrap();
        let writes = || status.shared.hooks.wait(|_| true).writes;
        let mut answerers: Vec<Answerer> = (0..3).map(|i| status.answerer(i).unwrap()).collect();
        for owner in 0..3 {
            run(&status, owner);
        }
        let answer = |answerer: &mut Answerer, n: u64| {
            let seq = answerer.due().unwrap();
            assert!(answerer.answer(seq, |raw| raw.counters.handoffs_dropped = n));
        };
        // Two of three running owners answered: nothing written yet.
        std::fs::write(status.request_path(), "t").unwrap();
        assert!(!writer.step(true, 0).unwrap());
        answer(&mut answerers[0], 10);
        answer(&mut answerers[1], 11);
        assert!(!writer.step(false, ANSWER_WAIT_NS - 1).unwrap());
        assert_eq!(writes(), 0);
        assert_eq!(tokens(), [Value::Null, Value::Null, Value::Null]);
        // The third: one write of all three under the token.
        answer(&mut answerers[2], 12);
        assert!(writer.step(false, ANSWER_WAIT_NS - 1).unwrap());
        assert_eq!(writes(), 1);
        assert_eq!(tokens(), [json!("t"), json!("t"), json!("t")]);
        let counted: Vec<Value> = (0..3)
            .map(|i| read()["members"][i]["snapshot"]["counters"]["handoffs_dropped"].clone())
            .collect();
        assert_eq!(counted, [json!(10), json!(11), json!(12)]);
        // A straggler: the answers there are at the wait's end, then the
        // straggler's as it comes, which signals the writer.
        std::fs::write(status.request_path(), "u").unwrap();
        assert!(!writer.step(true, 1000).unwrap());
        answer(&mut answerers[0], 20);
        answer(&mut answerers[1], 21);
        assert!(!writer.step(false, 1000 + ANSWER_WAIT_NS - 1).unwrap());
        assert!(writer.step(false, 1000 + ANSWER_WAIT_NS).unwrap());
        assert_eq!(writes(), 2);
        assert_eq!(tokens(), [json!("u"), json!("u"), json!("t")]);
        drain(&status.shared.wake);
        answer(&mut answerers[2], 22);
        let mut signals = 0u64;
        // SAFETY: reads 8 bytes into `signals`.
        let n = unsafe { libc::read(status.shared.wake.as_raw_fd(), (&raw mut signals).cast(), 8) };
        assert_eq!((n, signals), (8, 1));
        assert!(writer.step(false, 1000 + ANSWER_WAIT_NS).unwrap());
        assert_eq!(writes(), 3);
        assert_eq!(tokens(), [json!("u"), json!("u"), json!("u")]);
        // A finished owner holds no answer up.
        status
            .finished(2, (json!({}), Value::Null, Value::Null, Value::Null))
            .unwrap();
        std::fs::write(status.request_path(), "v").unwrap();
        assert!(!writer.step(true, 0).unwrap());
        answer(&mut answerers[0], 30);
        answer(&mut answerers[1], 31);
        assert!(writer.step(false, 0).unwrap());
        assert_eq!(writes(), 4);
        assert_eq!(tokens(), [json!("v"), json!("v"), json!("u")]);
        std::fs::remove_file(status.request_path()).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    /// The writer reads the port's device counters once per write of
    /// answers, never for a step that writes none, and puts its rx_nombuf
    /// and rx_missed once into the port's "snapshot" under the latest
    /// request's token, none into an answer; each owner keeps its own
    /// tx_nombuf.
    #[test]
    fn every_write_reads_the_ports_shortages_once_for_all_its_answers() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-device-{}.json",
            std::process::id()
        ));
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let read =
            || -> Value { serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() };
        // The owner's tx_nombuf, and the port's shortages it does not hold.
        let shortages = |owner: usize| -> [Value; 3] {
            let counters = &read()["members"][owner]["snapshot"]["counters"];
            ["rx_nombuf", "rx_missed", "tx_nombuf"]
                .map(|name| counters.get(name).cloned().unwrap_or(Value::Null))
        };
        let port = || read()["port"]["since_start"].clone();
        let reads = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&reads);
        let device: DeviceReader = Box::new(move || {
            let n = counted.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(ntcp_io::DeviceCounters {
                rx_nombuf: 100 * n,
                rx_missed: ntcp_io::Measurement::Measured(1000 * n),
                tx_nombuf: 7,
            })
        });
        let (status, mut writer) = Status::unstarted(
            path.clone(),
            Map::new(),
            &[address, address, address],
            Some(device),
        )
        .unwrap();
        let mut answerers: Vec<Answerer> = (0..3).map(|i| status.answerer(i).unwrap()).collect();
        for owner in 0..3 {
            run(&status, owner);
        }
        // The owner's answer has the stack's counters: the port's at 0.
        let answer = |answerer: &mut Answerer, n: u64| {
            let seq = answerer.due().unwrap();
            assert!(answerer.answer(seq, |raw| raw.counters.tx_nombuf = n));
        };
        std::fs::write(status.request_path(), "t").unwrap();
        assert!(!writer.step(true, 0).unwrap());
        answer(&mut answerers[0], 10);
        answer(&mut answerers[1], 11);
        assert!(!writer.step(false, 0).unwrap());
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        answer(&mut answerers[2], 12);
        assert!(writer.step(false, 0).unwrap());
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        for (owner, own) in [(0, 10), (1, 11), (2, 12)] {
            assert_eq!(shortages(owner), [Value::Null, Value::Null, json!(own)]);
        }
        assert_eq!(
            port(),
            json!({"snapshot": {"token": "t", "rx_nombuf": 100, "rx_missed": 1000},
                   "finish": null})
        );
        // A straggler's write after the wait's: a read each.
        std::fs::write(status.request_path(), "u").unwrap();
        assert!(!writer.step(true, 0).unwrap());
        answer(&mut answerers[0], 20);
        answer(&mut answerers[1], 21);
        assert!(writer.step(false, ANSWER_WAIT_NS).unwrap());
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        assert_eq!(
            port()["snapshot"],
            json!({"token": "u", "rx_nombuf": 200, "rx_missed": 2000})
        );
        answer(&mut answerers[2], 22);
        assert!(writer.step(false, ANSWER_WAIT_NS).unwrap());
        assert_eq!(reads.load(Ordering::SeqCst), 3);
        assert_eq!(shortages(0), [Value::Null, Value::Null, json!(20)]);
        assert_eq!(shortages(1), [Value::Null, Value::Null, json!(21)]);
        assert_eq!(shortages(2), [Value::Null, Value::Null, json!(22)]);
        assert_eq!(
            port()["snapshot"],
            json!({"token": "u", "rx_nombuf": 300, "rx_missed": 3000})
        );
        std::fs::remove_file(status.request_path()).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    /// A status of one running owner whose port's device counters `device`
    /// reads, at `path`: the status, its writer and the owner's answerer.
    fn with_device(path: &Path, device: DeviceReader) -> (Status, Writer, Answerer) {
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let (status, writer) =
            Status::unstarted(path.to_owned(), Map::new(), &[address], Some(device)).unwrap();
        let answerer = status.answerer(0).unwrap();
        run(&status, 0);
        (status, writer, answerer)
    }

    /// Request `token` and answer it with an owner's tx_nombuf of 3: what
    /// the writer's step then returns.
    fn snapshot(status: &Status, writer: &mut Writer, answerer: &mut Answerer) -> io::Result<bool> {
        std::fs::write(status.request_path(), "t").unwrap();
        assert!(!writer.step(true, 0).unwrap());
        let seq = answerer.due().unwrap();
        assert!(answerer.answer(seq, |raw| raw.counters.tx_nombuf = 3));
        writer.step(false, 0)
    }

    /// The final counts of owner 0, its counters holding tx_nombuf 3.
    fn finish(status: &Status) -> io::Result<()> {
        let counters = json!({"tx_nombuf": 3});
        status.finished(0, (counters, Value::Null, Value::Null, Value::Null))
    }

    fn status_at(path: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// An owner's finish reads the port's device counters into the port's
    /// "finish", with the owner; its final counters keep its own tx_nombuf
    /// alone.
    #[test]
    fn a_finish_reads_the_ports_shortages_into_the_ports_finish() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-finish-device-{}.json",
            std::process::id()
        ));
        let (status, _writer, _answerer) = with_device(
            &path,
            Box::new(|| {
                Ok(ntcp_io::DeviceCounters {
                    rx_nombuf: 5,
                    rx_missed: ntcp_io::Measurement::Measured(7),
                    tx_nombuf: 99,
                })
            }),
        );
        assert_eq!(
            status_at(&path)["port"],
            json!({"since_start": {"snapshot": null, "finish": null}})
        );
        finish(&status).unwrap();
        let value = status_at(&path);
        let member = &value["members"][0];
        assert_eq!(member["state"], "finished");
        assert_eq!(member["counters"], json!({"tx_nombuf": 3}));
        assert_eq!(
            value["port"]["since_start"],
            json!({"snapshot": null, "finish": {"owner": 0, "rx_nombuf": 5, "rx_missed": 7}})
        );
        std::fs::remove_file(&path).unwrap();
    }

    /// A port that does not measure rx_missed (ntcp's Unmeasured: an mlx5
    /// port without its DevX q-counter): a snapshot's and a finish's read
    /// have it null with the reason, never 0, beside a measured rx_nombuf.
    #[test]
    fn an_unmeasured_rx_missed_is_null_with_its_reason() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-unmeasured-{}.json",
            std::process::id()
        ));
        let reason = "mlx5 PMD has no DevX q-counter on 0000:03:00.0";
        let (status, mut writer, mut answerer) = with_device(
            &path,
            Box::new(move || {
                Ok(ntcp_io::DeviceCounters {
                    rx_nombuf: 5,
                    rx_missed: ntcp_io::Measurement::Unmeasured(reason.into()),
                    tx_nombuf: 99,
                })
            }),
        );
        assert!(snapshot(&status, &mut writer, &mut answerer).unwrap());
        finish(&status).unwrap();
        let value = status_at(&path);
        assert_eq!(
            value["port"]["since_start"],
            json!({"snapshot": {"token": "t", "rx_nombuf": 5, "rx_missed": null,
                                "rx_missed_unmeasured": reason},
                   "finish": {"owner": 0, "rx_nombuf": 5, "rx_missed": null,
                              "rx_missed_unmeasured": reason}})
        );
        assert_eq!(value["members"][0]["counters"], json!({"tx_nombuf": 3}));
        std::fs::remove_file(status.request_path()).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    /// Where `key` is in `value`, by path ("a.b.0.c"), in document order.
    fn paths_of(value: &Value, key: &str) -> Vec<String> {
        fn walk(value: &Value, key: &str, at: &str, found: &mut Vec<String>) {
            let joined = |name: &str| {
                if at.is_empty() {
                    name.to_owned()
                } else {
                    format!("{at}.{name}")
                }
            };
            match value {
                Value::Object(map) => {
                    for (name, inner) in map {
                        if name == key {
                            found.push(at.to_owned());
                        }
                        walk(inner, key, &joined(name), found);
                    }
                }
                Value::Array(items) => {
                    for (i, inner) in items.iter().enumerate() {
                        walk(inner, key, &joined(&i.to_string()), found);
                    }
                }
                _ => {}
            }
        }
        let mut found = Vec::new();
        walk(value, key, "", &mut found);
        found
    }

    /// Two owners of a port whose device counters `device` reads, at
    /// `path`: both answer a snapshot ("w") and finish. The status file
    /// after the snapshot and after the finishes.
    fn two_owners_snapshot_and_finish(path: &Path, device: DeviceReader) -> [Value; 2] {
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let (status, mut writer) = Status::unstarted(
            path.to_owned(),
            Map::new(),
            &[address, address],
            Some(device),
        )
        .unwrap();
        let mut answerers: Vec<Answerer> = (0..2).map(|i| status.answerer(i).unwrap()).collect();
        for owner in 0..2 {
            run(&status, owner);
        }
        std::fs::write(status.request_path(), "w").unwrap();
        assert!(!writer.step(true, 0).unwrap());
        for (owner, answerer) in answerers.iter_mut().enumerate() {
            let seq = answerer.due().unwrap();
            assert!(answerer.answer(seq, |raw| raw.counters.tx_nombuf = 10 + owner as u64));
        }
        assert!(writer.step(false, 0).unwrap());
        let snapshot = status_at(path);
        for owner in 0..2 {
            let counters = json!({"tx_nombuf": 10 + owner});
            status
                .finished(owner, (counters, Value::Null, Value::Null, Value::Null))
                .unwrap();
        }
        let finished = status_at(path);
        std::fs::remove_file(status.request_path()).unwrap();
        std::fs::remove_file(path).unwrap();
        [snapshot, finished]
    }

    /// A port that reads its device counters: rx_nombuf and rx_missed are
    /// in the status once per read, the port's "since_start", never in an
    /// owner's counters (a snapshot's or final), where a copy per owner
    /// would be summed; every owner keeps its own tx_nombuf.
    #[test]
    fn the_ports_shortages_are_in_the_port_once_and_in_no_owner() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-port-once-{}.json",
            std::process::id()
        ));
        let reads = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&reads);
        let [snapshot, finished] = two_owners_snapshot_and_finish(
            &path,
            Box::new(move || {
                let n = counted.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(ntcp_io::DeviceCounters {
                    rx_nombuf: 100 * n,
                    rx_missed: ntcp_io::Measurement::Measured(1000 * n),
                    tx_nombuf: 99,
                })
            }),
        );
        // One read for the snapshot's write, one per finish.
        assert_eq!(reads.load(Ordering::SeqCst), 3);
        for name in ["rx_nombuf", "rx_missed"] {
            assert_eq!(
                paths_of(&snapshot, name),
                ["port.since_start.snapshot"],
                "{name}: {snapshot}"
            );
            assert_eq!(
                paths_of(&finished, name),
                ["port.since_start.finish", "port.since_start.snapshot"],
                "{name}: {finished}"
            );
        }
        assert_eq!(
            finished["port"]["since_start"],
            json!({"snapshot": {"token": "w", "rx_nombuf": 100, "rx_missed": 1000},
                   "finish": {"owner": 1, "rx_nombuf": 300, "rx_missed": 3000}})
        );
        assert_eq!(
            paths_of(&finished, "tx_nombuf"),
            [
                "members.0.counters",
                "members.0.snapshot.counters",
                "members.1.counters",
                "members.1.snapshot.counters"
            ]
        );
        for owner in 0..2 {
            let member = &finished["members"][owner];
            assert_eq!(member["counters"]["tx_nombuf"], 10 + owner, "{owner}");
            assert_eq!(
                member["snapshot"]["counters"]["tx_nombuf"],
                10 + owner,
                "{owner}"
            );
        }
    }

    /// A port without device counters (ErrorKind::Unsupported): rx_nombuf
    /// and rx_missed are nowhere in the status, never 0, the port's reads
    /// holding their token and owner alone.
    #[test]
    fn a_port_without_device_counters_has_its_shortages_nowhere() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-port-unsupported-{}.json",
            std::process::id()
        ));
        let [snapshot, finished] = two_owners_snapshot_and_finish(
            &path,
            Box::new(|| {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "no device counters",
                ))
            }),
        );
        for value in [&snapshot, &finished] {
            for name in ["rx_nombuf", "rx_missed", "device_counters_error"] {
                assert_eq!(
                    paths_of(value, name),
                    Vec::<String>::new(),
                    "{name}: {value}"
                );
            }
        }
        assert_eq!(
            finished["port"]["since_start"],
            json!({"snapshot": {"token": "w"}, "finish": {"owner": 1}})
        );
    }

    /// A finish's failed device read stays in the port's "finish" with its
    /// owner through a later finish's read.
    #[test]
    fn a_finishs_device_error_stays_through_later_finishes() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-finish-error-kept-{}.json",
            std::process::id()
        ));
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let reads = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&reads);
        let device: DeviceReader = Box::new(move || {
            if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(io::Error::from_raw_os_error(libc::EIO))
            } else {
                Ok(ntcp_io::DeviceCounters {
                    rx_nombuf: 5,
                    rx_missed: ntcp_io::Measurement::Measured(7),
                    tx_nombuf: 0,
                })
            }
        });
        let (status, _writer) =
            Status::unstarted(path.clone(), Map::new(), &[address, address], Some(device)).unwrap();
        for owner in 0..2 {
            run(&status, owner);
        }
        for owner in 0..2 {
            status
                .finished(owner, (json!({}), Value::Null, Value::Null, Value::Null))
                .unwrap();
        }
        assert_eq!(
            status_at(&path)["port"]["since_start"]["finish"],
            json!({"owner": 1, "rx_nombuf": 5, "rx_missed": 7,
                   "device_counters_error": {
                       "owner": 0,
                       "error": io::Error::from_raw_os_error(libc::EIO).to_string()}})
        );
        std::fs::remove_file(&path).unwrap();
    }

    /// A port without device counters (ErrorKind::Unsupported, ntcp's
    /// PacketIo default) leaves rx_nombuf and rx_missed out of a snapshot
    /// and of the final counters, never 0, and fails neither.
    #[test]
    fn a_port_without_device_counters_leaves_them_out_and_fails_nothing() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-unsupported-{}.json",
            std::process::id()
        ));
        let reads = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&reads);
        let (status, mut writer, mut answerer) = with_device(
            &path,
            Box::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "no device counters",
                ))
            }),
        );
        assert!(snapshot(&status, &mut writer, &mut answerer).unwrap());
        let value = status_at(&path);
        let counters = &value["members"][0]["snapshot"]["counters"];
        assert_eq!(counters["tx_nombuf"], 3);
        for name in ["rx_nombuf", "rx_missed", "device_counters_error"] {
            assert_eq!(counters.get(name), None, "{name}: {counters}");
        }
        assert_eq!(
            value["port"]["since_start"],
            json!({"snapshot": {"token": "t"}, "finish": null})
        );
        finish(&status).unwrap();
        let value = status_at(&path);
        assert_eq!(value["members"][0]["counters"], json!({"tx_nombuf": 3}));
        assert_eq!(
            value["port"]["since_start"],
            json!({"snapshot": {"token": "t"}, "finish": {"owner": 0}})
        );
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        std::fs::remove_file(status.request_path()).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    /// A device read that failed fails the snapshot: the writer's step
    /// returns its error (Writer::run aborts the process on it) and writes
    /// no answer. At a finish it is recorded in the port's "finish" as
    /// "device_counters_error" with the owner, without rx_nombuf and
    /// rx_missed, and the finish goes on: ntcp_mux_thread_fini returns what
    /// it would have.
    #[test]
    fn a_failed_device_read_fails_the_snapshot_and_is_recorded_at_the_finish() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-device-error-{}.json",
            std::process::id()
        ));
        let (status, mut writer, mut answerer) = with_device(
            &path,
            Box::new(|| Err(io::Error::from_raw_os_error(libc::EIO))),
        );
        let e = snapshot(&status, &mut writer, &mut answerer).unwrap_err();
        assert_eq!(e.raw_os_error(), None);
        assert_eq!(e.kind(), io::Error::from_raw_os_error(libc::EIO).kind());
        assert!(
            e.to_string()
                .starts_with("read the port's device counters: "),
            "{e}"
        );
        assert_eq!(status_at(&path)["members"][0]["snapshot"], Value::Null);
        assert_eq!(
            status_at(&path)["port"]["since_start"]["snapshot"],
            Value::Null
        );
        finish(&status).unwrap();
        let value = status_at(&path);
        let member = &value["members"][0];
        assert_eq!(member["state"], "finished");
        assert_eq!(member["counters"], json!({"tx_nombuf": 3}));
        assert_eq!(
            value["port"]["since_start"],
            json!({"snapshot": null,
                   "finish": {"owner": 0, "device_counters_error": {
                       "owner": 0,
                       "error": io::Error::from_raw_os_error(libc::EIO).to_string()}}})
        );
        std::fs::remove_file(status.request_path()).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn an_answer_as_the_writer_stops_waiting_is_written_though_it_signalled_nothing() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-waited-{}.json",
            std::process::id()
        ));
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let read =
            || -> Value { serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() };
        let (status, mut writer) =
            Status::unstarted(path.clone(), Map::new(), &[address, address], None).unwrap();
        let mut first = status.answerer(0).unwrap();
        run(&status, 0);
        run(&status, 1);
        std::fs::write(status.request_path(), "w").unwrap();
        assert!(!writer.step(true, 0).unwrap());
        // Neither running owner answered in the wait. Owner 0 answers as
        // the writer stops waiting, after its collect and before it sets
        // `late`: not the last answer, nor a late one, so no signal.
        let seq = first.due().unwrap();
        *status.shared.hooks.at_waited.lock().unwrap() = Some(Box::new(move || {
            assert!(first.answer(seq, |raw| raw.counters.handoffs_dropped = 5));
        }));
        // The writer writes it in the same pass: it would wait with no
        // timeout after it, for a signal that never comes.
        assert!(writer.step(false, ANSWER_WAIT_NS).unwrap());
        let mut signals = 0u64;
        // SAFETY: reads 8 bytes into `signals`.
        let n = unsafe { libc::read(status.shared.wake.as_raw_fd(), (&raw mut signals).cast(), 8) };
        assert_eq!(n, -1);
        assert_eq!(status.shared.hooks.wait(|_| true).writes, 1);
        let value = read();
        assert_eq!(value["members"][0]["snapshot"]["token"], "w");
        assert_eq!(
            value["members"][0]["snapshot"]["counters"]["handoffs_dropped"],
            5
        );
        assert_eq!(value["members"][1]["snapshot"], Value::Null);
        std::fs::remove_file(status.request_path()).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_threaded_writer_writes_an_answer_and_reads_the_owners_cpu_clock() {
        let path = std::env::temp_dir().join(format!(
            "ntcp-mux-status-thread-{}.json",
            std::process::id()
        ));
        let address: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let status = started(path.clone(), Map::new(), &[address]);
        let mut answerer = status.answerer(0).unwrap();
        run(&status, 0);
        request(&status, "one");
        status.shared.hooks.wait(|e| e.requests == 1);
        let seq = answerer.due().unwrap();
        let before = crate::owner::thread_cpu_ns();
        assert!(answerer.answer(seq, |_| {}));
        status.shared.hooks.wait(|e| e.writes == 1);
        let after = crate::owner::thread_cpu_ns();
        let value: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let snapshot = &value["members"][0]["snapshot"];
        assert_eq!(snapshot["token"], "one");
        // This thread's CPU clock, read by the writer once it collected.
        let run_ns = snapshot["shim"]["run_ns"].as_u64().unwrap();
        assert!(
            (before..=after).contains(&run_ns),
            "{before} {run_ns} {after}"
        );
        assert_eq!(snapshot["poll_gap"]["snapshot_copy_count"], 0);
        drop(status);
        std::fs::remove_file(path.with_extension("json.snapshot")).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    /// "build" names the x86 target features the shim's Rust was compiled
    /// with, and, in a DPDK build, ntcp-io-dpdk's shim.c's build info
    /// verbatim: Some, as Cargo.toml enables ntcp-io-dpdk's "native".
    #[test]
    fn build_names_the_rust_target_features_and_the_c_shims_build_info() {
        let build = build();
        eprintln!("build: {build}");
        assert_eq!(
            build["rust_target_features"],
            json!({"sse4.2": cfg!(target_feature = "sse4.2"),
                   "avx2": cfg!(target_feature = "avx2"),
                   "avx512f": cfg!(target_feature = "avx512f"),
                   "avx512bw": cfg!(target_feature = "avx512bw"),
                   "avx512vl": cfg!(target_feature = "avx512vl"),
                   "bmi2": cfg!(target_feature = "bmi2")})
        );
        #[cfg(feature = "dpdk")]
        {
            let info = ntcp_io_dpdk::shim_build_info();
            assert!(info.is_some(), "a DPDK build's shim.c build info is None");
            assert_eq!(build["c_shim_build_info"], info.unwrap());
            assert!(info.unwrap().starts_with("optimized="), "{info:?}");
            assert_eq!(build.get("c_shim_build_info_unread"), None);
        }
        #[cfg(not(feature = "dpdk"))]
        {
            assert_eq!(build["c_shim_build_info"], "unread");
            assert!(build["c_shim_build_info_unread"].is_string());
        }
    }

    #[test]
    fn buffers_name_each_directions_sizes_and_the_scale_the_receive_max_offers() {
        let sizes = |min, initial, max| ntcp::BufferSizes { min, initial, max };
        let memory = ntcp::BufferMemory {
            low: 1,
            pressure: 2,
            high: 3,
        };
        let tuned = ntcp::Buffers {
            send: sizes(4096, 65536, 4 << 20),
            receive: sizes(4096, 65536, 32 << 20),
            memory,
        };
        assert_eq!(
            buffers(tuned),
            json!({"send": {"min": 4096, "initial": 65536, "max": 4194304, "tuned": true},
                   "receive": {"min": 4096, "initial": 65536, "max": 33554432,
                               "tuned": true},
                   "window_scale": 10})
        );
        let fixed = ntcp::Buffers {
            send: sizes(4096, 65536, 65536),
            receive: sizes(4096, 65536, 65536),
            ..tuned
        };
        assert_eq!(buffers(fixed)["send"]["tuned"], false);
        assert_eq!(buffers(fixed)["receive"]["tuned"], false);
        assert_eq!(buffers(fixed)["window_scale"], 1);
        for (max, shift) in [
            (1, 0),
            (65535, 0),
            (65536, 1),
            (131070, 1),
            (131071, 2),
            ((32 << 20) - 1, 10),
            (65535 << 14, 14),
            (usize::MAX, 14),
        ] {
            assert_eq!(window_scale(max), shift, "{max}");
        }
    }

    #[test]
    fn checksum_offload_names_the_request_and_each_direction() {
        assert_eq!(
            checksum_offload(true, true, false),
            json!({"requested": true, "rx": true, "tx": false})
        );
        assert_eq!(
            checksum_offload(false, false, false),
            json!({"requested": false, "rx": false, "tx": false})
        );
    }

    #[test]
    fn tx_names_each_burst_and_flush_count_and_carries_every_bin() {
        let mut accepted_per_burst = [0; crate::engine::TX_BURST_BINS];
        // Two refused, one of 5 of 8, three of 32, one of 7.
        accepted_per_burst[0] = 2;
        accepted_per_burst[5] = 1;
        accepted_per_burst[7] = 1;
        accepted_per_burst[32] = 3;
        let bursts = crate::engine::TxBursts {
            bursts: 7,
            packets: 5 + 7 + 3 * 32,
            nonempty_flushes: 4,
            empty_flushes: 9,
            partial_bursts: 1,
            unaccepted_packets: 2 * 6 + 3,
            cleanup_polls: 11,
            descriptor_status_polls: 13,
            accepted_per_burst,
        };
        let value = tx(&crate::engine::TxExternal {
            port: 0,
            queue: 1,
            packets: 17,
            zero_copy: true,
            copied: Default::default(),
            bursts,
        });
        let mut bins = vec![0u64; 33];
        bins[0] = 2;
        bins[5] = 1;
        bins[7] = 1;
        bins[32] = 3;
        assert_eq!(
            value,
            json!({
                "zero_copy": true,
                "external": 17,
                "copied": {
                    "head_room": {"packets": 0, "bytes": 0},
                    "segment_limit": {"packets": 0, "bytes": 0},
                    "not_dma_backed": {"packets": 0, "bytes": 0},
                },
                "flush_attempts": 13,
                "empty_flushes": 9,
                "burst_calls": 7,
                "packets_offered": 108 + 15,
                "packets_accepted": 108,
                "accepted_per_burst": bins,
                "partial_bursts": 1,
                "zero_bursts": 2,
                "completion_cleanup_calls": 11,
                "completion_descriptor_status_calls": 13,
            })
        );
        // The sums the harness checks.
        let hist: Vec<u64> = serde_json::from_value(value["accepted_per_burst"].clone()).unwrap();
        assert_eq!(hist.iter().sum::<u64>(), value["burst_calls"]);
        let weighted: u64 = hist.iter().enumerate().map(|(n, c)| n as u64 * c).sum();
        assert_eq!(weighted, value["packets_accepted"]);
        // A cumulative sum wraps, as the counts do.
        let wrapped = tx(&crate::engine::TxExternal {
            bursts: crate::engine::TxBursts {
                packets: u64::MAX,
                unaccepted_packets: 2,
                ..bursts
            },
            port: 0,
            queue: 1,
            packets: 0,
            zero_copy: false,
            copied: Default::default(),
        });
        assert_eq!(wrapped["packets_offered"], 1);
    }

    /// Each copy-refusal reason under its own name, its packets and their
    /// payload bytes apart: a queue that sends every payload by extbuf
    /// counts none, one that copied a known set counts exactly it.
    #[test]
    fn tx_names_each_copy_refusal_reason_with_its_packets_and_payload_bytes() {
        let queue = |copied| crate::engine::TxExternal {
            port: 0,
            queue: 1,
            packets: 40,
            zero_copy: true,
            copied,
            bursts: crate::engine::TxBursts {
                bursts: 0,
                packets: 0,
                nonempty_flushes: 0,
                empty_flushes: 0,
                partial_bursts: 0,
                unaccepted_packets: 0,
                cleanup_polls: 0,
                descriptor_status_polls: 0,
                accepted_per_burst: [0; crate::engine::TX_BURST_BINS],
            },
        };
        let reasons = |value: &Value| {
            ["head_room", "segment_limit", "not_dma_backed"]
                .map(|r| ["packets", "bytes"].map(|n| value["copied"][r][n].as_u64().unwrap()))
        };
        // All external: nothing copied, every count present as 0.
        let all_external = tx(&queue(Default::default()));
        assert_eq!(reasons(&all_external), [[0, 0]; 3]);
        // Three 1448-byte segments with a header past the head mbuf's room,
        // two of 9 non-adjacent 1000-byte chunk ranges (over the segment
        // limit of 8) and five 300-byte heap payloads.
        let copied = |packets, payload| crate::engine::TxCopied {
            packets,
            bytes: packets * payload,
        };
        let refused = tx(&queue(crate::engine::TxCopyRefusals {
            head_room: copied(3, 1448),
            segment_limit: copied(2, 9 * 1000),
            not_dma_backed: copied(5, 300),
        }));
        assert_eq!(reasons(&refused), [[3, 4344], [2, 18000], [5, 1500]]);
        assert_eq!(
            refused["copied"],
            json!({
                "head_room": {"packets": 3, "bytes": 4344},
                "segment_limit": {"packets": 2, "bytes": 18000},
                "not_dma_backed": {"packets": 5, "bytes": 1500},
            })
        );
        // The packets sent by extbuf stay apart.
        assert_eq!(refused["external"], 40);
    }

    #[test]
    fn take_counters_exports_fast_path_stats() {
        struct StatsEngine {
            supported: bool,
            active_flows: usize,
            stats: ntcp_native::FastPathStats,
        }
        impl crate::engine::Engine for StatsEngine {
            fn connect_with(
                &mut self,
                _: std::net::SocketAddr,
                _: ntcp_native::ConnectOptions,
            ) -> ntcp_native::Result<ntcp_native::ConnId> {
                unimplemented!()
            }
            fn listen(&mut self, _: u16, _: usize) -> ntcp_native::Result<ntcp_native::ListenerId> {
                unimplemented!()
            }
            fn accept(
                &mut self,
                _: ntcp_native::ListenerId,
            ) -> ntcp_native::Result<ntcp_native::ConnId> {
                unimplemented!()
            }
            fn close_listener(&mut self, _: ntcp_native::ListenerId) -> ntcp_native::Result<()> {
                unimplemented!()
            }
            fn try_read(
                &mut self,
                _: ntcp_native::ConnId,
                _: &mut [u8],
            ) -> ntcp_native::Result<ntcp_native::ReadOutcome> {
                unimplemented!()
            }
            fn try_read_len(
                &mut self,
                _: ntcp_native::ConnId,
                _: &mut [u8],
            ) -> ntcp_native::Result<usize> {
                unimplemented!()
            }
            fn try_write(
                &mut self,
                _: ntcp_native::ConnId,
                _: &[u8],
            ) -> ntcp_native::Result<usize> {
                unimplemented!()
            }
            fn write_turn(
                &mut self,
                _: ntcp_native::ConnId,
                _: &[u8],
                _: bool,
                _: crate::engine::Clock,
                _: &mut crate::engine::WriteTurn,
            ) -> crate::engine::TurnStatus {
                unimplemented!()
            }
            fn try_write_with(
                &mut self,
                _: ntcp_native::ConnId,
                _: &[u8],
                _: ntcp_native::WriteOptions,
            ) -> ntcp_native::Result<ntcp_native::WriteReceipt> {
                unimplemented!()
            }
            fn try_write_vectored(
                &mut self,
                _: ntcp_native::ConnId,
                _: &[std::io::IoSlice<'_>],
            ) -> ntcp_native::Result<ntcp_native::WriteReceipt> {
                unimplemented!()
            }
            fn drain_timestamps(
                &mut self,
                _: &mut [ntcp_native::TimestampEvent],
            ) -> ntcp_native::DrainReport {
                unimplemented!()
            }
            fn read_device_clock(&self) -> Option<io::Result<u64>> {
                None
            }
            fn rx_timestamps(&self) -> Option<io::Result<crate::engine::RxTimestamps>> {
                None
            }
            fn tx_external(&self) -> Option<crate::engine::TxExternal> {
                None
            }
            fn shutdown_write(&mut self, _: ntcp_native::ConnId) -> ntcp_native::Result<()> {
                unimplemented!()
            }
            fn close(&mut self, _: ntcp_native::ConnId) -> ntcp_native::Result<()> {
                unimplemented!()
            }
            fn abort(&mut self, _: ntcp_native::ConnId) -> ntcp_native::Result<()> {
                unimplemented!()
            }
            fn set_nodelay(&mut self, _: ntcp_native::ConnId, _: bool) -> ntcp_native::Result<()> {
                unimplemented!()
            }
            fn set_send_buffer(
                &mut self,
                _: ntcp_native::ConnId,
                _: usize,
            ) -> ntcp_native::Result<()> {
                unimplemented!()
            }
            fn set_receive_buffer(
                &mut self,
                _: ntcp_native::ConnId,
                _: usize,
            ) -> ntcp_native::Result<()> {
                unimplemented!()
            }
            fn set_listener_send_buffer(
                &mut self,
                _: ntcp_native::ListenerId,
                _: usize,
            ) -> ntcp_native::Result<()> {
                unimplemented!()
            }
            fn set_listener_receive_buffer(
                &mut self,
                _: ntcp_native::ListenerId,
                _: usize,
            ) -> ntcp_native::Result<()> {
                unimplemented!()
            }
            fn buffer_capacities(
                &self,
                _: ntcp_native::ConnId,
            ) -> ntcp_native::Result<(usize, usize)> {
                unimplemented!()
            }
            fn listener_buffer_capacities(
                &self,
                _: ntcp_native::ListenerId,
            ) -> ntcp_native::Result<(usize, usize)> {
                unimplemented!()
            }
            fn connection_info(
                &self,
                _: ntcp_native::ConnId,
            ) -> ntcp_native::Result<ntcp_native::ConnectionInfo> {
                unimplemented!()
            }
            fn transport_info(
                &self,
                _: ntcp_native::ConnId,
            ) -> ntcp_native::Result<ntcp::TransportInfo> {
                unimplemented!()
            }
            fn connection_fast_path_state(
                &self,
                _: ntcp_native::ConnId,
            ) -> ntcp_native::Result<ntcp_native::FastPathConnState> {
                unimplemented!()
            }
            fn send_progress(
                &self,
                _: ntcp_native::ConnId,
            ) -> ntcp_native::Result<ntcp::SendProgress> {
                unimplemented!()
            }
            fn readiness(
                &mut self,
                _: ntcp_native::ConnId,
            ) -> ntcp_native::Result<ntcp_native::Readiness> {
                unimplemented!()
            }
            fn acceptable(&self, _: ntcp_native::ListenerId) -> ntcp_native::Result<bool> {
                unimplemented!()
            }
            fn drive(
                &mut self,
                _: u64,
                _: ntcp_native::WorkBudget,
            ) -> ntcp_native::Result<ntcp_native::DriveReport> {
                unimplemented!()
            }
            fn push(
                &mut self,
                _: ntcp_native::ConnId,
                _: u64,
            ) -> ntcp_native::Result<ntcp_native::PushReport> {
                unimplemented!()
            }
            fn next_deadline(&self) -> Option<u64> {
                None
            }
            fn bind_record(
                &mut self,
                _: ntcp_native::ConnId,
                _: ntcp_native::RecordKey,
            ) -> ntcp_native::Result<()> {
                unimplemented!()
            }
            fn drain_record_events(
                &mut self,
                _: &mut [ntcp_native::Event<ntcp_native::RecordTarget>],
            ) -> ntcp_native::DrainReport {
                unimplemented!()
            }
            fn is_stopped(&self) -> bool {
                false
            }
            fn failure(&self) -> Option<String> {
                None
            }
            fn wait_fd(&self) -> Option<std::os::fd::RawFd> {
                None
            }
            fn stack_counters(&self) -> ntcp_native::Counters {
                ntcp_native::Counters::default()
            }
            fn icmp_counters(&self) -> ntcp_native::IcmpOutputCounters {
                ntcp_native::IcmpOutputCounters::default()
            }
            fn set_wake_fd(&mut self, _: std::os::fd::OwnedFd) -> ntcp_native::Result<()> {
                Ok(())
            }
            fn fast_path_supported(&self) -> bool {
                self.supported
            }
            fn fast_path_active_flows(&self) -> usize {
                self.active_flows
            }
            fn fast_path_stats(&self) -> ntcp_native::FastPathStats {
                self.stats
            }
        }

        let mut stats = ntcp_native::FastPathStats {
            retx_ring_evictions: 3,
            pto_promotions: 5,
            delack_promotions: 7,
            fast_immediate_acks: 9,
            flow_marks_installed: 11,
            flow_mark_failures: 1,
            rx_native_non_fast: 13,
            rx_slot_fallback: 2,
            tx_payload_too_large: 4,
            tx_egress_not_ready: 6,
            tx_slow_queue_busy: 8,
            tx_ring_would_block: 10,
            tx_retx_ring_full: 12,
            retx_ring_slots: 512,
            retx_ring_peak_slots: 4096,
            retx_ring_live: 19,
            chunk_retx_live: 21,
            tx_fast_writes: 250,
            tx_fast_wire_packets: 100,
            active_flows: 2,
            sync_pending_flows: 1,
            graduations: 9,
            ..Default::default()
        };
        stats.rx_fallbacks[ntcp_native::FastPathRxFallbackReason::SeqOutOfOrder.index()] = 14;
        stats.tx_fallbacks[ntcp_native::FastPathTxFallbackReason::CwndOrWindowLimited.index()] = 15;
        stats.exits[ntcp_native::FastPathExitReason::PtoPromotion.index()] = 4;
        stats.exits[ntcp_native::FastPathExitReason::ConnectionClosed.index()] = 3;
        stats.graduate_rejects
            [ntcp_native::FastPathGraduateRejectReason::WindowOrCwndSmall.index()] = 6;

        let mut engine = StatsEngine {
            supported: true,
            active_flows: 2,
            stats,
        };
        let exported = &take_counters(&engine)["fast_path"];
        assert_eq!(exported["supported"], true);
        assert!(exported.get("enabled").is_none());
        assert_eq!(exported["active"], true);
        assert_eq!(exported["retx_ring_evictions"], 3);
        assert_eq!(exported["pto_promotions"], 5);
        assert_eq!(exported["delack_promotions"], 7);
        assert_eq!(exported["fast_immediate_acks"], 9);
        assert_eq!(exported["flow_marks_installed"], 11);
        assert_eq!(exported["flow_mark_failures"], 1);
        assert_eq!(exported["rx_native_non_fast"], 13);
        assert_eq!(exported["rx_slot_fallback"], 2);
        assert_eq!(exported["tx_payload_too_large"], 4);
        assert_eq!(exported["tx_egress_not_ready"], 6);
        assert_eq!(exported["tx_slow_queue_busy"], 8);
        assert_eq!(exported["tx_ring_would_block"], 10);
        assert_eq!(exported["tx_retx_ring_full"], 12);
        assert_eq!(exported["retx_ring_slots"], 512);
        assert_eq!(exported["retx_ring_peak_slots"], 4096);
        assert_eq!(exported["retx_ring_live"], 19);
        assert_eq!(exported["chunk_retx_live"], 21);
        assert_eq!(exported["tx_fast_writes"], 250);
        assert_eq!(exported["tx_fast_wire_packets"], 100);
        let rx = exported["rx_fallbacks"].as_object().unwrap();
        assert_eq!(rx.len(), ntcp_native::FastPathRxFallbackReason::COUNT);
        assert_eq!(rx["seq_out_of_order"], 14);
        assert_eq!(rx.values().filter(|v| *v != 0).count(), 1);
        let tx = exported["tx_fallbacks"].as_object().unwrap();
        assert_eq!(tx.len(), ntcp_native::FastPathTxFallbackReason::COUNT);
        assert_eq!(tx["cwnd_or_window_limited"], 15);
        assert_eq!(tx.values().filter(|v| *v != 0).count(), 1);
        assert_eq!(exported["active_flows"], 2);
        assert_eq!(exported["sync_pending_flows"], 1);
        assert_eq!(exported["graduations"], 9);
        let exits = exported["exits"].as_object().unwrap();
        assert_eq!(exits.len(), ntcp_native::FastPathExitReason::COUNT);
        assert_eq!(exits["pto_promotion"], 4);
        assert_eq!(exits["connection_closed"], 3);
        assert_eq!(exits.values().filter(|v| *v != 0).count(), 2);
        let rejects = exported["graduate_rejects"].as_object().unwrap();
        assert_eq!(
            rejects.len(),
            ntcp_native::FastPathGraduateRejectReason::COUNT
        );
        assert_eq!(rejects["window_or_cwnd_small"], 6);
        assert_eq!(rejects.values().filter(|v| *v != 0).count(), 1);

        // Every flow gone after some graduated (Network::fast_path_active
        // would stay true): not active.
        engine.active_flows = 0;
        engine.stats.active_flows = 0;
        engine.stats.exits[ntcp_native::FastPathExitReason::ConnectionClosed.index()] = 5;
        let drained = &take_counters(&engine)["fast_path"];
        assert_eq!(drained["active"], false);
        assert_eq!(drained["active_flows"], 0);
        assert_eq!(drained["graduations"], 9);
        assert_eq!(drained["exits"]["connection_closed"], 5);

        engine.supported = false;
        engine.stats = ntcp_native::FastPathStats::default();
        let off = &take_counters(&engine)["fast_path"];
        assert_eq!(off["supported"], false);
        assert_eq!(off["active"], false);
        assert_eq!(off["tx_fast_writes"], 0);
        assert_eq!(off["active_flows"], 0);
        assert_eq!(off["graduations"], 0);
        assert_eq!(off["exits"]["connection_closed"], 0);
        assert_eq!(off["graduate_rejects"]["window_or_cwnd_small"], 0);
    }
}

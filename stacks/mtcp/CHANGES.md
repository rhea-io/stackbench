# Our changes to mTCP

Authors' commit: [0463aad5](https://github.com/mtcp-stack/mtcp/commit/0463aad5ecb6b5bca85903156ce1e314a58efc19). Left out are the authors' copy of DPDK, their kernel modules, their sample applications and the generated `Makefile.in` files. Settings aren't listed here; they are in the launcher's settings file.

This is `mtcp`: the authors' code and what it needs to run here. A second version, `mtcp-fixed`, repairs the faults named at the end.

| | Change | In `mtcp` | Commit |
|---|---|:-:|---|
| **Fixes** | none | | |
| **Integration** | | | |
| I1 | Build `libmtcp.a` with CMake and Nix against DPDK 26.03 | ✓ | [ec8edfa](https://github.com/rhea-io/stackbench/commit/ec8edfa6e) |
| I2 | Configure card offloads, PCI allow-list, ring sizes, and port MTU | ✓ | [32b96e7](https://github.com/rhea-io/stackbench/commit/32b96e7f6) |
| I3 | Load config before CPU cap, fault-lock memory lazily, and run workers as pthreads | ✓ | [9943438](https://github.com/rhea-io/stackbench/commit/99434380b) |
| I4 | Add adapter interface for init, context lookup, half-close, abort, and drain | ✓ | [823958c](https://github.com/rhea-io/stackbench/commit/823958cdf) |
| I5 | Ask again for sockets with unread data | ✓ | [744fcb0](https://github.com/rhea-io/stackbench/commit/744fcb0a2) |
| **Improvements** | none | | |

## Integration

### I1 · Build `libmtcp.a` with CMake and Nix against DPDK 26.03
- **Reason:** the authors ship autotools Makefiles targeting DPDK 17.11; StackBench builds static libraries with CMake and Nix against DPDK 26.03.
- **Change:** add `CMakeLists.txt`, `mtcp/src/CMakeLists.txt`, `cmake/{MTCPConfig.cmake.in,FindGMP.cmake}`, and `default.nix`, keeping the authors' compiler flags (`-O3 -DNDEBUG -DNETSTAT -DINFO -DDBGERR -DDBGCERR -D__USRLIB__`), with minimal DPDK 26.03 API and `DISABLE_PSIO` compile updates.
- **Commit:** [ec8edfa](https://github.com/rhea-io/stackbench/commit/ec8edfa6e)

### I2 · Configure card offloads, PCI allow-list, ring sizes, and port MTU
- **Reason:** StackBench runs multiple NIC types and shares hosts with other ports; upstream hard-codes 128-entry rings, probes every PCI device, leaves device offloads unmasked, and fixes the port frame length.
- **Change:** add `eal_allow`, `rx_descriptor`, `tx_descriptor`, and `mtu` options in `config.c`/`dpdk_module.c`, mask requested offloads and RSS fields against `dev_info` capabilities, cap the authors' `0x05` RSS key to `dev_info.hash_key_size`, set `rxmode.mtu = CONFIG.mtu` with an mbuf-room check, and keep the authors' `BUF_SIZE` (2,048), `NB_MBUF` (8,192), `MEMPOOL_F_NO_SPREAD`, and `frag_mp` sizing.
- **Commit:** [32b96e7](https://github.com/rhea-io/stackbench/commit/32b96e7f6)

### I3 · Load config before CPU cap, fault-lock memory lazily, and run workers as pthreads
- **Reason:** high-core hosts exceed `MAX_CPUS`, `mlockall(MCL_CURRENT)` faults in DPDK's unused virtual reservations and exhausts memory, and launching mTCP workers via DPDK `rte_eal_remote_launch` collides with SPDK worker lcores.
- **Change:** load `mtcp.conf` before enforcing `MAX_CPUS`, use `mlockall(MCL_CURRENT | MCL_ONFAULT)`, and start each mTCP worker thread as an affinitized `pthread` registered with `rte_thread_register()`.
- **Commit:** [9943438](https://github.com/rhea-io/stackbench/commit/99434380b)

### I4 · Add adapter interface for init, context lookup, half-close, abort, and drain
- **Reason:** our `socket-mux` and `libevent-mux` adapters need process initialization from argv, per-CPU context lookup, non-blocking/linger queries, TCP write half-close, RST abort, synchronized context drain, and `mtcp_epoll_data.fd`.
- **Change:** add `mtcp_init_main`, `mtcp_fetch_context`, `mtcp_getcpu`, `mtcp_getcpu_index`, `mtcp_set_port_affinity`, `mtcp_remote_getsockname`, `mtcp_getsock_nonblock`, `mtcp_getsock_abort`, `SO_LINGER`, `mtcp_shutdown(SHUT_WR)`, `mtcp_abort`, `mtcp_destroy_context_wait`, and `mtcp_epoll_data.fd` while keeping `mtcp_listen`'s upstream backlog check and `mtcp_init`'s upstream `SIGINT` handler intact.
- **Commit:** [823958c](https://github.com/rhea-io/stackbench/commit/823958cdf)

### I5 · Ask again for sockets with unread data
- **Reason:** `mtcp_epoll_wait` reports a socket with waiting data once. It reports it again only after a read that leaves some of the data. An application that takes the event without reading, as the key-value store memcached does with a connection's first one, never answered that request.
- **Change:** the two adapters between applications and mTCP remember which sockets were reported and not used since, and call `mtcp_epoll_ctl` with `MTCP_EPOLL_CTL_MOD` for those alone before the next wait. That call looks at the buffers. mTCP itself is unchanged.
- **Test:** 16 bytes arrived, and we took the first event without a read, as memcached does. mTCP's own `epoll` and receive code ran, without its network thread.

  | | Without the change | With the change |
  |---|---|---|
  | Bytes read after four waits | 0 of 16 | 16 of 16 |

- **Side effect:** every event costs 2.4 ns more in one adapter (57.0 to 59.4) and 4.6 ns in the other, which memcached uses (80.8 to 85.4) (256 connections, a busy machine). An application that reads at every event makes no further call.
- **Commit:** [744fcb0](https://github.com/rhea-io/stackbench/commit/744fcb0a2)

## Known faults of the original

We called the authors' functions directly on one machine; no traffic went over a network card.

- `epoll` reports a socket with unread data only once. Our adapters ask again (I5), so that applications don't notice.
- Packets with a wrong checksum are accepted when the card doesn't say whether the checksum is right.
- Data written at a bad moment is never sent, or the connection ends before the last bytes; a reset while data waits can make mTCP use freed memory.
- `mtcp_getsockname` gives the client's address instead of the server's for an accepted connection.
- A client that asks for a window scale above 14, which the standard forbids, gets a wrong send window.
- A number in the configuration that is too large for 64 bits becomes -1, and a core outside the configured set is accepted.
- Closing a connection with unsent data can send the end before the data, and stops asking a client whose window is closed.
- After the server has ended its own direction, data from the client can be lost, and a client whose window stays closed loses the connection.
- A connection that waits before the listening socket is added to `epoll` isn't reported until the next one arrives.
- A closed listening socket leaves its unaccepted connections behind, and its port can't be used again.
- The queues between the application's thread and the network's don't tell the compiler to keep their order. A checker for such races (ThreadSanitizer) reports it; we saw no wrong result.
- Closing the `epoll` socket while the network thread raises an event makes mTCP use freed memory.
- An event for a full `epoll` queue is lost.
- When the client ends its direction and the application asked for `EPOLLRDHUP` as well, `EPOLLIN` is missing.
- A new connection that gets the number of a closed one can receive an event of the closed one.
- After a reset, the connection counts as closed by the client in order, and `SO_ERROR` gives wrong values.
- One connection can't have more than 8 MiB under way towards the server (65,535 x 128 bytes), whatever its buffer.

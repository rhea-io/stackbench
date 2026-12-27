# Our changes to mTCP

Authors' commit: [0463aad5](https://github.com/mtcp-stack/mtcp/commit/0463aad5ecb6b5bca85903156ce1e314a58efc19). Left out are the authors' copy of DPDK, their kernel modules, their sample applications and the generated `Makefile.in` files. Settings aren't listed here; they are in the launcher's settings file.

This is `mtcp`: the authors' code and what it needs to run here. A second version, `mtcp-fixed`, repairs the faults named at the end.

| | Change | In `mtcp` | Commit |
|---|---|:-:|---|
| **Fixes** | none | | |
| **Faults our side avoids** | | | |
| A1 | Leave listening sockets and the `epoll` object open until the process ends | ✓ | [15e9380](https://github.com/rhea-io/stackbench/commit/15e9380a0) |
| A2 | Give an accepted connection the server's address | ✓ | [2e83702](https://github.com/rhea-io/stackbench/commit/2e83702c4) |
| **Integration** | | | |
| I1 | Build `libmtcp.a` with CMake and Nix against DPDK 26.03 | ✓ | [ec8edfa](https://github.com/rhea-io/stackbench/commit/ec8edfa6e) |
| I2 | Configure card offloads, PCI allow-list, ring sizes, and port MTU | ✓ | [32b96e7](https://github.com/rhea-io/stackbench/commit/32b96e7f6) |
| I3 | Load config before CPU cap, fault-lock memory lazily, and run workers as pthreads | ✓ | [9943438](https://github.com/rhea-io/stackbench/commit/99434380b) |
| I4 | Add adapter interface for init, context lookup, half-close, abort, and drain | ✓ | [823958c](https://github.com/rhea-io/stackbench/commit/823958cdf) |
| I5 | Ask again for sockets with unread data | ✓ | [744fcb0](https://github.com/rhea-io/stackbench/commit/744fcb0a2) |
| **Improvements** | none | | |

## Faults our side avoids

The two adapters between applications and mTCP do this with `mtcp` and with `mtcp-fixed`. mTCP itself is unchanged.

### A1 · Leave listening sockets and the `epoll` object open until the process ends
- **Problem:** a server can end with signal 11 when it is stopped. The name server (Knot) did so in its first run on a network card, after a load without errors.
- **Reason:** `mtcp_close` frees a listening socket at once but leaves it in the table where mTCP's thread looks for listening sockets. The thread goes through that table once more when it ends, after `mtcp_destroy_context_wait` has returned. Closing the socket after that call is no way out: the call has freed the handle that `mtcp_close` needs. The `epoll` object is freed at once too, while the thread may be using it.
- **Change:** when the application closes one of the two, the adapter takes it out of `epoll` and doesn't close it in mTCP.
- **To meet it without our adapter,** an application calls `mtcp_close` on a listening socket, or on its `epoll` socket, before mTCP's thread has ended.
- **Test:** the five applications on a virtual network port, 32 connections (SPDK: 4), which the client closed before the stop. Freed memory was overwritten, so that every use of it shows.

  | Exit after the stop | Without the change | With the change |
  |---|---|---|
  | Knot, memcached, masstree, h2o, SPDK | signal 11, all five | 0, all five |

  Without overwriting, only Knot and memcached crashed, and memcached not every time: masstree and h2o use another memory allocator (jemalloc), which leaves freed memory as it was.
- **Side effect:** a client that connects after the server has closed its listening socket gets a connection that nobody answers, until the process ends. The socket's port can't be used again; in `mtcp` it can't be anyway.
- **Commit:** [15e9380](https://github.com/rhea-io/stackbench/commit/15e9380a0)

### A2 · Give an accepted connection the server's address
- **Problem:** the storage server (SPDK) refused every client in its first run on a network card.
- **Reason:** `mtcp_accept` enters the client's address as the new connection's own, and `mtcp_getsockname` returns it. SPDK compares that address with those it listens on.
- **Change:** right after `mtcp_accept`, the adapter enters the listening socket's address and port with `mtcp_bind`.
- **To meet it without our adapter,** an application calls `mtcp_getsockname` on a connection from `mtcp_accept`.
- **Test:** SPDK on a virtual network port answered 4 of 4 Connect commands with "invalid host" (SCT 0x1, SC 0x84) without the change, and accepted 4 of 4 with it.
- **Side effect:** two more calls for each accepted connection, none for a request.
- **Limit:** for a listening socket on 0.0.0.0, `mtcp` gives 0.0.0.0 and the right port, because it has no call that tells the card's address; `mtcp-fixed` gives the address. Of our applications only the key-value store masstree listens there, and it never asks.
- **Commit:** [2e83702](https://github.com/rhea-io/stackbench/commit/2e83702c4)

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
- `mtcp_getsockname` gives the client's address instead of the server's for an accepted connection. Our adapters enter the server's (A2).
- A client that asks for a window scale above 14, which the standard forbids, gets a wrong send window.
- A number in the configuration that is too large for 64 bits becomes -1, and a core outside the configured set is accepted.
- Closing a connection with unsent data can send the end before the data, and stops asking a client whose window is closed.
- After the server has ended its own direction, data from the client can be lost, and a client whose window stays closed loses the connection.
- A connection that waits before the listening socket is added to `epoll` isn't reported until the next one arrives.
- A closed listening socket leaves its unaccepted connections behind, and its port can't be used again. mTCP's thread still uses its freed memory; our adapters leave it open (A1).
- The queues between the application's thread and the network's don't tell the compiler to keep their order. A checker for such races (ThreadSanitizer) reports it; we saw no wrong result.
- Closing the `epoll` socket while the network thread raises an event makes mTCP use freed memory. Our adapters leave it open (A1).
- An event for a full `epoll` queue is lost.
- When the client ends its direction and the application asked for `EPOLLRDHUP` as well, `EPOLLIN` is missing.
- A new connection that gets the number of a closed one can receive an event of the closed one.
- After a reset, the connection counts as closed by the client in order, and `SO_ERROR` gives wrong values.
- One connection can't have more than 8 MiB under way towards the server (65,535 x 128 bytes), whatever its buffer.

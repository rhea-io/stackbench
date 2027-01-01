# Our changes to mTCP

Authors' commit: [0463aad5](https://github.com/mtcp-stack/mtcp/commit/0463aad5ecb6b5bca85903156ce1e314a58efc19). We kept `apps/perf` and left out the other sample applications, the authors' copy of DPDK, their kernel modules and the generated `Makefile.in` files ([eed4493](https://github.com/rhea-io/stackbench/commit/eed449304)). Settings are in the launcher's settings file.

The authors' gitlink for `mtcp/src/libccp` points to [68cce87a](https://github.com/ccp-project/libccp/commit/68cce87ae82008371d101ff56df971d24ec6acdd), which has no license file. We took [24ff8937](https://github.com/ccp-project/libccp/commit/24ff89373eee83f601c2bf93f17f09c7830d7ab2) because it includes the ISC license and has identical `.c` and `.h` files ([435be33](https://github.com/rhea-io/stackbench/commit/435be33e9)).

`mtcp` is the authors' code and what it needs to run here. `mtcp-fixed` also has the fixes and the improvement below.

| | Change | In `mtcp` | In `mtcp-fixed` | Commit |
|---|---|:-:|:-:|---|
| **Fixes** | | | | |
| F1 | Send a reply that is written while the last one leaves | | ✓ | [d8fd446](https://github.com/rhea-io/stackbench/commit/d8fd4464f) |
| F2 | Keep the newest window when an older ACK arrives late | | ✓ | [f3ebea8](https://github.com/rhea-io/stackbench/commit/f3ebea8ed) |
| F3 | Forget which bytes the client had once they are acknowledged | | ✓ | [1a43701](https://github.com/rhea-io/stackbench/commit/1a4370195) |
| F4 | Ignore an ACK that a newer one has overtaken | | ✓ | [fb124b1](https://github.com/rhea-io/stackbench/commit/fb124b174) |
| F5 | Take a segment that others have overtaken | | ✓ | [8fa3dea](https://github.com/rhea-io/stackbench/commit/8fa3deac6) |
| **Faults our side avoids** | | | | |
| A1 | Leave listening sockets and the `epoll` object open until the process ends | ✓ | ✓ | [15e9380](https://github.com/rhea-io/stackbench/commit/15e9380a0) |
| A2 | Give an accepted connection the server's address | ✓ | ✓ | [2e83702](https://github.com/rhea-io/stackbench/commit/2e83702c4) |
| **Integration** | | | | |
| I1 | Build `libmtcp.a` with CMake and Nix against DPDK 26.03 | ✓ | ✓ | [ec8edfa](https://github.com/rhea-io/stackbench/commit/ec8edfa6e) |
| I2 | Configure card offloads, PCI allow-list, ring sizes, and port MTU | ✓ | ✓ | [32b96e7](https://github.com/rhea-io/stackbench/commit/32b96e7f6) |
| I3 | Load config before CPU cap, fault-lock memory lazily, and run workers as pthreads | ✓ | ✓ | [9943438](https://github.com/rhea-io/stackbench/commit/99434380b) |
| I4 | Add adapter interface for init, context lookup, half-close, abort, and drain | ✓ | ✓ | [823958c](https://github.com/rhea-io/stackbench/commit/823958cdf) |
| I5 | Ask again for sockets with unread data | ✓ | ✓ | [744fcb0](https://github.com/rhea-io/stackbench/commit/744fcb0a2) |
| I6 | Build with Clang as well as GCC (Clang tested offline only) | ✓ | ✓ | [591b08c](https://github.com/rhea-io/stackbench/commit/591b08cd4) |
| I7 | Record receive bursts and socket calls to pair with NIC captures | Optional | Optional | [111ce99](https://github.com/rhea-io/stackbench/commit/111ce9990641c205fef7820be6598b864f8603c9), [b33c70a](https://github.com/rhea-io/stackbench/commit/b33c70af2be431ada79a1979cf165aade77c51ee) |
| **Improvements** | | | | |
| P1 | Let a client have 32 MiB under way to the storage server | | ✓ | [b17039e](https://github.com/rhea-io/stackbench/commit/b17039e87) |

## Fixes

We ran the same tests on both versions on one machine ([409ee9a](https://github.com/rhea-io/stackbench/commit/409ee9a1b), [992fd3d](https://github.com/rhea-io/stackbench/commit/992fd3dd4), [8fa3dea](https://github.com/rhea-io/stackbench/commit/8fa3deac6)). mTCP's own code answers a simulated client that keeps four reads of 128 KiB open, as the storage server (SPDK) gets them, and every byte is compared. The client offers its receive window as our load generator does: 64 KiB at first, and it never repeats an ACK that says that there is room again. It drops a segment whose time stamp is older than one before, and that fails the test. A round trip takes 0.1 ms. mTCP is compiled for these tests with the flags of the installed library: `-O3`, without assertions ([ba7d5a4](https://github.com/rhea-io/stackbench/commit/ba7d5a4ad)). No traffic went over a network card.

### F1 · Send a reply that is written while the last one leaves
- **Needed by:** SPDK, and the key-value stores memcached and masstree, the web server h2o and the name server Knot when several requests are open on one connection.
- **Why we repair it:** it breaks a connection, which stands still for good.
- **Problem:** a reply can stay in the send buffer until the server writes on that connection again. If the client has nothing more to ask, it waits for good.
- **Reason:** `mtcp_write` and `mtcp_writev` don't tell the network thread about new data while the connection is on its list of senders. The thread takes it off that list a moment after it has looked for data for the last time. The application's thread shares the CPU with it and can write in between.
- **Change:** always tell the network thread, unless an earlier notice still waits in the queue.
- **Test:** the last reply is written exactly in between, once with each of the two calls.

  | | Without the fix | With the fix |
  |---|---|---|
  | Bytes that stay in the send buffer | 131,072 | 0 |
  | The client | stands still for good | has the reply within a round trip |

- **Side effect:** a write to a connection that is still sending costs one more entry in that queue.
- **Upstream:** [not fixed](https://github.com/mtcp-stack/mtcp/blob/0463aad5ecb6b5bca85903156ce1e314a58efc19/mtcp/src/api.c).
- **Commit:** [d8fd446](https://github.com/rhea-io/stackbench/commit/d8fd4464f)

### F2 · Keep the newest window when an older ACK arrives late
- **Needed by:** SPDK. A client that reads 128 KiB blocks uses up its receive window and opens it again with ACKs that carry no data, and the network can deliver two of them in the wrong order.
- **Why we repair it:** the authors' own [window rule](https://github.com/mtcp-stack/mtcp/blob/0463aad5ecb6b5bca85903156ce1e314a58efc19/mtcp/src/tcp_in.c#L347-L352) passes over an ACK that is older than the last one it used, as [RFC 9293, section 3.10.7.4](https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4), says, but [another line](https://github.com/mtcp-stack/mtcp/blob/0463aad5ecb6b5bca85903156ce1e314a58efc19/mtcp/src/tcp_in.c#L1281) has taken its window before.
- **Problem:** after such a pair the server can pause for 500 ms although the client has room, or send more than the client offered.
- **Reason:** mTCP takes the window from every packet, also from an ACK that a newer one has overtaken.
- **Change:** take the window only from an ACK that acknowledges more than the ones before, or as much with a larger window or a new request. An overtaken ACK that comes with a request needs F4 as well.
- **Test:** two ACKs change places, once alone and once together with a lost segment.

  | | Without the fix | With the fix |
  |---|---|---|
  | Longest time without data, ACKs alone | 501.1 ms | 0.1 ms |
  | Bytes beyond the offered window, with the loss | 976 | 0 |

- **Side effect:** a client that makes its window smaller without acknowledging anything new is obeyed only from its next new ACK or its next request on. Our client never does.
- **Upstream:** [not fixed](https://github.com/mtcp-stack/mtcp/blob/0463aad5ecb6b5bca85903156ce1e314a58efc19/mtcp/src/tcp_in.c).
- **Commit:** [f3ebea8](https://github.com/rhea-io/stackbench/commit/f3ebea8ed)

### F3 · Forget which bytes the client had once they are acknowledged
- **Needed by:** SPDK. A connection that reads 128 KiB blocks passes 4 GiB within a run, and one lost segment before that is enough.
- **Why we repair it:** it breaks a connection, which stands still for good.
- **Problem:** after a lost segment the connection stands still for good, 4 GiB later.
- **Reason:** after a loss the client names the bytes behind the gap that it already has (SACK), and mTCP doesn't send those again. It never forgets them. Sequence numbers start over after 4 GiB, so new bytes with the same numbers count as received.
- **Change:** with each ACK, empty the entries that it acknowledges.
- **Test:** the client loses two segments in its first 260,000 bytes and reads on until it is past 4 GiB.

  | | Without the fix | With the fix |
  |---|---|---|
  | Bytes that arrive | 4,295,169,264, then none | 4,303,749,120, all right |

- **Side effect:** eight comparisons for each ACK.
- **Upstream:** [not fixed](https://github.com/mtcp-stack/mtcp/blob/0463aad5ecb6b5bca85903156ce1e314a58efc19/mtcp/src/tcp_util.c).
- **Commit:** [1a43701](https://github.com/rhea-io/stackbench/commit/1a4370195)

### F4 · Ignore an ACK that a newer one has overtaken
- **Needed by:** SPDK. A client that reads 128 KiB blocks has many ACKs and its next requests under way at once, and the network can deliver them in another order.
- **Why we repair it:** it breaks a connection, which stands still for good, and the authors' own [comment](https://github.com/mtcp-stack/mtcp/blob/0463aad5ecb6b5bca85903156ce1e314a58efc19/mtcp/src/tcp_in.c#L374-L379) above that code asks for `ack_seq == snd_una`, which the code doesn't check.
- **Problem:** the connection can stand still for good, or the server sends more than the client offered.
- **Reason:** mTCP counts repeated ACKs also if a newer one has come before them. The third sets the next byte to send back to a place that is already acknowledged. mTCP refuses to send from there, and with nothing under way no timer runs. It also takes the window of such an ACK if a request came with it.
- **Change:** ignore an ACK that is older than the newest one. Data that comes with it still reaches the application.
- **Test:** one segment arrives last, and the ACKs that miss it arrive after the newest one. In a second case a request is lost, and its second copy overtakes the next request.

  | | Without the fix | With the fix |
  |---|---|---|
  | The client, after the late segment | stands still for good after 65,160 bytes | waits 0.1 ms at most |
  | Bytes beyond the offered window, after the lost request | 28,584 | 0 |

- **Side effect:** one comparison for each ACK. What an overtaken ACK says about bytes behind a gap (SACK) isn't read.
- **Upstream:** [not fixed](https://github.com/mtcp-stack/mtcp/blob/0463aad5ecb6b5bca85903156ce1e314a58efc19/mtcp/src/tcp_in.c).
- **Commit:** [fb124b1](https://github.com/rhea-io/stackbench/commit/fb124b174)

### F5 · Take a segment that others have overtaken
- **Needed by:** above all SPDK. A client that writes 128 KiB blocks sends many segments at once, and the network can deliver them in another order. The other four applications can meet it when a client has several requests open on one connection.
- **Why we repair it:** it goes against [RFC 7323, section 4.3](https://www.rfc-editor.org/rfc/rfc7323#section-4.3), which takes a time stamp as the reference only from a segment that begins at or before the last ACK sent, and SPDK's writes meet it without any loss.
- **Problem:** the server drops a segment that arrives late, and waits until the client sends it again, about 200 ms.
- **Reason:** mTCP drops a segment whose time stamp is older than its reference, and takes that reference from [every segment](https://github.com/mtcp-stack/mtcp/blob/0463aad5ecb6b5bca85903156ce1e314a58efc19/mtcp/src/tcp_in.c#L143), also from one beyond a gap. The missing segment left earlier. If the clock of 1 ms has moved on in between, it looks too old.
- **Change:** take the stamp only from a segment that begins at the next expected byte or before it. The RFC says that this byte differs from the last ACK sent only while ACKs are delayed, and mTCP sends its ACKs in the round in which the data came. Really old duplicates are still dropped.
- **Test:** the fourth request arrives before the third, which left two ticks earlier, and nothing is lost. We also ran the TCP of our load generator against mTCP's code, with half reads and half writes and 1 % of the client's segments up to 0.1 ms late.

  | | Without the fix | With the fix |
  |---|---|---|
  | Longest time without data, one late request | 199.8 ms | 0.1 ms |
  | Runs with a pause of about 200 ms, our load generator's TCP | 46 of 60 | 0 of 60 |

- **Side effect:** one comparison for each segment. While a segment is missing, mTCP's ACKs echo the stamp of the last one in order, not of the newest, as the RFC asks.
- **Upstream:** [not fixed](https://github.com/mtcp-stack/mtcp/blob/0463aad5ecb6b5bca85903156ce1e314a58efc19/mtcp/src/tcp_in.c).
- **Commit:** [8fa3dea](https://github.com/rhea-io/stackbench/commit/8fa3deac6)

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
- **Side effect:** a client that connects after the server has closed its listening socket gets a connection that nobody answers, until the process ends. The socket's port can't be used again; mTCP doesn't allow that after a close either.
- **Commit:** [15e9380](https://github.com/rhea-io/stackbench/commit/15e9380a0)

### A2 · Give an accepted connection the server's address
- **Problem:** the storage server (SPDK) refused every client in its first run on a network card.
- **Reason:** `mtcp_accept` enters the client's address as the new connection's own, and `mtcp_getsockname` returns it. SPDK compares that address with those it listens on.
- **Change:** right after `mtcp_accept`, the adapter enters the listening socket's address and port with `mtcp_bind`.
- **To meet it without our adapter,** an application calls `mtcp_getsockname` on a connection from `mtcp_accept`.
- **Test:** SPDK on a virtual network port answered 4 of 4 Connect commands with "invalid host" (SCT 0x1, SC 0x84) without the change, and accepted 4 of 4 with it.
- **Side effect:** two more calls for each accepted connection, none for a request.
- **Limit:** for a listening socket on 0.0.0.0, both versions give 0.0.0.0 and the right port, because mTCP has no call that tells the card's address. Of our applications only the key-value store masstree listens there, and it never asks.
- **Commit:** [2e83702](https://github.com/rhea-io/stackbench/commit/2e83702c4)

## Integration

### I1 · Build `libmtcp.a` with CMake and Nix against DPDK 26.03
- **Reason:** the authors' autotools Makefiles target an older DPDK. StackBench builds static libraries with CMake and Nix against [Shared DPDK 26.03](../../deps/libs/dpdk/CHANGES.md).
- **Change:** add `CMakeLists.txt`, `mtcp/src/CMakeLists.txt`, `cmake/{MTCPConfig.cmake.in,FindGMP.cmake}`, and `default.nix`, keeping the authors' compiler flags (`-O3 -DNDEBUG -DNETSTAT -DINFO -DDBGERR -DDBGCERR -D__USRLIB__`), with minimal DPDK 26.03 API and `DISABLE_PSIO` compile updates.
- **Commit:** [ec8edfa](https://github.com/rhea-io/stackbench/commit/ec8edfa6e)

### I2 · Configure card offloads, PCI allow-list, ring sizes, and port MTU
- **Reason:** StackBench uses several card types and MTUs on hosts with other ports. Upstream fixes the DPDK rings at 128 entries, probes every PCI device, leaves device offloads unmasked and assumes a 1,500-byte MTU for TCP.
- **Change:** add `eal_allow`, `rx_descriptor`, `tx_descriptor`, and `mtu` options in `config.c`/`dpdk_module.c`, mask requested offloads and RSS fields against `dev_info` capabilities, cap the authors' `0x05` RSS key to `dev_info.hash_key_size`, set `rxmode.mtu = CONFIG.mtu` with an mbuf-room check, and keep the authors' `BUF_SIZE` (2,048), `NB_MBUF` (8,192), `MEMPOOL_F_NO_SPREAD`, and `frag_mp` sizing.
- Both versions set the default TCP MSS to `mtu - 40` bytes to leave room for the IPv4 and TCP headers. The initial receive window is `10 × MSS`. At the default MTU of 1,500 bytes, these are still 1,460 and 14,600 bytes.
- **Commit:** [32b96e7](https://github.com/rhea-io/stackbench/commit/32b96e7f6)

### I3 · Load config before CPU cap, fault-lock memory lazily, and run workers as pthreads
- **Reason:** high-core hosts exceed `MAX_CPUS`, `mlockall(MCL_CURRENT)` faults in DPDK's unused virtual reservations and exhausts memory, and launching mTCP workers via DPDK `rte_eal_remote_launch` collides with SPDK worker lcores.
- **Change:** load `mtcp.conf` before enforcing `MAX_CPUS`, use `mlockall(MCL_CURRENT | MCL_ONFAULT)`, and start each mTCP worker thread as an affinitized `pthread` registered with `rte_thread_register()`.
- **Commit:** [9943438](https://github.com/rhea-io/stackbench/commit/99434380b)

### I4 · Add adapter interface for init, context lookup, half-close, abort, and drain
- **Reason:** our `socket-mux` and `libevent-mux` adapters need process initialization from argv, per-CPU context lookup, non-blocking/linger queries, TCP write half-close, RST abort, synchronized context drain, and `mtcp_epoll_data.fd`.
- **Change:** replace `mtcp_init(config_file)` with `mtcp_init(config_file, arp_file, route_file)` so the new `mtcp_init_main` can pass all three paths from the command line. Add `mtcp_fetch_context`, `mtcp_getcpu`, `mtcp_getcpu_index`, `mtcp_set_port_affinity`, `mtcp_remote_getsockname`, `mtcp_getsock_nonblock`, `mtcp_getsock_abort`, `SO_LINGER`, `mtcp_shutdown(SHUT_WR)`, `mtcp_destroy_context_wait` and `mtcp_epoll_data.fd`. Keep `mtcp_listen`'s backlog check and `mtcp_init`'s `SIGINT` handler.
- An application can close or abort a stream while its half-close is still pending. `mtcp_close`, `mtcp_abort` and write shutdown now share one `closeq` entry per stream so the network thread can schedule a single FIN or give an abort priority. `mtcp_destroy_context_wait` waits for pending local closes without waiting for the peer's FIN.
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

### I6 · Build with Clang as well as GCC
- **State:** we tested the Clang builds offline only.
- **Reason:** the flake refused mTCP with Clang.
- **Change:** allow both versions in the Clang build. The library source and its tests are unchanged.
- **Test:** with Clang 19.1.7 in Release, `mtcp` passed 13 of the 23 cases in `tests/spdk-case.py`. The other 10 each exited with status 1 and the expected message. `mtcp-fixed` passed all 23. With stand-ins for mTCP, both adapters passed their tests with GCC and Clang. We tested half-close in `socket-mux` and sockets and `epoll` waits in `libevent-mux`.
- **Commit:** [591b08c](https://github.com/rhea-io/stackbench/commit/591b08cd4)

### I7 · Record receive bursts and socket calls to pair with NIC captures
To match socket calls to NIC captures, mTCP's network thread records the time just before each receive burst that returns frames and how many frames it returned. It writes a stream of its own because the application's socket calls run on another thread. For each read or write that transfers data, the adapter records the byte count and one timestamp, taken when a read returns and when a write is entered. Both threads share one CPU, so a third stream records when an interrupt or another thread, such as mTCP's own, has that CPU. The recording launcher leaves this off by default.

## Improvements

### P1 · Let a client have 32 MiB under way to the storage server
- **Needed by:** SPDK, whose connections get buffers of 32 MiB each way from the launcher (`rcvbuf` and `sndbuf` in `mtcp.conf`). The other four applications have 64 KiB, and nothing changes for them.
- **Reason:** the window field has 16 bits, and mTCP always multiplies it by 128. In the other direction, one ACK for more than 1,007 segments overflows the 32 bits in which mTCP calculates how much more it may send.
- **Change:** multiply by 1,024 if the receive buffer is larger than 8 MiB, and calculate that growth in 64 bits.
- **Test:** the client has as much as it may under way to the server, then the server 32 MiB to the client.

  | | `mtcp` | `mtcp-fixed` |
  |---|---|---|
  | Bytes a client can have under way | 8,388,480 | 33,554,432 less at most 1,024 |

- **Side effect:** the window is offered in steps of 1,024 bytes instead of 128, so its edge can move back by up to 1,023 bytes. mTCP still accepts every byte below the highest edge that it offered, which we tested with 64 KiB and 32 MiB.
- **Commit:** [b17039e](https://github.com/rhea-io/stackbench/commit/b17039e87)

## Known faults of the original

`mtcp` keeps F1, F2, F3, F4, F5 and the limit of 8 MiB in P1. Our runs notice a connection that stands still. No reply had a wrong byte in the tests of either version.

## Known faults we don't repair

Both versions have these. We called the authors' functions directly, used the simulated client, or read the code. Each line says what has to happen to meet the fault, so check them when you add an application.

- **`epoll` reports unread data once.** An application meets this if it waits again without having read. Our adapters ask again (I5).
- **An accepted connection has the client's address as its own.** An application meets this if it calls `mtcp_getsockname`. Our adapters enter the server's (A2).
- **Closed listening and `epoll` sockets are freed while mTCP's thread still uses them.** An application meets this if it closes one before mTCP has ended. Our adapters leave them open (A1). A closed listening socket also keeps its port and the connections nobody has accepted.
- **A lost ACK costs 500 ms if it was the one that reopens the client's closed window.** All bytes arrive and are right: mTCP asks again after that time. A client meets this if it fills its window and that one packet is lost.
- **Several lost segments wait for the timer.** When mTCP comes to a byte that the client already has, it skips all that wait behind it. With two lost segments the longest pause was 3 ms, and all bytes were right. A client meets this if it reports what it has behind a gap (SACK).
- **mTCP agrees to SACK but never sends a block.** A client that uses SACK then waits for its timer: about 200 ms for each lost segment of its own, and seconds if its first packet (SYN) was lost too. All bytes arrive and are right, and the connection goes on. [RFC 2018, section 4](https://www.rfc-editor.org/rfc/rfc2018#section-4), leaves it to the receiver to send blocks, and the authors' [comment](https://github.com/mtcp-stack/mtcp/blob/0463aad5ecb6b5bca85903156ce1e314a58efc19/mtcp/src/include/mtcp.h#L53) says that only the receiving side is implemented. A client meets this if it uses SACK and data on its way to the server is lost, with `mtcp` also if it only arrives late (F5).
- **An old packet that arrives a second time can make a late one look too old.** mTCP takes the time stamp to compare with before it checks whether the packet lies in the window. We only read this in the code and haven't shown it. A client meets this if the network delivers one of its packets twice and another one late; it then sends the late one again after about 200 ms.
- **The timeout grows with each of several pauses in a row,** because mTCP measures round trips also from packets that it sent again. If that takes longer than `tcp_timeout`, 30 s in our settings, mTCP closes the connection although the client still answers. We saw it with 10 % of the packets lost and 40 % out of order. A client meets this if packets sent again, or their ACKs, are lost again and again.
- **The edge of the offered window can move back,** by less than 128 bytes, or 1,024 with 32 MiB. A client meets this if it drops data or resets the connection when that happens.
- **The window is wrong for a client that doesn't ask for window scaling.** mTCP scales it anyway, so such a client sees only a small part of it.
- **A window scale above 14 is taken as it is.** A client meets this if it asks for one, which the standard forbids.
- **Packets with a wrong checksum are accepted** when the card doesn't say whether the checksum is right. The application can then get a wrong byte, and our runs wouldn't show it, because nothing in them compares the data. A client meets this if it sends such a packet, or if one is damaged on its way, and the card doesn't check it.
- **A read or write can leave a freed connection in a queue of mTCP's thread.** An application meets this if it reads or writes on a connection that the client has just reset and closes it before that thread runs. In our test the thread skipped it, also when a new connection had taken its memory.
- **Closing with unsent data** can send the end before the data, and stops asking a client whose window is closed. An application meets this if it closes a connection right after a write.
- **After the server has ended its own direction,** data from the client can be lost, and a client whose window stays closed loses the connection. An application meets this if it closes its sending side and goes on reading.
- **A waiting connection isn't reported** if it came before the listening socket was added to `epoll`, until the next one arrives. An application meets this if clients connect between the two calls.
- **An event for a full `epoll` queue is lost.** An application meets this if it creates the queue with fewer places than its sockets can have events.
- **`EPOLLIN` is missing when the client ends its direction,** if the application asked for `EPOLLRDHUP` as well.
- **A new connection can receive an event of a closed one.** An application meets this if it closes connections and accepts new ones that get the same number.
- **After a reset, the connection counts as closed by the client in order,** and `SO_ERROR` gives wrong values. An application meets this if it wants to tell the two apart.
- **A number in the configuration that is too large for 64 bits becomes -1,** and a core outside the configured set is accepted. Only a wrong configuration meets this.
- **Workers share the packet length and buffer pointer** (`len` and `pktbuf` in `RunMainLoop`). When two workers receive at once, one can change the length before the other reads it. The GCC and Clang builds we inspected both reload that length for the byte count. TCP takes its length from the IP header.
- **`free_pkts` reads one pointer past the end of the array** to prefetch the next buffer. We saw this in the code for both builds. It takes a full batch of 64 received packets or the release of the 64 send buffers at shutdown.
- **The queues between the application's thread and the network's don't tell the compiler to keep their order.** A checker for such races (ThreadSanitizer) reports it; we saw no wrong result. This can matter on a CPU that reorders writes, such as Arm.

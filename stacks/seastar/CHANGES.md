# Our changes to Seastar

Authors' commit: [7cbf032](https://github.com/scylladb/seastar/commit/7cbf032d587ea37b9f4abb23e7635d6af2de88ec). Settings aren't listed here; they are in the launcher ([`launch/`](../../launch)).

There are two versions, built from the same files. `seastar` is the authors' network stack with what it needs to run here. It runs in the mode that copies every packet between the network card's buffers and its own memory, because its other mode, which uses huge pages, doesn't start on our card. `seastar-fixed` adds eight repairs and one setting behind the build switch `NETSTACKBENCH_FIXED`, and runs with huge pages. **Without the switch the compiler sees the same code as without the repairs.**

| | Change | In `seastar` | In `seastar-fixed` | Commit |
|---|---|:-:|:-:|---|
| **Fixes** | | | | |
| F1 | Start with huge pages on a Mellanox card | | ✓ | [567b936](https://github.com/rhea-io/stackbench/commit/567b936cb) |
| F2 | Take the client's window from every acknowledgement | | ✓ | [dbeaadb](https://github.com/rhea-io/stackbench/commit/dbeaadbe2) |
| F3 | Keep the sending limit small while a timeout is repaired | | ✓ | [58cc747](https://github.com/rhea-io/stackbench/commit/58cc74728) |
| F4 | Acknowledge each packet that fills a part of a gap at once | | ✓ | [76aafa2](https://github.com/rhea-io/stackbench/commit/76aafa291) |
| F5 | Send lost data again into a window that has closed since | | ✓ | [3bffa13](https://github.com/rhea-io/stackbench/commit/3bffa135e) |
| F6 | After a timeout, send again what else was lost | | ✓ | [5d1bdd3](https://github.com/rhea-io/stackbench/commit/5d1bdd3c9) |
| F7 | Hand over received data one packet at a time | | ✓ | [ccf2876](https://github.com/rhea-io/stackbench/commit/ccf28769f) |
| F8 | Raise the sending limit for duplicate acknowledgements only during a repair | | ✓ | [790c33b](https://github.com/rhea-io/stackbench/commit/790c33be0) |
| **Integration** | | | | |
| I1 | Build a shared C++23 library against shared DPDK 26.03 | ✓ | ✓ | [c324b25](https://github.com/rhea-io/stackbench/commit/c324b253a) |
| I2 | Keep Seastar's memory allocator apart from the application's | ✓ | ✓ | [6d2c16a](https://github.com/rhea-io/stackbench/commit/6d2c16a00) |
| I3 | Start on the chosen network card, with our queue size and MTU | ✓ | ✓ | [93e8b64](https://github.com/rhea-io/stackbench/commit/93e8b6494) |
| I4 | Use the application's own limit for waiting connections | ✓ | ✓ | [efb294b](https://github.com/rhea-io/stackbench/commit/efb294b12) |
| I5 | Build with Clang as well as GCC (Clang tested offline only) | ✓ | ✓ | [49c668a](https://github.com/rhea-io/stackbench/commit/49c668ab1), [591b08c](https://github.com/rhea-io/stackbench/commit/591b08cd4) |
| I6 | Run the simulated tests of the repairs on both versions | ✓ | ✓ | [7ca53e2](https://github.com/rhea-io/stackbench/commit/7ca53e289c6af608bf86d7efd5bd51f28c63697b) |
| I7 | Record receive bursts and socket calls to pair with NIC captures | Optional | Optional | [cc1155a](https://github.com/rhea-io/stackbench/commit/cc1155a8241cff5c0bc5c402f7f4997b891ec8d5), [14e2c35](https://github.com/rhea-io/stackbench/commit/14e2c35ed5e72312e6ede04583f27cf450b257d2) |
| **Improvements** | | | | |
| P1 | Set the size of both buffers at the start | | ✓ | [6cd55bf](https://github.com/rhea-io/stackbench/commit/6cd55bf2a) |

## Fixes

None of this ran on a network card. Seastar's own TCP is the server on a simulated link; the client offers its window, acknowledges and sends again as our load generator does. "SPDK" (a storage server) means 4 open requests of 128 KiB, half of them reads. A *wait* is a time without progress until some timer ends it. Each table has two kinds of figures, and in both "a / b" is with a client whose window grows / stays at 64 KiB:

- *Simulated clock:* [`stackbench_tcp_test`](tests/unit/stackbench_tcp_test.cc), the test that comes with the repairs: `nix build .#stacks.seastar.{default,fixed}.tests.simulated`. It is built with the flags of the installed library (`-O3 -DNDEBUG -march=native`, no link-time optimisation) and linked to it. Seastar's own assertions stay on in that build.
- *Real clock:* the same client against the engine our servers use (`linux-aio`), the TCP code at `-O3`, the rest of Seastar at `-O2`. These figures vary from run to run, and only waits of 0.1 s or more count: every timer here takes 0.2 s at least. The original's were taken earlier, on another CPU of the same machine.

Every byte was compared, and every segment with the highest edge of the client's window that had reached the server: none was wrong, and none went past it, in either version. The clients of Masstree, memcached and H2O compare every answer, too. **A Run of SPDK wouldn't show a wrong byte: its client doesn't compare the data.** Line numbers are those of the authors' file.

### F1 · Start with huge pages on a Mellanox card
- **Problem:** with huge pages Seastar doesn't start on a Mellanox card (`mlx5`): it ends with "Cannot map DMA". Without them it copies every packet.
- **Reason:** `dpdk.cc:1862` maps the huge pages through VFIO, a part of Linux that hands a card to a program, and the program ends if that fails. The `mlx5` driver doesn't use VFIO; it wants the memory registered with DPDK and with itself.
- **Change:** register the thread's memory and its receive buffers before the card's queues are set up. On `mlx5` with huge pages, double the TX descriptors from 1,024 to 2,048 and the TX buffers from 2,048 to 4,096 for zero-copy packets with separate header and data fragments. This can leave extra room for single-fragment packets such as standalone ACKs during SPDK writes.
- **Test:** [`stackbench_mlx5_test`](tests/unit/stackbench_mlx5_test.cc) starts Seastar on DPDK's real memory pools and a simulated `mlx5` card.

  | | Without the fix | With the fix |
  |---|---|---|
  | Start | "Cannot map DMA" | gets as far as the card's start |
  | Receive buffers registered | no | yes, before the queues |

- **Needed by:** all five applications, to run without the copy.
- **Side effect:** twice as many buffers to send. DPDK must have the function that registers receive buffers; ours has.
- **Upstream:** not fixed in [7cbf032](https://github.com/scylladb/seastar/blob/7cbf032d587ea37b9f4abb23e7635d6af2de88ec/src/net/dpdk.cc#L1862).
- **Commit:** [567b936](https://github.com/rhea-io/stackbench/commit/567b936cb)

### F2 · Take the client's window from every acknowledgement
- **Problem:** after one lost packet of an answer the client can wait about 1 s for it.
- **Reason:** the standard updates the window with every acknowledgement that isn't older than the last one used (RFC 9293, 3.10.7.4). `tcp.hh:1447` does it for one that acknowledges nothing new only if the window was 0. The client reads and so offers more room, or its window fills up. Its later duplicate acknowledgements then don't carry the window Seastar remembers, so they don't count, and the lost packet waits for the timeout.
- **Change:** take the window from such an acknowledgement, too, on the standard's condition. While a packet from the client is missing, it stays as in the original: Seastar doesn't read the windows of the packets behind the gap, so a late packet could bring back an older, larger one.
- **Test:** packets lost from the server to the client, and at random in both directions. Without losses, 256 connections with small answers and 24 with SPDK's sizes, opened at once from 8 addresses, had no wait in either version.

  | | Original | All but this fix | All fixes |
  |---|---|---|---|
  | One lost packet of an answer, 100 runs: waits, simulated clock | 17 / 14 | 17 / 14 | 1 / 1 |
  | The same, real clock | 15 / 27 | 17 / 21 | 1 / 1 |
  | SPDK, 0.1 % lost at random, 60 runs of 64 requests: waits, simulated clock | 50 / 61 | 51 / 75 | 14 / 10 |
  | The same, real clock | 68 / 71 | 65 / 83 | 35 / 37 |
  | 180,000 small answers, 0.1 % lost at random: later than 5 ms, simulated clock | 5,634 / 30,030 | 5,634 / 30,030 | 0 / 0 |

- **Needed by:** Masstree, memcached, H2O, Knot and SPDK.
- **Side effect:** if the client's "64 KiB free" overtakes its "0 free" on the way, the 0 counts, as the standard has it, and the answer waits 1 s for Seastar's question (shown by hand in simulation). The original ignores such a 0.
- **Upstream:** not fixed in [7cbf032](https://github.com/scylladb/seastar/blob/7cbf032d587ea37b9f4abb23e7635d6af2de88ec/include/seastar/net/tcp.hh#L1447).
- **Commit:** [dbeaadb](https://github.com/rhea-io/stackbench/commit/dbeaadbe2)

### F3 · Keep the sending limit small while a timeout is repaired
- **Problem:** after a timeout, Seastar can send many packets at once into a path that has just lost some.
- **Reason:** after a timeout a sender may have one packet under way, then one more for each acknowledgement (RFC 5681, 3.1). `tcp.hh:1043` lets this limit (the congestion window) grow once for each packet acknowledged, and one acknowledgement can cover many. Duplicate acknowledgements during the repair are no sign of a new loss (RFC 6582, 4), but `tcp.hh:1421` lets a new packet out for each of the first two. And where few packets are under way, `tcp.hh:1430` subtracts too much, and the point where slow growth begins jumps to about 2 GiB.
- **Change:** from a timeout until all that was under way is acknowledged, let the limit grow once for each acknowledgement and don't count duplicate ones. Subtract no more than is under way. Without a timeout the limit grows as before.
- **Test:** a client by hand, then losses at random in both directions, simulated clock. Rows 4 to 6 count packets that went past the standard's limit after a timeout, in a copy of `tcp.hh` with a counter and with a client of each kind.

  | | Original | All but this fix | All fixes |
  |---|---|---|---|
  | 24 packets under way, a timeout, one acknowledgement for all: packets under way (the standard: at most 2) | 14 | 14 | 2 |
  | 1 packet under way, a timeout, two duplicate acknowledgements: new packets sent | 2 | 2 | 0 |
  | 3 packets under way, four duplicate acknowledgements: packets under way (the standard: at most 8) | 9 | 9 | 8 |
  | Small answers, 1 % lost, 60 runs of 3,000 requests: sent again by F6 | F6 is missing | 2,668 of 3,108 | 0 of 985 |
  | The same: new packets before the repair was over | 133 of 133 | 9 of 9 | 0 of 1 |
  | SPDK, 0.1 % lost, 600 runs of 64 requests: sent again by F6 | F6 is missing | 2 of 87 | 0 of 85 |
  | 16 SPDK connections, a queue of 1,024 packets and 25 Gbit/s on the way to the client: packets lost at the queue | 2,046 | 8,812 | 5,015 |
  | The same: waits, and the longest in ms | 29, 15,999 | 4, 999 | 5, 999 |

- **Needed by:** Masstree, memcached, H2O and Knot when 1 % of the packets are lost, SPDK seldom at 0.1 %.
- **Side effect:** less leaves at once after a timeout, so its repair can take longer. In the 60 runs with small answers all waits together went from 22,920 / 17,119 s to 21,902 / 22,702 s and the longest from 3.0 / 1.9 s to 3.0 / 2.3 s; in the original they are 966,568 / 287,252 s and 433.4 / 22.2 s. Without losses every packet left at the same time as before.
- **Upstream:** not fixed in [7cbf032](https://github.com/scylladb/seastar/blob/7cbf032d587ea37b9f4abb23e7635d6af2de88ec/include/seastar/net/tcp.hh#L1043).
- **Commit:** [58cc747](https://github.com/rhea-io/stackbench/commit/58cc74728)

### F4 · Acknowledge each packet that fills a part of a gap at once
- **Problem:** if the client loses several packets of a write, each but the last can cost it another 200 ms.
- **Reason:** `tcp.hh:1519-1523` quotes the standard: a receiver should acknowledge at once a packet that "fills in all or part of a gap" (RFC 5681, 4.2). The code does it only when the gap is closed. The client sends one lost packet again and waits for its acknowledgement before it sends the next, and Seastar holds that back for up to 200 ms.
- **Change:** acknowledge at once whatever arrives while a gap is open.
- **Test:** three packets in a row lost from the client to the server, 100 runs of writes.

  | | Original | All but this fix | All fixes |
  |---|---|---|---|
  | Waits, simulated clock | 149 / 149 | 149 / 149 | 0 / 0 |
  | Waits, real clock | 139 / 124 | 147 / 147 | 10 / 8 |

- **Needed by:** SPDK: its clients' writes overrun the server's receive ring without any loss on the way.
- **Side effect:** none found.
- **Upstream:** not fixed in [7cbf032](https://github.com/scylladb/seastar/blob/7cbf032d587ea37b9f4abb23e7635d6af2de88ec/include/seastar/net/tcp.hh#L1519-L1523).
- **Commit:** [76aafa2](https://github.com/rhea-io/stackbench/commit/76aafa291)

### F5 · Send lost data again into a window that has closed since
- **Problem:** the program ends on an assertion after two lost packets on one connection.
- **Reason:** a sender must cope with a window that shrinks (RFC 9293, 3.8.6), and it may send old data again beyond it. The client counts its window in units of 1,024 bytes. If its buffer is full up to a lost packet that starts less than 1,024 bytes before the edge it offered, its acknowledgement says 0, rounded down, and asks for that packet. Seastar sends it at once, and `tcp.hh:1722` asserts that nothing longer than 1 byte goes into a closed window.
- **Change:** leave data that is sent again out of that assertion. It had room when it was new.
- **Test:** from the server to the client one packet of an answer lost, and the next one at the edge of the client's window, which stayed at the 64 KiB it starts with; 200 runs. With the real clock the client's thread was away for 300 µs now and then.

  | | Original | All but this fix | All fixes |
  |---|---|---|---|
  | Simulated clock | the program ends | the program ends | 200 runs without a wait |
  | Real clock | the program ends | the program ends | 200 runs, 10 waits of 1 s |

- **Needed by:** SPDK, whose answers fill the client's window.
- **Side effect:** none found.
- **Upstream:** not fixed in [7cbf032](https://github.com/scylladb/seastar/blob/7cbf032d587ea37b9f4abb23e7635d6af2de88ec/include/seastar/net/tcp.hh#L1722).
- **Commit:** [3bffa13](https://github.com/rhea-io/stackbench/commit/3bffa135e)

### F6 · After a timeout, send again what else was lost
- **Problem:** after several losses close together, the answer can wait for one timeout per lost packet: 1 s at first, then twice as long each time.
- **Reason:** after a timeout a sender may have one packet under way, then more as acknowledgements arrive (slow start; RFC 5681, 3.1). `tcp.hh:1983-2006` sends the first missing piece again, whole: up to 64 KB if the card cuts the packets (TSO). The acknowledgement that follows makes it send no other piece.
- **Change:** send again from the lost packet on, packet by packet, never past Seastar's own sending limit, which F3 keeps within the standard's. What is sent again doesn't measure the round trip.
- **Test:** four packets of an answer in a row lost from the server to the client, each once, 200 runs.

  | | Original | All but this fix | All fixes |
  |---|---|---|---|
  | Waits, simulated clock | 90 / 140 | 13 / 16 | 8 / 11 |
  | Waits, real clock | 46 / 82 | 11 / 11 | 3 / 8 |
  | Longest wait, ms, simulated clock | 3,999 / 3,999 | 1,999 / 1,999 | 999 / 999 |
  | Longest wait, ms, real clock | 4,000 / 4,002 | 4,000 / 4,000 | 798 / 1,000 |
  | Most bytes that left at once after a timeout, simulated clock | 49,421 / 62,464 | 8,760 / 4,664 | 1,460 / 1,460 |

  With the real clock this repair doesn't make the waits fewer in every run. What it shows there is that none takes longer than one timeout.

- **Needed by:** SPDK, whose answers of 128 KiB are about 90 packets each.
- **Side effect:** a packet that the client already has can be sent once more, as after any timeout without SACK (the client's list of what it has, which Seastar never asks for).
- **Upstream:** not fixed in [7cbf032](https://github.com/scylladb/seastar/blob/7cbf032d587ea37b9f4abb23e7635d6af2de88ec/include/seastar/net/tcp.hh#L1983-L2006).
- **Commit:** [5d1bdd3](https://github.com/rhea-io/stackbench/commit/5d1bdd3c9)

### F7 · Hand over received data one packet at a time
- **Problem:** with the 32 MiB of P1 and all of them unread, the server crashes once it has read them. **Only our 32 MiB need this repair:** the authors' 3,737,600 bytes are too few for the crash.
- **Reason:** `tcp.hh:1783-1790` returns the whole queue as one piece. Freeing it calls itself once per packet: 22,983 packets need about 368 KiB of stack, and a Seastar thread has 128.
- **Change:** return one packet per read.
- **Test:** the client filled the 32 MiB before the application read.

  | | All but this fix | All fixes |
  |---|---|---|
  | Bytes in the first piece | 33,554,432 | 1,460 |
  | Result | the program ends (segmentation fault) | all 33,554,432 bytes read and right |

- **Needed by:** SPDK with P1.
- **Side effect:** an application reads more often, in smaller pieces.
- **Upstream:** not fixed in [7cbf032](https://github.com/scylladb/seastar/blob/7cbf032d587ea37b9f4abb23e7635d6af2de88ec/include/seastar/net/tcp.hh#L1783-L1790).
- **Commit:** [ccf2876](https://github.com/rhea-io/stackbench/commit/ccf28769f)

### F8 · Raise the sending limit for duplicate acknowledgements only during a repair
- **Problem:** if a packet is lost right after a loss was repaired, or the first packet of a connection is lost, Seastar can send far more into the loss than the standard allows.
- **Reason:** three duplicate acknowledgements start a repair, but not if they ask for something the last repair already covered (RFC 6582, 3.2, step 2). Only a repair raises the limit for what may be under way: by three packets, and by one for each further duplicate (RFC 5681, 3.2). `tcp.hh:1436` and `1439` raise it without a repair, too, and a sender must not send more than the limit allows (RFC 5681, 3). The code is the authors', but **F2 makes it our fault as well**: it lets many more duplicate acknowledgements count, and so this happens far more often. That is why this repair's commit comes before F2's.
- **Change:** don't count a third duplicate acknowledgement that can't start a repair. The limit then stays as it is. The first two let out one packet each, as before (RFC 3042).
- **Test:** a client by hand, then losses at random in both directions. All of it with the simulated clock. The last four rows are from a copy of `tcp.hh` with a counter: how often a third duplicate started no repair, and how many of the pieces sent from then on went past the standard's limit and those two packets, by how many bytes at most.

  | | Original | All but this fix | All fixes |
  |---|---|---|---|
  | The first packet of a connection lost, duplicates 3 and 4: packets sent (the standard: 0) | 1 | 1 | 0 |
  | A packet lost right after a repair, duplicates 3 to 8: packets sent (the standard: 0) | 5 | 5 | 0 |
  | SPDK, 0.1 % lost, 600 runs of 64 requests: third duplicates without a repair | 5 | 118 | 120 |
  | The same: pieces past the limit | 82 of 82, 58,235 | 379 of 426, 58,235 | 0 of 32 |
  | Small answers, 1 % lost, 120 runs of 3,000 requests (original: 36 runs): the same | 0 of 0 | 16,217 of 16,742, 207,160 | 0 of 546 |
  | 16 SPDK connections, a queue of 1,024 packets and 25 Gbit/s on the way to the client: the same | 0 of 0 | 331 of 333, 229,220 | 0 of 2 |

- **Needed by:** SPDK when 0.1 % of the packets are lost; Masstree, memcached, H2O and Knot when 1 % are.
- **Side effect:** none found: the waits differ between runs, not in one direction. With SPDK and 0.1 % lost, 3,000 runs with each window had 594 / 637 waits without this repair and 592 / 642 with it. With small answers and 1 % lost, 300 runs with each window, all waits together took 235,463 / 278,182 s without it and 253,106 / 272,613 s with it, the longest 3.2 / 15.0 s and 7.0 / 8.6 s. Without losses every packet left at the same time.
- **Upstream:** not fixed in [7cbf032](https://github.com/scylladb/seastar/blob/7cbf032d587ea37b9f4abb23e7635d6af2de88ec/include/seastar/net/tcp.hh#L1436-L1439).
- **Commit:** [790c33b](https://github.com/rhea-io/stackbench/commit/790c33be0)

## Integration

### I1 · Build a shared C++23 library against shared DPDK 26.03
- **Reason:** our adapters link a shared Seastar library against [Shared DPDK 26.03](../../deps/libs/dpdk/CHANGES.md). The authors' build looks for the single drivers of their own static DPDK, and one source file uses `vector::assign_range`, which our compiler (GCC 14.3) doesn't have.
- **Change:** add the Nix recipe, find DPDK through its `libdpdk` package in the build and in the installed CMake files, and pass `begin()` and `end()` in `src/core/metrics.cc`.
- **Commit:** [c324b25](https://github.com/rhea-io/stackbench/commit/c324b253a)

### I2 · Keep Seastar's memory allocator apart from the application's
- **Reason:** applications such as Masstree (a key-value store) and H2O (a web server) bring an allocator of their own. With both in one program, memory from one can end up in the other, or the start calls itself without end.
- **Change:** add a build option that hides Seastar's allocator behind names of its own, look up all functions of the allocator below it together, and guard that lookup against calling itself.
- **Commit:** [6d2c16a](https://github.com/rhea-io/stackbench/commit/6d2c16a00)

### I3 · Start on the chosen network card, with our queue size and MTU
- **Reason:** the authors' code waits for its worker threads before it starts them, takes every network card it finds, refuses a card that checks only some of the checksums, ignores the MTU, and gives each queue 512 descriptors.
- **Change:** start the workers first, add the options `--dpdk-allow` (the one card to use) and `--mtu`, let Seastar check the checksums itself if the card doesn't check them all, and set the default to 1,024 descriptors and 2,048 buffers per queue in each direction. F1 doubles only the TX counts on `mlx5` with huge pages. An MTU above 2,026 is refused because a packet with its 22 bytes of Ethernet framing must fit one receive buffer of 2,048 bytes.
- **Commit:** [93e8b64](https://github.com/rhea-io/stackbench/commit/93e8b6494)

### I4 · Use the application's own limit for waiting connections
- **Reason:** an application says with `listen()` how many connections may wait for it. Seastar took 100 instead, without a word.
- **Change:** hand the application's number to Seastar's TCP.
- **Commit:** [efb294b](https://github.com/rhea-io/stackbench/commit/efb294b12)

### I5 · Build with Clang as well as GCC
- **State:** we tested Clang 19.1.7 offline only. The Release build keeps the shared C++23 library and shared DPDK 26.03, with the default linker (GNU `ld.bfd` 2.44 here) and no link-time optimisation.
- **Reason:** in `seastar-fixed` Clang treated the unused constant for the number of send buffers as an error.
- **Change:** allow Clang for both versions. In `seastar-fixed` reuse the constant for twice the default ring size (2,048 send buffers). The pool still holds four times that ring size (4,096 buffers) only on `mlx5` with the huge page memory backend. With the private allocator (I2), remap the allocator symbols in both test objects before linking, as our adapters do. Otherwise code generated from Seastar's templates can free Seastar's memory through the system allocator.
- **Test:** with the private allocator on and off, the simulated `mlx5` and TCP tests passed in `seastar-fixed`. In both Clang builds of `seastar`, the `mlx5` test reported the VFIO attempt and zero registered pools (F1), then exited on `SIGSEGV`. The test of the original requires a failure message and a nonzero exit. The TCP test reported the same 22 failures with either allocator.
- **Commits:** [49c668a](https://github.com/rhea-io/stackbench/commit/49c668ab1), [591b08c](https://github.com/rhea-io/stackbench/commit/591b08cd4)

### I6 · Run the simulated tests of the repairs on both versions
- To check that the tests catch the original faults, `tests.simulated` runs `stackbench_mlx5_test` and `stackbench_tcp_test` against each installed library. Each test must exit with a failure message and a nonzero status on `seastar` and pass on `seastar-fixed`. Neither needs a network card, huge pages or `/sys`.
- The tests give `pkg-config` the library directory explicitly because `seastar.pc` adds the installation prefix to a path that already includes it ([7ca53e2](https://github.com/rhea-io/stackbench/commit/7ca53e289c6af608bf86d7efd5bd51f28c63697b)).

### I7 · Record receive bursts and socket calls to pair with NIC captures
To match socket calls to NIC captures, Seastar records the time just before each receive burst that returns frames and how many frames it returned. For each read or write that transfers data, the adapter records the byte count and one timestamp, taken when a read returns and when a write is entered. The recording launcher leaves this off by default, and five paired Runs will measure its cost.

## Improvements

### P1 · Set the size of both buffers at the start
- **Reason:** SPDK gets 32 MiB each way per connection on every stack that can take them. **That size is our choice, not a repair.** Seastar's 212,992 bytes to send and 3,737,600 to receive are constants.
- **Change:** add the option `--tcpv4-buffer-size` to the repaired version: the bytes a connection queues to send and offers to receive, up to 65,535 KiB. With it the window counts in units of 1,024 bytes instead of 128. The launcher sets it for SPDK alone; Masstree, memcached, H2O and Knot keep the authors' sizes.
- **Test:** `stackbench_tcp_test`. Before the application read anything, the repaired version took all 33,554,432 bytes it had offered, and it had up to 17,944,576 bytes under way to the client at once.
- **Side effect:** a connection can take up to about 160 MiB of memory if both buffers are full. A client with more room can also have more packets waiting at the server's receive ring of 1,024, where they can be lost.
- **Commit:** [6cd55bf](https://github.com/rhea-io/stackbench/commit/6cd55bf2a)

## Limits of the original

- **Buffers of a fixed size.** A connection queues 212,992 bytes to send and receives into 3,737,600 bytes (29,200 with window scale 7). In `seastar` no setting changes them, so it has neither the 64 KiB each way that our small applications get on other stacks nor the 32 MiB of the storage server (SPDK).
- **MTU up to 2,026** (I3).

## What our adapters avoid

- **Too much at once:** Seastar takes a write of any size as long as its queue isn't full. Our adapters hand over one write at a time.
- **Use after close:** they refuse to write after the application has closed its sending side. Seastar itself refuses only once all earlier data is acknowledged.
- **Waiting for the end of the client's data:** Seastar has a call for that, which can wait for ever (see below). Our adapters read until the end instead.
- **Memory still in use:** a closed connection is kept until its last read, write or connect has returned.

## Known faults a workload of ours can meet

Masstree, memcached, H2O and Knot (a DNS server) run with 256 connections and small answers, SPDK with 16 connections and 4 open requests of 128 KiB on each. We showed the faults in simulation, as above, unless a figure says "measured".

**In `seastar` alone.** `seastar-fixed` repairs them; the figures are under the repair's name.
- **One lost packet of an answer costs about a second (F2).** Seastar sends a lost packet again early only after three duplicate acknowledgements that offer the same window as the last one it took. Our client's window changes as it reads, so most of them don't count.
- **Each lost packet of a write waits for a late acknowledgement (F4).** The client loses several packets in a row on the way to the server, for example at the server's full receive ring during writes of 128 KiB to SPDK. That costs up to 200 ms for each of them, one after the other.
  - *Measured, one Run of SPDK with the original, client to server:* 15,526 packets were lost at the server's ring. Of 361,911 requests, 2,156 took 0.1 s or longer, 2,149 of them a multiple of 0.2 s (835 at 0.2 s, 648 at 0.4 s, 194 at 0.6 s, 173 at 0.8 s, 128 at 1.0 s), the slowest 3.6 s. 8 requests on 2 connections were still open 5 s after the end of the load. Those connections were probably still moving, one packet each 0.2 s, and not dead.
- **The program ends after two losses on one connection (F5).** See F5 for what the client's window has to look like.
- **Too much after a timeout (F3).** Seastar sends new packets into the loss as if nothing had happened: 133 of 133 such packets went past the standard's limit with small answers and 1 % of the packets lost.
- **Too much after a loss with little under way (F3).** The client loses a packet while only a few are under way (3 in our test). Seastar's limit for unacknowledged data can jump to about 2 GiB, and it sends new packets into the loss.
- **Too much after a loss, without a repair (F8).** A packet is lost right after a loss was repaired, or the first of a connection. Seastar sends a new packet for each further duplicate acknowledgement and never the missing one: 7,300 bytes for the 3rd to the 8th.
- **After a burst of losses, one lost packet a timeout (F6).** The client misses several packets in a row, and none of the later ones brings the repair about. Seastar then sends only the first one again. Each further one waits for a timeout of its own, 1 s at first and doubling up to 60 s. What it sends after a timeout can be up to 64 KB at once, where the standard allows one packet.

**In both versions, not repaired**
- **The acknowledgement of a packet that arrives too early isn't read.** The server and its client lose a packet at the same time. Until the client's lost packet arrives again, Seastar puts the later ones aside with their acknowledgements and windows unread, so it doesn't notice that its own packet is missing, and the answer can wait up to 1 s. The standard lets a receiver hold such a packet back (RFC 9293, 3.10.7.4). To meet it, data has to be on its way in both directions at once, as with SPDK. No byte is lost or wrong. A client that takes back room it has offered could also be sent more than it now wants, if a late packet still offers the old room; Linux's TCP doesn't take room back unless told to.
  - *One packet lost each way, 100 runs, real clock:* 34 / 33 waits in the original and 17 / 23 in `seastar-fixed`.
  - *SPDK, 0.1 % lost at random in both directions, 60 runs of 64 requests, real clock:* 68 / 71 and 35 / 37 waits, for this and all other reasons.
- **Without a timeout, the sending limit grows too fast.** The standard allows one packet more for each acknowledgement (RFC 5681, 3.1). `tcp.hh:1043` adds one for each packet acknowledged, `tcp.hh:1057` one for a part of a packet, and one acknowledgement often covers two or more. To meet it, a client only has to acknowledge several packets at once, as ours does; no loss is needed. F3 changes that only after a timeout.
  - *SPDK, nothing lost, 40 runs of 64 requests:* 2,092 of 13,991 pieces that Seastar sent (up to 64 KB each, which the card cuts into packets) went past the standard's limit in the original and 2,590 of 14,283 in `seastar-fixed`, with at most 1.5 times as much under way as allowed.
  - *SPDK, 0.1 % lost at random, 300 runs with each window:* the most past the limit, for any reason but a timeout, was 289,539 bytes in the original and 155,940 in `seastar-fixed`.
- **Fewer duplicate acknowledgements than packets.** Seastar takes up to 32 packets from the ring at a time and answers all that arrive behind a gap in one such batch with a single acknowledgement. The client needs three before it repairs quickly. If its later packets arrive in one or two batches, it waits for its own timeout of 0.2 s instead.
  - *Open:* how long writes wait when the receive ring overflows, with F4 alone and with all other repairs but F4. F4's test loses three packets in a row, not a full ring.
- **A lost message that the window is open again costs a second** (client to server). The client's window was full, the client reads, and its one message about that is lost. Seastar asks after 1 s and goes on with the right bytes. With the real clock the message was lost in 11 of 40 runs of the original and in 5 of 40 of `seastar-fixed`; each time it took 1.0 s.
- **A client that stops reading while many answers wait.** No loss is needed. Seastar asks about the closed window with a new byte each time, which the client can't take. Once the window is open, Seastar goes on behind these bytes, and they wait for a timeout that has doubled with each question.
  - *One connection with 1,024 open requests to H2O:* after a pause of 3, 6 and 12 s the rest took 1.3, 10.4 and 52.4 s, in `seastar-fixed` 1.2, 2.2 and 4.2 s. After 70 s both had reset the connection.
  - *256 connections with 1,024 open requests each, Linux's TCP as the client on the server's CPU, nothing dropped:* in 4 of 7 runs of the original and 4 of 8 of `seastar-fixed` all of them had their answers within 60 s, in the others 220 to 235 and 203 to 252 of them. With other work on that CPU it was 28 and 91 in two runs of the original and 90 in one of `seastar-fixed`. This doesn't tell the versions apart. Our load generator reads in every round of its thread.
- **A missing acknowledgement.** New data from the client arrives together with the acknowledgement that makes the server send a lost packet again. That data isn't acknowledged until something else is sent, or the client sends it again (0 acknowledgements for 2,920 bytes).
- **Too much after a loss.** The client loses at least two of many packets under way, and the first repair completes most of them (18 of 20). `tcp.hh:1382` then takes more from the limit than it is, and it jumps to about 4 GiB, until the repair is over. That happened 25 times in the original and 31 times in `seastar-fixed` with SPDK, 0.1 % lost at random, 600 runs of 64 requests.
- **A line in the log.** The server closes a connection before the client has acknowledged the last answer. Seastar logs an ignored error, because our adapter for all but memcached closes it a second time when it drops the connection.

## Other known faults

None of our five applications and their clients does what these take. Whoever adds an application should check them. They are in both versions unless a repair is named. "Read" means that we found it in the code and didn't show it.

**What the client does**
- It takes back a window it had offered, down to 0, while data is under way: when Seastar sends that data again, the program ends on an assertion (`seastar` alone, F5).
- It keeps its window closed for about a minute and answers every question about it: Seastar resets the connection after 5 questions.
- It closes its sending side and then waits for an answer larger than its window: the rest never comes (0 of 3,072 bytes).
- It drops data or resets the connection when the right edge of the window offered to it moves back by less than one unit of the window scale: less than 128 bytes, with P1 less than 1,024. Seastar rounds the window down to such units in every acknowledgement; the standard allows that (RFC 7323, 2.4).
- It resets its connection while its window is closed: Seastar's timer for asking about the window goes on after the connection is gone.
- It resets its connection while the application waits for the end of its data: the application isn't told. The same if the client vanishes without an answer to the server's own close.
- It asks for a window scale above 14, which the standard forbids: Seastar doesn't limit it and can send more than the client offers.
- It sends more than 10,649 packets to a port nobody listens on, from an address that can't be resolved: Seastar stops refusing such packets for good, also for others.

**What the application does**
- It closes its sending side and reads the client's remaining data only after the client has closed, too: that data is gone (500 and 400 bytes in our tests).
- It leaves many packets unread and then reads: in `seastar` it gets them all as one piece (200 packets, 292,000 bytes; repaired by F7). Freeing that piece needs stack for each packet; HAProxy, a load balancer, crashed on a very long one.
- It opens connections itself. Right after the start Seastar can send more than the other side offers (4,380 bytes instead of 2,000). An attempt that fails or is given up while the address is still being looked up can go on sending, and may use freed memory (read). If the other side starts with a closed window, the first data is never sent. If it doesn't know window scaling, Seastar tells it a wrong window.
- It lets clients send more than a thread has memory for: the program ends instead of dropping the packet.
- It changes its user or gets another such signal while Seastar runs on its `epoll` engine: the program ends on an assertion. Our launcher names the engine `linux-aio`, so `epoll` isn't used.

**How it is started**
- With the engine `io_uring`, Seastar's default: on a server without traffic, a thread that waits with a time limit isn't woken when the time is up. Masstree, memcached, H2O and Knot then don't notice the signal to stop until a new connection or request arrives. Our launcher now names `linux-aio`, which doesn't have this fault ([86295bf](https://github.com/rhea-io/stackbench/commit/86295bf43)). The first runs of Masstree, memcached and H2O (commit [03b756f](https://github.com/rhea-io/stackbench/commit/03b756fd8)) were made with it: every request was answered, but none of the three ended on its first signal.
- With `--hugepages` on a Mellanox card (`mlx5`): the start ends with "Cannot map DMA" (`seastar` alone, F1).
- With `--hugepages` on another card: the 128 bytes in front of each receive buffer belong to something else, and a driver that writes there destroys it. The `mlx5` driver doesn't. Packets that span several receive buffers corrupt the list of free ones, and the program ends on an assertion. That takes a card that merges packets (`--lro on`); I3 refuses the MTU that would do it, too.
- With more than one thread, if the network card or one of its queues can't be set up: the program hangs until it is killed.
- On a card that cuts large packets itself (TSO) but can't fill in the IPv4 checksum, such as `virtio`: the program ends on an assertion (read).

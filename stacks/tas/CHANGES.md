# Our changes to TAS

Authors' commit: [d3926ba](https://github.com/tcp-acceleration-service/tas/tree/d3926baf6ad65211dc724206a8420715eb5ab645). Settings aren't listed here; they are in the launcher's settings file.

TAS is a separate process that handles TCP on CPUs of its own. Applications reach it through shared memory.

`tas` is the authors' code and what it needs to run here. `tas-fixed` is the same source with the repairs and the improvement.

| | Change | In `tas` | In `tas-fixed` | Commit |
|---|---|:-:|:-:|---|
| **Fixes** | | | | |
| F1 | Send nothing when the client's window ends before the data under way | | ✓ | [90806c7](https://github.com/rhea-io/stackbench/commit/90806c7e8) |
| F2 | Keep to the client's window after a loss | | ✓ | [74b8172](https://github.com/rhea-io/stackbench/commit/74b8172df) |
| F3 | Ignore the window of an ACK that others have overtaken | | ✓ | [3c7dc71](https://github.com/rhea-io/stackbench/commit/3c7dc71aa) |
| F4 | Start an application's connection to TAS from cleared memory | | ✓ | [1cb6dd6](https://github.com/rhea-io/stackbench/commit/1cb6dd628) |
| F5 | Report a socket as writable only while it has room | | ✓ | [64d6456](https://github.com/rhea-io/stackbench/commit/64d64561f) |
| F7 | Don't take a late ACK for a loss | | ✓ | [f471f54](https://github.com/rhea-io/stackbench/commit/f471f549e) |
| F8 | Start a connection's rate control at zero | | ✓ | [ca52207](https://github.com/rhea-io/stackbench/commit/ca5220795) |
| F9 | Ask again when the ACK that opens a closed window is lost | | ✓ | [7c81399](https://github.com/rhea-io/stackbench/commit/7c813999f) |
| F10 | Take the window together with the ACK, also after a lost packet | | ✓ | [aa3104a](https://github.com/rhea-io/stackbench/commit/aa3104acd) |
| F11 | Leave packets in the card's queue until every application queue has room | | ✓ | [bb8f9d7](https://github.com/rhea-io/stackbench/commit/bb8f9d758) |
| **Integration** | | | | |
| I1 | Build with CMake and Nix against shared DPDK | ✓ | ✓ | [dfde7a5](https://github.com/rhea-io/stackbench/commit/dfde7a559) |
| I2 | Give the network card the same queue capacity as the other stacks | ✓ | ✓ | [0020ab3](https://github.com/rhea-io/stackbench/commit/0020ab3ba) |
| I3 | Start the control thread on its own CPU, after the packet threads | ✓ | ✓ | [a4d3d9a](https://github.com/rhea-io/stackbench/commit/a4d3d9ad3) |
| I4 | Let our socket adapters use the library | ✓ | ✓ | [ade72c3](https://github.com/rhea-io/stackbench/commit/ade72c37b) |
| I5 | Count the CPU time spent on real work | ✓ | ✓ | [514c132](https://github.com/rhea-io/stackbench/commit/514c132af), [4d6b88f](https://github.com/rhea-io/stackbench/commit/4d6b88f3a) |
| I6 | Build with Clang as well as GCC | ✓ | ✓ | [9266a95](https://github.com/rhea-io/stackbench/commit/9266a9580) |
| I7 | Use the RSS table size reported by DPDK | ✓ | ✓ | [825e322](https://github.com/rhea-io/stackbench/commit/825e32253) |
| I8 | Record receive bursts and socket calls to pair with NIC captures | Optional | Optional | [111ce99](https://github.com/rhea-io/stackbench/commit/111ce9990641c205fef7820be6598b864f8603c9), [b33c70a](https://github.com/rhea-io/stackbench/commit/b33c70af2be431ada79a1979cf165aade77c51ee) |
| **Improvements** | | | | |
| P1 | Use 32 MiB each way on a connection | | ✓ | [1d70118](https://github.com/rhea-io/stackbench/commit/1d7011824) |

## Fixes

An ACK is the client's message that data has arrived; it also carries the window, the amount of data the client can still take. We tested every fix in a simulation on one machine: TAS's real code runs in it, but no network card. "Without the fix" is `tas`, unless we say otherwise. "The SPDK case" is a test in which the storage server SPDK answers a read of 128 KiB to a client whose window is 64 KiB, as our client's is at first. It never sends beyond the window in `tas-fixed`, and every byte is compared.

### F1 · Send nothing when the client's window ends before the data under way
- **Problem:** if a client's window ends before the data already under way, TAS takes the window for unlimited and sends whatever its buffer holds.
- **Who meets it:** SPDK after a lost segment. With 32 MiB each way (P1), the end of our client's window can move back by up to 1,023 bytes, by rounding.
- **Reason:** TAS subtracts the bytes under way from the window as unsigned numbers, so a negative result becomes nearly 4 GiB.
- **Change:** the result is 0 in this case.
- **Test:** the SPDK case with one or four segments lost, on `tas-fixed` with and without this fix.

  | | Without the fix | With the fix |
  |---|---|---|
  | Sent beyond the client's window | up to 43,440 bytes | 0 |

- **Side effect:** none found.
- **Upstream:** not fixed.
- **Commit:** [90806c7](https://github.com/rhea-io/stackbench/commit/90806c7e8)

### F2 · Keep to the client's window after a loss
- **Problem:** after a loss, TAS sends up to twice as much as the client's window allows.
- **Who meets it:** SPDK with a single lost segment, because its answers fill the client's window.
- **Reason:** when TAS goes back to the missing byte, it adds the bytes under way to the window, although sending them never reduced it.
- **Change:** leave the window as it is.
- **Test:** TAS has to send again while the client's window is closed, or 4,096 bytes wide.

  | | Without the fix | With the fix |
  |---|---|---|
  | Sent into a closed window | 1,448 bytes | 0 |
  | TAS's idea of a window of 4,096 bytes | 8,192 bytes | 4,096 bytes |

- **Side effect:** none found.
- **Upstream:** not fixed.
- **Commit:** [74b8172](https://github.com/rhea-io/stackbench/commit/74b8172df)

### F3 · Ignore the window of an ACK that others have overtaken
- **Problem:** when ACKs overtake each other on their way, an older one can close the window again after it has opened, and the connection waits. Or it opens a window that has closed, and TAS sends more than the client takes.
- **Who meets it:** every application if the network changes the order of packets; SPDK most easily, because it fills the window.
- **Reason:** TAS takes the window from every packet, also from an ACK that it has just refused as old.
- **Change:** take it only from an ACK that acknowledges new data or offers a larger window.
- **Test:** the SPDK case with ACKs in the wrong order and nothing lost, on `tas-fixed` with and without this fix.

  | | Without the fix | With the fix |
  |---|---|---|
  | Longest wait for the next byte | 221.3 ms | 5.0 ms, the client's own pause |
  | Resends | 1 | 0 |

- **Side effect:** if a client takes back window without acknowledging anything new, TAS learns of it with the next acknowledged byte.
- **Upstream:** not fixed.
- **Commit:** [3c7dc71](https://github.com/rhea-io/stackbench/commit/3c7dc71aa)

### F4 · Start an application's connection to TAS from cleared memory
- **Problem:** an application's connection to TAS can fail at its start.
- **Who meets it:** any of the servers; each makes one such connection. We haven't seen it happen: outside the test, the memory was zero in 9 of 9 starts.
- **Reason:** TAS never sets the number of bytes it has received from the application. What stood in that memory before decides whether it takes the first request.
- **Change:** clear the memory.
- **Test:** the memory was used before. Without the fix, TAS refuses the first request and closes the connection; with it, TAS takes the request.
- **Side effect:** none.
- **Upstream:** not fixed.
- **Commit:** [1cb6dd6](https://github.com/rhea-io/stackbench/commit/1cb6dd628)

### F5 · Report a socket as writable only while it has room
- **Problem:** a socket whose send buffer is full is still reported as writable. An application that waits for room is woken in every round, and each time it fails to send.
- **Who meets it:** the DNS server Knot, the web server h2o and memcached wait for room once an answer doesn't fit. That takes hundreds of open requests on one connection, or fewer after a loss.
- **Reason:** the library marks a socket as writable but never takes the mark back.
- **Change:** take it back when a send has filled the buffer. The mark returns with new room, as before.
- **Test:** a send buffer of 1,024 bytes is filled. Without the fix, `epoll_wait()` still reports the socket; with it, only after the client has acknowledged data.
- **Side effect:** none found.
- **Upstream:** not fixed.
- **Commit:** [64d6456](https://github.com/rhea-io/stackbench/commit/64d64561f)

### F7 · Don't take a late ACK for a loss
- **Problem:** TAS takes an ACK that its client holds back for a loss, sends the data again and halves the connection's rate, without a lower limit.
- **Who meets it:** SPDK. A new connection sends its packets 1 to 2 ms apart, and the client holds back the ACK of a single one for up to 40 ms. TAS sends again after 0.3 to 1 ms and halves the rate each time, until the connection stands still. We measured that on our network: in two Runs of `tas`, 1 and 6 of 16 connections stood still, and 3 and 2 more had whole seconds without an answer. That this fault is the cause, and that the repair cures it, we know from a simulation with TAS's code. On our network `tas-fixed` has run once with SPDK: no connection stood still, and each got between 62,153 and 77,235 answers, against 16 to 81,782 in `tas`. One Run doesn't prove the cure. With the small answers of the other four it is rare: see "Known faults of the original".
- **Reason:** TAS sends again after 6 to 8 round-trip times without an ACK. It measures that time with every ACK, so what the client holds back is in it, but only until TAS sends again: that ACK then counts for the second copy, TAS measures the bare round trip and takes the next held-back ACK for a loss, too. One such resend among 50 ACKs halves the rate. A client may hold back an ACK for 40 to 200 ms. The authors' setting for this wait counts round trips, not milliseconds.
- **Change:** wait for the round-trip time and 200 ms, as Linux does at least.
- **Test:** nothing is lost, except in the last row. The first two rows are the SPDK case, on `tas-fixed` with and without this fix. In the first, the client reads 128 KiB 32 times in a row, and TAS's own code decides when each packet leaves. In the second, the client is away for 5 ms while its window is closed. The others have 256 connections with answers of 200 bytes and a round trip of 20 us.

  | | Without the fix | With the fix |
  |---|---|---|
  | SPDK: 4,194,304 bytes in a row | 487,976 after 10 s | all after 0.22 s |
  | SPDK: resends of one answer | 12 | 0 |
  | 320,000 small answers per second: sent again | 0.08 of 100 | 0 |
  | A single lost answer arrives after | 0.2 ms | 200.1 ms |

- **Side effect:** the last row: a loss that no three repeated ACKs report is repaired after 200 ms at the earliest. In the SPDK case, the longest wait after one lost segment grows from 0.3 to 200.2 ms.
- **Upstream:** not fixed.
- **Commit:** [f471f54](https://github.com/rhea-io/stackbench/commit/f471f549e)

### F8 · Start a connection's rate control at zero
- **Problem:** TAS's first decision about a connection's rate rests on numbers that nobody has set. It counts losses that never were, halves the rate and ends the fast start.
- **Who meets it:** every connection of all five applications. On our network, `tas` reported 428,635 to 1,322,504 losses within its first seconds, but had sent again at most 3,384 times.
- **Reason:** TAS doesn't clear a new connection's memory, nor the counters that the last connection with the same number left.
- **Change:** clear both.
- **Test:** 256 connections start in memory that was used before; the network loses nothing and marks nothing as congested.

  | | Without the fix | With the fix |
  |---|---|---|
  | Losses counted | 10,857,192 | 0 |
  | Data counted as congested | 712 GB | 0 |

- **Side effect:** a connection that begins with writes can start more slowly, because it stays in the fast start (see "A rate without a lower limit" below).
- **Upstream:** not fixed.
- **Commit:** [ca52207](https://github.com/rhea-io/stackbench/commit/ca5220795)

### F9 · Ask again when the ACK that opens a closed window is lost
- **Problem:** if the client's window is closed and the one ACK that opens it again is lost, the connection can stand still for good.
- **Who meets it:** SPDK: its first answer of 128 KiB closes the client's window of 64 KiB, and the client announces the new room only once.
- **Reason:** TAS sends nothing while the window is closed, and its timer only looks at data under way.
- **Change:** let that timer also run for data that waits for a closed window. TAS then sends an empty packet, which the client answers with its current window (RFC 9293).
- **Test:** the SPDK case loses this ACK once; the client was away for 50 us to 3.2 ms before.

  | | Without the fix | With the fix |
  |---|---|---|
  | Connections that stand still | 3 of 7, at 65,535 of 131,072 bytes | 0 of 7 |
  | Longest wait for the next byte | no end within 10 s | 213.0 ms |

  In `tas`, superfluous resends (F7) save the other 4. With all other fixes but without this one, all 7 stand still.
- **Side effect:** while a client keeps its window closed, it gets an empty packet about every 200 ms, and the connection's rate is halved each time.
- **Upstream:** not fixed.
- **Commit:** [7c81399](https://github.com/rhea-io/stackbench/commit/7c813999f)

### F10 · Take the window together with the ACK, also after a lost packet
- **Problem:** after a client's packet is lost, TAS can send up to a whole window more than the client allows.
- **Who meets it:** SPDK if a request or a piece of a write is lost while its answers fill the client's window. Our client has four requests of 128 KiB open, so their answers hardly ever fill its window once that has grown. The others only with so many open requests on one connection that their answers fill 64 KiB.
- **Reason:** the window counts from the last byte the client has acknowledged. TAS takes the ACK of a packet that arrives behind the lost one, but not its window, so the old window counts from the new place. When the lost packet comes again and acknowledges nothing new, F3 refuses its smaller window, too.
- **Change:** take the window where the ACK is taken, from the same packet and on F3's condition.
- **Test:** an SPDK client asks for blocks of 128 KiB, and one of its requests is lost, on `tas-fixed` with and without this fix. The client's window stays at 64 KiB, or doubles with each answer up to 32 MiB. TAS sends as fast as the window allows.

  | | Without the fix | With the fix |
  |---|---|---|
  | Window of 64 KiB, four open requests: sent beyond it | in 22 of 24 runs, up to 65,536 bytes | 0 |
  | Growing window, four open requests, as our client has: sent beyond it | in 44 of 60 runs, up to 92,448 bytes | 0 |
  | Growing window, up to 515 open requests, enough to fill 32 MiB: sent beyond it | in 9 of 12 runs, up to 5,063,640 bytes | 0 |

  The client dropped nothing in these runs: it had made room again before the data arrived. With four open requests and a growing window, it takes the loss of one of a connection's first five requests. At the rate that TAS itself gives a new connection, the window has grown by then: in 240 simulated runs of 16 connections, half of their requests reads, TAS sent nothing beyond it without the fix either, with 0.1 or 1 % of the client's packets lost, or many in a row.
- **Side effect:** none found. TAS also reads the ACK of a late copy of old data, which RFC 9293 would drop; now the window comes with it there, too. A request without loss takes 1,161 instructions in TAS's packet code instead of 1,167.
- **Upstream:** not fixed.
- **Commit:** [aa3104a](https://github.com/rhea-io/stackbench/commit/aa3104acd)

### F11 · Leave packets in the card's queue until every application queue has room
- **Problem:** TAS ends itself when it has to tell an application thread something and the queue to that thread is full.
- **Who meets it:** Masstree at high load. Measured in one Run of `tas`: it held 1,445,641 requests per second for six seconds, and later in the same Run TAS ended itself with "no space in app rx queue".
- **Reason:** a packet that brings new data, acknowledges something new or ends the connection takes one entry in this queue, which has 65,536. TAS changes the connection first and looks for a free entry afterwards. The queue can fill although Masstree polls in every round, because packets can arrive faster than Masstree works. With 256 connections it is full when 256 entries wait for each. The receive buffer doesn't prevent that: 256 packets with one request each, 22.3 bytes on average in our mix, take less than 6 KiB of a connection's 64 KiB. A GET has 19 bytes and a REPLACE 85.
- **Change:** a packet thread leaves all packets in the card's queue until each of its application queues in use has at least 16 free entries, enough for a whole batch. It has acknowledged and counted nothing of them. It stays awake until it has tried to take packets again. As long as no queue is more than half full, this costs at most one more check per batch and one per 32 entries.
- **Test:** the simulation fills the application's queue. It checks that TAS takes no more packets while the queue is full or has only 15 free entries, then takes one batch when the application frees the 16th entry.
- **Side effect:** not measured. While one queue lacks room, the packet thread also holds back packets for its other application threads and for new connections. Once the card's queue of 1,024 is full as well, the card drops what follows, and the clients have to send it again.
- **Upstream:** not fixed in the authors' commit we use.
- **Commit:** [bb8f9d7](https://github.com/rhea-io/stackbench/commit/bb8f9d758)

## Integration

### I1 · Build with CMake and Nix against shared DPDK
- **Reason:** the authors build with Make against an old DPDK and its kernel interface (KNI), which newer versions no longer have. Both versions use [Shared DPDK 26.03](../../deps/libs/dpdk/CHANGES.md).
- **Change:** add CMake and Nix build files, use DPDK's current names, and leave KNI out. Both `tas` and `tas-fixed` keep the authors' `-O3` and drop their `-fno-omit-frame-pointer` because we measure every stack without forcing frame pointers. Both TAS release builds disable assertions. None of those assertions does work TAS needs.
- **Commit:** [dfde7a5](https://github.com/rhea-io/stackbench/commit/dfde7a559)

### I2 · Give the network card the same queue capacity as the other stacks
- **Reason:** the authors fix the card's queues at 256 descriptors to receive and 128 to send. Our launcher requests 1,024 each way for TAS.
- **Change:** add the options `--nic-rx-descriptor` and `--nic-tx-descriptor`, with the authors' sizes as defaults, and let the packet buffers grow with them.
- **Commit:** [0020ab3](https://github.com/rhea-io/stackbench/commit/0020ab3ba)

### I3 · Start the control thread on its own CPU, after the packet threads
- **Reason:** TAS runs one control thread beside its packet threads. The authors give it no CPU of its own, and it can start before the packet threads are ready.
- **Change:** bind it to the next free CPU TAS was given, or leave it on the main one, wait for all packet threads, and print every thread's number.
- **Commit:** [a4d3d9a](https://github.com/rhea-io/stackbench/commit/a4d3d9ad3)

### I4 · Let our socket adapters use the library
- **Reason:** our applications reach every stack through an adapter, which has to poll TAS and hand its per-thread state from one thread to another. The library offers neither.
- **Change:** add `tas_sync()`, `tas_export_context()`, `tas_import_context()` and `tas_vfcntl()`. The existing calls behave as before.
- **Commit:** [ade72c3](https://github.com/rhea-io/stackbench/commit/ade72c37b)

### I5 · Count the CPU time spent on real work
- **Reason:** TAS polls all the time, so its CPUs always look busy.
- **Change:** count the cycles of the rounds that handled something and print them with TAS's own load report. A round of the control thread that only updated connections for congestion control counts just these updates: with many connections nearly every round has one due, but spends its time on looking at empty queues and at connections that aren't. Measurements before [4d6b88f](https://github.com/rhea-io/stackbench/commit/4d6b88f3a) counted such rounds whole, so their figure for the control thread is too high. Only compiled with `USEFUL_CPU`, which our build sets.
- **Commit:** [514c132](https://github.com/rhea-io/stackbench/commit/514c132af), [4d6b88f](https://github.com/rhea-io/stackbench/commit/4d6b88f3a)

### I6 · Build with Clang as well as GCC
- **Reason:** we build every stack with GCC for the measurements, and a second set with Clang beside it. TAS answers a packet that belongs to no connection with a reset. If the packet has no time stamp, the authors' code passes on a value it never set, which C leaves undefined: Clang drops the check for the time stamp, and TAS crashes on such a packet.
- **Change:** `ts_val` in `send_reset()` starts at 0. It is only used when `ts_opt` is set, so only for a packet with a time stamp. GCC's build sends the same packets as before.
- **Commit:** [9266a95](https://github.com/rhea-io/stackbench/commit/9266a9580)

### I7 · Use the RSS table size reported by DPDK
- **Reason** · The authors asked for 512 entries on mlx5 because the default RSS table had one entry per queue. More entries help TAS spread work evenly when the number of active cores changes. The card on hp172 supports 256 entries and rejected 512 at startup.
- **Change** · DPDK 26.03 reports the usable table size before TAS configures the port. Both versions use that size. Cards that support at least 512 entries keep 512.
- **Commit** · [825e322](https://github.com/rhea-io/stackbench/commit/825e32253)

### I8 · Record receive bursts and socket calls to pair with NIC captures
To match socket calls to NIC captures, TAS's packet thread records a timestamp and the number of frames for each receive burst that returns any. The timestamp is the TSC value that TAS already reads at the start of each polling round. The packet thread writes a stream of its own because TAS polls the card in a separate process from the application. For each read or write that transfers data, the adapter records the byte count and one timestamp, taken when a read returns and when a write is entered. The recording launcher leaves this off by default.

## Improvements

### P1 · Use 32 MiB each way on a connection
- **Problem:** no more than 64 KiB can be under way on a connection, but SPDK asks for 32 MiB each way on every stack.
- **Reason:** TAS doesn't implement window scaling (RFC 7323).
- **Change:** offer and read this option, and start with the window the client offers. In `tas` a connection starts with the length of TAS's own buffer instead, which would now be 32 MiB. Two calculations get wider numbers. Only SPDK uses the 32 MiB; the other applications stay at 64 KiB.
- **Test:** the real connection setup, rate control and packet code with a client that offers 32 MiB.

  | | Without the change | With the change |
  |---|---|---|
  | A client's window of 32 MiB counts as | 32,768 bytes | 33,554,432 bytes |

- **Side effect:** the first answer to a client offers 65,535 bytes instead of 11,680. 64 SPDK connections need 9 GiB of shared memory instead of 4; 16 still fit into 4. The 32 MiB are our choice, and with them the packets of a client can arrive faster than TAS takes them out of its receive queue, which holds 1,024. Measured in one Run of SPDK: 88,878 packets were lost there. All 842,279 requests were answered, but the client sent 214,460 packets again, and one request in a thousand took over 229 ms. `tas`, with its authors' windows of 64 KiB, lost none, but its connections stood still for another reason (F7). TAS doesn't tell the client which packets are missing (no selective acknowledgements, SACK), as its authors built it.
- **Upstream:** not there.
- **Commit:** [1d70118](https://github.com/rhea-io/stackbench/commit/1d7011824)

## Limits

- **64 KiB each way per connection in `tas`.** TAS doesn't implement window scaling, so no more can be under way. SPDK runs with that, too: its requests of 128 KiB pass in pieces. `tas-fixed` has P1.
- **No abortive close in both.** TAS refuses the option for it (`SO_LINGER`), and SPDK goes without. When SPDK closes a connection, the client still gets all data TAS had accepted, then a normal end (FIN); on Linux it gets a reset and unsent data is dropped. TAS keeps the connection and its buffers until the client closes its side as well, and throws away what the client still sends.

## Known faults of the original

`tas` has these faults; `tas-fixed` repairs them. "Measured" means on our network, with a real card. The rest was simulated on one machine with TAS's code.

- **A late ACK counts as a loss.** TAS sends the data again and halves the connection's rate, without a lower limit. *An application meets this when its answers take two packets or more and its client sends nothing while it waits for them.* SPDK does, and **a connection can stand still**. Measured in two Runs: 1 and 6 of 16 connections stood still, and TAS sent again 1,359 and 2,153 times in the first second. The cause, simulated: a new connection sends its packets 1 to 2 ms apart, the client holds back the ACK of a single one for up to 40 ms, and TAS sends again after 0.3 to 1 ms. *With answers of one packet, an application meets this when its client pauses 6 to 8 times as long as its recent average gap and holds back its ACK all that time: a burst followed by a pause.* That is rare and slowed no connection down. Measured with Knot: 0.096 of 100 answers were sent twice at 310,000 requests per second, 0.31 at 1,000 per second, and 0.139 when each client asks again as soon as it has its answer. Repaired by F7.
- **Rate control starts from numbers nobody has set.** TAS counts losses and congestion that never were, halves the rate and ends the fast start. *Every connection of every application meets this.* Measured: TAS reported 428,635 to 1,322,504 losses within its first seconds, but had sent again at most 3,384 times. Repaired by F8.
- **The ACK that opens a closed window is lost.** TAS sends nothing more and has no timer for it, so the connection can stand still for good: 3 of 7 did, at 65,535 of 131,072 bytes. Superfluous resends saved the other 4. *An application meets this when its answers fill the client's window and the network loses this one ACK.* SPDK does. Repaired by F9.
- **More than the client's window after a loss.** TAS counts the bytes under way twice when it sends again, and a window that ends before them counts as unlimited: up to 53,201 bytes beyond the window after four lost packets. The client drops what is beyond. *An application meets this when its answers fill the client's window and a packet is lost.* SPDK does. Repaired by F1 and F2.
- **ACKs that overtake each other.** TAS takes the window from an old ACK, too, and then waits although there is room, or sends more than the client takes. *Every application meets this if the network changes the order of packets,* SPDK most easily. Repaired by F3.
- **A full socket is still reported as writable,** so an application that waits for room is woken in every round and fails to send each time. *An application meets this when an answer doesn't fit beside 64 KiB of unacknowledged ones.* Knot, h2o and memcached do with hundreds of open requests on one connection. Repaired by F5.
- **An application's connection to TAS can fail at its start,** because TAS reads memory it never set. *Every application could meet this;* the memory was zero in 9 of 9 starts we looked at. Repaired by F4.
- **The window behind a lost packet.** TAS takes the ACK of a packet that arrives behind a lost one, but not its window, and sends up to a whole window more than the client allows. *An application meets this when a packet of its client is lost while its answers fill the client's window.* SPDK does. Repaired by F10.
- **A full queue to an application thread.** TAS ends itself when 65,536 entries wait in it. *An application meets this when small packets arrive faster than it works, even if it polls in every round.* Masstree does. Measured in one Run: it held 1,445,641 requests per second for six seconds, and later in the same Run TAS ended itself. Repaired by F11.

## Known faults we don't repair

Both versions have them, unless we say otherwise. SPDK can meet the first one, and in `tas` the second. None of our five applications meets the others: masstree, memcached, h2o, Knot and SPDK open no connections themselves, and our client opens its connections once, keeps them for the whole Run and always reads. Each entry says what an application or its client has to do to meet the fault.

- **A rate without a lower limit.** After every 50 packets with an ACK, TAS limits a connection's rate to 1.2 times what they acknowledged, and halves it after a loss. Packets of a write carry an ACK, too, but mostly acknowledge nothing, so the rate falls while a client writes. *Met when* a client writes before it reads, or when the network loses about 1 of 100 packets. SPDK can meet it in the first second of the load: in a simulation of `tas-fixed`, a read then took up to 0.5 s with our mix of reads and writes, and up to 1.0 s if every connection began with four writes. After 3 s nothing was left of it, and our Runs warm up for longer. We leave it because a lower limit would change how TAS shares out its bandwidth, which the authors decided.
- **Late window update.** If a burst fills the receive buffer up to a rest smaller than one packet, TAS doesn't tell the client when the application has made room again: it only announces a window that opens from 0. A client that only sends full packets then waits for its own timer, ours for 500 ms. *Met when* a client sends more in one go than the receive buffer holds, and the application reads it only afterwards and has nothing to answer yet. SPDK does in `tas` with its writes of 128 KiB: 45 full packets leave 376 of 65,536 bytes. In a simulation with four open writes and a server that looks for data every 100 us, each write waited 500 ms: 4 MiB took 16 s, and 7 ms when TAS announced the room. In `tas-fixed`, SPDK has 32 MiB (P1): there the window never fell below 31 MiB, and no client waited. We leave it because none of our applications meets it in `tas-fixed`: the other four answer every request they read, and the answer tells the client of the room. That also holds when their receive buffer runs full, as h2o's can with the 1,024 open requests that our client allows on a connection.
- **Wrong bytes on a new connection.** TAS doesn't forget out-of-order data of the last connection with the same number, and can hand over bytes that never arrived. *Met when* the server closes a connection, or ends, while an earlier segment of the client is still missing, and another connection follows on the same TAS. There would be no error, and our Runs wouldn't show it: our client doesn't compare data, and SPDK's test device throws writes away. A client can't cause it alone: TAS doesn't accept its FIN while a segment is missing, and ignores its reset. None of our servers closes a connection first.
- **Window messages count as a loss.** After three ACKs in a row that acknowledge nothing new, TAS sends again what the client already has and halves the rate. `tas` also ignores the window in the third; if that one opens a closed window, `tas` stands still for good. `tas-fixed` takes it and goes on at once (F10). *Met when* a client reads in small steps and announces each one. Ours only announces room that at least doubles its window.
- **The end of the offered window can move back by up to 1,023 bytes** (`tas-fixed` only), by rounding, which RFC 7323 allows. *Met by* a client that drops data or resets when the end moves back by less than 1,024 bytes. Ours sends such data again, and TAS accepts everything up to the furthest end it ever offered.
- **Receive buffer larger than the send buffer.** TAS refuses to free receive space, and the connection stands still. *Met when* TAS is started with such sizes. Ours are equal.
- **Receive buffer that isn't a multiple of 64 bytes.** Its address runs into the bits that TAS uses for its own marks. *Met when* TAS is started with such a size. Ours are 64 KiB and 32 MiB.
- **A reset by the client is ignored.** The application never hears of it, and the connection keeps its buffers. *Met when* a client resets connections and the server goes on. Ours does so only when the Run is over.
- **A listening socket can't be closed.** Its port stays taken until the application ends. *Met when* an application closes a listening socket and opens the port again. Ours close it only at their end.
- **Outgoing connections.** If one fails, its port stays taken; if it fails while TAS registers it, TAS goes on using freed memory. *Met when* an application opens connections itself.
- **A repeated SYN without a time stamp ends an open connection.** *Met when* a client sends its SYN again without this option. Ours sends it every time.
- **Full queue from TAS to an application.** The news that a connection was opened, accepted or closed is lost, and freed connections stay in a list. *Met when* more than 16,384 of them wait at once. We have at most 256 connections.
- **Full queue of an application that has ended** (`tas-fixed` only). TAS keeps the connections of an application that has ended, and nobody empties its queue. Once that lacks room, the packet thread takes no more packets, not even for another application (F11). `tas` ends itself instead. *Met when* an application ends, its clients go on sending, and another application uses the same TAS. Each of ours has a TAS of its own.
- **Full queue to TAS's control thread.** A SYN or a reset is dropped. *Met when* 16,384 of these packets wait at once, as with a flood of new connections.
- **Different lengths of the control thread's two queues.** TAS uses the length of the one for the other, too. *Met when* TAS is started with different values for `--nic-rx-len` and `--nic-tx-len`. We set neither.
- **More than 65,536 connections.** The packet thread keeps their number in 16 bits and mixes them up. *Met when* an application has more than that open at once.
- **Errors of `epoll_ctl()` and of moves between threads.** A failed `epoll_ctl()` still changes the count of watched sockets. A connection that can't be moved to another thread counts as moved, or the error has no number. *Met when* an application adds a socket twice, removes one it hasn't added, or moves a connection that is just closing.
- **A failed read from an application's connection to TAS.** TAS looks at the control buffer before it checks that `recvmsg()` succeeded (`tas/slow/appif.c`), and so reads memory it never set. *Met when* TAS is built with assertions, which can then end it. Ours is built without them, and then the value isn't used.
- **Copies of an `epoll` descriptor.** `tas_dup()`, `tas_dup2()` and `tas_dup3()` release a lock through a pointer that they never set (`lib/sockets/manage_fd.c`). With GCC the application crashes, with Clang its next `epoll` call hangs. *Met when* an application copies the descriptor of a TAS `epoll`. Neither of our adapters does.
- **Order of writes to shared memory.** TAS's queues rely on the CPU to keep it. *Met when* TAS runs on a CPU that doesn't, such as ARM. Ours are x86.

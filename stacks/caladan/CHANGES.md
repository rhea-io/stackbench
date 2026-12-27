# Our changes to Caladan

Authors' commit: [bdb4dde](https://github.com/shenango/caladan/tree/bdb4ddebc2198cd95991079ed20e44a5f210d6d3). Settings aren't listed here; they are in the launcher's settings file.

Caladan's network code runs inside the application. A separate process, the iokernel, hands out the CPUs.

| | Change | In `caladan` | In `caladan-fixed` | Commit |
|---|---|:-:|:-:|---|
| **Fixes** | | | | |
| F1 | Let a poll trigger fire again after `poll_wait()` | ✓ | ✓ | [14feef8](https://github.com/rhea-io/stackbench/commit/14feef8fa) |
| F2 | Ask the client for room as soon as a write uses up its window | | ✓ | [560cfe9](https://github.com/rhea-io/stackbench/commit/560cfe945) |
| F3 | Read the client's window on a packet it sends again | | ✓ | [9b59ba9](https://github.com/rhea-io/stackbench/commit/9b59ba901) |
| F4 | Keep a thread that fetches a small packet's buffer from being stopped | | ✓ | [76e2232](https://github.com/rhea-io/stackbench/commit/76e2232b3) |
| **Faults our side avoids** | | | | |
| A1 | Empty the card's receive queue before the application goes on | ✓ | ✓ | [e220e99](https://github.com/rhea-io/stackbench/commit/e220e9921), [8564b57](https://github.com/rhea-io/stackbench/commit/8564b5792) |
| A2 | Refuse a host whose large memory pages have another size | ✓ | ✓ | [5ec16dc](https://github.com/rhea-io/stackbench/commit/5ec16dcd2) |
| **Integration** | | | | |
| I1 | Build with CMake and Nix against shared DPDK | ✓ | ✓ | [7cafb36](https://github.com/rhea-io/stackbench/commit/7cafb36c1) |
| I2 | Drive the card's queues from the application, 1,024 packets each way | ✓ | ✓ | [f19ecf3](https://github.com/rhea-io/stackbench/commit/f19ecf31b) |
| I3 | Name the two CPUs of the iokernel | ✓ | ✓ | [2249700](https://github.com/rhea-io/stackbench/commit/224970051) |
| I4 | Count the CPU time spent on real work | ✓ | ✓ | [aabeb56](https://github.com/rhea-io/stackbench/commit/aabeb56ea) |
| I5 | Leave the CPU's performance counters alone | ✓ | ✓ | [104cc68](https://github.com/rhea-io/stackbench/commit/104cc68b9) |
| I6 | Mark changed files, as the licences ask | ✓ | ✓ | [ff67d46](https://github.com/rhea-io/stackbench/commit/ff67d46e7) |
| I7 | Compile with the authors' optimisations | ✓ | ✓ | [4ab6db1](https://github.com/rhea-io/stackbench/commit/4ab6db102) |
| I8 | Use DPDK 26.03 and hand it on to the applications | ✓ | ✓ | [fce486d](https://github.com/rhea-io/stackbench/commit/fce486dc8) |
| **Improvements** | | | | |
| Imp1 | Let a client have 32 MiB under way to the storage server (SPDK) | | ✓ | [ca193ee](https://github.com/rhea-io/stackbench/commit/ca193ee7d), [2a190b2](https://github.com/rhea-io/stackbench/commit/2a190b222) |

`caladan-fixed` is a second version with our repairs. A switch at compile time (`NETSTACKBENCH_FIXED`) puts them in; without it, the compiler sees the code of `caladan`.

The authors fix a connection's receive window in the source (`TCP_DEFAULT_WIN`, 131,071 bytes) and share one pool of send buffers, 64 MiB per CPU, among all connections. No setting changes either. So the 64 KiB each way of the four small applications apply to neither version, and the 32 MiB of the storage server (SPDK) only to `caladan-fixed` (Imp1).

## Fixes

### F1 · Let a poll trigger fire again after `poll_wait()`
- **Problem:** a server that waits for events hears of the first one only. The next wait never ends.
- **Reason:** `poll_wait()` takes the trigger off its list but leaves it marked as fired, so it is never put on the list again. Removing such a trigger also takes it off the list a second time, which damages the list.
- **Change:** clear the mark. No server of ours could run without this.
- **Test:** the authors' `poll.c` against stand-ins for the threads (`tests/sim/poll_rearm.c`), without iokernel or network card.

  | | Without the fix | With the fix |
  |---|---|---|
  | Checks failed | 3 of 3 | 0 of 3 |

- **Side effect:** none found.
- **Upstream:** not fixed.
- **Commit:** [14feef8](https://github.com/rhea-io/stackbench/commit/14feef8fa)

### F2 · Ask the client for room as soon as a write uses up its window
- **Problem:** after a loss, a connection can stand still for good. The server waits for room, the client for the rest of the answer.
- **Applications:** the web server h2o and the DNS server Knot, when the load ends.
- **Reason:** Caladan starts asking for room only when the application writes once more into the used-up window. h2o and Knot wait until there is room instead. If the one packet that says so gets lost, neither side speaks.
- **Change:** start the authors' own timer of 300 ms when a write uses up the window, and stop it once there is room.
- **Test:** the authors' TCP code against stand-ins for the rest (`tests/sim/ask_for_room.c`). Also a simulation of h2o and Knot, 30 runs of 256 connections for each loss rate, every byte compared.

  | | Without the fix | With the fix |
  |---|---|---|
  | First question for room | none in 60 s | after 300 ms |
  | Connections that stood still, 1 % lost | 59 of 7,680 | 0 of 7,680 |
  | Connections that stood still, 0.1 % lost | 1 of 7,680 | 0 of 7,680 |

- **Side effect:** none found.
- **Upstream:** not fixed.
- **Commit:** [560cfe9](https://github.com/rhea-io/stackbench/commit/560cfe945)

### F3 · Read the client's window on a packet it sends again
- **Problem:** after a loss, the server can send more than the client has room for. The client drops what is too much, and Caladan sends it again after 300 ms.
- **Applications:** all five. h2o, Knot, the key-value store Masstree and the cache memcached need many open requests on one connection, the storage server SPDK doesn't.
- **Reason:** a request that the client sends again has an older sequence number than the acknowledgement it sent in between. Caladan takes the newer acknowledgement from it, but not the window. So it believes that the client has read all it acknowledged.
- **Change:** take the window from every packet that acknowledges something new.
- **Test:** the authors' TCP code against stand-ins for the rest (`tests/sim/window_on_resend.c`), with one lost request. Also simulations with 3 % of the packets lost.

  | | Without the fix | With the fix |
  |---|---|---|
  | Last byte sent into a window that ends at byte 4,000 | 5,000 | 4,000 |
  | h2o and Knot: connections with packets beyond the window | 5 of 3,072 | 0 of 3,072 |
  | Masstree and memcached | 11 of 1,536 | 0 of 1,536 |
  | SPDK | 12 of 2,400 | 0 of 2,400 |

- **Side effect:** none found.
- **Upstream:** not fixed.
- **Commit:** [9b59ba9](https://github.com/rhea-io/stackbench/commit/9b59ba901)

### F4 · Keep a thread that fetches a small packet's buffer from being stopped
- **Problem:** one connection gets the whole answer to another one's request. On a network card, Knot on `caladan` sent five such answers within 0.05 ms, in one of four runs. The first of the [known faults](#known-faults) describes it.
- **Applications:** all five, Masstree, memcached, h2o, Knot and SPDK. Each receives packets of at most 128 bytes, if only acknowledgements.
- **Reason:** all threads on a CPU take the buffers for small packets from one pool. If the iokernel stops a thread while it takes one, and the next thread gives buffers back, the pool hands out some buffers twice.
- **Change:** hold off the switch while a buffer is taken, as all other users of the pool do.
- **Test:** the cause is repaired and shown in simulation, not measured on a card. `tests/sim/mbuf_caches.c` stops the compiled code after each instruction at which a switch can come, lets another thread run and compares every byte received afterwards. A second simulation runs Knot with 256 connections. Without the fix it stops the thread at the seven instructions in question, with the fix at any instruction.

  | | Without the fix | With the fix |
  |---|---|---|
  | Stops that damage the pool | 721 of 4,227 | 0 of 3,435 |
  | Stops after which a thread gets wrong bytes | 68 of 4,227 | 0 of 3,435 |
  | Knot: stops with answers to somebody else | 44 of 200 | 0 of 1,220 |
  | Knot: servers with a thread that never rests again | 24 of 200 | 0 of 1,220 |

- **Side effect:** none found.
- **Upstream:** not fixed.
- **Commit:** [76e2232](https://github.com/rhea-io/stackbench/commit/76e2232b3)

## Faults our side avoids

### A1 · Empty the card's receive queue before the application goes on
- **Problem:** after a pause of a few milliseconds, a server with many connections loses packets for good.
- **Reason:** Caladan takes at most 32 packets from the card at a time, and the queue holds 1,024. A server that serves all its connections in between never catches up.
- **Change:** none in Caladan. Both adapters let it receive again until nothing new arrives.
- **Commits:** [e220e99](https://github.com/rhea-io/stackbench/commit/e220e9921), [8564b57](https://github.com/rhea-io/stackbench/commit/8564b5792)

### A2 · Refuse a host whose large memory pages have another size
- **Problem:** the application ends at the start with "failed to grow memfd".
- **Reason:** Caladan counts in pages of 2 MiB but asks Linux for pages of the host's default size, which can be 1 GiB.
- **Change:** none in Caladan. The launcher reads the default size and refuses any other than 2 MiB before it starts anything.
- **Commit:** [5ec16dc](https://github.com/rhea-io/stackbench/commit/5ec16dcd2)

## Integration

### I1 · Build with CMake and Nix against shared DPDK
- **Reason:** the authors build with Make against their own copies of DPDK and of the libraries for the card and the CPU's counters. All stacks here share one DPDK.
- **Change:** add CMake and Nix build files and follow the newer DPDK's rules for buffers and card features. The card's time stamps and the control of memory bandwidth, which need those copies, are left out.
- **Commit:** [7cafb36](https://github.com/rhea-io/stackbench/commit/7cafb36c1)

### I2 · Drive the card's queues from the application, 1,024 packets each way
- **Reason:** Caladan can bypass the iokernel for packets (DirectPath). Its usual way to do so needs a changed driver library.
- **Change:** use the authors' other way (`qs`), which works with the ordinary library. As on all stacks, the card's queues hold 1,024 packets each way. The card no longer sends packets back to itself.
- **Commit:** [f19ecf3](https://github.com/rhea-io/stackbench/commit/f19ecf31b)

### I3 · Name the two CPUs of the iokernel
- **Reason:** the iokernel takes the lowest CPUs it may use, which here belong to the application.
- **Change:** add the option `iokcores`. Without it, the authors' choice stays.
- **Commit:** [2249700](https://github.com/rhea-io/stackbench/commit/224970051)

### I4 · Count the CPU time spent on real work
- **Reason:** threads that keep looking for work always seem fully busy.
- **Change:** count the time of the rounds that handled something. Time in which a thread sleeps counts as idle, and it is part of the total.
- **Commit:** [aabeb56](https://github.com/rhea-io/stackbench/commit/aabeb56ea)

### I5 · Leave the CPU's performance counters alone
- **Reason:** Caladan's kernel module sets these counters for itself and disturbs our measuring tools.
- **Change:** add the module option `enable_pmu`, off by default.
- **Commit:** [104cc68](https://github.com/rhea-io/stackbench/commit/104cc68b9)

### I6 · Mark changed files, as the licences ask
- **Reason:** Apache-2.0 and the GPL ask for a notice in every changed file.
- **Change:** one line at the top of each.
- **Commit:** [ff67d46](https://github.com/rhea-io/stackbench/commit/ff67d46e7)

### I7 · Compile with the authors' optimisations
- **Reason:** our first CMake files left out two of the authors' options, `-flto` and `-ffast-math`.
- **Change:** put them back for the release build.
- **Commit:** [4ab6db1](https://github.com/rhea-io/stackbench/commit/4ab6db102)

### I8 · Use DPDK 26.03 and hand it on to the applications
- **Reason:** the applications link the DPDK that their stack was built with.
- **Change:** ask for 26.03 and name it in the package.
- **Commit:** [fce486d](https://github.com/rhea-io/stackbench/commit/fce486dc8)

## Improvements

### Imp1 · Let a client have 32 MiB under way to the storage server (SPDK)
- **Reason:** on the repaired version of every stack, SPDK is to have 32 MiB each way on one connection. Caladan has a function that sets the receive window, but nothing calls it.
- **Change:** none in Caladan. In `caladan-fixed` our adapter calls the function with the size from the launcher, which gives 32 MiB to SPDK alone. The other four keep the authors' window. What a connection sends has no limit of its own in either version.
- **Test:** 32 MiB under way each way on one connection, every byte compared (`tests/sim/window_32mib.c`). Also 100 simulated runs of SPDK with one lost packet each.

  | | Without the improvement | With the improvement |
  |---|---|---|
  | Bytes a client may have under way | 131,071 | 33,554,432 |
  | Times the window was used up in 100 runs of SPDK | 11,502 | 0 |

- **Side effect:** the pool of receive buffers stays as large as it was. The server stops if it runs empty, which takes about 415 MiB that it hasn't read: 13 full connections. Our load has at most 8 MiB under way.
- **Commits:** [ca193ee](https://github.com/rhea-io/stackbench/commit/ca193ee7d), [2a190b2](https://github.com/rhea-io/stackbench/commit/2a190b222), test [eed9d69](https://github.com/rhea-io/stackbench/commit/eed9d69a7)

## Known faults

We ran the authors' code in simulations or read it; only the first fault below has also shown itself on a network card. The simulated client opens and closes its receive window by the exact rules of the one we measure with. For SPDK it had 16 connections with 4 open requests of 128 KiB each, half of them reads. Every byte was compared and right, and no connection stood still: in 30 of 30 runs without loss, 300 of 300 with one lost packet, and 120 of 120 with random loss of 0.01 to 1 %. The same held for `caladan-fixed` with its 32 MiB: 30 runs without loss, 100 each with one lost packet, with two, and with the loss of the packet that reopens a used-up window, 100 with 0.1 % random loss and 140 with 1 %.

### Our workloads can meet these, only in `caladan`

`caladan-fixed` repairs them.

- **A connection can get the answer to somebody else's request** (F4). Caladan fetches the buffer for a small packet, of at most 128 bytes with its headers, without keeping forced switches away. The iokernel forces one when a thread has run for 100 µs while others wait, also with a single core. If it falls within seven instructions of the receiving thread, and the application gives many buffers back meanwhile, Caladan hands out some buffers twice. A new request then overwrites one that hasn't been read yet: one connection gets the whole answer to the other's request, and neither gets its own.
  - On a network card it happened in one of four runs of Knot, after 33.8 s and about 17 million answers: five client threads got one such answer each within 0.05 ms. The server went on, but one thread stayed busy until it was stopped. The other three runs were right, with 15.2 million answers each.
  - Simulated with the code that served, a switch within those instructions gave such answers in 271 of 1,300 cases, on 1 to 5 connections. If the client stopped at once, as ours does, the server lived on in 218 of the 271, and in 146 with a thread that never rested. In the other 53 it crashed or hung. While requests kept coming it always crashed, within 25 ms, in 34 of 34 cases. We didn't record the forced switch on the card itself.
  - All five applications send or receive such small packets and can meet this. Masstree's client checks the number of each answer, and 28.9 million were right. The clients of memcached and h2o don't compare the contents, so they wouldn't notice.
- **After a loss, a connection can stand still for good** (F2). When a write doesn't fit the client's window, Caladan asks the client for room only once the application has tried to write again; until then it sent no question in 60 s. If the one packet that says there is room again gets lost, neither side speaks. It takes a lost answer, behind which the client has to hold so many later ones that its 64 KiB are used up; the loss of that one packet; and no further request on the connection, because each request carries the same news.
  - h2o and Knot wait for room, so they can meet this when the load ends: 59 of 7,680 connections in 30 simulated runs with 1 % loss, 1 of 7,680 with 0.1 %. It never happened while requests kept coming, and with one open request per connection the window never fills.
  - SPDK, Masstree and memcached try to write again at once, and Caladan then asks after 300 ms. SPDK went on after at most 320 ms, with the right bytes, in all of 2,335 runs in which that packet was lost once.
- **After a loss, the server can send more than the client has room for** (F3). It takes a lost request, a later acknowledgement that arrives, and a client that hasn't read yet when it sends the request again. The client drops what is too much, and Caladan sends it again. Every byte was right in the end, and no connection stood still for that. We saw it in simulations with 1 and 3 % loss, never with 0.1 %.

### Our workloads can meet these, in both versions

- **A small answer that gets lost waits 300 ms.** Caladan sends again after a fixed 300 ms unless later packets reveal the loss. It takes the loss of a packet with nothing after it. All five applications can meet this.
- **A write whose first piece is shorter than 20 bytes costs one more packet.** The bytes are right. memcached meets this when it sends the short answer to a write together with later answers, SPDK after a write that the client's window cut. The authors [fixed it](https://github.com/shenango/caladan/commit/bdbb7a29c04112e718a4b5b5e41a090a5782586d) later.

### These need something our workloads don't do, in both versions

- **A connection stands still after 64,240 of 65,536 bytes.** Caladan holds back the end of a write that the client's window cuts, 1,296 bytes here, but counts it as sent. It takes a client that opens its window only once every byte up to its edge has come. Ours opens it as it reads.
- **A resent packet can end a connection too early or stop the server.** It takes a lost packet and a client that sends more than the window it was offered. The server then reads an end that never came; if the packet beyond the window is also the client's last, the server aborts. Ours never sends beyond the window.
- **Large answers can overrun the card's list of sent packets.** It takes a driver that makes the send queue longer than that list. Ours gives both 2,048 places.
- **The end of the offered window can move back a little,** by 1 byte, or by up to 1,023 for SPDK in `caladan-fixed`, because the window is sent in units. It takes a client that drops data or resets when the end moves back by less than 1,024 bytes. Caladan accepts all it ever offered.
- **A request without the "push" mark isn't reported.** It takes a client that sends a request in one packet without that mark. Ours marks the last packet of each request, also when it sends it again. An application that waits inside a read can miss such a packet too; our adapters never do.
- **The end of the client's data can get lost.** It takes a client that ends the connection while the server still has data to read, or an application that looks at the data without taking them at that moment. Our clients end only after the last answer.
- **A send buffer is lost when a connection ends in the middle of an answer** that the client's window has cut. It takes a client that closes before it has the whole answer. Ours closes only after the last one.
- **A connection closed right after it was accepted is reset.** It takes a server that closes before the client's last packet of the opening has arrived.
- **Without free send buffers, pieces of one write go out in the wrong order.** Ending a connection then also gives a wrong error number, and a pending acknowledgement is lost. It takes 64 MiB of buffers in use; our largest load has 8 MiB of answers under way.
- **Without memory for small packets, the server crashes.** It takes a host whose memory is used up.
- **A resent packet can carry a wrong checksum.** It takes a client that acknowledges a part of a packet, and packets that go through the iokernel. We measure with DirectPath, where the card computes the checksum.
- **An application that waits for room can spin.** It takes a client that takes its whole window back.
- **Caladan goes on asking for room every 300 ms** after the client has made some, only in `caladan`. It takes an application that writes nothing more.
- **Caladan doesn't answer a client that asks for room** while its own window is closed. It takes a client that asks with an empty packet, and a server that leaves 128 KiB unread, 32 MiB for SPDK in `caladan-fixed`. It lasts only until the server reads. Ours asks with a byte of data, which Caladan answers.
- **A malformed packet stops a thread for good.** It takes a client that sends a TCP option of length 0.
- **Two threads can block each other for good.** It takes a neighbour's address that becomes invalid while another thread sends to it. We only read this in the code.
- **An outgoing connection starts with a wrong window.** It takes a server that opens connections itself.
- **The application is killed if the iokernel ends at the wrong moment.** It takes an iokernel that ends while the application starts.
- **A failed driver call can count as a success at the start.** It takes a driver that reports a failure without an error number.
- **`runtime_set_initializers()` silently replaces what an earlier call has set.** It takes a second caller. Our adapter is the only one.

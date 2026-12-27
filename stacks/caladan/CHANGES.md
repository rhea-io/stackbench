# Our changes to Caladan

Authors' commit: [bdb4dde](https://github.com/shenango/caladan/tree/bdb4ddebc2198cd95991079ed20e44a5f210d6d3). Settings aren't listed here; they are in the launcher's settings file.

Caladan's network code runs inside the application. A separate process, the iokernel, hands out the CPUs.

| | Change | In `caladan` | Commit |
|---|---|:-:|---|
| **Fixes** | | | |
| F1 | Let a poll trigger fire again after `poll_wait()` | ✓ | [14feef8](https://github.com/rhea-io/stackbench/commit/14feef8fa) |
| **Faults our side avoids** | | | |
| A1 | Empty the card's receive queue before the application goes on | ✓ | [e220e99](https://github.com/rhea-io/stackbench/commit/e220e9921), [8564b57](https://github.com/rhea-io/stackbench/commit/8564b5792) |
| A2 | Refuse a host whose large memory pages have another size | ✓ | [5ec16dc](https://github.com/rhea-io/stackbench/commit/5ec16dcd2) |
| **Integration** | | | |
| I1 | Build with CMake and Nix against shared DPDK | ✓ | [7cafb36](https://github.com/rhea-io/stackbench/commit/7cafb36c1) |
| I2 | Drive the card's queues from the application, 1,024 packets each way | ✓ | [f19ecf3](https://github.com/rhea-io/stackbench/commit/f19ecf31b) |
| I3 | Name the two CPUs of the iokernel | ✓ | [2249700](https://github.com/rhea-io/stackbench/commit/224970051) |
| I4 | Count the CPU time spent on real work | ✓ | [aabeb56](https://github.com/rhea-io/stackbench/commit/aabeb56ea) |
| I5 | Leave the CPU's performance counters alone | ✓ | [104cc68](https://github.com/rhea-io/stackbench/commit/104cc68b9) |
| I6 | Mark changed files, as the licences ask | ✓ | [ff67d46](https://github.com/rhea-io/stackbench/commit/ff67d46e7) |
| I7 | Compile with the authors' optimisations | ✓ | [4ab6db1](https://github.com/rhea-io/stackbench/commit/4ab6db102) |
| I8 | Use DPDK 26.03 and hand it on to the applications | ✓ | [fce486d](https://github.com/rhea-io/stackbench/commit/fce486dc8) |
| **Improvements** | none | | |

The authors fix a connection's receive window in the source (`TCP_DEFAULT_WIN`, 128 KiB) and share one pool of send buffers, 64 MiB per CPU, among all connections. No setting changes either. So the 64 KiB each way of the four small applications and the 32 MiB of the storage server (SPDK) don't apply to Caladan.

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

None.

## Known faults of the original

We ran the authors' code in simulations or read it; only the first fault below has also shown itself on a network card. The simulated client opens and closes its receive window by the exact rules of the one we measure with. For SPDK it had 16 connections with 4 open requests of 128 KiB each, half of them reads. Every byte was compared and right, and no connection stood still: in 30 of 30 runs without loss, 300 of 300 with one lost packet, and 120 of 120 with random loss of 0.01 to 1 %.

### Our workloads can meet these

- **A connection can get the answer to somebody else's request.** Caladan fetches the buffer for a small packet, of at most 128 bytes with its headers, without keeping forced switches away. The iokernel forces one when a thread has run for 100 µs while others wait, also with a single core. If it falls within seven instructions of the receiving thread, and the application gives many buffers back meanwhile, Caladan hands out some buffers twice. A new request then overwrites one that hasn't been read yet: one connection gets the whole answer to the other's request, and neither gets its own.
  - On a network card it happened in one of four runs of Knot, after 33.8 s and about 17 million answers: five client threads got one such answer each within 0.05 ms. The server went on, but one thread stayed busy until it was stopped. The other three runs were right, with 15.2 million answers each.
  - Simulated with the code that served, a switch within those instructions gave such answers in 271 of 1,300 cases, on 1 to 5 connections. If the client stopped at once, as ours does, the server lived on in 218 of the 271, and in 146 with a thread that never rested. In the other 53 it crashed or hung. While requests kept coming it always crashed, within 25 ms, in 34 of 34 cases. We didn't record the forced switch on the card itself.
  - All five applications send or receive such small packets and can meet this. Masstree's client checks the number of each answer, and 28.9 million were right. The clients of memcached and h2o don't compare the contents, so they wouldn't notice.
- **After a loss, a connection can stand still for good.** When a write doesn't fit the client's window, Caladan asks the client for room only once the application has tried to write again; until then it sent no question in 60 s. If the one packet that says there is room again gets lost, neither side speaks. It takes a lost answer, behind which the client has to hold so many later ones that its 64 KiB are used up; the loss of that one packet; and no further request on the connection, because each request carries the same news.
  - h2o and Knot wait for room, so they can meet this when the load ends: 8 of 7,680 connections in 30 simulated runs with 1 % loss, none in 30 runs with 0.1 %. It never happened while requests kept coming, and with one open request per connection the window never fills.
  - SPDK, Masstree and memcached try to write again at once, and Caladan then asks after 300 ms. SPDK went on after at most 320 ms, with the right bytes, in all of 2,335 runs in which that packet was lost once.
- **A small answer that gets lost waits 300 ms.** Caladan sends again after a fixed 300 ms unless later packets reveal the loss. It takes the loss of a packet with nothing after it. All five applications can meet this.
- **Large answers can overrun the card's list of sent packets.** Caladan put 1,025 packets into a list of 1,024. It takes that many packets waiting at the card, and a driver that makes the send queue longer than asked. Only SPDK sends that much.
- **A resent packet can end a connection too early or stop the server.** It takes 128 KiB that the server hasn't read yet, a lost packet, and a client that cuts the data differently when it sends them again. The server then reads an end that never came; if the overlapping packet is also the client's last, the server aborts. Only SPDK receives that much.
- **A write whose first piece is shorter than 20 bytes costs one more packet.** SPDK can meet this after a write that the client's window cut. The authors [fixed it](https://github.com/shenango/caladan/commit/bdbb7a29c04112e718a4b5b5e41a090a5782586d) later.

### These need something our workloads don't do

- **A connection stands still after 64,240 of 65,536 bytes.** Caladan holds back the end of a write that the client's window cuts, 1,296 bytes here, but counts it as sent. It takes a client that opens its window only once every byte up to its edge has come. Ours opens it as it reads.
- **Caladan can send more than the client has room for.** It takes the loss of a packet from the client that carries data, and a client whose window shrinks at that moment. Such a client drops what is too much, and Caladan sends it again. With the rules of our client it never happened.
- **A request without the "push" mark isn't reported.** It takes a client that sends a request in one packet without that mark. Ours marks the last packet of each request. An application that waits inside a read can miss such a packet too; our adapters never do.
- **The end of the client's data can get lost.** It takes a client that ends the connection while the server still has data to read, or an application that looks at the data without taking them at that moment. Our clients end only after the last answer.
- **A connection closed right after it was accepted is reset.** It takes a server that closes before the client's last packet of the opening has arrived.
- **Without free send buffers, pieces of one write go out in the wrong order.** Ending a connection then also gives a wrong error number, and a pending acknowledgement is lost. It takes 64 MiB of buffers in use; our largest load has 8 MiB of answers under way.
- **Without memory for small packets, the server crashes.** It takes a host whose memory is used up.
- **A resent packet can carry a wrong checksum.** It takes a client that acknowledges a part of a packet, and packets that go through the iokernel. We measure with DirectPath, where the card computes the checksum.
- **An application that waits for room can spin.** It takes a client that takes its whole window back.
- **Caladan goes on asking for room every 300 ms** after the client has made some. It takes an application that writes nothing more.
- **Caladan doesn't answer a client that asks for room** while its own window is closed. It takes a server that leaves 128 KiB unread, and lasts only until it reads.
- **A malformed packet stops a thread for good.** It takes a client that sends a TCP option of length 0.
- **Two threads can block each other for good.** It takes a neighbour's address that becomes invalid while another thread sends to it. We only read this in the code.
- **An outgoing connection starts with a wrong window.** It takes a server that opens connections itself.
- **The application is killed if the iokernel ends at the wrong moment.** It takes an iokernel that ends while the application starts.
- **A failed driver call can count as a success at the start.** It takes a driver that reports a failure without an error number.
- **`runtime_set_initializers()` silently replaces what an earlier call has set.** It takes a second caller. Our adapter is the only one.

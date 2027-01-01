# Our changes to Demikernel

Authors' commit: [4974d51](https://github.com/microsoft/demikernel/tree/4974d516f5a08bdd0652cd608f1f047adb17402f) (on `dev`). Settings aren't listed here; they are in the launcher's settings file.

Demikernel runs inside the application, on the thread that serves the requests, and drives the network card through DPDK (its library Catnip).

**SPDK doesn't run on `demikernel`, and overload ends its process in the other four applications,** as a simulation shows: [see below](#what-doesnt-run). `demikernel-fixed` repairs both (F1). A client that keeps sending faster than the server answers can still use up its packet buffers: [see the known faults](#known-faults-we-dont-repair).

| | Change | In `demikernel` | In `demikernel-fixed` | Commit |
|---|---|:-:|:-:|---|
| **Fixes** | | | | |
| F1 | Return the part of a segment that a read asked for, and at most 20 segments | | ✓ | [7802669](https://github.com/rhea-io/stackbench/commit/7802669c8) |
| F2 | Keep writes at a closed window and probe it correctly | | ✓ | [01d3651](https://github.com/rhea-io/stackbench/commit/01d3651f6) |
| F3 | Give a cut buffer its own memory and keep the order of writes | | ✓ | [bc8265d](https://github.com/rhea-io/stackbench/commit/bc8265d6e) |
| F4 | Take over overlapping segments exactly once | | ✓ | [daf5207](https://github.com/rhea-io/stackbench/commit/daf5207ed) |
| F5 | Give a wake-up to the task it was meant for | | ✓ | [ad2f389](https://github.com/rhea-io/stackbench/commit/ad2f3897b), [9422f08](https://github.com/rhea-io/stackbench/commit/9422f08d5) |
| F6 | Take the client's window together with its ACK | | ✓ | [34fb9e0](https://github.com/rhea-io/stackbench/commit/34fb9e01e) |
| **Faults our side avoids** | | | | |
| A1 | Read each result where the library puts it | in our adapters | in our adapters | [9e04bd7](https://github.com/rhea-io/stackbench/commit/9e04bd7b3), [0aad94d](https://github.com/rhea-io/stackbench/commit/0aad94d22) |
| A2 | Ask for a client's address with a buffer of the right size | in our adapters | in our adapters | [bc7f289](https://github.com/rhea-io/stackbench/commit/bc7f28949), [6392594](https://github.com/rhea-io/stackbench/commit/63925942f) |
| A3 | Hand over only what the send buffer has room for | in our adapters | in our adapters | [18c43ae](https://github.com/rhea-io/stackbench/commit/18c43ae38), [9e4b187](https://github.com/rhea-io/stackbench/commit/9e4b1879c) |
| **Integration** | | | | |
| I1 | Package Catnip for DPDK 26.03 | ✓ | ✓ | [17779ae](https://github.com/rhea-io/stackbench/commit/17779ae93) |
| I2 | Configure the network port and TCP buffer limits | ✓ | ✓ | [ed268ba](https://github.com/rhea-io/stackbench/commit/ed268baa7) |
| I3 | Collect ready operations in a nonblocking batch | ✓ | ✓ | [cc53c74](https://github.com/rhea-io/stackbench/commit/cc53c740e) |
| I4 | Give C applications the bound address and a close that doesn't wait | ✓ | ✓ | [9876da2](https://github.com/rhea-io/stackbench/commit/9876da2cf) |
| I5 | Tell C applications the segment size and the room to send | ✓ | ✓ | [da9edfe](https://github.com/rhea-io/stackbench/commit/da9edfed7) |
| I6 | Build the repaired version from the same source | ✓ | ✓ | [bdb3af2](https://github.com/rhea-io/stackbench/commit/bdb3af26d) |
| I7 | Build the C code with Clang as well as GCC | ✓ | ✓ | [fb9d63f](https://github.com/rhea-io/stackbench/commit/fb9d63ffb), [f3b9db7](https://github.com/rhea-io/stackbench/commit/f3b9db7cd) |
| I8 | Let `libdemikernel.so` find DPDK at startup | ✓ | ✓ | [673565f](https://github.com/rhea-io/stackbench/commit/673565f8d6083e5e83eef5b14833fddb644c2636) |
| I9 | Keep the generated DPDK bindings with the debug sources | ✓ | ✓ | [c929e52](https://github.com/rhea-io/stackbench/commit/c929e52ef239005c17a258c88d27b4146ae8d5f9) |
| I10 | Record receive bursts and socket calls to pair with NIC captures | Optional | Optional | [cc1155a](https://github.com/rhea-io/stackbench/commit/cc1155a8241cff5c0bc5c402f7f4997b891ec8d5), [14e2c35](https://github.com/rhea-io/stackbench/commit/14e2c35ed5e72312e6ede04583f27cf450b257d2) |
| **Improvements** | | | | |
| P1 | Let the start-up settings carry 32 MiB each way | | ✓ | [d35ad76](https://github.com/rhea-io/stackbench/commit/d35ad760a) |

## What doesn't run

This is about `demikernel`. One fault of the authors' code is behind both. A read takes at most 8,192 bytes and has places for 20 packets. If more bytes wait on the connection, it hands over the end of a packet before its beginning and loses count of the bytes; once it has filled all 20 places, because that many packets wait or because the count is lost, the next one ends the process (`Receiver::pop`, "insufficient capacity"). Our adapters can't avoid it, because the authors' C call for a read has no size to pass. F1 repairs it in `demikernel-fixed`.

We ran our adapter and the authors' library in a simulation on one machine, over a virtual network port, against a client that compared every byte. No traffic went over a network card, and server and client shared one CPU. So the simulation shows that a fault is there, but not at which load a real card meets it.

- **SPDK** — The first write of 128 KiB ends the process, already with one connection and one open request. SPDK is therefore unsupported on `demikernel` and has no launcher there ([9a3bab4](https://github.com/rhea-io/stackbench/commit/9a3bab44028fe203031b70858a286a5f5f83030d)). With 16 connections and half writes it ended after 4 of 1,600 requests, in 3 of 3 runs. With reads alone, 3,200 of 3,200 came back right.
- **Overload in masstree, memcached, h2o and Knot:** simulated with a small program in their place, 256 connections and requests of 72 bytes at random times. Under high load the process ended in 11 of 16 runs, after 0.3 to 12 s, in one of them with at most 20 requests open on each connection. The other 5 went right for 40 s. In 3 of the 11 ends the packet buffers had run out instead, which [both versions have](#known-faults-we-dont-repair).

  When requests come faster than the server answers, or the server is held up, the card's queue fills up and drops a packet. What follows on that connection waits until the lost packet has been sent again, and then all of it is handed over at once. A client that waits for each answer before its next request on a connection can't cause it.
- **A way around that we don't take:** a receive window below 20 packets would perhaps avoid the end of the process by a setting alone. But the authors never chose such a value, it would only hide the fault, and small packets can still be more than 20.

## Fixes

We ran the same tests on both versions: the TCP code alone on a simulated link, one machine, no network card. Here and in the other simulations both versions were built with the toolchain and the flags of the package: `-O3`, link-time optimisation over all crates, `-C target-cpu=broadwell`, no assertions. In the simulations of the whole library, server and client shared one CPU. No simulated figure about lost packets, waiting or overload says what a real card does: the simulation hasn't reproduced a run on one yet. Only in the tests of the TCP code alone a panic is caught instead of ending the process. "The SPDK case" is one connection with 4 open requests of 128 KiB and a client that offers its receive window as ours does. It compares every byte.

| The SPDK case | Lost | `demikernel` | `demikernel-fixed` |
|---|---|---|---|
| 16 reads | nothing | right | right |
| 16 reads | the segment at the end of the first window | 55 wrong bytes | right |
| 16 reads | two segments, 30 or 105 apart | 54 or 55 wrong bytes | right |
| 16 reads | the ACK that opens the window again | 3 wrong bytes | right |
| 16 reads | 5 segments in a row | 53 wrong bytes, longest wait 2.5 s | right, 0.8 s |
| 16 reads | 20 segments in a row | 54 wrong bytes, longest wait 25.6 s | right, 25.6 s |
| 256 reads | 0.1 % at random, both ways | 107 wrong bytes | right |
| 16 requests, half of them writes | nothing, or the same segments | the process ends | right |
| 256 requests, half of them writes | 0.1 % at random, both ways | the process ends | right |

We also ran the whole library of `demikernel-fixed` with our adapter on a virtual network port: 16 connections with 4 open requests each, half of them writes. All 1,600 requests came back right without loss and in 8 runs with 0.1 % or 0.5 % of the packets lost at random both ways. So did 3,200 requests on 64 connections, without loss and with 0.1 %. With 8 or 20 packets lost in a row no byte was wrong, but in 4 of 6 runs up to 463 of the 1,600 requests were still missing after 24 to 26 s, because of the [long waits](#known-faults-we-dont-repair). With eight client addresses that connect at once, all connections opened within 0.12 s and no byte was wrong, in both versions: 256 connections with small requests, and SPDK's 16 (in `demikernel` with reads alone). Demikernel sends no time stamps, so our client can't refuse a packet for an old one.

### F1 · Return the part of a segment that a read asked for, and at most 20 segments
- **Problem:** if more than 20 packets or 8,192 bytes wait on a connection, a read returns the wrong part of a packet or ends the process.
- **Who meets it:** SPDK, at its first write of 128 KiB. masstree, memcached, h2o and Knot in overload, when a lost packet arrives again and more than 20 behind it become readable at once.
- **Why we repair it:** it breaks the connection: the process ends.
- **Reason:** a read takes at most 8,192 bytes and 20 segments. If a segment is longer than what is left of the 8,192, Demikernel returns the wrong part of it and loses count, and it never checks whether its 20 places are used up.
- **Change:** return the requested part, put the rest back, and stop at 20 segments.
- **Test:** three reads from the receive queue in memory.

  | | Without the fix | With the fix |
  |---|---|---|
  | One segment of 8,960 bytes | 8,960 bytes instead of the first 8,192 | the first 8,192, then the rest |
  | 21 segments of one byte | the process ends | 20, then 1 |
  | 128 KiB in 90 segments | the process ends | every byte in order |

- **Side effect:** none found.
- **Upstream:** not fixed at 4974d516.
- **Commit:** [7802669](https://github.com/rhea-io/stackbench/commit/7802669c8)

### F2 · Keep writes at a closed window and probe it correctly
- **Problem:** while the client's receive window is closed, a write disappears, and the byte that asks for a new window carries a wrong sequence number. If the ACK that opens the window again is lost, the connection stands still.
- **Who meets it:** SPDK, if the ACK that opens the window again is lost. Its reads close the window of every connection: the first answer has 128 KiB, the client's first window 64 KiB.
- **Why we repair it:** it breaks the connection and its data: a write is lost, or nothing moves any more.
- **Reason:** Demikernel counts such a write but neither sends nor keeps it. It reads the probe's sequence number after moving it on, and probes while sent bytes are still unacknowledged. A buffer that waited is sent with the time at which its wait began, so it is sent again at once.
- **Change:** keep the write. Probe only when everything sent is acknowledged, with the byte's own number, until the window opens or the byte is acknowledged. Take the time when the buffer is sent. A probe sent more than once gives no measurement of the round trip (RFC 6298, section 3).
- **Test:** five connections with a closed window.

  | | Without the fix | With the fix |
  |---|---|---|
  | Write of 5 bytes, then the window opens | 0 bytes after 8 s | 5 bytes at once |
  | Sequence number of the probe | wrong | right |
  | Window closes with 500 bytes under way | probes one byte beyond them | waits for their ACK |
  | A segment lost after a probe was sent twice | not reached, the write is lost | sent again after 0.1 s |

- **Side effect:** none found.
- **Upstream:** not fixed at 4974d516.
- **Commit:** [01d3651](https://github.com/rhea-io/stackbench/commit/01d3651f6)

### F3 · Give a cut buffer its own memory and keep the order of writes
- **Problem:** if the client's window ends inside a buffer and a segment is lost there, the client gets wrong bytes with a right checksum. A new write can also overtake older bytes that wait.
- **Who meets it:** SPDK, if a packet is lost: its first answer of 128 KiB is longer than the client's first window, which ends inside a segment. Our own Runs wouldn't show it, because the client doesn't compare the data.
- **Why we repair it:** it breaks the data.
- **Reason:** both parts of a cut buffer share its memory. The headers of the second part are written over the end of the first, which may have to be sent again. The probe of a closed window has the same problem. A new buffer is sent at once if the window has room, even if older bytes wait.
- **Change:** copy the first part and the probe into memory of their own, and queue a write behind bytes that wait.
- **Test:** the SPDK case, in the table above.
- **Side effect:** one copy for each buffer that is cut. Buffers that fit the window aren't copied.
- **Upstream:** not fixed at 4974d516.
- **Commit:** [bc8265d](https://github.com/rhea-io/stackbench/commit/bc8265d6e)

### F4 · Take over overlapping segments exactly once
- **Problem:** each lost packet can leave packet buffers behind that never come back, and once all 8,191 are gone the process ends.
- **Who meets it:** masstree, memcached, h2o and Knot, already below their peak, when a request is lost and at least three later ones on its connection arrive.
- **Why we repair it:** it breaks the connection in the end: the process ends. It also goes against the authors' own line, "The out-of-order store is sorted by starting sequence number, and contains no duplicate data" (`receiver.rs`).
- **Reason:** Demikernel offers no selective acknowledgements. So our client (ntcp) resends up to a full segment of everything under way, which joins the lost request with those that have arrived. Demikernel takes a stored segment over only if it begins exactly at the next byte. Those that the longer resend has overtaken stay for good and block what is stored behind them. Segments cut in other places than the first time are also stored wrongly.
- **Change:** drop what has come again from the stored segments, cut the whole overlap, and keep the queue in order. The end of the connection (FIN) doesn't count as data there.
- **Test:** the first two rows are the receiver alone. A further test sends the last segment again behind a gap: both versions hand over every byte and one end. The last row is the whole library with a small program in the applications' place: 256 connections, 10,000 requests of 72 bytes per second, well below what it can serve there, and 0.5 % of the packets lost both ways.

  | | Without the fix | With the fix |
  |---|---|---|
  | 30 requests, the first resent together with the next 19 | stops after 1,460 of 2,160 bytes, 29 segments left behind | complete |
  | 2,000 times 400 bytes, cut and mixed at random | the first stops at byte 67 | all complete |
  | Buffers gone after more than 900 lost packets of the client's | 2,211 of 8,191 | 3 |

- **Side effect:** none found.
- **Upstream:** not fixed at 4974d516.
- **Commit:** [daf5207](https://github.com/rhea-io/stackbench/commit/daf5207ed)

### F5 · Give a wake-up to the task it was meant for
- **Problem:** a connection can stand still for good without any loss. The client has acknowledged every byte, but the server never hears that its write is done, so it sends nothing more.
- **Who meets it** — SPDK opens about 90 writes for one answer of 128 KiB, more than fit the client's first window. Several smaller answers can also leave multiple writes open on one connection now that our adapters allow consecutive sends (A3).
- **Why we repair it:** it breaks the connection.
- **Reason:** Demikernel wakes all tasks that wait for an ACK, empties their list and only counts them (`runtime/condition_variable.rs`). Any task that asks takes one from the count, even if it began to wait later and nobody woke it. The start of a write leaves its task marked as ready, so it asks too early; the connection's sending task does so when it runs for something else. The task that was woken then finds the count at 0 and is in no list any more. The scheduler runs 65 ready tasks per turn, of all connections together. As long as no more are ready, each woken task has its turn before another can take its wake-up.
- **Change:** a task is ready only if it was taken from the list itself, and it looks there only while it waits. The scheduler and its limit are as before.
- **Test:** the TCP code alone, without loss. The first row is one connection whose writes are acknowledged one by one, the next two are chance runs with a window that opens in steps. The last two are 256 connections in overload, with thousands of tasks ready at once:

  | | Without the fix | With the fix |
  |---|---|---|
  | 128 writes of 100 bytes | 1 never completes | all complete |
  | 100 writes open | 187 of 400 runs stand still | 0 of 400 |
  | 128 writes open | 223 of 400 runs stand still | 0 of 400 |
  | 256 connections, one send of up to 20 KiB at a time per connection | 0 of 20 runs stand still | 0 of 20 |
  | The same with up to 60 writes open, or a client window of 8,000 bytes | 40 of 40 runs stand still | 0 of 40 |

  With the whole library, 16 SPDK connections from eight client addresses and 9,600 requests, one connection stood still in 1 of 83 runs without the fix, most likely for this reason, and in 0 of 250 with it. If 1 in 83 were the true rate, that many clean runs would come by chance only once in 20 times.
- **Side effect:** up to 40 instructions more per request, if each send holds one small answer, as h2o's and Knot's do. With several answers per send it is between 12 fewer and 1 more. Counted in the simulation of the TCP code alone.
- **Upstream:** not fixed at 4974d516.
- **Commit:** [ad2f389](https://github.com/rhea-io/stackbench/commit/ad2f3897b), [9422f08](https://github.com/rhea-io/stackbench/commit/9422f08d5)

### F6 · Take the client's window together with its ACK
- **Problem** — Demikernel can send past the client's advertised window when segments arrive out of order.
- **Who meets it** — SPDK, when a segment of a client's write is lost while read replies fill the window on the same connection.
- **Why we repair it** — The client can discard the excess data, forcing the server to send it again.
- **Reason** — The ACK number marks the start of the advertised window. When a segment fills a gap, Demikernel can take its newer ACK but count the previous window from it.
- **Change** — A newer ACK sets both the window and the sequence number of the last update (WL1), even when the segment fills an earlier gap. Older ACKs are ignored. With the same ACK, a segment at the same or a later sequence number can shrink the window. An earlier segment can only widen it, leaving WL1 unchanged. Demikernel answers an ACK for unsent data with its current ACK and discards the segment.
- **Test** — We compared two release builds on a simulated link with the earlier fixes enabled in both. The original stops earlier in the SPDK case at F1. The tests exclude one-byte probes and can count a segment beyond the window at both ends.

  | | Without F6 | With F6 |
  |---|---|---|
  | Two segments arrive out of order with the window full | sends through byte 128,270 | stops at the window limit of 65,535 |
  | SPDK case, 16 requests, second client data segment lost, ACK before reading | 10 segments reported beyond the window | none reported |
  | Idle connection, ACK half the sequence space ahead | sender panics | replies and accepts the next valid ACK |

- **Side effect** — These tests did not measure the cost of the checks.
- **Upstream** — Present at 4974d516.
- **Commit** — [34fb9e0](https://github.com/rhea-io/stackbench/commit/34fb9e01e)

## Faults our side avoids

### A1 · Read each result where the library puts it
- **Fault:** one call can bring many results. The library places them 448 bytes apart, but the authors' C header says 444. A C program reads the first one right and every other one shifted.
- **Our adapters:** use 448, checked when they are compiled. This costs nothing per request.
- **Who meets it:** any C program that takes more than one result per call.
- **Commit:** [9e04bd7](https://github.com/rhea-io/stackbench/commit/9e04bd7b3) (socket-mux), [0aad94d](https://github.com/rhea-io/stackbench/commit/0aad94d22) (libevent-mux)

### A2 · Ask for a client's address with a buffer of the right size
- **Fault:** `demi_getpeername` believes the length it is given. With more than the 16 bytes of an IPv4 address it reads and writes behind the address.
- **Our adapters:** always pass 16 bytes of their own and copy what fits to the application.
- **Who meets it:** a program that passes a larger buffer, such as a `sockaddr_storage`, straight on.
- **Commit:** [bc7f289](https://github.com/rhea-io/stackbench/commit/bc7f28949) (socket-mux), [6392594](https://github.com/rhea-io/stackbench/commit/63925942f) (libevent-mux)

### A3 · Hand over only what the send buffer has room for
- **Our mistake** — From their first commits on 11 November 2026, [socket-mux](https://github.com/rhea-io/stackbench/commit/aff2d6523) and [libevent-mux](https://github.com/rhea-io/stackbench/commit/d62bb1386) required an ACK before the next send on the same connection. Demikernel allows several pushes at once. The [127 extra slots](https://github.com/rhea-io/stackbench/commit/95f18be1e) we added in December served only the later segments of a single send.
- **Effect** — Masstree's `kvflush` retries `EAGAIN` in place. Waiting for an ACK on one socket could therefore stop the server from reading the others.
- **Byte limit** — On `demikernel` and `demikernel-fixed`, both adapters allow successive sends up to the configured byte limit per connection. Each push releases its buffer and returns its byte credit on completion.
- **Segment limit** — Both adapters leave 64 of the 1,024 TX ring slots for ACKs. They allow one push per socket for up to 256 active benchmark connections, plus 704 shared extra pushes, for at most 960 outstanding across sockets. A completion that frees a shared slot can make other sockets writable.
- **Send room checks (I5)** — [18c43ae](https://github.com/rhea-io/stackbench/commit/18c43ae38) (socket-mux), [9e4b187](https://github.com/rhea-io/stackbench/commit/9e4b1879c) (libevent-mux)
- **Adapter fix** — [0f2b3c493](https://github.com/rhea-io/stackbench/commit/0f2b3c4937ddc623a36bc82f598d5bd30ac16493), [8f527ab3e](https://github.com/rhea-io/stackbench/commit/8f527ab3e4020727393c0bdfa7454d583a9df57d) (shared transmit limit)

## Integration

### I1 · Package Catnip for DPDK 26.03
- **Reason** — The authors supply no list of exact dependency versions, and their Rust code doesn't compile against DPDK 26.03 in ten places. For the changes to DPDK itself, see [Shared DPDK 26.03](../../deps/libs/dpdk/CHANGES.md).
- **Change:** build with the authors' compiler (nightly of 2025-02-17), lock the dependencies, and use DPDK's new field names.
- **Unwind tables** — With `panic=abort`, this compiler omits the information that `perf` needs to find the caller of some functions. Both `demikernel` and `demikernel-fixed` use `-C force-unwind-tables=yes` to match the x86-64 Linux defaults of ntcp's Rust compiler, GCC and Clang.
- **Commit:** [17779ae](https://github.com/rhea-io/stackbench/commit/17779ae93)

### I2 · Configure the network port and TCP buffer limits
- **Reason:** the authors ask the card for hash modes that ours doesn't have, and then it doesn't start. Every stack here gets a queue of 1,024 packets each way and, in the four small applications, 64 KiB each way per connection. The authors have no setting for these sizes.
- **Change:** ask only for what the card has, set both queues to 1,024, and accept a receive window, its scale and a limit for unsent and unacknowledged bytes. Without them the authors' values hold.
- **Commit:** [ed268ba](https://github.com/rhea-io/stackbench/commit/ed268baa7)

### I3 · Collect ready operations in a nonblocking batch
- **Reason:** our event loops must never wait. The authors' call with a waiting time of zero missed results that were ready at once and didn't let the timers go on.
- **Change:** such a call runs the network once and returns everything that is ready. Received data is handed over without a copy.
- **Commit:** [cc53c74](https://github.com/rhea-io/stackbench/commit/cc53c740e)

### I4 · Give C applications the bound address and a close that doesn't wait
- **Reason:** our applications listen on any address, ask which one they got, and go on reading after they have finished writing. The authors' close waits for the client, which would hold up every other connection.
- **Change:** accept such an address, name the bound one, and add a close that returns at once and an end of writing alone. The end of a connection takes as long as before.
- **Commit:** [9876da2](https://github.com/rhea-io/stackbench/commit/9876da2cf)

### I5 · Tell C applications the segment size and the room to send
- **Reason** — Our adapters hand over at most one segment per push. The authors' interface names neither its size nor how much Demikernel is sure to take.
- **Change:** add `demi_tcp_mss` and `demi_tcp_send_room`: what the send buffer has left, or the send queue if no size is set. Both only read.
- **Commit:** [da9edfe](https://github.com/rhea-io/stackbench/commit/da9edfed7)

### I6 · Build the repaired version from the same source
- **Reason:** the repairs must not change the original.
- **Change:** a Cargo feature `fixed`, off by default, and a build argument that turns it on. All fixes and improvements stand behind it. Built from one path and without line numbers, the original's library is byte for byte the one before the repairs.
- **Commit:** [bdb3af2](https://github.com/rhea-io/stackbench/commit/bdb3af26d)

### I7 · Build the C code with Clang as well as GCC
- **Change** — Both versions can use Clang to build DPDK and compile its C wrapper `inlined.c` through `cc-rs`. Cargo uses Clang as the linker driver in these builds.
- **Linker** — With both GCC and Clang, `-Z linker-features=-lld` selects GNU ld so the executable `PT_LOAD` segment's file offset equals its virtual address, as libdw in perf 6.17 expects.
- **Runtime** — With either driver, `libdemikernel.so` needs `libgcc_s.so.1`. We put the same GCC runtime directory in its `RUNPATH` alongside DPDK's.
- **Test** — With Clang 19.1.7 in Release, each version's measured `libdemikernel.so` and its copy with debug information had identical `.text` sections. The same held for both versions in native RelWithDebInfo builds of Masstree. These checks do not exercise the TCP faults in F1 to F6.
- **Commits** — [fb9d63f](https://github.com/rhea-io/stackbench/commit/fb9d63ffb), [f3b9db7](https://github.com/rhea-io/stackbench/commit/f3b9db7cd)

### I8 · Let `libdemikernel.so` find DPDK at startup
- **Reason** — Cargo left the library's `RUNPATH` empty. The loader doesn't use the application's `RUNPATH` for the libraries that `libdemikernel.so` needs, so the application couldn't start.
- **Change** — Add DPDK's library directory to the `RUNPATH` of `libdemikernel.so`.
- **Commit** — [673565f](https://github.com/rhea-io/stackbench/commit/673565f8d6083e5e83eef5b14833fddb644c2636)

### I9 · Keep the generated DPDK bindings with the debug sources
- **Reason** — The debug information points to `bindings.rs`, which Cargo generates during the build. The source tree alone lacks that file.
- **Change** — The ordinary build saves `bindings.rs` at its original relative path in the `dpdkBindings` output. Numbered layouts reuse that copy.
- **Commit** — [c929e52](https://github.com/rhea-io/stackbench/commit/c929e52ef239005c17a258c88d27b4146ae8d5f9)

### I10 · Record receive bursts and socket calls to pair with NIC captures
To match socket calls to NIC captures, Demikernel records the time just before each receive burst that returns frames and how many frames it returned. For each read or write that transfers data, the adapter records the byte count and one timestamp, taken when a read returns and when a write is entered. The recording launcher leaves this off by default, and five paired Runs will measure its cost.

## Improvements

### P1 · Let the start-up settings carry 32 MiB each way
- **Reason:** only SPDK needs it. It gets 32 MiB each way on a connection, as on every stack that can hold them. I2's settings reach that, but two limits of the authors remain: 8,191 packet buffers, and at most 1,024 segments (1.4 MiB) kept behind a lost one.
- **Change:** accept `body_pool_size`, and keep one segment per KiB of the receive window, at least 1,024. Without that setting and with a window of up to 1 MiB both are the authors' values.
- **Launcher** — We added 512 buffers per connection for four open requests of 128 KiB each, too few to hold the full 32 MiB receive window we offered. Only `demikernel-fixed` with large buffers gets the new allowance. On top of the authors' 8,191 buffers, the launcher adds one per full or partial 1,450-byte segment (MSS) in each receive window and three for each of the 960 outstanding pushes A3 allows across all connections.
- **Test:** 3,000 segments behind a lost one, with a window of 32 MiB.

  | | Without the change | With the change |
  |---|---|---|
  | Segments kept | 1,024 | 3,000 |

- **Side effect:** each packet buffer takes 2.5 KB of huge pages.
- **Commit:** [d35ad76](https://github.com/rhea-io/stackbench/commit/d35ad760a), [9b2a27060](https://github.com/rhea-io/stackbench/commit/9b2a270609d965e5add00a29d6b8a910613f4817) (launcher fix)

## Limits

Both versions have them.

- **Shared packet buffers.** A segment waiting to be sent or acknowledged takes 2 buffers, and 3 while the card still holds it. In the earlier simulation the process ended at the 3,583rd waiting segment, or at the 2,389th if the card had finished none. A3 now caps outstanding pushes at 960, but unread requests can still exhaust Demikernel's default pool of 8,191 buffers.
- **No abortive close.** Our adapter refuses the option for it (`SO_LINGER`).

## Known faults of the original

`demikernel-fixed` repairs these. Our five applications can meet them if packets are lost or the server is overloaded, SPDK the first one already with its first write and F5 without either. Our own Runs wouldn't show a wrong byte, because the client doesn't compare the data; a connection that stands still is noticed.

- **Reads end the process (F1):** a client meets this if more than 20 packets or 8,192 bytes of its data can wait on one connection.
- **Data handed over while the client's window is closed is lost (F2):** the send never finishes. The client has to leave as much unread as its whole window holds.
- **Wrong bytes with a right checksum at the end of the client's window (F3):** a client meets this if answers fill its receive window and a packet is lost there, as SPDK's reads of 128 KiB do with a window of 64 KiB.
- **A write can overtake older bytes that wait (F3),** also with a right checksum. The application has to write on while the client's window has cut a segment, or hand over more than a segment at once.
- **Lost packets use up the packet buffers (F4):** the client has to have at least four small requests open on a connection and lose the first.
- **A connection can stand still for good without any loss (F5)** when several writes are open on one connection and more than 65 tasks across all connections are ready at once.
- **The server can send beyond the client's window (F6).** This can happen if a client segment is lost or reordered while replies fill the window, as in the SPDK case.
- **An ACK for unsent data can make the sender panic (F6).** This requires an invalid ACK, which our client does not send.
- **At most 1,024 segments are kept behind a lost one (P1):** the client has to have more than about 1.4 MiB under way on one connection. It sends the rest again.

## Known faults we don't repair

Both versions have these faults. Our applications can encounter the following five.

- **Demikernel sends without congestion control and never resends early:** the code contains CUBIC, but every connection is opened with `congestion_control::None` (`passive_open.rs`, `active_open.rs`), and nothing tells either of them about ACKs. So a loss doesn't make it send more slowly, although RFC 9293, 3.8.2, demands that, and the client's reports of a gap don't make it send again. Only the timer does: one lost packet costs 0.1 s, or 1 s if it is lost before the connection has measured a round trip, and twice as long each time it is lost again. In our simulation 20 such reports changed nothing. An application meets this with any lost packet. It was never built, so we don't add it. A throughput measured with losses is quoted only with the number of lost frames beside it.
- **After several segments lost in a row, nothing arrives for a long time:** only the timer sends them again, one by one, and it doubles each time. That follows RFC 6298: an ACK for new data restarts the timer with its current, doubled value (5.3), and only a new measurement of the round trip takes the doubling back (the note at the end of section 5). Slow start and an early resend would go on sooner, but both are missing, as above. SPDK can meet it, because its answers are 90 segments long, and masstree, when it sends the answers to many requests at once, up to 15 segments: a client that is held up for a few milliseconds can overflow its card's receive queue. In the SPDK case, simulated, with 16 reads:

  | Lost in a row | Longest wait in `demikernel` | In `demikernel-fixed` |
  |---|---|---|
  | 5 segments | 2.5 s | 0.8 s |
  | 8 segments | 13.9 s | 6.4 s |
  | 10 segments | 43.4 s | 25.6 s |
  | 20 or 30 segments | 25.6 s | 25.6 s |

- **Overload uses up the packet buffers:** the process ends with "failed to clone mbuf", or it hangs for good, because an ACK that is due can't be sent without a free buffer and Demikernel tries again without end (`Receiver::acknowledger`). The buffers hold requests that have arrived in order and that the application hasn't read yet. A client meets this if it keeps sending faster than the server answers. We have seen it only in a simulation with server and client on one shared CPU, so we can't say at which load it begins on a real card. Stopping the server for a second there took up to 2,900 of the 8,191 buffers, and all requests were still answered.
- **While the window stays closed, probes follow each other every round trip** if the client takes their bytes although it offers no room. RFC 9293, 3.8.6.1, wants the time between them to double (SHLD-30). SPDK's client closes its window, so it can meet this; it costs small packets, no data.
- **Full send queue.** Even with room left for ACKs (A3), the card can accept fewer frames than offered. Demikernel ignores the short return, losing the unsent frames and leaking their buffers.

None of our applications meets the others:

- **The end of the offered window can move back,** by up to 1,023 bytes for SPDK in `demikernel-fixed` and by 1 for the small applications, by rounding, which RFC 7323 allows. A client meets this if it drops data or resets when that happens. Ours sends such data again, and Demikernel accepts everything up to the furthest end it ever offered.
- **A reset leaves the connection open:** waiting reads and sends never finish, its buffers aren't freed, its timers go on, and an ACK that arrives late can end the process. A client meets this if it ends a connection while an answer is still on its way, as web browsers do; ours does so only when a run is over. A normal end is right: 256 connections closed by the client, twice, with some of the packets lost.
- **A reset before the server has accepted the connection isn't noticed:** the server gets a dead connection. A client has to connect and reset at once.
- **The end of a connection overtakes data:** the server has to close, or finish writing, while its data still waits for the client's window.
- **A failed handshake closes the listening socket:** the client has to start connecting and never answer.
- **A failed `connect()` keeps its port and ends the socket:** only a program that connects to others meets this. Such a program also gets the client's first window wrong if the other side scales it.
- **Packets for a closed port get no answer,** and a listening socket answers a reset with a reset. A client has to send to a port nobody listens on.
- **A segment size of 0, or one larger than the network allows, is taken as it is:** the client has to announce it.
- **Window scaling is offered to a client that didn't ask for it.**
- **A right checksum written as `0xFFFF` is refused:** a device on the way has to rewrite checksums in that form.

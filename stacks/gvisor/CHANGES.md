# Our changes to gVisor

Authors' release: [release-20261226.0](https://github.com/gvisor/gvisor/tree/release-20261226.0). Settings aren't listed here; they are in the launcher ([`launch/`](../../launch)).

There are two versions. `gvisor` is the authors' release and what it needs to run here. `gvisor-fixed` adds four repairs. Both are built from the same files: the repairs are in three of the authors' source files, behind the build tag `fixed`. **Without the tag, the compiled machine code is the same, byte for byte, as without the repairs.**

| | Change | In `gvisor` | In `gvisor-fixed` | Commit |
|---|---|:-:|:-:|---|
| **Fixes** | | | | |
| F1 | Resend lost segments without one timeout each | | ✓ | [9398e6a](https://github.com/rhea-io/stackbench/commit/9398e6af6028e7771665be519aac6f38ea9d4218) |
| F2 | Keep the loss timer running when nothing is sent | | ✓ | [70c5e1b](https://github.com/rhea-io/stackbench/commit/70c5e1b1b165d586ebd49575277a1e56d05bacb4) |
| F3 | Don't resend what the other side has | | ✓ | [4c1f40b](https://github.com/rhea-io/stackbench/commit/4c1f40bf39810cff010ea8fa86bb34d208e85b26) |
| F4 | Resend into a window smaller than one packet | | ✓ | [21339e3](https://github.com/rhea-io/stackbench/commit/21339e392aef1fee446e0efb62b935f7734288ca) |
| **Integration** | | | | |
| I1 | Build the TCP stack as a C library | ✓ | ✓ | [e6fa03e](https://github.com/rhea-io/stackbench/commit/e6fa03effd6dd43144a29a7496112db1586e49d7) |
| I2 | Connect the stack to the network card | ✓ | ✓ | [db8612b](https://github.com/rhea-io/stackbench/commit/db8612b0d268405b821d1e6aa67e27cc1d89224f) |
| I3 | Give C applications sockets and `epoll` | ✓ | ✓ | [59f94d6](https://github.com/rhea-io/stackbench/commit/59f94d6195e3aa95854cc316e164266331fed1ac) |
| I4 | Offer every packet to packet sockets inside the stack, as `runsc` does | ✓ | ✓ | [e8dcfbb](https://github.com/rhea-io/stackbench/commit/e8dcfbb31ac2a231bac873dd4611d0c5734d1fbe) |
| I5 | Let the launcher set the size of both buffers | ✓ | ✓ | [efc6853](https://github.com/rhea-io/stackbench/commit/efc6853315fda18ff4e64be95c42f7114b636d32), [4609dc0](https://github.com/rhea-io/stackbench/commit/4609dc02420322274414205703c8757a2c2c3801) |
| I6 | Let the card split and join segments | ✓ | ✓ | [58109b2](https://github.com/rhea-io/stackbench/commit/58109b2fe13524a378b16ad6c00206f97b1ffdfb), [9c8e20e](https://github.com/rhea-io/stackbench/commit/9c8e20e849142aaba87dcbd137746172f4b72d28) |
| I7 | Build with Clang as well as GCC (built, not yet run on a network card) | ✓ | ✓ | [876c18c](https://github.com/rhea-io/stackbench/commit/876c18cd0e4871ab57608334d33275b347a921ff) |
| I8 | Choose `GOAMD64` for the CPU the C compiler targets | ✓ | ✓ | [d9700fa](https://github.com/rhea-io/stackbench/commit/d9700fa56088ba30ac922d6b40e31d6032ada089), [088be6e](https://github.com/rhea-io/stackbench/commit/088be6e2de90d640662eba013bc7a22d92c92755) |
| I9 | Let the stack run after an empty poll | ✓ | ✓ | [a4c3e1c](https://github.com/rhea-io/stackbench/commit/a4c3e1c1ffb1cb357f45dccc138db04b2680bdd8), [a1a10d7](https://github.com/rhea-io/stackbench/commit/a1a10d77a3a9eff4c7d7762d5ab6a589a0d87964) |
| I10 | Report packet losses at shutdown | ✓ | ✓ | [237eaa2](https://github.com/rhea-io/stackbench/commit/237eaa25fc782182622dc770abee9530943f6d5b), [a2930bd](https://github.com/rhea-io/stackbench/commit/a2930bd68d23dc52fb88355c0f1cc6991bfc4d6a), [1e3fe9a](https://github.com/rhea-io/stackbench/commit/1e3fe9ac4cb598b885ce7f5b6df372ce4bade349), [0304f2f](https://github.com/rhea-io/stackbench/commit/0304f2f9dc6db60fd768a7232dc77f56070a8cc6) |
| I11 | Vary the spacing of Go functions in numbered layouts | ✓ | ✓ | [cbaf730](https://github.com/rhea-io/stackbench/commit/cbaf7307d004e714307b81dd7725a56577c3ad92) |
| I12 | Match debug line numbers to the right cgo sources | ✓ | ✓ | [0e57436](https://github.com/rhea-io/stackbench/commit/0e57436a01780e1b8b63a20a0b1d8f7d2eb13e4c), [1461272](https://github.com/rhea-io/stackbench/commit/1461272898f5695c33db037b2e0434369a56e780) |
| I13 | Read and report `qdisc`, `packet_buf_size` and `gogc` settings in the bridge | | ✓ | [2ba56c2](https://github.com/rhea-io/stackbench/commit/2ba56c25fe905d809713bdc04d0fe33ae1faa44b), [1ca14a7](https://github.com/rhea-io/stackbench/commit/1ca14a7a0657c3d1b69f929c0a311860c122711c) |
| **Improvements** | none | | | |

## Fixes

We tested the fixes on one machine, not over a real network card.

### F1 · Resend lost segments without one timeout each
- **Problem:** after a burst of losses, TCP can wait for a full timeout again and again before it resends the rest. Sometimes it never resends, and the connection stands still.
- **Reason:** lost segments still count as under way and fill the congestion window, while some segments sent again aren't counted. The timer for resending depends on this count, which can be 0 while data is unacknowledged.
- **Change:** count a lost segment only once it is sent again, and keep its "lost" mark when it is split. Run a timer as long as anything is unacknowledged (RFC 6298, RFC 6675, RFC 8985).
- **Test:** we dropped 40 to 95 segments in a row between two copies of the stack in one program, with one processor for Go and an MTU of 1,500. The last two rows are from tests with a simulated clock.

  | | Original | Fixed |
  |---|---|---|
  | Tries that needed more than one timeout | 19 of 293 | 0 of 300 |
  | Timeouts in these tries | 11 to 44 | no such try |
  | Longest time until all data arrived | 10 s | 0.24 s |
  | Timeouts after 77 packets in a row were lost | 35 | 1 |
  | Time until all data arrived, with half of the packets lost and then lost again | over a minute | 0.24 s |

- **Needed by:** every server that sends several packets at once, above all the storage server (SPDK): an answer of 128 KiB is about 90 packets, and a full queue on the way drops dozens in a row.
- **Side effect:** when the network has room, repair can take longer than before; the commit has our simulated figures. A storage server (SPDK) with 16 busy connections handled about 20 % fewer operations per second over a virtual link. We measured that with the first form of this fix, on the version we used before (gVisor of [5 March 2024](https://github.com/gvisor/gvisor/commit/d272e9e5524ddd39132d71d4d1adee26d72426db)).
- **Upstream:** not fixed. Issue [#18418](https://github.com/gvisor/gvisor/issues/18418) describes the missing timer; the open proposals [#17868](https://github.com/gvisor/gvisor/pull/17868), [#18706](https://github.com/gvisor/gvisor/pull/18706) and [#18715](https://github.com/gvisor/gvisor/pull/18715) cover the other parts.
- **Commit:** [9398e6a](https://github.com/rhea-io/stackbench/commit/9398e6af6028e7771665be519aac6f38ea9d4218)

### F2 · Keep the loss timer running when nothing is sent
- **Problem:** when a reply is lost, the server can stop answering on that connection for more than 10 s.
- **Reason:** a timer tells TCP to resend the lost reply. gVisor restarts it whenever the application writes, even if TCP can't send anything at that moment. A busy server writes so often that the timer never fires.
- **Change:** restart the timer only when new data is sent or acknowledged, as RFC 8985 says and Linux does. Stop it while the other side has no room and TCP only asks whether it has some again.
- **Test:** with a simulated clock and one write per millisecond, the original doesn't resend within the 42 ms after which it should; the fixed version does. We measured the effect on servers over a virtual link, with the version we used before (gVisor of [5 March 2024](https://github.com/gvisor/gvisor/commit/d272e9e5524ddd39132d71d4d1adee26d72426db)) and the first form of F1 on both sides. Clients sent 22,000 requests per second over 256 connections for 30 s, and we looked for the longest time in which a connection got no answer.

  | | Without the fix | With the fix |
  |---|---|---|
  | DNS server (Knot), earlier version | 12.9 s | 0.4 s |
  | Web server (h2o), earlier version | 12.8 s | 0.7 s |

- **Needed by:** servers that write while earlier answers are still on the way: the DNS server (Knot), the web server (h2o), memcached and masstree with several requests open on a connection.
- **Side effect:** none found. For the DNS server with one request open per connection, a loss of a few percent can't be ruled out: it answered 2.3 % fewer requests in the mean of 10 pairs of runs, and single pairs differed by -22 to +11 %.
- **Upstream:** not fixed, and we found no proposal.
- **Commit:** [70c5e1b](https://github.com/rhea-io/stackbench/commit/70c5e1b1b165d586ebd49575277a1e56d05bacb4)

### F3 · Don't resend what the other side has
- **Problem:** after losses, TCP sends many packets again that have arrived, and more at once than its congestion window allows. RFC 5681 forbids that: the window keeps a network that is already losing packets from getting even more.
- **Reason:** gVisor handles up to 64 KiB as one large segment. The other side may have some of its packets and lack others. gVisor only asked whether it has the whole segment, and then sent all of it again. Packets that have arrived don't count as under way, so there always seemed to be room for more.
- **Change:** take one packet at a time from a lost segment, and ask for each whether the other side has it.
- **Test:** we simulated a transfer in which one packet in six is lost.

  | | Original | With F1 and F2 | Fixed |
  |---|---|---|---|
  | Packets sent again for 13 lost | 87 | 76 | 13 |
  | Most packets beyond the window | 78 | 63 | 0 |

- **Needed by:** the storage server (SPDK), whose answers of 128 KiB leave as large segments. The small answers of the other servers seldom do.
- **Side effect:** when many packets are lost, repair can take a little longer, because TCP no longer sends more than it may. The commit has our simulated figures. We didn't measure a server.
- **Upstream:** not fixed. The open proposal [#17662](https://github.com/gvisor/gvisor/pull/17662) should cover the same fault; we haven't tried it.
- **Commit:** [4c1f40b](https://github.com/rhea-io/stackbench/commit/4c1f40bf39810cff010ea8fa86bb34d208e85b26)

### F4 · Resend into a window smaller than one packet
- **Problem:** a connection can stand still for good after two packets are lost: the last full packet that the client had room for, and the client's message that it has room again.
- **Reason:** while packets are unacknowledged, gVisor sends nothing into a window smaller than one packet, not even a lost packet again. The client announces its room only once and then waits for data. gVisor asks for room only if the window is 0.
- **Change:** resend as much of the lost packet as fits, as Linux does. New data still waits for room for a whole packet.
- **Test:** we simulated a client that offers its window as ours does, and an answer of 128 KiB. With both packets lost, the original stood still until we stopped it after 20 minutes. With the fix everything had arrived after 0.26 s, and every byte was right.
- **Needed by:** the storage server (SPDK), whose answers fill the client's first window of 64 KiB.
- **Side effect:** none found. We didn't measure a server.
- **Upstream:** not fixed. Issue [#18616](https://github.com/gvisor/gvisor/issues/18616) describes the fault; we found no proposal.
- **Commit:** [21339e3](https://github.com/rhea-io/stackbench/commit/21339e392aef1fee446e0efb62b935f7734288ca)

## Integration

### I1 · Build the TCP stack as a C library
- **Reason:** gVisor ships its TCP stack inside a sandbox; our applications are C programs that load a library.
- **Change:** generate the Go files that the authors' own build would generate, and add the build for a C library. The TCP code stays the authors'. The release needs Go 1.27.4, which our build pins in [3997025](https://github.com/rhea-io/stackbench/commit/39970254e4b390c784a92bf5e0642c229624b6a6).
- **Commit:** [e6fa03e](https://github.com/rhea-io/stackbench/commit/e6fa03effd6dd43144a29a7496112db1586e49d7)

### I2 · Connect the stack to the network card
- **Reason:** the authors' sandbox, `runsc`, sets up the network; without it nobody does.
- **Change:** open one raw packet socket, receive and send in batches as `runsc` does, and pass on the card's address, MTU and routes.
- **Same as `runsc`:** TCP's settings (SACK, delayed ACKs, loss recovery, growing receive buffers), the queue of 1,000 packets for sending, and segmentation in software when the card's is off.
- **Differs from `runsc`:**
  - Only IPv4, ARP and TCP are loaded; IPv6, UDP, firewall tables and raw sockets are left out.
  - Receive buffers aren't limited to 1/128 of the memory. Ours can grow to 32 MiB, and to 64 MiB for the storage server (SPDK). With 8 GiB of memory or more, that limit wouldn't change either size.
- **Commit:** [db8612b](https://github.com/rhea-io/stackbench/commit/db8612b0d268405b821d1e6aa67e27cc1d89224f)

### I3 · Give C applications sockets and `epoll`
- **Reason:** the stack offers Go objects; the applications expect socket numbers and `epoll`.
- **Change:** an adapter that translates calls, errors and events. It holds no TCP logic.
- **Commit:** [59f94d6](https://github.com/rhea-io/stackbench/commit/59f94d6195e3aa95854cc316e164266331fed1ac)

### I4 · Offer every packet to packet sockets inside the stack, as `runsc` does
- **Reason:** `runsc` turns this on for each of its network interfaces. In the library it's off by default, and we had no reason to differ.
- **Change:** turn it on (`DeliverLinkPackets`). Our stack has no packet sockets, so nothing receives these packets; the stack only looks for such a socket once per packet.
- **Commit:** [e8dcfbb](https://github.com/rhea-io/stackbench/commit/e8dcfbb31ac2a231bac873dd4611d0c5734d1fbe)

### I5 · Let the launcher set the size of both buffers
- **Reason:** where our experiments need a certain buffer size, every stack should have the same one. gVisor's own buffers start at 1 MiB and grow.
- **Change:** two settings in bytes, `GVISOR_SEND_BUFFER` and `GVISOR_RECEIVE_BUFFER`. Each fixes the size for every connection; without them nothing changes. gVisor lets the other side send half of the receive buffer ahead, so 64 KiB under way needs a receive buffer of 128 KiB.
- **Test:** with 64 KiB for sending and 128 KiB for receiving, a server that didn't read got exactly 64 KiB. It also held exactly 64 KiB of its own for a client that didn't read.
- **Commits:** [efc6853](https://github.com/rhea-io/stackbench/commit/efc6853315fda18ff4e64be95c42f7114b636d32) (stack), [4609dc0](https://github.com/rhea-io/stackbench/commit/4609dc02420322274414205703c8757a2c2c3801) (adapters)

### I6 · Let the card split and join segments
- **Reason:** `runsc` does so on a normal host. Until now we refused such a card, and the stack handled every packet by itself.
- **Change:** if the card's segmentation (GSO) is on, the stack hands over segments of up to the size the card names, usually 64 KiB, and takes in what the kernel has joined (GRO). A header on each names the size of the packets in it. If it is off, the stack splits them itself, as before. The start line `gvisor gso: by=host max_size=65536` says which it is (`by=software` otherwise). The stack's own joining stays off, as in `runsc`.
- **Differs from `runsc`:** a card with LRO on is refused. LRO names the size of the joined packets only as an average, and the stack times its acknowledgements by that size.
- **Test:** over a virtual link that loses 1 % of the packets, 8 MiB arrived complete and in order each way. About 5,900 packets came in as 270 to 420 segments.
- **Commits:** [58109b2](https://github.com/rhea-io/stackbench/commit/58109b2fe13524a378b16ad6c00206f97b1ffdfb) (stack), [9c8e20e](https://github.com/rhea-io/stackbench/commit/9c8e20e849142aaba87dcbd137746172f4b72d28) (launcher), [87a81e5](https://github.com/rhea-io/stackbench/commit/87a81e59031009429c8c59eb1d27d1e09b1efa24) and [fe23e19](https://github.com/rhea-io/stackbench/commit/fe23e190633b6833aa88a5df7c6c3cf798edb373) (tests)

### I7 · Build with Clang as well as GCC
- **State:** built, not yet run on a network card. Until it has, use GCC's build.
- **Reason:** we build every stack with GCC for the measurements, and a second set with Clang beside it. gVisor is written in Go; the C compiler builds the interface to it, our adapters and the applications.
- **Change:** the set with Clang no longer refuses gVisor. In the set with debug info, Clang writes it in full for gVisor, because Go reads the C types from it.
- **Test:** the part of gVisor we ship has no Go test files of its own. With both compilers our adapter tests pass, as does our `./bridge` suite on `gvisor-fixed`. On `gvisor` we skip the burst loss test that uses a real clock and check that five named tests fail for the expected reasons. masstree, h2o, memcached and Knot answered every request right over gVisor on a virtual network link. SPDK was only compiled.
- **Commit:** [876c18c](https://github.com/rhea-io/stackbench/commit/876c18cd0e4871ab57608334d33275b347a921ff)

### I8 · Choose `GOAMD64` for the CPU the C compiler targets
- **Reason** — Go has no equivalent of `-march=native`. We first set `GOAMD64=v4` for machines with AVX-512, but that build wouldn't start on Broadwell.
- **Change** — Ask the C compiler which instructions it can use. Choose `v4` if it has all five AVX-512 extensions that Go requires for that level and `v3` otherwise.
- **Commits** — [d9700fa](https://github.com/rhea-io/stackbench/commit/d9700fa56088ba30ac922d6b40e31d6032ada089) (first setting), [088be6e](https://github.com/rhea-io/stackbench/commit/088be6e2de90d640662eba013bc7a22d92c92755) (choice by CPU)

### I9 · Let the stack run after an empty poll
- **Reason** — SPDK polls without ever waiting. On one core its thread can keep the only Go processor slot and delay the goroutines that handle packets.
- **Change** — Socket-mux calls `gvisor_yield` only when `epoll_wait` with a timeout of zero returns no events. The bridge calls `runtime.Gosched()` to give ready goroutines a turn.
- **Commits** — [a4c3e1c](https://github.com/rhea-io/stackbench/commit/a4c3e1c1ffb1cb357f45dccc138db04b2680bdd8) (bridge), [a1a10d7](https://github.com/rhea-io/stackbench/commit/a1a10d77a3a9eff4c7d7762d5ab6a589a0d87964) (socket-mux)

### I10 · Report packet losses at shutdown
- **Reason** — The send queue ignores failed writes to the link. A single failed write can leave part of a batch unsent.
- **Change** — `gvisor_fini` reports drops at the packet socket, in the stack and at a full send queue. It counts failed writes and the packets they left unsent separately.
- **Shutdown** — The bridge then calls `Stack.Destroy` and closes the packet socket ([db8612b](https://github.com/rhea-io/stackbench/commit/db8612b0d268405b821d1e6aa67e27cc1d89224f)). This release lets go of the stack lock before waiting for the receiver. On the earlier release we had to stop the receiver ourselves to avoid a deadlock ([4e4a8e1](https://github.com/rhea-io/stackbench/commit/4e4a8e1a4a4042eced3d929a227af7890ea4280d)).
- **When** — The executor calls socket-mux's cleanup when the application returns. Otherwise h2o's `_exit` skips the exit handler and the report is lost.
- **Commits** — [237eaa2](https://github.com/rhea-io/stackbench/commit/237eaa25fc782182622dc770abee9530943f6d5b) (socket and stack), [a2930bd](https://github.com/rhea-io/stackbench/commit/a2930bd68d23dc52fb88355c0f1cc6991bfc4d6a) (writes), [1e3fe9a](https://github.com/rhea-io/stackbench/commit/1e3fe9ac4cb598b885ce7f5b6df372ce4bade349) (full queue and unsent packets), [0304f2f](https://github.com/rhea-io/stackbench/commit/0304f2f9dc6db60fd768a7232dc77f56070a8cc6) (executor)

### I11 · Vary the spacing of Go functions in numbered layouts
- **Reason** — To measure how the placement of code affects performance, we need to move functions without changing their order. Go's own linker places the Go functions.
- **Change** — Only numbered layouts use a copy of the Go linker built with `shift-layout.patch`. It links the same compiled code again, adding padding before functions according to the layout number and the library's name. Layout 0 uses the ordinary linker.
- **Commit** — [cbaf730](https://github.com/rhea-io/stackbench/commit/cbaf7307d004e714307b81dd7725a56577c3ad92)

### I12 · Match debug line numbers to the right cgo sources
- **Reason** — Go gives six generated C files just two paths in the debug information. A file name and line number can then point to the wrong code.
- **Change** — Give each generated C file its own directory in the line tables. The ordinary build saves the C sources and the bridge's Go declarations for source lookup. Numbered layouts reuse those files and link from the ordinary build's Go cache.
- **Commits** — [0e57436](https://github.com/rhea-io/stackbench/commit/0e57436a01780e1b8b63a20a0b1d8f7d2eb13e4c) (build), [1461272](https://github.com/rhea-io/stackbench/commit/1461272898f5695c33db037b2e0434369a56e780) (source lookup)

### I13 · Read and report `qdisc`, `packet_buf_size` and `gogc` settings in the bridge
- **Reason** — Tuning trials vary the egress qdisc, the packet socket buffer size and Go's GC target without rebuilding the library.
- **Change** — Behind the `fixed` build tag, `initDevice` reads `SB_SET_QDISC` (`fifo` or `none`, default `fifo`) and `SB_SET_PACKET_BUF_SIZE` (positive decimal integer, default 4 MiB) once at start, exits with status 1 on malformed values, and prints `sb: setting qdisc=…`, `sb: setting packet_buf_size=…` (the smaller of `SO_RCVBUF` and `SO_SNDBUF`, divided by 2) and `sb: setting gogc=…` (from `runtime/metrics` `/gc/gogc:percent`) to `stderr`. Without `fixed`, the bridge keeps its constants and prints no `sb: setting` lines.

## Improvements

None.

## Waiting for packets

Both versions keep gVisor's direct `ppoll` call in `BlockingPollUntilStopped`. While waiting for a packet, the receiver can keep a Go processor slot that another goroutine needs. On amd64, gVisor's `BlockingPoll` makes the same system call and gives up the slot when it enters the kernel. In two experiments with masstree on one core, using `BlockingPoll` increased mean throughput by 7.9% and 8.1%. Each experiment used five starts per version, 256 connections and one open request per connection.

Go can use more processor slots on a multi-core server by raising `GOMAXPROCS` at launch without changing gVisor. Our launcher sets it to the number of application cores. In the eight-core experiment, using 16 slots and one receive processor per packet socket increased throughput by 32.5% with the original call. That result includes both settings.

## Settings of the network card

gVisor gets its packets through the kernel's driver, as `linux` does, so the card is set the same way: one receive queue with its interrupt on the application's CPU, queues that are rebuilt before each run, and no pause frames. The adaptive interrupts, the rings of 1,024 and the flags `rx_striding_rq` and `rx_no_csum_complete` are as Ubuntu has them. The reasons are in [our settings for Linux](../linux/CHANGES.md).

## Known faults of the original

`gvisor` still has these faults; `gvisor-fixed` repairs them.

- **After a burst of losses, TCP can need one timeout after another.** In 19 of 293 tries it needed 11 to 44 timeouts of about 0.2 s until everything had been resent. It happens when a server sends dozens of packets at once and a full queue drops many in a row. Repaired by F1.
- **After losses a connection can be left without a resend timer, and then stands still.** Whether the timer runs depends on an estimate of the packets under way, which can be 0 while data is unacknowledged ([#18418](https://github.com/gvisor/gvisor/issues/18418)). It happens when many packets under way are lost, whatever the application does. Repaired by F1.
- **A lost reply can be resent very late.** Each write starts the timer again that notices the loss. It happens when an application goes on writing to a connection that can't send at the moment, as a server does whose client has many requests open. A busy DNS server (Knot) left a connection without an answer for up to 12.9 s; we measured that on an older release with changes of ours. Repaired by F2.
- **After losses, TCP can send again what has arrived, and more than its congestion window allows.** In a simulation it had 78 packets too many under way. It happens when an application sends answers of many packets and a few of them are lost. Repaired by F3.
- **A connection can stand still for good if its client has room for less than one packet** ([#18616](https://github.com/gvisor/gvisor/issues/18616)). TCP doesn't resend a lost packet into so little room, and it doesn't ask the client again either. It happens when two packets are lost: the last full packet that the client had room for, and the client's message that it has room again. If only that message is lost, the connection goes on after 201 ms, with every byte right. The storage server (SPDK) can meet the fault while its client's window is still 64 KiB. Repaired by F4.

## Known faults we don't repair

Both versions have these faults, except the last.

- **TCP can still exceed its congestion window for a moment.** A timeout sets the count of packets under way to 0. If a repair begins right after it, TCP doesn't count them again and sends too much once. It happens when an application sends many packets and a timeout fires while some of them, or the client's acknowledgements, are still on the way. We leave it because it is a single burst. TCP still keeps to the room that the client offers; our client drops anything beyond that room, and TCP sends it again.
- **A second loss can be resent late.** TCP may send nothing until the next acknowledgement or timeout. It happens when more packets are lost while a repair is under way. We leave it because the timer always ends the wait, and open proposals cover it ([#17868](https://github.com/gvisor/gvisor/pull/17868), [#18715](https://github.com/gvisor/gvisor/pull/18715)).
- **TCP can count too many packets as under way and send less than it may** ([#14092](https://github.com/gvisor/gvisor/issues/14092)). It happens when the network reorders packets on a connection that is never idle. We leave it because a fix is already proposed ([#17684](https://github.com/gvisor/gvisor/pull/17684)).
- **After a timeout, TCP can count too many packets as under way** ([#17830](https://github.com/gvisor/gvisor/issues/17830), fifth case). It happens when a timeout fires during a repair. We leave it because the count is right again as soon as everything is acknowledged, or with the next repair or timeout. The other four cases need a path whose packet size limit falls during a connection; ours is fixed.
- **After losses, TCP can take a late packet for a lost one too early.** It keeps a wrong count of the packets that arrived out of order. It happens when packets are lost and later ones are reordered. We leave it because it hardly matters: with 1 to 17 % of the packets lost, a right count changed the time of simulated transfers by at most 0.5 %.
- **TCP can send more than the client has room for.** It takes the room from the acknowledgement that arrives last, even if that is the older one. It happens when the network reorders a client's acknowledgements while its room shrinks. In a simulation TCP sent 12,780 bytes too many. We leave it because the bytes stay right: our client drops what it has no room for, and TCP sends it again.
- **A full send queue in the stack counts as sent.** TCP takes a refused packet for a lost one, can run two timers at once, and closes the connection after 15 refused resends. On a simulated clock that took 200 ms. It happens when 1,000 packets wait: with a card that doesn't split large segments, when an application sends more than 1,000 small answers at once, or on a link that stands still while much is sent. We leave it because TCP sends the refused packets again: with small answers and a link that stopped now and then, no connection was closed. Large answers don't fill the queue, because our card splits the segments.
- **A connection is closed after 15 questions to a client without room, although the client answered each.** It happens only if every answer acknowledges new data and still offers no room. We leave it because our clients take at most 1,023 more bytes after they have said that.
- **The room that the stack offers can shrink by less than one step of its window field,** which is 2,048 bytes for the storage server (SPDK) and less for the others. RFC 7323 allows it, and the stack still accepts everything up to the furthest point it ever offered. It happens while an application leaves data unread. It harms only a client that drops data or resets the connection when its room shrinks by so little. We leave it because our client sends such data again.
- **Only `gvisor-fixed`: one test hung for almost 10 minutes, and we don't know why.** The link stood still, the card didn't split segments, and the test was meant to fill the send queue. The build had F1 and F2, but not F3. In 160 more tries it didn't happen again, but hardly any of them filled the queue.

# Our changes to F-Stack

Authors' release: [v2.0](https://github.com/F-Stack/f-stack/tree/v2.0). Settings aren't listed here, except where one is a fix or needs a change of the code; they are in the launcher's settings file.

`fstack` is the authors' code and what it needs to run here. `fstack-fixed` also has the two fixes and I7 below.

Both keep F-Stack v2.0's RX timestamp handling. On ConnectX ports, DPDK 26.03's `mlx5` driver advertises timestamp support, so F-Stack logs `RX timestamp offload supported` and [requests the offload](lib/ff_dpdk_if.c#L1360-L1363). When DPDK [marks a packet with a timestamp](lib/ff_dpdk_if.c#L2392-L2397), F-Stack [copies it into FreeBSD's `m_pkthdr.rcv_tstmp`](lib/ff_veth.c#L1299-L1303).

Both also keep F-Stack v2.0's [IPFW firewall](lib/Makefile#L44) enabled, so FreeBSD [checks IPv4 packets](freebsd/netpfil/ipfw/ip_fw_pfil.c#L669-L676) even though the [default rule accepts them](lib/opt/opt_ipfw.h#L2).

| | Change | In `fstack` | In `fstack-fixed` | Commit |
|---|---|:-:|:-:|---|
| **Fixes** | | | | |
| F1 | Take the data of a segment that reports a gap | | ✓ | [b46bf12](https://github.com/rhea-io/stackbench/commit/b46bf128a) |
| F2 | Ask about a closed window after one resend timeout | | ✓ | [0045b34](https://github.com/rhea-io/stackbench/commit/0045b34f0) |
| **Integration** | | | | |
| I1 | Build a library with shared DPDK | ✓ | ✓ | [b110e0a](https://github.com/rhea-io/stackbench/commit/b110e0ad0) |
| I2 | Give the network card the same queue capacity as the other stacks | ✓ | ✓ | [a030e09](https://github.com/rhea-io/stackbench/commit/a030e09b7) |
| I3 | Let one application thread drive the network loop | ✓ | ✓ | [27b87cc](https://github.com/rhea-io/stackbench/commit/27b87cc54) |
| I4 | Build with Clang as well as GCC | ✓ | ✓ | [8aab6b6](https://github.com/rhea-io/stackbench/commit/8aab6b6bc), [4aee94d](https://github.com/rhea-io/stackbench/commit/4aee94dfc), [e947cec](https://github.com/rhea-io/stackbench/commit/e947ceccb) |
| I5 | End a run without packet buffers with an error | ✓ | ✓ | [aa75b78](https://github.com/rhea-io/stackbench/commit/aa75b7868), [56642f0](https://github.com/rhea-io/stackbench/commit/56642f0ea), [d938c92](https://github.com/rhea-io/stackbench/commit/d938c9283), [f49ce6b](https://github.com/rhea-io/stackbench/commit/f49ce6b93) |
| I6 | Record receive bursts and socket calls to pair with NIC captures | Optional | Optional | [cc1155a](https://github.com/rhea-io/stackbench/commit/cc1155a8241cff5c0bc5c402f7f4997b891ec8d5), [14e2c35](https://github.com/rhea-io/stackbench/commit/14e2c35ed5e72312e6ede04583f27cf450b257d2) |
| I7 | Choose at start whether TCP reads with `soreceive_stream` | | Optional | [7b4ad87](https://github.com/rhea-io/stackbench/commit/7b4ad8780a497676f820da7eb58864b7374af5f3) |
| **Improvements** | none | | | |

## Fixes

Each fix rests on the code and on the RFC. The figures only show what it changes: we ran the same tests and the same simulated runs on both versions, on one machine. The simulated runs decide nothing until the simulator has reproduced a run that was measured on the card, which it hasn't yet.

The TCP is that of the package's own library, built as it is installed: `-O3 -march=broadwell`, without assertions. A simulated card, clock and client stand around it. In the runs the client is the TCP of our load generator; the network loses packets each way at random, and the same seeds serve both versions. "SPDK" is 16 connections with 4 open requests of 128 KiB, half of them reads. "The four small applications" are 256 connections with 200,000 requests a second at random times, from eight client addresses. Every byte was compared: none was wrong, no connection ended or stood still, and no segment went beyond the client's window. No traffic went over a network card.

### F1 · Take the data of a segment that reports a gap
- **Needed by:** SPDK, and memcached, masstree, h2o and Knot when several requests are open on one connection.
- **Why we repair it:** it goes against what the authors' own code intends. The code drops duplicate ACKs, and by [its comment](https://github.com/F-Stack/f-stack/blob/v2.0/freebsd/netinet/tcp_input.c#L2583-L2587) those "have no data on it". With SACK an ACK also counts as a duplicate "even if it carries new data" ([RFC 6675, section 2](https://www.rfc-editor.org/rfc/rfc6675#section-2)), and the code drops that data as well.
- **Problem:** the server throws away requests that have arrived, and the client has to send them again.
- **Reason:** a client's segment can carry a request and report a new gap in the answers (SACK) at once. FreeBSD acts on the report and then [drops the whole segment](https://github.com/F-Stack/f-stack/blob/v2.0/freebsd/netinet/tcp_input.c#L2568-L2645).
- **Change:** the data, or the end of the client's data (FIN), goes on to normal processing. If the segment's ACK moves forward as well, it counts, together with the window that comes with it ([RFC 9293, section 3.10.7.4](https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4)). What FreeBSD does about the gap stays as it is, and so does all that it does with a segment without data. Its [shortcut for requests in order](https://github.com/F-Stack/f-stack/blob/v2.0/freebsd/netinet/tcp_input.c#L1886-L1887) doesn't read reports; a segment with a report no longer takes it, as in the authors' shortcut for ACKs without data. Otherwise FreeBSD would miss the second report of a client whose first one now comes through.
- **Test:** requests and ACKs without data report the same gaps, before a recovery and in it. The lost segment must come again at the same moment for both, and only once. The window that a request offers must count, also when its ACK moves forward and starts the recovery. A connection that F-Stack drops at that moment for want of a buffer must stay closed and keep no buffer.

  | | Without the fix | With the fix |
  |---|---|---|
  | Requests with a report that reach the application | 0 of 5 | 5 of 5 |
  | Simulated, SPDK, 0.1 % lost, 159 runs: segments with requests thrown away | 668 | 0 |
  | Simulated, SPDK, 1 % lost, 100 runs: the same | 8,505 | 0 |
  | Simulated, SPDK, 3 % lost, 60 runs: the same | 16,303 | 0 |
  | Segments that the client sends again there | 56,707 | 40,657 |
  | Segments that the server sends again there | 42,154 | 41,332 |
  | Answers there that take longer than 100 ms, of 38,400 | 11,124 | 8,818 |
  | Simulated, the four small applications, 3 % lost, 12 runs: segments thrown away | 2,536 | 0 |
  | Simulated, SPDK, 2 % late, 40 runs: bytes of requests thrown away, of 1,136 MB | 7,295,324 | 0 |

- **Side effect:** the server acknowledges requests that it used to drop without a word: in the simulated runs 6 % more ACKs when 2 % of the packets come late, fewer when packets are lost. FreeBSD reads more reports and so counts 9 % more duplicate ACKs at 3 % loss. It starts about as many recoveries: 1 % fewer there, and up to 3 % more in the runs of the small applications and when packets are lost and late. The server mostly sends fewer segments again; the most on top was 2 %, for the small applications with 3 % lost, where the network lost 1.5 % more of its packets.
- **Upstream:** [not fixed](https://github.com/F-Stack/f-stack/blob/v2.0/freebsd/netinet/tcp_input.c#L2568-L2645).
- **Commit:** [b46bf12](https://github.com/rhea-io/stackbench/commit/b46bf128a)

### F2 · Ask about a closed window after one resend timeout
- **Needed by:** SPDK. An answer of 128 KiB can fill the client's window, and then a single lost ACK is enough.
- **Why we repair it:** it goes against [RFC 9293, section 3.8.6.1](https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1). A server SHOULD ask about a closed window for the first time after one resend timeout, and SHOULD then ask less and less often.
- **Problem:** a connection pauses for 5 s when the network loses the ACK that says that the client has room again.
- **Reason:** FreeBSD asks no sooner than after [`net.inet.tcp.persmin`](https://github.com/F-Stack/f-stack/blob/v2.0/freebsd/netinet/tcp_timer.h#L82), 5,000 ms. Its [own calculation](https://github.com/F-Stack/f-stack/blob/v2.0/freebsd/netinet/tcp_output.c#L1744-L1763) would come sooner and grow with each question, but stays below that limit for the first seven of them.
- **Change:** the launcher sets the limit to 230 ms. That is one resend timeout: FreeBSD lets none be shorter than `rexmit_slop` + `rexmit_min` = [200 + 30 ms](https://github.com/F-Stack/f-stack/blob/v2.0/freebsd/netinet/tcp_timer.h#L113-L114), and with round trips below a clock tick of 10 ms it is that long as a rule. With longer round trips FreeBSD's calculation gives more than a resend timeout, so the question never comes too early. Without any limit it would come one tick too early. Nothing else uses this setting. If F-Stack refuses a setting, it prints a line and goes on. So our adapters read this one back from FreeBSD, and `fstack-fixed` ends with a message, before the first connection, if it isn't what the launcher set.
- **Test:** three clients fall silent at the same moment. The test reads the setting back from the running stack. Another one starts the adapter with a value that F-Stack refuses, and with none: the start must fail.

  | | Without the fix | With the fix |
  |---|---|---|
  | A lost segment is sent again after | 241 ms | 241 ms |
  | First question about a closed window after | 5,011 ms | 241 ms |
  | Next questions after another | 5,020 ms, seven times | 260, 300, 380, 540, 860, 1,500, 2,780 ms |
  | Simulated, SPDK, the opening ACK lost 386 times on 640 connections: longest wait | 5,024 ms | 302 ms |
  | Simulated, SPDK, runs of lost packets, 2,640 connections: longest wait | 5,220 ms | 908 ms |

- **Side effect:** if the window is open by less than a segment, the server now sends what fits after 230 ms, too, instead of 5 s. RFC 9293 (3.8.6.2.1) recommends 0.1 to 1 s for that. A client that keeps its window closed gets eight questions in the first 7 s instead of one. Ours never does. If the client no longer answers at all, the server gives the connection up after about 85 s. The original does so after 77 or 113 s, depending on how far its pauses had grown before; for data that nobody acknowledges, both do after 79.6 s.
- **Upstream:** FreeBSD's value is [5,000 ms](https://github.com/F-Stack/f-stack/blob/v2.0/freebsd/netinet/tcp_timer.h#L82). F-Stack's `config.ini` doesn't set it.
- **Commit:** [0045b34](https://github.com/rhea-io/stackbench/commit/0045b34f0), [2284873](https://github.com/rhea-io/stackbench/commit/228487337) (reads it back), [58d3004](https://github.com/rhea-io/stackbench/commit/58d3004d9) (test)

## Integration

### I1 · Build a library with shared DPDK
- **Reason:** our applications use [Shared DPDK 26.03](../../deps/libs/dpdk/CHANGES.md). It lacks a private timer reset that F-Stack's bundled copy provides.
- **Change:** package the library, headers and licence notices, include the network bonding driver and use DPDK's public timer setup for a fresh primary process. Use `-O3` instead of `-O2` outside Debug and `MK_SSP=no` to disable stack protection. Keep three false compiler warnings nonfatal, each only in its own file, and run each version's tests on its own library.
- **Commit:** [b110e0a](https://github.com/rhea-io/stackbench/commit/b110e0ad0), [23cabf4](https://github.com/rhea-io/stackbench/commit/23cabf4dd)

### I2 · Give the network card the same queue capacity as the other stacks
- **Reason:** F-Stack normally requests 512 descriptors each way and lets the driver change that number. Our runs need room for 1,024 packets each way, with one buffer per frame.
- **Change:** with `graceful_reload` off, request 1,024 descriptors in each direction and reject any adjustment by the driver. Report the actual queue and buffer pool sizes at startup.
- **Commit:** [a030e09](https://github.com/rhea-io/stackbench/commit/a030e09b7)

### I3 · Let one application thread drive the network loop
- **Reason:** the application needs control back after each poll, but F-Stack's loop runs until stopped. Stopping before the next scheduled send can leave replies waiting.
- **Change:** let one thread run a single pass in the authors' packet and timer order. Check eligibility on first entry, check ownership on every pass and submit queued packets once before cleanup.
- **Commit:** [27b87cc](https://github.com/rhea-io/stackbench/commit/27b87cc54)

### I4 · Build with Clang as well as GCC
- **Reason:** we build every stack with GCC for the measurements, and a second set with Clang beside it. Clang rejects a few of the authors' options and warns about sources that GCC accepts.
- **Change:** in the build files, for Clang alone, leave out three optimization options and two built-in macros, turn off two warnings that are off for GCC too, and keep six further warnings nonfatal, each by its name. Those build flags leave the authors' sources and GCC's machine code unchanged.
- **Commit:** [8aab6b6](https://github.com/rhea-io/stackbench/commit/8aab6b6bc)
- LLVM 19 folded two calls to `kmem_free` into a tail jump in `page_free` and marked both that jump and its inlined copy in `pcpu_page_free` as DWARF line 0. In `fstack` and `fstack-fixed`, we removed the F-Stack-only `startup_free` forwarding wrapper in `uma_core.c`. `page_free` keeps the `INVARIANTS` check for a boot or kernel slab and calls `kmem_free` at a single source line ([e947cec](https://github.com/rhea-io/stackbench/commit/e947ceccb)).

### I5 · End a run without packet buffers with an error
- **Reason:** when F-Stack finds no packet buffer, it drops the packet or even the connection and says nothing. Such a run would look like a good one.
- **Change:** this is ours, not the authors', and it only counts. When the server ends, it prints how often there was no buffer to send with, no mbuf, page or cluster of FreeBSD's own, or nothing for the network card to receive into, also if that is 0. Packets that the card drops because a queue is full are not part of it. Only what has already failed is counted, so a request costs no instruction more. If it happened, the server ends with exit status 97, which no server uses for anything else. Three ends don't get there. If the server leaves a connection open, it ends with another error, without the line. On a second SIGTERM h2o leaves at once with 1. An error of the application's own comes before 97. If FreeBSD's own clusters ran out, a write would wait for one and never end. That takes 64 Mi of them (128 GiB), which our loads don't reach.
- **Commits:** [aa75b78](https://github.com/rhea-io/stackbench/commit/aa75b7868), [56642f0](https://github.com/rhea-io/stackbench/commit/56642f0ea) (test), [d938c92](https://github.com/rhea-io/stackbench/commit/d938c9283) (adapters), [f49ce6b](https://github.com/rhea-io/stackbench/commit/f49ce6b93) (exit status)

### I6 · Record receive bursts and socket calls to pair with NIC captures
To match socket calls to NIC captures, F-Stack records the time just before each receive burst that returns frames and how many frames it returned. For each read or write that transfers data, the adapter records the byte count and one timestamp, taken when a read returns and when a write is entered. The recording launcher leaves this off by default. With recording on, server-internal time on Masstree rose by 1.43 % at p50 and 3.29 % at p99 at 288,296 requests/s (median of five layouts).

### I7 · Choose at start whether TCP reads with `soreceive_stream`
- **Reason:** FreeBSD says that this function takes less CPU time when TCP receives fast streams, and our tuning tries it. F-Stack reads `net.inet.tcp.soreceive_stream` from `[freebsd.boot]`, but FreeBSD then looks for it in another place, so it has no effect.
- **Change:** in `fstack-fixed`, TCP itself [takes the value](freebsd/netinet/tcp_subr.c#L1492-L1496) as it starts. It's off unless the launcher sets it, and the server prints what is in force.
- **Test:** on `fstack-fixed` with the setting on, TCP reads with this function, and all 1,920 answers to SPDK's requests are right although packets are lost. On `fstack` the same test shows that the setting has no effect.
- **Commit:** [7b4ad87](https://github.com/rhea-io/stackbench/commit/7b4ad8780a497676f820da7eb58864b7374af5f3)

## Improvements

None.

## Known faults of the original

`fstack` has these faults; `fstack-fixed` repairs them. The figures are simulated, as those above.

- **Data that arrived is thrown away,** if the segment also reports that something arrived behind a gap. *An application meets this when its client sends while answers are on their way, and the network loses one of them or changes their order.* SPDK does: with 1 % of the packets lost each way, 3,336 of 776,140 segments with requests were thrown away, with 3 % 10,609 of 785,448. Knot, h2o, memcached and masstree do when a connection has several open requests: 2,326 of 1,598,251 with 3 % lost. Repaired by F1.
- **The ACK that opens a closed window is lost,** and the connection pauses for 5 s, or 10 s if FreeBSD's question is lost, too. *An application meets this when its answers fill the client's window and the network loses this one ACK.* SPDK does. Repaired by F2.

## Known faults of both versions

The first two follow from FreeBSD's rule for a new window, and SPDK can meet them. All figures here are simulated. No byte was wrong and no connection stood still for good, also when every packet of the client was lost for 5 s.

- **The server takes an open window for a closed one** and pauses. FreeBSD rightly passes over the window in a segment that comes before the newest one it has seen, but still subtracts what the segment acknowledges. *An application meets this when its client loses a long run of packets while answers are on their way.* SPDK does, but rarely: 14 times in 544 runs of 1,024 lost packets each, and never when 3 % were lost one by one. `fstack` pauses for 5 s. `fstack-fixed` asks sooner because of F2: after 231 ms instead of 5,001 in the test, and where the same packets were lost for both versions, 3 cases each, the longest wait was 908 ms instead of 5,220. The cause stays: a cure would take the window from segments where the RFC doesn't.
- **The server sends more than the client's window allows.** When an old segment arrives late, FreeBSD rightly ignores what it acknowledges, but [takes its window](https://github.com/F-Stack/f-stack/blob/v2.0/freebsd/netinet/tcp_input.c#L3088-L3097) and counts it from the newer position. RFC 9293 (3.10.7.4) takes the window only from a segment whose ACK isn't older than the newest one. The client drops what is beyond its window, and the server sends it again. *An application meets this when its answers fill the client's window and the client's packets are lost and overtake each other.* SPDK does, but rarely: 2 of about 2,800 connections, by 1,524 and 2,176 bytes, with lost, late and doubled packets together, and none with only one of these.
- **An ACK that starts a recovery is thrown away.** If one ACK moves forward and its report (SACK) starts the recovery, FreeBSD acts on the report and [drops the rest](https://github.com/F-Stack/f-stack/blob/v2.0/freebsd/netinet/tcp_input.c#L2723): what it acknowledges and its window count only with the next ACK. RFC 9293 (3.10.7.4) takes both from every new ACK. If the next ones are lost, too, the server sends again what the client has already acknowledged. *An application meets this when the network loses a packet of its answers and one ACK covers several others.* All five can when several answers are on their way. The next ACK puts it right. In `fstack-fixed` it only happens to an ACK without data, because of F1. No repair yet.

## Known faults we don't repair

Both versions have these faults, and none of our five applications meets them; for the eighth we know that only from simulated runs. Each entry says what an application has to do to meet it. We showed the first eight on one machine with simulated sockets and devices, in tests that are gone with [the repairs we had](https://github.com/rhea-io/stackbench/commit/676549e1f); the next two we know from the code.

- **Valid startup options can be refused.** An application meets this when it stops reading its own options inside a group such as `-xy` and then starts F-Stack. F-Stack sets the argument's number back, but not the C library's place inside the argument.
- **An event can carry a wrong tag.** An application meets this when it registers a socket event with the tag 0. F-Stack takes zero for a missing tag and gives the socket number instead. Neither adapter meets it: one registers the socket number, the other keeps a zero itself.
- **Uninitialized memory is read.** An application meets this when it asks for the sender's address with `recvmsg`. F-Stack goes on in the same way whatever it finds there.
- **A pending socket error has FreeBSD's number,** 54 instead of 104 for a reset connection and 61 instead of 111 for a refused one. An application meets this when it asks F-Stack for `SO_ERROR` itself. Both [adapters](https://github.com/rhea-io/stackbench/commit/5f2977955) read the FreeBSD option and translate it.
- **A successful change of file flags returns the old flags** instead of zero. An application meets this when it reads a socket's flags, sets them and takes only zero for success. masstree does, so both adapters [return zero](https://github.com/rhea-io/stackbench/commit/f62d977fb).
- **A receive buffer can be released twice while others leak.** It takes a client's packet that spans several receive buffers, and memory that runs out while F-Stack takes it in. Two packets could then share a buffer, and an application could get wrong bytes. We conclude that from the double release and haven't shown it; our own measurements wouldn't show a wrong byte, because the client doesn't compare the data. Our launcher gives every packet a single buffer.
- **An argument can be freed twice at the end.** An application meets this when it stops F-Stack and lets it clean up, because DPDK has replaced one entry in the list of arguments. Both adapters [leave the list alone](https://github.com/rhea-io/stackbench/commit/7f53c7f79) when the process ends. All five applications would meet it otherwise.
- **A connection is dropped when the packet buffers run out.** F-Stack then returns `-1` to FreeBSD 15, which takes that for a request to drop the connection. An application meets this when it sends while every buffer is taken, by replies that the card hasn't sent, by requests that it hasn't read or by packets that wait for a missing one. In simulation, the loads of our five applications never took them all: at least 10,191 of the authors' 16,384 stayed free with 256 connections, up to 1,024 open requests on each and about twice the load that the server could answer, and 13,978 with SPDK's 16 connections and lost packets. How fast the server works was estimated for this, not measured. We repaired this once and took the repair out again: with the pool cut to 4,000 buffers, the original dropped 13 and 30 of 256 connections in two runs and went on, while the repaired version dropped none, but all 256 stood still for good.
- **In large-buffer mode, TCP segmentation offload (TSO) can send a chain of buffers** without requesting support for it from the card. It happens when F-Stack is started with `tso=1` on a card that offers TSO and the application sends more at once than one buffer holds. What the card then sends isn't known; if bytes were wrong, our measurements wouldn't show it. Neither version enables TSO here.
- **The callback loop can dereference a null pointer** if it runs out of memory at startup. It takes an application that hands its loop to F-Stack (`ff_run`). Ours drive the loop one pass at a time.

SPDK could meet one more, and it stays as well:

- **Packets that the card's full send queue doesn't take are [dropped](https://github.com/F-Stack/f-stack/blob/v2.0/lib/ff_dpdk_if.c#L3267-L3277)** without telling TCP, which sends them again after up to 0.26 s. The authors never built a way to tell it. An application meets this when its answers fill the queue of 1,024 packets faster than the link empties it. Simulated at 25 Gbit/s, SPDK's did if the server needed 0.22 µs for a full packet, and not at 0.26 µs. How long it really needs wasn't measured.

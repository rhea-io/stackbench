# Our changes to IX

Authors' version: commit [550bf28](https://github.com/ix-project/ix/tree/550bf28a4ddd5fafcec707a14acd502712a10dae), the newest one. Settings aren't listed here; they are in the launcher's settings file.

`ix` is the authors' code and what it needs to run here. `ix-fixed` is the same source with the repairs and the improvement.

| | Change | In `ix` | In `ix-fixed` | Commit |
|---|---|:-:|:-:|---|
| **Fixes** | | | | |
| F1 | Notice an ACK that only opens the client's window | | ✓ | [c3d913c](https://github.com/rhea-io/stackbench/commit/c3d913cdf) |
| F2 | Let the timer for lost packets run while new ones are sent | | ✓ | [e9abcb4](https://github.com/rhea-io/stackbench/commit/e9abcb487) |
| F3 | Keep packets that are sent again apart from new data, and in order | | ✓ | [6984f45](https://github.com/rhea-io/stackbench/commit/6984f456a) |
| F4 | Place timers without losing one or writing out of bounds | | ✓ | [90171b1](https://github.com/rhea-io/stackbench/commit/90171b1af), [d553dc7](https://github.com/rhea-io/stackbench/commit/d553dc78c) |
| F5 | Ask again when the ACK that opens the client's window is lost | | ✓ | [c6a87e7](https://github.com/rhea-io/stackbench/commit/c6a87e75a) |
| F6 | Take the window of a packet that is sent again | | ✓ | [a8ad6c9](https://github.com/rhea-io/stackbench/commit/a8ad6c901) |
| F7 | Keep packets the network card has no room for, and send them in order | | ✓ | [697f30f](https://github.com/rhea-io/stackbench/commit/697f30ff6) |
| **Faults our side avoids** | | | | |
| A1 | Report received data to IX only when all of it has been read | ✓ | ✓ | [7c745a0](https://github.com/rhea-io/stackbench/commit/7c745a05d) |
| **Integration** | | | | |
| I1 | Build IX as a C library | ✓ | ✓ | [6c7a131](https://github.com/rhea-io/stackbench/commit/6c7a13184) |
| I2 | Run IX inside the application, without a kernel module | ✓ | ✓ | [f7c6b11](https://github.com/rhea-io/stackbench/commit/f7c6b1142) |
| I3 | Map large memory pages directly | ✓ | ✓ | [8c73178](https://github.com/rhea-io/stackbench/commit/8c731784b) |
| I4 | Drive the network card through DPDK | ✓ | ✓ | [36d5266](https://github.com/rhea-io/stackbench/commit/36d52660b), [ca554a1](https://github.com/rhea-io/stackbench/commit/ca554a164) |
| I5 | Give C applications sockets and `epoll` | ✓ | ✓ | [f2478ff](https://github.com/rhea-io/stackbench/commit/f2478ff82) |
| I6 | Build with Clang as well as GCC (built, not yet run on a network card) | ✓ | ✓ | [e5c9f21](https://github.com/rhea-io/stackbench/commit/e5c9f21bc), [01a6207](https://github.com/rhea-io/stackbench/commit/01a620773) |
| I7 | Record receive bursts and socket calls to pair with NIC captures | Optional | Optional | [cc1155a](https://github.com/rhea-io/stackbench/commit/cc1155a8241cff5c0bc5c402f7f4997b891ec8d5), [14e2c35](https://github.com/rhea-io/stackbench/commit/14e2c35ed5e72312e6ede04583f27cf450b257d2) |
| I8 | Report the receive batch limit in force at start | | ✓ | [8841f76](https://github.com/rhea-io/stackbench/commit/8841f7687e262c6560e0872c69809a77ad58cb07) |
| **Improvements** | | | | |
| P1 | Use 32 MiB each way on a connection | | ✓ | [3c6e41d](https://github.com/rhea-io/stackbench/commit/3c6e41d35) |

## Fixes

An ACK is the client's message that data has arrived; it also carries the window, the amount of data the client can still take. IX sends data in segments of up to 1,460 bytes and never splits one that is waiting. We tested F1 to F6 in a simulation on one machine: IX's real TCP code runs in it, but no network card. The results of F1 to F6 are those of the code as we install it, compiled with `-O3` and without assertions; a second build with `-O1` looks for memory errors. "Without the fix" is `ix`, unless we say otherwise. "The SPDK case" is a test with 80 connections in which the storage server SPDK answers reads of 128 KiB to a client that offers its window as ours does, 64 KiB at first. So that this window runs out, every second connection starts with 90 small commands, which our client doesn't send; on the others it never ran out. Every byte is compared; in both versions none was wrong. Only F6 is about bytes beyond the window.

### F1 · Notice an ACK that only opens the client's window
- **Problem:** IX can overlook that the client has opened its window, and then sends nothing more on this connection until the client has sent two more packets.
- **Who meets it:** masstree, memcached, h2o and Knot with hundreds of open requests on a connection, when the client has no more to send. In a simulation of that, 5 of 640 connections stood still in `ix` without any loss, and none in `ix-fixed`. SPDK's window runs out only if IX has sent about 40 small answers on a connection before the first read, so after some 20 writes in a row. Exactly 1,024 bytes have to be left of the window, with all data acknowledged: from a window of 0 IX notices every opening, and with 2,048 bytes or more it can still send. In the one Run we made with `ix`, SPDK's 24 connections all went on, and the slowest answer took 11.6 ms.
- **Reason:** the client counts its window in units of 1,024 bytes. IX compares the number of units with a number of bytes, so an opening from 1,024 bytes to 64 KiB looks like one to 64 bytes.
- **Change:** compare bytes with bytes, and ignore the window of a packet that a newer one has overtaken.
- **Test:** the window opens from 1,024 bytes to 64 KiB. Then the SPDK case with nothing lost, on `ix-fixed` with and without this fix.

  | | Without the fix | With the fix |
  |---|---|---|
  | Sent after the opening | 0 of 16,384 bytes | all |
  | SPDK: connections that only F5 gets going again | 11 of 80 | 0 |
  | SPDK: longest wait for the next byte | 1,528 ms | 5.8 ms, the client's own pause |

- **Side effect:** SPDK can wait 1.5 s if the client loses both a request and the ACK that reopens its window. See the known faults below.
- **Upstream:** not fixed in IX. lwIP, from which IX's TCP comes, has fixed it since.
- **Commit:** [c3d913c](https://github.com/rhea-io/stackbench/commit/c3d913cdf)

### F2 · Let the timer for lost packets run while new ones are sent
- **Problem:** while a server keeps sending on a connection, the timer that resends a lost packet never fires.
- **Who meets it:** all five applications, when a packet is lost and the three repeated ACKs that also report a loss don't come: SPDK with 4 open requests on a connection, and masstree, memcached, h2o and Knot when a connection has several requests open.
- **Reason:** IX starts this timer again with each packet it sends. The comment above that line says it should only do so if the timer isn't running.
- **Change:** do what the comment says.
- **Test:** the network loses everything while the server sends a small answer each second. The timer is set to 3 s.

  | | Without the fix | With the fix |
  |---|---|---|
  | Sent again after 5 s | no | yes |

- **Side effect:** none found.
- **Upstream:** not fixed in IX. lwIP does it right.
- **Commit:** [e9abcb4](https://github.com/rhea-io/stackbench/commit/e9abcb487)

### F3 · Keep packets that are sent again apart from new data, and in order
- **Problem:** after a loss, the client can get wrong bytes, or some are missing, or the connection stands still for good.
- **Who meets it:** the same connections as in F1, when a packet is lost while the client's window is small. Our own Runs wouldn't show the wrong bytes: our client doesn't compare what it gets, and SPDK's storage throws writes away.
- **Reason:** a packet that has to be sent again waits in the same queue as new data. IX adds new data or the end of the connection to it, although the client may have the packet already. And when the timer fires, IX puts all unacknowledged packets in front of an earlier one that waits there, so that neither can be sent.
- **Change:** mark such packets, add nothing to them, and keep the queue in order.
- **Test:** four cases with a lost packet and a small window.

  | | Without the fix | With the fix |
  |---|---|---|
  | New data after three repeated ACKs | 440 of 640 bytes arrive | 640 |
  | New data after the timer | added to the old packet | sent on its own |
  | End of the connection | after 200 of 400 bytes | after 400 |
  | Timer after three repeated ACKs | 0 of 2,920 bytes arrive | 2,920 |

- **Side effect:** none found. New data is still added to packets that haven't been sent.
- **Upstream:** not fixed.
- **Commit:** [6984f45](https://github.com/rhea-io/stackbench/commit/6984f456a)

### F4 · Place timers without losing one or writing out of bounds
- **Problem:** a timer that is set while IX works through its timers can be lost, and a timer of more than 268 s is written outside its table and never fires.
- **Who meets it:** all five applications; every connection's timers are in this table. When a packet is lost, the connection can stand still for good. A connection that gets no answer at all sets one of 384 s with its seventh retry.
- **Reason:** IX chooses the place by the distance to the present time. That distance is negative when IX is behind, and above 268 s it points to a fourth part of the table, which has three. Timers that belong to no group of connections also read in front of another table.
- **Change:** count from the place IX has worked up to, put a late timer into the next step and a distant one into the last, from where it is placed again.
- **Test:** six cases, among them the first three of these.

  | | Without the fix | With the fix |
  |---|---|---|
  | Timers set while others are worked through | 2 of 4 fire | all 4 fire once |
  | A timer of 4,065 us | fires too early | fires in time |
  | A silent client: retries before IX gives up | 7 of 12, then nothing more | all 12 |
  | The SPDK case with 1 to 4 lost packets: connections that stand still | 4 of 80 | 0 of 80 |

  A seventh runs all of IX as it is installed: eight client addresses open 256 connections with small requests at once, or 24 that read and write 128 KiB with 32 MiB each way. Both versions serve every one. The first version of this fix stood still there for good, because it relied on something the compiler doesn't promise.
- **Side effect:** none found.
- **Upstream:** not fixed.
- **Commit:** [90171b1](https://github.com/rhea-io/stackbench/commit/90171b1af), [d553dc7](https://github.com/rhea-io/stackbench/commit/d553dc78c)

### F5 · Ask again when the ACK that opens the client's window is lost
- **Problem:** if the client's window is closed, or smaller than the next segment, and the one ACK that opens it is lost, the connection stands still for good.
- **Who meets it:** the same connections as in F1, as the client announces new room only once. In the simulation with hundreds of open requests and answers of 100 bytes, 25 of 40 connections lost such an ACK; 14 stood still in `ix`, none in `ix-fixed`. With answers of 200 bytes, none stood still in `ix` either.
- **Reason:** IX has a timer for this and a packet that asks, but the line that would start the timer only runs if it is running already.
- **Change:** start it when IX has data to send and the window doesn't take it. IX's own packet with one byte does the rest.
- **Test:** the SPDK case loses 22 such ACKs, on `ix-fixed` with and without this fix.

  | | Without the fix | With the fix |
  |---|---|---|
  | Connections that stand still | 5 of 80 | 0 of 80 |
  | Longest wait for the next byte | no end within 10 minutes | 1.5 s |

- **Side effect:** a client that keeps its window closed gets such a packet after 1.5 s, then at growing intervals of up to 60 s.
- **Upstream:** not fixed in IX. lwIP starts the timer in the same place by now.
- **Commit:** [c6a87e7](https://github.com/rhea-io/stackbench/commit/c6a87e75a)

### F6 · Take the window of a packet that is sent again
- **Problem:** after the client has lost a packet, IX can send up to 61,320 bytes more than the client has offered to take. Or it goes on waiting, although the client has opened its window.
- **Who meets it:** SPDK, when one of the client's packets is lost and a later one arrives. masstree, memcached, h2o and Knot only with hundreds of open requests on a connection, as in F1.
- **Reason:** the window counts from the ACK that comes with it. IX takes every newer ACK, but the window only from a packet with a newer sequence number, as RFC 9293, 3.10.7.4, describes. A packet that is sent again has an old sequence number, so IX counts an old window from the new ACK.
- **Change:** an ACK of new data always brings its window, and an older ACK never does. Linux does the same. An ACK of data that IX has never sent brings none; a late packet of an earlier connection can carry one.
- **Test:** the client offers 64 KiB, loses a packet and sends it again. Then the SPDK case with some 300 lost packets of the client and a window that stays at 64 KiB, on `ix-fixed` with and without this fix. Last, all of IX with eight client addresses, SPDK's requests, and one in 50 of the client's packets lost, in the same way.

  | | Without the fix | With the fix |
  |---|---|---|
  | Sent beyond the window, at most | 61,320 bytes | 0 |
  | The packet that is sent again opens a closed window | nothing for 60 s; with F5 for 1.5 s | sent at once |
  | SPDK: connections beyond the window | 17 of 80, by up to 42,168 bytes | 0 of 80 |
  | SPDK: longest wait for the next byte | 1,544 ms | 7.0 ms |
  | Eight addresses: packets beyond the window | 60 to 120 of 649,000 in five runs | 0 |

  With a window that grows as our client's does, 1 of 80 connections went beyond it in `ix`, by up to 34,900 bytes, and none in `ix-fixed`, with or without this fix.
- **Side effect:** none found.
- **Upstream:** not fixed in IX, nor in lwIP.
- **Commit:** [a8ad6c9](https://github.com/rhea-io/stackbench/commit/a8ad6c901)

### F7 · Keep packets the network card has no room for, and send them in order
- **Problem:** when the card's send queue is full, IX throws away the packets that don't fit, although its TCP counts them as sent. Their data goes out again only when TCP notices the loss.
- **Who meets it:** SPDK in `ix-fixed` with 16 connections and 127 open requests on each. In the diagnostic Run `819530cb` the card refused 1,614 packets on port 0, queue 0, which has 1,024 descriptors. That build counted the refused packets and freed them as before. It didn't record which connections they belonged to, and the Run doesn't show that they caused its long gaps without a finished request.
- **Reason:** IX collects up to 64 packets in a DPDK buffer and hands them to the card in one burst. When the card takes only the first part of a burst, DPDK's default callback frees the rest. IX never set another one.
- **Change:** a callback of our own keeps the refused packets in a list, oldest first. Each time IX sends, it offers this list to the card first and stops when the card is full again. While the list isn't empty, new packets join its end, so all packets leave in the order in which IX sent them. `ix` keeps DPDK's default.
- **Test:** `whole_ix refused` checks that the port receives all 96 frames in order after refusing part of both an explicit flush of 8 frames and the automatic flush on the 64th frame. The effect on a Run isn't measured.
- **Side effect:** a refused packet keeps its DPDK buffer until the card takes it. The buffer comes from the 786,432 that sending and receiving share, and the list has no limit of its own. When they run out, the card gets no new buffers for arriving packets, and IX loses the packets it tries to send. See "No free packet buffer" in the known faults below.
- **Upstream:** not fixed. The DPDK buffer came with I4. With the authors' own drivers, `eth_send()` returns an error when the queue is full, and TCP ignores it.
- **Commit:** [697f30f](https://github.com/rhea-io/stackbench/commit/697f30ff6)

## Faults our side avoids

### A1 · Report received data to IX only when all of it has been read
- **Problem:** two faults of the authors' version. After a single lost packet, a server can read wrong request bytes. And a server that reads a packet's data in two parts loses that packet's buffer until the connection closes, so IX runs out of buffers after a few GiB.
- **Reason:** the application tells IX how much it has read, and IX then frees the packets' buffers. IX takes the packets it joins after a loss for one buffer with the length of the first one, and frees all of them when the first one has been read. And it forgets a report that covers only a part of a packet.
- **Change:** none in IX. Our socket layer adds up what the application reads and tells IX when nothing that arrived is left unread.
- **Test:** a simulated client and the real TCP code of IX, in one program, not over a network card. We lost the first of three packets and sent it again, then read them one by one. Then we read 64 KiB in pieces of 4 KiB, as the web server (h2o) does, and 1,000 small requests in two parts each.

  | | Each read reported | Reported when all is read |
  |---|---|---|
  | Buffers freed before they were read, after the loss | 2 of 2 | 0 of 2 |
  | Buffers lost, 64 KiB in pieces of 4 KiB | 13 of 46 | 0 of 46 |
  | Buffers lost, small requests in two parts | 1,000 of 1,000 | 0 of 1,000 |

- **Side effect:** the client may send more only when the server has read everything that is waiting. A client that has filled the 2.85 MiB, or SPDK's 32 MiB in `ix-fixed`, waits until then. In a test over three full windows it went on each time, and all bytes were right.
- **Upstream:** not fixed.
- **Commit:** [7c745a0](https://github.com/rhea-io/stackbench/commit/7c745a05d)

## Integration

### I1 · Build IX as a C library
- **Reason:** IX ships as a program of its own that loads the application. Our applications link IX as a library against [Shared DPDK 26.03](../../deps/libs/dpdk/CHANGES.md).
- **Change:** build files of our own. As the authors do, we compile with `-O3`; assertions are off, as for every stack. The option `NETSTACKBENCH_FIXED` builds `ix-fixed`; without it the TCP code is the authors', line by line.
- **Commits:** [6c7a131](https://github.com/rhea-io/stackbench/commit/6c7a13184), [ca49696](https://github.com/rhea-io/stackbench/commit/ca4969643)

### I2 · Run IX inside the application, without a kernel module
- **Reason:** IX needs Dune, a kernel module that doesn't exist for today's Linux.
- **Change:** start IX in the application's own process and call it directly. IX no longer sleeps for up to 10 ms when nothing arrives, because our applications ask for events without waiting.
- **Commit:** [f7c6b11](https://github.com/rhea-io/stackbench/commit/f7c6b1142)

### I3 · Map large memory pages directly
- **Reason:** IX maps its memory through Dune.
- **Change:** ask Linux for the same pages at the same addresses.
- **Commit:** [8c73178](https://github.com/rhea-io/stackbench/commit/8c731784b)

### I4 · Drive the network card through DPDK
- **Reason:** the authors wrote drivers for two families of Intel cards; ours is an NVIDIA ConnectX.
- **Change:** use DPDK's drivers and packet buffers instead, in the authors' numbers and sizes. As on all stacks, the card has 1,024 slots each way and doesn't merge packets. As the authors do, we drop packets with a bad checksum and spread TCP and UDP over the processors by address and port.
- **Corrected later:** the change also dropped IX's own answer to a client that closes first; the client waited for its end and IX kept the connection for good. IX sends the authors' reset again. Our first measurements (commit [063a276](https://github.com/rhea-io/stackbench/commit/063a276c4)) were made with this fault: none of the 256 connections, or of SPDK's 24, got its end. It acts only once a client closes.
- **Test:** `client_close`: 24 clients close after a request, and each gets one reset at the number it expects.
- **Commit:** [36d5266](https://github.com/rhea-io/stackbench/commit/36d52660b), [ca554a1](https://github.com/rhea-io/stackbench/commit/ca554a164)

### I5 · Give C applications sockets and `epoll`
- **Reason:** IX has an interface of its own, and its ports stand in a configuration file; our applications open ports while they run and expect socket calls.
- **Change:** open ports at run time, and a layer that offers socket calls and `epoll`. It holds no TCP logic.
- **Commit:** [f2478ff](https://github.com/rhea-io/stackbench/commit/f2478ff82)

### I6 · Build with Clang as well as GCC
- **State:** built, not yet run on a network card. Until it has, use GCC's build.
- **Reason:** we build every stack with GCC for the measurements, and a second set with Clang beside it. IX keeps a copy of some variables for every CPU and collects them in a section of the program. Its source writes that section's name in a way that only GCC reads as meant. With Clang, `.percpu` stayed empty and the variables' addresses were no longer valid offsets into each CPU's own memory. Neither compiler nor linker said a word.
- **Change:** the linker script (`dp/ix.ld`) takes the section under both names. The build links a program with all of IX and stops if one of these variables lies elsewhere. In the simulated tests GCC checks array bounds with `-fsanitize=bounds-strict` and Clang with `-fsanitize=bounds -fstrict-flex-arrays=3`. We turn off Clang's check of function types only where IX dispatches its system calls (`bsys_dispatch_one()`). The IX code itself is unchanged, and a program linked from GCC's build is the same, byte for byte, with the old script and the new one.
- **Test:** All 26 variables are in the section with both compilers. The simulated tests give the same results with both. With both compilers, both versions answered all 256,000 small requests. In the SPDK test with packet loss, `ix-fixed` answered all 14,400 requests. In `ix`, all 24 connections opened and 16 finished within 60 seconds.
- **Commits:** [e5c9f21](https://github.com/rhea-io/stackbench/commit/e5c9f21bc), [01a6207](https://github.com/rhea-io/stackbench/commit/01a620773)

### I7 · Record receive bursts and socket calls to pair with NIC captures
To match socket calls to NIC captures, IX records the time just before each receive burst that returns frames and how many frames it returned. For each read or write that transfers data, the adapter records the byte count and one timestamp, taken when a read returns and when a write is entered. The recording launcher leaves this off by default. With recording on, server-internal time on Masstree rose by 9.18 % at p50 and 5.00 % at p99 at 630,956 requests/s (median of five layouts).

### I8 · Report the receive batch limit in force at start
- **Reason:** tuning runs check the `batch` limit the dataplane actually uses, not only what `ix.cfg` asked for.
- **Change:** in `ix-fixed`, `cfg_init()` (`dp/core/cfg.c`) writes `sb: setting batch=<n>` to `stderr` from `eth_rx_max_batch` once configuration succeeds. `ix` writes nothing.
- **Test:** `tcp_buffer_key` checks `sb: setting batch=32` on `ix-fixed` and its absence on `ix`.

## Improvements

### P1 · Use 32 MiB each way on a connection
- **Problem:** a connection sends from 64 KiB and receives into 2.85 MiB, but SPDK asks for 32 MiB each way on every stack.
- **Reason:** the authors fix both sizes in the source, and larger numbers there aren't enough. Lengths are kept in 16 bits, the amount under way stops growing at 2.03 MiB after a loss, and the window in the first packet of a connection would be 0. IX also multiplies the window in a client's first packet, by 1,024 for ours, so it would send more than the client takes; only the 64 KiB hide that.
- **Change:** the configuration takes `tcp_buffer`, the bytes a connection sends from and receives into. Without it, both sizes are the authors'. The lengths become 32 bits wide, and the first packet offers at most 65,535 bytes. Only SPDK gets this setting.
- **Test:** a client that offers 32 MiB, and one that sends 32 MiB.

  | | Without the change | With the change |
  |---|---|---|
  | Under way to the client | 65,536 bytes | 33,554,432 bytes |
  | Largest window offered to the client | 2,989,952 bytes | 33,553,408 bytes |
  | Growth beyond 2.03 MiB after a loss | none | one segment per round trip |

- **Side effect:** the send buffers of SPDK take 2 GiB for up to 32 connections instead of 64 MiB for 1,024, and 64 MiB more for each connection beyond 32. The other four applications take as much as in `ix`.
- **Upstream:** not there.
- **Commit:** [3c6e41d](https://github.com/rhea-io/stackbench/commit/3c6e41d35)

## Limits

- **64 KiB to send and 2.85 MiB to receive per connection in `ix`.** No setting changes them. SPDK runs with that, too: its answers of 128 KiB pass in pieces. masstree, memcached, h2o and Knot have the same sizes in `ix-fixed`; on most other stacks they receive into 64 KiB.
- **No end of only one direction, in both.** An application can't close its sending side and go on reading. None of ours does.

## Known faults we don't repair

Both versions have them, unless we say otherwise. Only one of these faults is known to affect any of our five applications. In `ix-fixed`, SPDK can wait 1.5 s after the client loses two packets (F1). masstree, memcached, h2o, Knot and SPDK open no connections themselves, and our client opens its connections once, keeps them for the whole Run and always reads. Each entry says what an application or its client has to do to meet the fault.

- **Connections that are never fully opened stay for ever.** *Met when* a client sends the first packet of a connection and never answers IX's reply.
- **A client that vanishes.** After 12 retries IX forgets the connection without telling the application, whose next answer uses memory that has been freed. In `ix`, F4 comes first. In a simulation of `ix-fixed` this took 45 minutes. If the client's window was closed, `ix-fixed` asks once a minute for ever. *Met when* a client disappears without a word while an answer is under way, and the application still sends more than 20 minutes later.
- **A window that stays smaller than a packet.** `ix` sends such a client nothing more; `ix-fixed` keeps asking, but sends only a single byte. *Met when* a client has read everything and still offers less than 1,460 bytes. Ours then offers at least 64 KiB.
- **No refusal on a wrong port.** While the server listens on one port, a client that tries another gets no answer it can use and waits until it gives up. *Met when* a client connects to a port nobody listens on.
- **Outgoing connections.** An attempt that fails loses a port and memory and can end the program, and one to a machine that doesn't answer never ends. *Met when* an application opens connections itself.
- **No free packet buffer.** IX has two separate pools of 786,432 each. Without a free DPDK buffer, the card gets none for arriving packets, and IX loses the packets it tries to send, ACKs included. Without a free pbuf, lwIP's record of a packet, the next TCP packet that arrives ends the program, because IX doesn't check that it got one. *Met when* all buffers of either pool are taken at once.
- **The end of the offered window can move back,** by up to 127 bytes, for SPDK in `ix-fixed` by up to 1,023, by rounding, which RFC 7323 allows. *Met by* a client that drops data or resets when that happens. Ours sends such data again, and IX accepts everything up to the furthest end it ever offered.
- **The first window is too small** (`ix` only): 40,960 bytes instead of 65,535. *Met by* every client, but it only matters to one that sends more than 40,960 bytes before IX's first ACK.
- **Clients without window scaling** (`ix` only) read a wrong window, which can be 0 though there is room. *Met by* a client that doesn't offer this option. Linux and our client always do.
- **Two lost packets of the client while its window is closed** (`ix-fixed` only, from F1): IX goes on after 1.5 s; `ix` goes on at once. SPDK can meet it. *Met when* the client loses a request, closes its window with a later packet, and also loses the ACK that opens it, so that IX hears of the open window only from the request that is sent again, without a new ACK.
- **System calls through another type.** IX calls its system call handlers through pointers of the wrong type (`dp/core/syscall.c`), which C leaves undefined. In our x86-64 builds the arguments travel in the registers the functions expect, and we saw no ill effects in our tests. *Met by* every application.
- **A wait with a negative limit other than -1.** `ix_epoll_wait()` then compares the time with a value it never set, and returns early or keeps waiting (`sockets/epoll.c`). *Met when* an application passes a limit below -1. Ours pass -1, 0 or more.
- **No port given.** `tcp_new_port()` in `dp/net/tcp.c` stops at an assertion or, with assertions off, reaches the end without returning a value. *Met when* IX's internal `tcp_bind()` is given port 0 or `tcp_connect()` finds the local port still 0. Our socket calls never reach `tcp_new_port()`. A listener given port 0 keeps it. The launcher takes only ports from 1 to 65,535, and for outgoing connections IX chooses a nonzero local port before calling `tcp_bind()`.
- **Moving connections to another CPU while IX runs.** IX can take the wrong receive queue if none belongs to the connection's card, and can log a wrong error for a card number that it never set (`dp/core/ethfg.c`, two places). *Met when* the authors' control program `cp/ixcp.py` moves connections. We don't run it.
- **Packets kept behind a gap never time out.** IX keeps packets that arrive after a missing one, and its slow clock should drop them when the connection has been silent for too long. That clock runs every 250 ms instead of every 500 ms and skips every active connection, because its two counters, `tcp_timer` and `tcp_timer_ctr` (`inc/ix/ethfg.h`), are of type `bool` and stay at 1. So the packets keep their buffers until the gap is filled or the connection is removed. Each connection has a timer of its own for sending again, for asking about a closed window and for delayed ACKs, and that one works. *Met when* a client falls silent before it has filled the gap, and the connection stays open.

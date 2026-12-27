# Our changes to iip

Authors' releases: [iip `cd9daa3`](https://github.com/yasukata/iip/tree/cd9daa337d891c49c2fe031abdf9239a0ee38063) and [iip-dpdk `803247a`](https://github.com/yasukata/iip-dpdk/tree/803247a8db927634672151aafae7cb35f54b1c89). Settings aren't listed here; they are in the launcher ([`launch/`](../../launch)).

iip runs inside the application. It keeps the authors' limits: a connection has at most 7 packets under way (9,156 bytes) and offers a receive window of 1 MiB. The storage server (SPDK) asks for 32 MiB and gets that 1 MiB too. For Masstree, Memcached, h2o and Knot DNS we set the window to 64 KiB; iip has no setting for how much a connection may hold to send.

| | Change | In `iip` | Commit |
|---|---|:-:|---|
| **Fixes** | none | | |
| **Faults our side avoids** | | | |
| A1 | Hand iip no more packets than it can keep | ✓ | [a4c57c9](https://github.com/rhea-io/stackbench/commit/a4c57c9c69d67e6d20d04b9f176f4de0a62c8a19), [5df708b](https://github.com/rhea-io/stackbench/commit/5df708bb3969186d5097272cff41004099032622) |
| **Integration** | | | |
| I1 | Package the TCP engine and backend for DPDK 26.03 | ✓ | [d88cac3](https://github.com/rhea-io/stackbench/commit/d88cac30b535815ed8e707ca6453007e28dbaea0), [9c24e4a](https://github.com/rhea-io/stackbench/commit/9c24e4a8567ef99fa0e99f604ecb7c12ce83dcdd) |
| I2 | Let application threads poll and release iip's engines | ✓ | [bb5c869](https://github.com/rhea-io/stackbench/commit/bb5c869bdaf000cc6aa0acacc7e5960bc2373814) |
| I3 | Configure the network card for the requested frame size and offloads | ✓ | [d1637dd](https://github.com/rhea-io/stackbench/commit/d1637dd9ec74a128b53ced84c385a1e8d192f58b) |
| I4 | Size the engine and packet pools for concurrent connections | ✓ | [c84bdfd](https://github.com/rhea-io/stackbench/commit/c84bdfd5269db3b75784f6a85231b1de24c7661c) |
| I5 | Report acknowledged writes and allow an immediate reset | ✓ | [ce58d20](https://github.com/rhea-io/stackbench/commit/ce58d20cb91e305fbb415546ff26bc7d6cc3701d) |
| **Improvements** | none | | |

## Fixes

None. The TCP code is the authors', apart from the two additions in I5.

## Faults our side avoids

### A1 · Hand iip no more packets than it can keep
- **Problem:** iip accepts 7 new packets on a connection while up to 7 earlier ones still wait for their acknowledgement. It then stops the round for every connection of that thread, again and again, until enough acknowledgements have come in. Closing a connection whose queue is full fails as well, and the client never gets the end.
- **Reason:** sent packets move to a second list of the same size, and iip gives up if that one hasn't room for all that wait ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L5200)).
- **Change:** none in iip. Our two adapters count both lists together and stop at 7. A close waits for a free place. New data and closes also leave the last 64 of iip's packet buffers and of DPDK's alone.
- **Test:** SPDK's case, simulated without loss: 16 connections, 4 open requests of 128 KiB each, 3 runs.

  | | Counting new packets only | Counting both lists |
  |---|---|---|
  | Errors in iip in a run | 86,494 to 94,236 | 0 |
  | Longest wait of a connection | 70 ms | 1 ms |
  | Time for 384 requests | 564 to 983 ms | 10 ms |

  Memcached's adapter stopped at 7 packets on each of 200 connections in its own test (`iip-backlog`).

- **Side effect:** none found.
- **Upstream:** not fixed; the authors marked the place "TODO".
- **Commits:** [a4c57c9](https://github.com/rhea-io/stackbench/commit/a4c57c9c69d67e6d20d04b9f176f4de0a62c8a19) (Masstree, h2o, Knot, SPDK), [5df708b](https://github.com/rhea-io/stackbench/commit/5df708bb3969186d5097272cff41004099032622) (Memcached)

## Integration

### I1 · Package the TCP engine and backend for DPDK 26.03
- **Reason:** the authors' build script fetches an older DPDK (23.07) and installs neither headers nor a package description. With assertions off, as in release builds, startup calls written inside `assert()` disappear.
- **Change:** install both C files and their Apache 2.0 licences, link against the DPDK 26.03 that all stacks share, and keep assertions on for iip.
- **Commits:** [d88cac3](https://github.com/rhea-io/stackbench/commit/d88cac30b535815ed8e707ca6453007e28dbaea0), [9c24e4a](https://github.com/rhea-io/stackbench/commit/9c24e4a8567ef99fa0e99f604ecb7c12ce83dcdd) (MIT licence header on our build file)

### I2 · Let application threads poll and release iip's engines
- **Reason:** the authors' program starts its own threads and runs until it's killed. Our servers have their own threads and must end cleanly. An application that has read its own options can also leave `getopt` in the middle of a group.
- **Change:** separate startup, setup per thread, one round of polling and the end. The authors' own loop and its order stay. `getopt` is reset before iip reads its options.
- **Commit:** [bb5c869](https://github.com/rhea-io/stackbench/commit/bb5c869bdaf000cc6aa0acacc7e5960bc2373814)

### I3 · Configure the network card for the requested frame size and offloads
- **Reason:** the backend asks for 128 slots each way and for merged packets, counts the Ethernet header as part of the MTU, and assumes that every card has all checksum offloads.
- **Change:** ask for 1,024 slots each way without merging, as on all stacks, and refuse to start if the driver changes them. Accept `-m` for frames up to 9,000 bytes, use only the checksum offloads the card has, and give it the header lengths it needs.
- **Commit:** [d1637dd](https://github.com/rhea-io/stackbench/commit/d1637dd9ec74a128b53ced84c385a1e8d192f58b)

### I4 · Size the engine and packet pools for concurrent connections
- **Reason:** by default the engine holds 64 connections and 512 packets; our test of waiting connections opens 202. Packets that iip or the application still holds can also use up DPDK's buffers.
- **Change:** use the backend's own limits, 512 connections and 8,192 packets, for the engine as well, and add the packets that iip and the application may hold to DPDK's pool.
- **Commit:** [c84bdfd](https://github.com/rhea-io/stackbench/commit/c84bdfd5269db3b75784f6a85231b1de24c7661c)

### I5 · Report acknowledged writes and allow an immediate reset
- **Reason:** iip doesn't say when a sent packet was acknowledged, so a waiting writer would never wake. And it can only close in the orderly way, which is too slow for an application that asks for a reset or for the end of a server.
- **Change:** call the adapter (`IIP_OPS_TCP_ACKED`) before an acknowledged packet is freed, and add `iip_tcp_abort()`, which sends a reset at once. These are the only changes in the TCP code (`iip/main.c`).
- **Commit:** [ce58d20](https://github.com/rhea-io/stackbench/commit/ce58d20cb91e305fbb415546ff26bc7d6cc3701d)

## Improvements

None.

## Known faults

Faults of the authors' version that stay in `iip`. Each line says what must happen to meet it, so check them when you add an application. All figures are simulated: the real TCP code and, for the storage server's case, our real adapter, with a simulated client and clock, not over a network card. The first three come with losses; the storage server's case shows how often:

| 16 connections, 4 open requests of 128 KiB each | Runs | A connection stands still for good |
|---|---|---|
| no loss | 50 | 0 |
| one packet to the client lost | 200 | 0, but it waits 0.2 s each time |
| two lost, 1 or 2 packets apart | 38 | 0 |
| two lost, 3 to 150 packets apart | 152 | 152 |
| 0.01 % lost at random, both ways | 20 | 1 |
| 0.1 % lost at random, both ways | 20 | 20 |

With one small open request on each of 256 connections, nothing stood still in 40 runs with 0.01 % and 0.1 % loss.

Faults our applications can meet, or that give wrong data:

- **One wrong byte, without an error:** the client's window closes inside a packet, and the one message that it is open again gets lost. iip then asks with a single byte whether there is room, and takes that byte from the wrong place in the packet ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L5832-L5834): two swapped arguments). The client takes it for the right one.
  - It happened in 54 of 110 runs in which we closed the window for 0.5 ms and lost that message, and in none of 110 in which the message arrived. On a fast network iip asks for the first time after 0.2 s, then after twice as long each time, up to 60 s.
  - A client whose window stays closed for more than 0.2 s needs no loss for it if it takes a byte beyond its window (22 of 22 runs). Our load generator doesn't: it drops such a byte. Its window didn't come near closing either: with at most 7 packets under way it always offered 55,296 bytes or more, simulated without loss.
  - Our Runs would not show this fault. The load generator doesn't compare what it reads, the storage server's null device throws away what is written, and checksums over the data (digests) are off. The throughput stays right, because one byte replaces another: in all those runs every request was answered in full length.
  - An application meets this only if its client's window closes, or gets smaller than 7 packets, while a reply is under way.
- **A connection stands still for good after two losses:** iip leaves its recovery from a loss only if an acknowledgement ends exactly at the point it noted, or below. If the acknowledgement jumps past that point, iip stays in recovery, and after the next loss it sends nothing any more ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3914)). An application meets this only if a connection has several packets under way and loses two of them, 3 or more packets apart. The table has the figures. Our Runs do show it: the open requests are never answered, and the Run counts as faulty.
- **Five gaps end a connection:** if what arrives from the client has five separate gaps, iip refuses to send. That only means "try again later", but iip reports it like any other error, and our adapter then ends the connection with an I/O error. An application meets this only if five packets that a client sends close together get lost, with others arriving in between: 7 of 120 runs with five such losses.
- **A full receive buffer stops a connection for good, without any loss:** iip rounds the window it offers down to 128 bytes and checks what arrives against the rounded value. With less than that free it refuses the last bytes it had offered and every acknowledgement, so its replies stay unacknowledged and the server never reads on. An application meets this only if a client has more unread requests open on one connection than the buffer holds, that is, in overload.
  - h2o does with 1,024 open requests of 68 to 76 bytes: 8 of 9 request sizes stood still, after 894 to 1,878 of 8,192 answers.
  - iip's own buffer of 1 MiB wouldn't be filled by this load. The 64 KiB are our setting, the same on every stack where we can set it.
- **Every lost packet costs 0.2 s:** iip doesn't resend at once when the client reports a gap; it waits for its timer. An application meets this with any packet lost on the way to a client that reports gaps, as ours does (200 of 200 runs).
- **The timer starts again and again:** each packet from the client and each new write restarts the timer that resends a lost packet. An application meets this only if a packet is lost while the client or the server keeps sending on that connection more often than every 0.2 s.
- **One connection's error stops the round for others:** if an acknowledgement closes two gaps at once, or the client reports a known gap with another length, iip gives up the round, and the connections behind it on that thread wait. An application meets this only if a client misses two or more packets of one connection at the same time.
- **Fewer packets under way than possible:** iip takes a client's report of a packet that arrived twice for a loss, and forgets reported gaps when more than four are open. It then sends only one or two packets at a time for a while. An application meets this only if packets are lost or arrive twice.
- **More data than the client has room for:** during recovery from a loss, iip sends new data beyond the client's window. An application meets this only if a packet is lost while the client's window is smaller than 7 packets.
- **Bytes of another connection, if packet buffers run out:** if iip gets no packet buffer in the middle of sending, a packet can stay in both of its lists. It is freed twice, and its place can then hold another connection's data. We read this in the code. An application meets this only if iip's 8,192 packets or DPDK's buffers are used up; our adapters hand over no new data below 65 free ones, but resending and acknowledging also need some.

Faults that take a client or an application other than ours:

- **Data already sent waits up to 60 s after the window opens again:** iip doesn't resend at once what the client had refused; that waits for the timer, 0.2 s at first and up to 60 s later. No byte is lost. An application meets this only if its client drops packets that are under way because its window has closed or shrunk.
- **The lost part of a packet isn't resent:** if only the first part of a packet fitted in the window and that part is lost, iip doesn't resend it and ends the connection after 12 tries. An application meets this only if the client's window ends inside a packet and that packet is lost.
- **A client that shrinks its window loses the connection:** iip ends it after 12 tries, although the client answers each one. An application meets this only if its client takes back room it had offered and leaves it so.
- **A connection stands still after a closed window:** an application meets this only if its client keeps its window closed for more than 0.2 s, takes the single bytes that iip sends meanwhile, and then opens the window by even less than those.
- **Clients without a window are never given up:** one that connects with a window of 0 gets no answer and keeps its place for ever; one that falls silent with a closed window is asked for ever. An application meets this only with such a client.
- **The end comes too early or too often:** when iip resends data together with the end of a connection, the client can get the end before the last bytes. With a closed window iip sends the end again and again. An application meets this only if it closes a connection first, while data isn't acknowledged or the client's window is closed. Our servers don't.
- **An acknowledgement of data never sent is accepted:** an application meets this only if a client acknowledges exactly 2³¹ bytes too much.
- **Reports of 64 KiB or more are cut:** an application meets this only if more than 65,535 bytes are under way on a connection. Our adapters stop at 7 packets, 62,720 bytes with frames of 9,000.
- **Errors where iip should refuse or drop:** an application meets this only if it opens connections itself while all 512 are in use, or if a client sends packets in fragments (three or more at a time), unknown ICMP messages, or offers packets of less than 40 bytes. We read this in the code.

# Our changes to iip

Authors' releases: [iip `cd9daa3`](https://github.com/yasukata/iip/tree/cd9daa337d891c49c2fe031abdf9239a0ee38063) and [iip-dpdk `803247a`](https://github.com/yasukata/iip-dpdk/tree/803247a8db927634672151aafae7cb35f54b1c89). Settings aren't listed here; they are in the launcher ([`launch/`](../../launch)).

There are two versions. `iip` is the authors' release and what it needs to run here. `iip-fixed` adds eleven repairs and one improvement. Both are built from the same files: the repairs are in the authors' TCP code, `iip/main.c`, behind the switch `NETSTACKBENCH_FIXED`. **Without the switch, the code that the compiler sees is the same, byte for byte, as without the repairs.**

iip runs inside the application. A connection has at most 7 packets under way (9,156 bytes) and offers a receive window of 1 MiB; both are the authors' limits. The storage server (SPDK) asks for 32 MiB. In `iip` it gets that 1 MiB too, in `iip-fixed` the 32 MiB. For Masstree, Memcached, h2o and Knot DNS we set the window to 64 KiB; iip has no setting for how much a connection may hold to send.

| | Change | In `iip` | In `iip-fixed` | Commit |
|---|---|:-:|:-:|---|
| **Fixes** | | | | |
| F1 | Resend a lost packet as soon as the client reports the gap | | ✓ | [77dc359](https://github.com/rhea-io/stackbench/commit/77dc359fd01b61272a3c83955d6c13ed431b0ca3), [fc3ddfb](https://github.com/rhea-io/stackbench/commit/fc3ddfbcce9f6d60efc76b36a75b98c0c30f3b21) |
| F2 | Resend the lost part of a packet that is sent in parts | | ✓ | [970ba56](https://github.com/rhea-io/stackbench/commit/970ba56fdd7dd1fe83af0873da0b184d02565898) |
| F3 | Keep the list of reported gaps in order | | ✓ | [71da5fd](https://github.com/rhea-io/stackbench/commit/71da5fdda13454fb4093bb1844b6b2251546ab5c) |
| F4 | End the recovery from a loss, and keep to the client's window | | ✓ | [b930f1e](https://github.com/rhea-io/stackbench/commit/b930f1e1ccfa319f1c71c81402ab4d918dfadc4c) |
| F5 | Run the resend timer only for data that is under way | | ✓ | [b108f0b](https://github.com/rhea-io/stackbench/commit/b108f0b49a7b06e9bd4178e50dd4ed7d9a5da4b3) |
| F6 | Report gaps also if there are more than four | | ✓ | [9c31d20](https://github.com/rhea-io/stackbench/commit/9c31d204910073bcd0f06e0b04b3ceb62197f612) |
| F7 | Ask a client without room with the right byte | | ✓ | [1cb97e2](https://github.com/rhea-io/stackbench/commit/1cb97e2ec193a54b24478fc9de457b5607844178) |
| F8 | Take every byte that the window has offered | | ✓ | [57feb45](https://github.com/rhea-io/stackbench/commit/57feb45083dd5993ffeed0052b8b6144a772cc8e) |
| F9 | Stamp data with the time it leaves | | ✓ | [affb707](https://github.com/rhea-io/stackbench/commit/affb707d423d3ee7d76e4b33e5dc425556e7cd31) |
| F10 | Take the packets that waited behind a gap | | ✓ | [90127b2](https://github.com/rhea-io/stackbench/commit/90127b2043089827e41c0ad611dd024d2a4073db) |
| F11 | Keep silences and gaps out of the measured round trip | | ✓ | [e451ed9](https://github.com/rhea-io/stackbench/commit/e451ed98d88953070bed2e334078283050c86ee9) |
| **Faults our side avoids** | | | | |
| A1 | Hand iip no more packets than it can keep | ✓ | ✓ | [a4c57c9](https://github.com/rhea-io/stackbench/commit/a4c57c9c69d67e6d20d04b9f176f4de0a62c8a19), [5df708b](https://github.com/rhea-io/stackbench/commit/5df708bb3969186d5097272cff41004099032622) |
| **Integration** | | | | |
| I1 | Package the TCP engine and backend for DPDK 26.03 | ✓ | ✓ | [d88cac3](https://github.com/rhea-io/stackbench/commit/d88cac30b535815ed8e707ca6453007e28dbaea0), [9c24e4a](https://github.com/rhea-io/stackbench/commit/9c24e4a8567ef99fa0e99f604ecb7c12ce83dcdd) |
| I2 | Let application threads poll and release iip's engines | ✓ | ✓ | [bb5c869](https://github.com/rhea-io/stackbench/commit/bb5c869bdaf000cc6aa0acacc7e5960bc2373814) |
| I3 | Configure the network card for the requested frame size and offloads | ✓ | ✓ | [d1637dd](https://github.com/rhea-io/stackbench/commit/d1637dd9ec74a128b53ced84c385a1e8d192f58b) |
| I4 | Size the engine and packet pools for concurrent connections | ✓ | ✓ | [c84bdfd](https://github.com/rhea-io/stackbench/commit/c84bdfd5269db3b75784f6a85231b1de24c7661c) |
| I5 | Report acknowledged writes and allow an immediate reset | ✓ | ✓ | [ce58d20](https://github.com/rhea-io/stackbench/commit/ce58d20cb91e305fbb415546ff26bc7d6cc3701d) |
| I6 | End a run without packet buffers with an error | ✓ | ✓ | [61fb066](https://github.com/rhea-io/stackbench/commit/61fb066aace15d38bc0e4acdd840185959a9c15f), [bc980a5](https://github.com/rhea-io/stackbench/commit/bc980a5f9f0b289cf1da65a1aa45e9ab78fa763f), [739a632](https://github.com/rhea-io/stackbench/commit/739a6327e0cf0e6d082d701ee047bb21df58790d), [894aaff](https://github.com/rhea-io/stackbench/commit/894aaffbb945b32d8055a48c16d8bf4093935979) |
| I7 | Build with Clang as well as GCC (built, not yet run on a network card) | ✓ | ✓ | [72d9670](https://github.com/rhea-io/stackbench/commit/72d967070e89cf4a5122df1ef7bc430334240643) |
| I8 | Record receive bursts and socket calls to pair with NIC captures | Optional | Optional | [cc1155a](https://github.com/rhea-io/stackbench/commit/cc1155a8241cff5c0bc5c402f7f4997b891ec8d5), [14e2c35](https://github.com/rhea-io/stackbench/commit/14e2c35ed5e72312e6ede04583f27cf450b257d2) |
| **Improvements** | | | | |
| P1 | Offer the 32 MiB receive window that SPDK asks for | | ✓ | [d062dd2](https://github.com/rhea-io/stackbench/commit/d062dd273760550ce980f6a9f67b5da048776bc2), [2198849](https://github.com/rhea-io/stackbench/commit/21988498536d52249683795d97144c076ebc9dd3) |

## Fixes

We tested the fixes in memory, with the real TCP code, a simulated network ([dfe04ef](https://github.com/rhea-io/stackbench/commit/dfe04ef74947f062b1bcef6e8ee4e1bf881eb1e4)) and a client that offers its window as our load generator does ([ef9d0fe](https://github.com/rhea-io/stackbench/commit/ef9d0feef7fa8770db64824e6f69fc26222ea188)), not over a network card. All of these tests, and at least one simulated case for each fix and for the 32 MiB window, gave the same results in the build that we install as with `-O1`, which the figures come from: GCC 14.3 with `-O3 -march=broadwell`, strict aliasing, no link-time optimisation, assertions on in iip and off in our adapter.

### F1 · Resend a lost packet as soon as the client reports the gap
- **Problem:** a packet lost in the middle of a reply is resent only after 0.2 s.
- **Reason:** after three reports of the same gap iip would resend at once, but only if it doesn't know about a loss yet. The first report already tells it.
- **Why we repair it:** iip goes against its authors' own code, which means to resend after the third report ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L5270-L5275)), and against [RFC 5681, section 3.2](https://www.rfc-editor.org/rfc/rfc5681#section-3.2): a sender should resend then without waiting for its timer.
- **Change:** resend after the third report in that case, too, unless something is being resent already. If a resend fails because the packet buffers ran out, it counts as lost, and the timer tries again.
- **Test:** reports of a gap of 32 bytes, and two gaps with a packet buffer for only one of them, with the clock stopped (`fast-sack.c`).

  | | Without the fix | With the fix |
  |---|---|---|
  | Bytes resent after 3, 4 or 7 reports | 0 | 32 |

- **Needed by:** the storage server (SPDK), with every lost packet: in 6 of 6 simulated runs with one lost packet, answers waited 0.2 s without this fix, and in 0 of 20 with it.
- **Side effect:** a resend that failed for want of a buffer waits for the timer, 0.2 s or more, also if a buffer is free in the next round. `iip` tries again in every round.
- **Upstream:** not fixed ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L5267-L5277)).
- **Commits:** [77dc359](https://github.com/rhea-io/stackbench/commit/77dc359fd01b61272a3c83955d6c13ed431b0ca3), [fc3ddfb](https://github.com/rhea-io/stackbench/commit/fc3ddfbcce9f6d60efc76b36a75b98c0c30f3b21) (a resend that failed)

### F2 · Resend the lost part of a packet that is sent in parts
- **Problem:** the client's window ends inside a packet, and the part that was sent, or the client's acknowledgement of it, gets lost. The original goes on, but only by sending beyond the client's window. F4 stops that, and then this one loss is enough: the connection stands still, and iip ends it after 342 s.
- **Reason:** iip keeps a packet among the unsent ones until its last byte is sent, and looks for what to resend among the sent ones alone.
- **Why we repair it:** without it a connection breaks.
- **Change:** look at the first unsent packet, too, and never ask for more than was sent.
- **Test:** half of a packet sent and lost (`lost-prefix.c`), and simulated connections whose window ends inside a packet. In the last three rows "without" means with all other fixes in place.

  | | Without the fix | With the fix |
  |---|---|---|
  | Bytes that the timer resends, of 16 lost | 0 | 16 |
  | The part lost, in the original: connections that got data beyond their window | 189 of 189 | 0 of 189 |
  | The part lost: connections that stand still | 189 of 189 | 0 of 189 |
  | One acknowledgement lost, no data: connections that stand still | 239 of 1,069 | 0 of 1,069 |
  | The part and the next message about the window lost: connections that stand still (`spdk-window.c`) | 17 of 40 | 0 of 40 |

- **Needed by:** the storage server (SPDK), if the client reads late: an answer of 128 KiB is larger than the client's first window of 64 KiB.
- **Side effect:** none found.
- **Upstream:** not fixed ([1](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L5323-L5344), [2](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L5665-L5681)).
- **Commit:** [970ba56](https://github.com/rhea-io/stackbench/commit/970ba56fdd7dd1fe83af0873da0b184d02565898)

### F3 · Keep the list of reported gaps in order
- **Problem:** a client reports a known gap with another length, or an acknowledgement closes two gaps at once. iip takes that for an error of its own and gives up the round, so the connections behind this one wait.
- **Reason:** the list compares a report with the wrong length, goes on with an entry it has just removed, cuts an entry that contains the new one, and calls itself full even if the report is already in it.
- **Why we repair it:** iip goes against its authors' own drawing ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L1132-L1141)): a report that ends before the queued one is part of it, but the code compares it with its own length. The small applications meet it under loss.
- **Change:** compare with the right length, start again after a removal, leave a longer entry alone, and ask for room only before adding one.
- **Test:** `sack-extent.c`, with a second connection that has data to send.

  | | Without the fix | With the fix |
  |---|---|---|
  | Errors: a known gap again, shorter or longer | 2 | 0 |
  | Errors: an acknowledgement that closes two gaps | 1 | 0 |

- **Needed by:** all five servers under loss: a client repeats its reports, and acknowledgements can overtake each other.
- **Side effect:** none found.
- **Upstream:** not fixed ([1](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L1096-L1157), [2](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L1223-L1249), [3](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L1320-L1321)).
- **Commit:** [71da5fd](https://github.com/rhea-io/stackbench/commit/71da5fdda13454fb4093bb1844b6b2251546ab5c)

### F4 · End the recovery from a loss, and keep to the client's window
- **Problem:** after two losses a few packets apart the connection stands still for good. During the recovery from a loss iip also sends new data beyond the client's window.
- **Reason:** the recovery ends only if an acknowledgement ends exactly at the point iip noted, or below. One beyond it leaves a count of resent bytes that uses up all room to send. And bytes under way count as 0 during the recovery.
- **Why we repair it:** without it a connection breaks.
- **Change:** note the end of what was sent, end the recovery at or beyond it, and clear the count with each acknowledgement of new data. New data gets only the room that unacknowledged bytes leave in the window.
- **Test:** two packets lost, 3 to 150 apart, and a window of 2,640 bytes (`recovery-window.c`); a window that ends inside a packet (`window-32m.c`).

  | | Without the fix | With the fix |
  |---|---|---|
  | Streams that stand still | 71 of 135 | 0 of 135 |
  | Bytes under way in a window of 2,640 | 2,740 | 2,640 |
  | Bytes under way in a window of 3,441 | 3,960 | 3,441 |

- **Needed by:** the storage server (SPDK), whose answers are many packets.
- **Side effect:** none found.
- **Upstream:** not fixed ([1](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3822-L3838), [2](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3907-L3917), [3](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L5689-L5714)).
- **Commit:** [b930f1e](https://github.com/rhea-io/stackbench/commit/b930f1e1ccfa319f1c71c81402ab4d918dfadc4c)

### F5 · Run the resend timer only for data that is under way
- **Problem:** a lost reply is resent late or never while the client goes on sending requests.
- **Reason:** each packet from the client and each write of the application starts the timer again.
- **Why we repair it:** iip goes against [RFC 6298, section 5](https://www.rfc-editor.org/rfc/rfc6298#section-5), steps 5.1 to 5.3: start the timer when data goes out and it isn't running, and again when new data is acknowledged.
- **Change:** as RFC 6298 says: start it when data goes out and none is under way, and again only when new data is acknowledged.
- **Test:** `rto-timer.c`, with one byte from the client every 0.1 s. The last row is a simulated connection with 20 requests per second and 2 % loss, with all other fixes in place.

  | | Without the fix | With the fix |
  |---|---|---|
  | Times the lost data is sent in 1 s | 1 | 3 |
  | Longest wait for an answer | 4.2 s | 0.4 s |

- **Needed by:** the DNS server (Knot), the web server (h2o), Memcached and Masstree at low rates.
- **Side effect:** none found.
- **Upstream:** not fixed ([1](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3147-L3148), [2](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3223-L3224), [3](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3921-L3922), [4](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L5186-L5261)).
- **Commit:** [b108f0b](https://github.com/rhea-io/stackbench/commit/b108f0b49a7b06e9bd4178e50dd4ed7d9a5da4b3)

### F6 · Report gaps also if there are more than four
- **Problem:** five separate gaps in what a client sends make iip stop the round, so the connections behind this one wait, and some connections end.
- **Reason:** up to seven packets can wait behind gaps, but the table for the reports has four places, and a full table counts as an error.
- **Why we repair it:** without it a connection can break: 1 of 40 simulated runs with five packets of a write lost ended with a closed connection.
- **Change:** take a full table as it is. A report has room for three gaps anyway.
- **Test:** `five-gaps.c`, with a second connection that has data to send.

  | | Without the fix | With the fix |
  |---|---|---|
  | Errors | 3 | 0 |
  | Gaps reported to the client | 0 | 3 |
  | Packets sent on the second connection | 0 | 1 |

- **Needed by:** the storage server (SPDK), when a write of 128 KiB loses five packets.
- **Side effect:** none found.
- **Upstream:** not fixed ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3054-L3056)).
- **Commit:** [9c31d20](https://github.com/rhea-io/stackbench/commit/9c31d204910073bcd0f06e0b04b3ceb62197f612)

### F7 · Ask a client without room with the right byte
- **Problem:** **one wrong byte reaches the client, without any error.** It happens when the client's window closes inside a packet and the one message that it is open again gets lost. Our own Runs would not show it, because the load generator doesn't compare what it reads.
- **Reason:** iip then asks with a single byte whether there is room. Two arguments are swapped, so it takes the first byte of the packet instead of the first one that is due.
- **Why we repair it:** without it a client gets wrong data.
- **Change:** swap them back.
- **Test:** every byte of an answer of 128 KiB compared, with the window closed at 40 places (`spdk-window.c`), and the question itself (`zwp-data.c`).

  | | Without the fix | With the fix |
  |---|---|---|
  | Answers with a wrong byte | 40 of 40 | 0 of 40 |

- **Needed by:** the storage server (SPDK), if the client reads late and the one message is lost.
- **Side effect:** none found.
- **Upstream:** not fixed ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L5818-L5834)).
- **Commit:** [1cb97e2](https://github.com/rhea-io/stackbench/commit/1cb97e2ec193a54b24478fc9de457b5607844178)

### F8 · Take every byte that the window has offered
- **Problem:** a connection stands still for good, without any loss, when the receive buffer is nearly full.
- **Reason:** the window is offered in units of 128 bytes (1,024 with 32 MiB) and rounded down. iip checks what arrives against the rounded value: it refuses the last bytes it had offered, and every acknowledgement.
- **Why we repair it:** without it a connection breaks.
- **Change:** compare with the free room itself. What is offered is still rounded down.
- **Test:** 8,192 requests of h2o, up to 1,024 of them open, for each of the nine request sizes (`full-window.c`), and a buffer of 32 MiB filled to its last byte (`window-32m.c`).

  | | Without the fix | With the fix |
  |---|---|---|
  | Request sizes at which the connection stands still | 8 of 9 | 0 of 9 |
  | Bytes taken of the last 115 of 32 MiB | 0 | 115 |

- **Needed by:** the web server (h2o) in overload: 1,024 open requests of 68 to 76 bytes are more than the 64 KiB that we set.
- **Side effect:** none found.
- **Upstream:** not fixed ([1](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3308-L3344), [2](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3478-L3482)).
- **Commit:** [57feb45](https://github.com/rhea-io/stackbench/commit/57feb45083dd5993ffeed0052b8b6144a772cc8e)

### F9 · Stamp data with the time it leaves
- **Problem:** an answer comes about 0.2 s late. No packet has to be lost for it. Our load generator refuses the answer, because its time stamp is older than one it has already seen. In `iip`, which lacks the other fixes too, a connection with several open requests can also get no answer for many seconds.
- **Reason:** each packet carries a time stamp, and iip's clock for it goes on every 0.2 s. iip stamps data when the application hands it over, but an acknowledgement when it leaves. If the clock goes on in between, the acknowledgement can go first with the newer stamp. RFC 7323 lets a client drop the older data that follows; iip sends it again when its timer runs out.
- **Why we repair it:** iip goes against [RFC 7323, section 3.2](https://www.rfc-editor.org/rfc/rfc7323#section-3.2) and [RFC 7323, section 4.3](https://www.rfc-editor.org/rfc/rfc7323#section-4.3): a packet carries the clock's time and the client's last stamp as they are when it is sent.
- **Change:** write both time stamps, iip's own and the one it returns to the client, when data leaves, also for the single byte that asks a client for room.
- **Test:** data and an acknowledgement on both sides of a clock step (`late-stamp.c`), and our real adapter with a simulated client that refuses every older stamp. In the last two rows "without" is `iip`.

  | | Without the fix | With the fix |
  |---|---|---|
  | Replies that the client drops (`late-stamp.c`) | 2 of 2 | 0 of 2 |
  | Small answers about 0.2 s late, of 12,006,464 | 69 | 0 |
  | Storage server: connections without an answer for more than 1 s | 3 of 160 | 0 of 160 |

- **Needed by:** all five servers: a client may refuse any older stamp, and ours does.
- **Side effect:** none found.
- **Upstream:** not fixed ([1](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3194), [2](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L4709), [3](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L5997), [4](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L8635)).
- **Commit:** [affb707](https://github.com/rhea-io/stackbench/commit/affb707d423d3ee7d76e4b33e5dc425556e7cd31)

### F10 · Take the packets that waited behind a gap
- **Problem:** when a client has sent a lost packet again, iip drops the packets that waited behind it, although it had reported them. The client has to send them again, too.
- **Reason:** iip checks the time stamp of a packet when it arrives, and once more when the gap before it is filled. By then it compares with the stamp of the packet that filled the gap, which is newer.
- **Why we repair it:** iip goes against [RFC 7323, section 5.3](https://www.rfc-editor.org/rfc/rfc7323#section-5.3): a stamp must be checked only when a packet arrives, "regardless of whether it is in sequence or it must be queued for later delivery".
- **Change:** a packet that waited counts as recent as the last one taken. What arrives is checked as before, and the stamp that iip returns to the client can't go back.
- **Test:** two packets behind a gap, a really old duplicate that arrives before and after the gap is filled and is refused both times, and a server that has closed its side (`queued-stamp.c`); and the storage server's simulated load with packets lost, compared with all other fixes in place.

  | | Without the fix | With the fix |
  |---|---|---|
  | Packets taken of 4, two of them behind the gap (`queued-stamp.c`) | 2 | 4 |
  | One packet lost, 31 runs: waiting packets dropped | 409 | 0 |
  | One packet lost: answers later than 0.2 s | 56 of 99,251 | 28 of 99,210 |
  | 0.01 % lost, 8 runs: waiting packets dropped | 2,751 | 0 |
  | 0.01 % lost: answers later than 0.2 s | 515 of 58,351 | 374 of 60,376 |
  | 0.1 % lost, 12 runs: waiting packets dropped | 2,924 | 0 |
  | 0.1 % lost: answers later than 0.2 s | 767 of 7,917 | 767 of 9,614 |

- **Needed by:** the storage server (SPDK), whose writes are many packets, when one is lost.
- **Side effect:** a packet that waited brings back an old time stamp, and iip took the time it waited for part of the round trip, so its resend timer could stay longer. F11 keeps that out.
- **Upstream:** not fixed ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3487-L3488)).
- **Commit:** [90127b2](https://github.com/rhea-io/stackbench/commit/90127b2043089827e41c0ad611dd024d2a4073db)

### F11 · Keep silences and gaps out of the measured round trip
- **Problem:** after a client has said nothing for 0.8 s or more, iip waits longer than before until it resends a lost packet, and never comes all the way back to its shortest wait. With F10 the same happens after a packet has waited that long behind a gap.
- **Reason:** iip measures the round trip with every packet that arrives in order, so the time in which the client had nothing to say counts, too. Its average moves in whole steps of 0.2 s and rounds down, so it stays above.
- **Why we repair it:** iip goes against [RFC 7323, section 4.1](https://www.rfc-editor.org/rfc/rfc7323#section-4.1): a time stamp may measure the round trip only if the packet acknowledges new data. The storage server met it in our simulation, when packets were lost.
- **Change:** only an acknowledgement of new data measures. None does while packets wait behind a gap or after it has waited there itself; [RFC 7323, section 4.3](https://www.rfc-editor.org/rfc/rfc7323#section-4.3), warns that such a time "would probably include the sender's retransmit timeout". After a resend an acknowledgement now measures, too, if it carries a time stamp, which tells which packet it answers. Without that iip wouldn't learn a longer round trip any more. The handshake is measured as before, and the timer's constants stay the same.
- **Test:** `round-trip.c`, which also checks a client without time stamps, their clock when it wraps, a round trip of 1 s, and an answer sent twice; and simulated loads, compared with all other fixes in place. A connection that "keeps a longer timer" ends the run with more than 0.2 s.

  | | Without the fix | With the fix |
  |---|---|---|
  | Timer after 12.8 s of silence, for the next answer and the one after (`round-trip.c`) | 14.4 s, 11.0 s | 0.2 s, 0.2 s |
  | Timer after three requests waited 12 s behind a gap (`round-trip.c`) | 26.8 s | 0.2 s |
  | Simulated: the round trip grows to 1 s: timer, and answers sent again of 60 | 1.6 s, 3 | 1.6 s, 3 |
  | Simulated: storage server, 1 % lost, 60 runs: connections that keep a longer timer | 4 of 960 | 0 of 960 |
  | Simulated: the same, longest wait for an answer | 1.8 s | 1.8 s |
  | Simulated: small requests with pauses of 1 s, nothing lost, 4 runs: connections that keep a longer timer | 1,024 of 1,024 | 0 of 1,024 |
  | Simulated: the same with 0.1 % lost, longest wait for an answer | 1.6 s | 0.6 s |
  | Simulated: the same with 1 % lost, longest wait for an answer | 4.8 s | 0.6 s |

- **Needed by:** the storage server (SPDK) when packets are lost, and any application whose client pauses for 0.8 s or more.
- **Side effect:** a round trip that grows to between 0.2 and 0.9 s isn't learned, also if the client pauses, and without time stamps none above 0.2 s; `iip` doesn't show that, because it counts the pauses (see the known faults). The timer can still get longer if a client's acknowledgements don't reach iip: if three for the same answer are lost in a row, or if an eighth packet empties the queue just before a gap of more than 2 s closes.
- **Upstream:** not fixed ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3878-L3901)).
- **Commit:** [e451ed9](https://github.com/rhea-io/stackbench/commit/e451ed98d88953070bed2e334078283050c86ee9)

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
- **Reason:** the authors' build script fetches an older DPDK (23.07) and installs neither headers nor a package description. The authors leave assertions on. Disabling them would skip the calls inside `assert()` that configure the network card, set up its queues and start it.
- **Change** — Install both C files and their Apache 2.0 licences, link against [Shared DPDK 26.03](../../deps/libs/dpdk/CHANGES.md) and keep assertions on for iip.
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
- **Change:** call the adapter (`IIP_OPS_TCP_ACKED`) before an acknowledged packet is freed, and add `iip_tcp_abort()`, which sends a reset at once. In `iip` these are the only changes in the TCP code (`iip/main.c`).
- **Commit:** [ce58d20](https://github.com/rhea-io/stackbench/commit/ce58d20cb91e305fbb415546ff26bc7d6cc3701d)

### I6 · End a run without packet buffers with an error
- **Reason:** without a packet buffer iip can send wrong bytes, and nothing tells it (see the known faults). Not every client checks its answers.
- **Change:** when the server ends, it prints how often there was no buffer to send with, no packet of iip's own, or nothing for the network card to receive into, also if that is 0. Only what has already failed is counted, so a request costs no instruction more. If it happened, the server ends with exit status 97, which no server uses for anything else. Three ends don't get there. If iip can't close its connections, the server aborts or ends with another error, without the line. On a second SIGTERM h2o leaves at once with 1. An error of the application's own comes before 97.
- **Commits:** [61fb066](https://github.com/rhea-io/stackbench/commit/61fb066aace15d38bc0e4acdd840185959a9c15f), [bc980a5](https://github.com/rhea-io/stackbench/commit/bc980a5f9f0b289cf1da65a1aa45e9ab78fa763f), [739a632](https://github.com/rhea-io/stackbench/commit/739a6327e0cf0e6d082d701ee047bb21df58790d), [894aaff](https://github.com/rhea-io/stackbench/commit/894aaffbb945b32d8055a48c16d8bf4093935979) (test)

### I7 · Build with Clang as well as GCC
- **State:** built, not yet run on a network card. Until it has, use GCC's build.
- **Reason:** we build every stack with GCC for the measurements, and a second set with Clang beside it.
- **Change:** the set with Clang no longer refuses iip. Neither the code nor a compiler flag had to change.
- **Test:** the tests of the TCP code and of our adapters gave the same results with both compilers. In 2.25 million steps with the same packets, many of them broken, the TCP code sent the same bytes with both. With both, a small server over iip answered the kernel's TCP on a virtual network card without a wrong byte, also with 1 % of the client's packets lost, and ended with status 97 when we took its packet buffers away.
- **Commit:** [72d9670](https://github.com/rhea-io/stackbench/commit/72d967070e89cf4a5122df1ef7bc430334240643)

### I8 · Record receive bursts and socket calls to pair with NIC captures
To match socket calls to NIC captures, iip's DPDK backend records the time just before each receive burst that returns frames and how many frames it returned. For each read or write that transfers data, the adapter records the byte count and one timestamp, taken when a read returns and when a write is entered. The recording launcher leaves this off by default, and five paired Runs will measure its cost.

## Improvements

### P1 · Offer the 32 MiB receive window that SPDK asks for
- **Reason:** the storage server (SPDK) asks for 32 MiB on every stack. iip counts its window in units of 128 bytes, and a packet has room for 65,535 of them, less than 8 MiB.
- **Change:** units of 1,024 bytes if the receive buffer is larger than that. Our adapter now hands on sizes above 1 MiB. The other four servers keep 64 KiB and units of 128 bytes. What a connection may hold to send stays at 7 packets.
- **Test:** a client fills a receive buffer of 32 MiB, given to both versions (`window-32m.c`).

  | | `iip` | `iip-fixed` |
  |---|---|---|
  | Bytes offered at first | 8,388,480 | 33,554,432 |
  | Bytes taken | 33,554,317 | 33,554,432 |

- **Side effect:** the offered window can move back by up to 1,023 bytes instead of 127; see the known faults.
- **Commits:** [d062dd2](https://github.com/rhea-io/stackbench/commit/d062dd273760550ce980f6a9f67b5da048776bc2) (stack), [2198849](https://github.com/rhea-io/stackbench/commit/21988498536d52249683795d97144c076ebc9dd3) (adapter)

## Known faults of the original

`iip` still has these faults; `iip-fixed` repairs them. Each line says what must happen to meet it, so check them when you add an application. Unless a line says "measured", the figures are simulated: the real TCP code and, for whole servers, our real adapter, with a simulated clock and a client that refuses older time stamps as our load generator does, not over a network card. The storage server's case shows how often a connection stands still:

| Lost, with 16 connections and 4 open requests of 128 KiB each | `iip`: runs in which an answer waits 0.2 s or more | `iip`: runs in which a connection stands still for good | `iip-fixed`: waits 0.2 s or more | `iip-fixed`: stands still |
|---|---|---|---|---|
| none, 2 s of load | 1 of 10 | 0 of 10 | 0 of 10 | 0 of 10 |
| none, 30 s of load | 3 of 4 | 0 of 4 | 0 of 1 | 0 of 1 |
| one packet to the client | 20 of 20 | 1 of 20 | 0 of 20 | 0 of 20 |
| one packet to the server | 4 of 20 | 0 of 20 | 2 of 20 | 0 of 20 |
| two packets to clients, 3 to 50 apart | 12 of 12: late in 8, never in 4 | 6 of 12 | 1 of 12 | 0 of 12 |
| four packets to the server, close together | 1 of 6 | 0 of 6 | 0 of 6 | 0 of 6 |
| 0.01 % at random, both ways | 6 of 6 | 6 of 6 | 6 of 6 | 0 of 6 |
| 0.1 % at random, both ways | 4 of 4 | 4 of 4 | 4 of 4 | 0 of 4 |

The longest that a connection stood still and then went on was 18 s, without any loss (see the time stamps below).

- **Answers come late, or a connection stands still, because data carries an old time stamp:** iip stamps data when the application hands it over, but an acknowledgement when it leaves ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3194)), and its clock for the stamps goes on every 0.2 s. If that happens in between, older data follows a newer acknowledgement, and a client may drop it (RFC 7323). The client in our Runs drops every older one. Linux's accepts one step of the clock, so by our simulation it wouldn't have shown this fault. Repaired by F9.
  - Any application meets this, at any load and without losing a packet, if its client refuses every older stamp.
  - Measured over a network card with `iip`, one start each. No packet was lost at the server's ring, and every request was answered:

    | | Packets that the client dropped for an old stamp | Slowest answer |
    |---|---|---|
    | Masstree | 162 | 199.7 ms |
    | Memcached | 131 | 199.7 ms |
    | h2o | 412 | 201.0 ms |
    | Knot DNS | 340 | 200.1 ms |

    About 0.2 s fits a dropped packet that iip sends again. We didn't match single packets to single answers.
  - Measured with the storage server (SPDK), one Run of 30 s: the client dropped 1,021 packets for an old stamp, four of 16 connections stood still, two of them for the whole Run, and 6 of 466,358 requests were never answered. The server's ring lost 63 packets in this Run. That SPDK needs no loss for it is therefore only simulated.
  - Simulated, without a loss, with a client that drops every older stamp:
    - 256 connections with one small open request each: 69 packets dropped and 69 of 12,006,464 answers about 0.2 s late, in 20 s of load.
    - The storage server: in 1 of 10 runs of 2 s and 3 of 4 of 30 s, connections got no answer for 17 to 18 s, then they went on. 10 of 224 connections did.
    - With a client that accepts one step of the clock, none of this happened, in 4 runs of the first kind and 10 of the second.
- **One wrong byte, without an error:** the client's window closes inside a packet, and the one message that it is open again gets lost. iip then asks with a single byte whether there is room, and takes that byte from the wrong place in the packet ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L5832-L5834): two swapped arguments). The client takes it for the right one. Repaired by F7.
  - It happened in 21 of 44 runs in which we closed the window for 0.5 ms and lost that message. On a fast network iip asks for the first time after 0.2 s, then after twice as long each time, up to 60 s.
  - A client whose window stays closed for more than 0.2 s needs no loss for it if it takes a byte beyond its window (22 of 22 runs). Our load generator doesn't: it drops such a byte. Its window didn't come near closing either: with at most 7 packets under way it always offered 55,296 bytes or more, simulated without loss.
  - Our Runs would not show this fault. The load generator doesn't compare what it reads, the storage server's null device throws away what is written, and checksums over the data (digests) are off. The throughput stays right, because one byte replaces another: in all those runs every request was answered in full length.
  - An application meets this only if its client's window closes, or gets smaller than 7 packets, while a reply is under way.
- **A connection stands still for good after two losses:** iip leaves its recovery from a loss only if an acknowledgement ends exactly at the point it noted, or below. If the acknowledgement jumps past that point, iip stays in recovery, and after the next loss it sends nothing any more ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3914)). An application meets this only if a connection has several packets under way and loses two of them, 3 or more packets apart. A packet that the client drops for an old time stamp counts like a lost one, so a single loss can be enough. The table has the figures. Our Runs do show it: the open requests are never answered, and the Run counts as faulty. Repaired by F4.
- **Five gaps end a connection:** if what arrives from the client has five separate gaps, iip refuses to send. That only means "try again later", but iip reports it like any other error, and our adapter then ends the connection with an I/O error. An application meets this only if five packets that a client sends close together get lost, with others arriving in between. Of 120 runs with five such losses, 1 ended a connection and 2 more weren't over in the time we gave them. Repaired by F6.
- **A full receive buffer stops a connection for good, without any loss:** iip rounds the window it offers down to 128 bytes and checks what arrives against the rounded value. With less than that free it refuses the last bytes it had offered and every acknowledgement, so its replies stay unacknowledged and the server never reads on. An application meets this only if a client has more unread requests open on one connection than the buffer holds, that is, in overload. Repaired by F8.
  - h2o does with 1,024 open requests of 68 to 76 bytes: 8 of 9 request sizes stood still, after 894 to 1,878 of 8,192 answers.
  - iip's own buffer of 1 MiB wouldn't be filled by this load. The 64 KiB are our setting, the same on every stack where we can set it.
- **Every lost packet costs 0.2 s:** iip doesn't resend at once when the client reports a gap; it waits for its timer. An application meets this with any packet lost on the way to a client that reports gaps, as ours does (200 of 200 runs). Repaired by F1.
- **The timer starts again and again:** each packet from the client and each new write restarts the timer that resends a lost packet. An application meets this only if a packet is lost while the client or the server keeps sending on that connection more often than every 0.2 s. Repaired by F5.
- **Packets that waited behind a gap are dropped:** when a client has filled a gap, iip checks the time stamps of the packets behind it once more ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3487-L3488)) and drops those that are older than the one that filled it. The client has to send them again. An application meets this if its client loses a packet, has sent more behind it, and its clock for the stamps goes on before it sends the lost one again; the storage server's writes do. Repaired by F10.
- **The resend timer stays long after a client was silent:** iip measures the round trip with every packet that arrives in order, so the time in which the client had nothing to say counts, too ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3878-L3901)). [RFC 7323, section 4.1](https://www.rfc-editor.org/rfc/rfc7323#section-4.1), lets a time stamp measure it only if the packet acknowledges new data. The average moves in whole steps of 0.2 s and doesn't come all the way back: after 0.8 s of silence the timer stays at 0.8 s; after 12.8 s it is 14.4 s for the next reply and then stays at 9.4 s. If that reply is lost and the client can't report the gap three times, the client waits that long. An application meets this if its client sends nothing for 0.8 s or more. Repaired by F11.
- **One connection's error stops the round for others:** if an acknowledgement closes two gaps at once, or the client reports a known gap with another length, iip gives up the round, and the connections behind it on that thread wait. An application meets this only if a client misses two or more packets of one connection at the same time. Repaired by F3.
- **More data than the client has room for:** during recovery from a loss, iip sends new data beyond the client's window. An application meets this only if a packet is lost while the client's window is smaller than 7 packets. Repaired by F4.
- **A lost part of a packet is resent only by breaking a rule:** if the client's window ended inside a packet and the part that was sent gets lost, iip's timer doesn't resend it. iip goes on only because it then sends the rest beyond the client's window, as above (188 of 189 runs; with a window of one byte it stands still). An application meets this only if its client's window gets smaller than 7 packets and a packet is lost. Repaired by F2.

## Known faults we don't repair

Both versions have these faults. We repair what breaks a connection or its data, and what goes against an RFC's rule or the authors' own intention, if one of our applications meets it. What the RFCs leave open stays, also where it is slow. Each line says what must happen to meet it. Our applications can meet the first five when packets are lost; every byte stays right. For the others it takes a client or an application other than ours.

- **Several lost packets are resent one after the other:** after a loss iip resends one gap at a time, and waits for its timer if the client can't report the gap three times, because fewer than three packets came after it. Each wait is 0.2 s or more. An application meets this with several packets lost close together, or with one of the last three of a reply ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3907-L3917)).
- **Fewer packets under way than possible:** iip takes a client's report of a packet that arrived twice for a loss, and forgets reported gaps when more than four are open. It then sends only one or two packets at a time for a while. RFC 5681 lets a sender be more careful than it asks for. An application meets this only if packets are lost or arrive twice.
- **Data already sent waits up to 60 s after the window opens again:** iip doesn't resend at once what the client had refused; that waits for the timer, 0.2 s at first and up to 60 s later. No byte is lost. An application meets this only if its client drops packets that are under way because its window has closed or shrunk.
- **Only seven packets wait behind a gap:** if an eighth arrives, iip throws all of them away ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3592)), although it may have reported them, and the client has to send them again. [RFC 9293, section 3.10.7.4](https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4), says that they should be held. An application meets this if its client loses a packet and has sent more than seven behind it, as with the storage server's writes: with one lost packet it happened in all 26 simulated runs of `iip-fixed`, 2 to 242 times. Not repaired yet.
- **The longer waits for a lost packet end early:** iip waits twice as long after each try, but goes back to its shortest wait, 0.2 s, with the first acknowledgement of resent data ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3921-L3922)). RFC 6298 allows that if the client uses time stamps, as ours does. An application meets this only if its client loses the same packet several times.
- **A round trip that grows to between 0.2 and 0.9 s isn't learned:** iip averages in whole steps of 0.2 s and rounds down ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3888-L3898)), so the average of [RFC 6298, section 2](https://www.rfc-editor.org/rfc/rfc6298#section-2), doesn't move. Its timer then ends before an acknowledgement can arrive, and iip sends each answer up to three times; no byte is lost. With a client that sends no time stamps it is so for every round trip above 0.2 s: iip can't measure after a resend, and goes back to 0.2 s although [RFC 6298, section 5](https://www.rfc-editor.org/rfc/rfc6298#section-5), keeps the doubled wait until something new is measured. Simulated with 3 s, it sent each answer four times, in both versions if the client doesn't pause. In `iip` pauses of the client hide this, because they count as round trips; in `iip-fixed` they don't (F11). An application meets this only over a network that takes so long, not over our local one.
- **A receive buffer that is full to its last byte:** iip then drops acknowledgements without data, so its replies stay unacknowledged ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3448-L3461)). An application meets this only if its requests fill the buffer exactly while it doesn't read. Ours can't: h2o's requests of 68 to 76 bytes don't add up to 65,536, and the others have less than that open.
- **The offered window can move back by less than one unit,** 128 bytes, or 1,024 with the 32 MiB of `iip-fixed`: iip rounds it down, as RFC 7323 allows ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L3294-L3300)). An application meets this only if its client drops data or resets the connection when the window moves back by so little. Ours sends such data again.
- **Connections end if packet buffers run out:** if there is no buffer for what arrives or leaves, our adapters end the connection with an error. An application meets this only if its clients keep iip's 8,192 packets or DPDK's buffers in use, all at once. Ours don't: we had to cut DPDK's buffers to 700 to see it.
- **Wrong bytes, if packet buffers run out:** if iip gets no buffer in the middle of sending, the packets it has just sent stay in both of its lists ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L5232-L5257)). They are freed twice, and their places can then hold another connection's data: a client gets wrong bytes, without an error, or iip hangs. With DPDK's buffers cut to 150 for good, wrong bytes came in 14 of 30 simulated runs of `iip` and 20 of 30 of `iip-fixed`, and one of each didn't end; with 260 and with 700 buffers, in 1 of 12 runs of each. An application meets this only with far smaller pools than we set, because iip keeps at most seven answers that aren't acknowledged and seven packets behind a gap for each connection. Simulated with 256 connections, 2 million requests offered per second and up to 1,024 of them open on each connection, at least 7,603 of iip's 8,192 packets stayed free without loss, 6,423 with 1 % loss, and 4,607 in the worst case that could be forced, with all of these full on every connection. So we don't repair it. A run without buffers ends the server with an error (I6).
- **A client that shrinks its window loses the connection:** iip ends it after 12 tries, although the client answers each one. An application meets this only if its client takes back room it had offered and leaves it so.
- **A connection stands still after a closed window:** an application meets this only if its client keeps its window closed for more than 0.2 s, takes the single bytes that iip sends meanwhile, and then opens the window by even less than those.
- **Clients without a window are never given up:** one that connects with a window of 0 gets no answer and keeps its place for ever; one that falls silent with a closed window is asked for ever. An application meets this only with such a client.
- **The end comes too early or too often:** when iip resends data together with the end of a connection, the client can get the end before the last bytes. With a closed window iip sends the end again and again. An application meets this only if it closes a connection first, while data isn't acknowledged or the client's window is closed. Our servers don't.
- **An acknowledgement of data never sent is accepted:** an application meets this only if a client acknowledges exactly 2³¹ bytes too much.
- **Reports of 64 KiB or more are cut** ([code](https://github.com/yasukata/iip/blob/cd9daa337d891c49c2fe031abdf9239a0ee38063/main.c#L155)): iip then resends what the client has and leaves the gap. An application meets this only if iip's two queues of 7 packets grow. Today at most 9,240 bytes are under way, and at most 62,720 bytes from a client wait behind a gap.
- **Errors where iip should refuse or drop:** an application meets this only if it opens connections itself while all 512 are in use, or if a client sends packets in fragments (three or more at a time), unknown ICMP messages, or offers packets of less than 40 bytes. We read this in the code.

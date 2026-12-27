# Our changes to Seastar

Authors' commit: [7cbf032](https://github.com/scylladb/seastar/commit/7cbf032d587ea37b9f4abb23e7635d6af2de88ec). Settings aren't listed here; they are in the launcher ([`launch/`](../../launch)).

This is the authors' network stack with what it needs to run here. It runs in the mode that copies every packet between the network card's buffers and its own memory, because its other mode, which uses huge pages, doesn't start on our card (see the known faults).

| | Change | In `seastar` | Commit |
|---|---|:-:|---|
| **Fixes** | none | | |
| **Integration** | | | |
| I1 | Build a shared C++23 library against shared DPDK 26.03 | ✓ | [c324b25](https://github.com/rhea-io/stackbench/commit/c324b253a) |
| I2 | Keep Seastar's memory allocator apart from the application's | ✓ | [6d2c16a](https://github.com/rhea-io/stackbench/commit/6d2c16a00) |
| I3 | Start on the chosen network card, with our queue size and MTU | ✓ | [93e8b64](https://github.com/rhea-io/stackbench/commit/93e8b6494) |
| I4 | Use the application's own limit for waiting connections | ✓ | [efb294b](https://github.com/rhea-io/stackbench/commit/efb294b12) |
| **Improvements** | none | | |

## Integration

### I1 · Build a shared C++23 library against shared DPDK 26.03
- **Reason:** our adapters link a shared Seastar library with the DPDK that all stacks here share. The authors' build looks for the single drivers of their own static DPDK, and one source file uses `vector::assign_range`, which our compiler (GCC 14.3) doesn't have.
- **Change:** add the Nix recipe, find DPDK through its `libdpdk` package in the build and in the installed CMake files, and pass `begin()` and `end()` in `src/core/metrics.cc`.
- **Commit:** [c324b25](https://github.com/rhea-io/stackbench/commit/c324b253a)

### I2 · Keep Seastar's memory allocator apart from the application's
- **Reason:** applications such as Masstree (a key-value store) and H2O (a web server) bring an allocator of their own. With both in one program, memory from one can end up in the other, or the start calls itself without end.
- **Change:** add a build option that hides Seastar's allocator behind names of its own, look up all functions of the allocator below it together, and guard that lookup against calling itself.
- **Commit:** [6d2c16a](https://github.com/rhea-io/stackbench/commit/6d2c16a00)

### I3 · Start on the chosen network card, with our queue size and MTU
- **Reason:** the authors' code waits for its worker threads before it starts them, takes every network card it finds, refuses a card that checks only some of the checksums, ignores the MTU, and gives the card queues of 512 packets. Every stack here gets 1,024 each way.
- **Change:** start the workers first, add the options `--dpdk-allow` (the one card to use) and `--mtu`, let Seastar check the checksums itself if the card doesn't check them all, and use queues of 1,024 with 2,048 buffers each. An MTU above 2,026 is refused: a packet with its 22 bytes of Ethernet framing must fit one receive buffer of 2,048 bytes.
- **Commit:** [93e8b64](https://github.com/rhea-io/stackbench/commit/93e8b6494)

### I4 · Use the application's own limit for waiting connections
- **Reason:** an application says with `listen()` how many connections may wait for it. Seastar took 100 instead, without a word.
- **Change:** hand the application's number to Seastar's TCP.
- **Commit:** [efb294b](https://github.com/rhea-io/stackbench/commit/efb294b12)

## Limits of the original

- **Buffers of a fixed size.** A connection queues 212,992 bytes to send and receives into 3,737,600 bytes (29,200 with window scale 7). No setting changes them, so Seastar has neither the 64 KiB each way that our small applications get on other stacks nor the 32 MiB of the storage server (SPDK).
- **MTU up to 2,026** (I3).

## What our adapters avoid

- **Too much at once:** Seastar takes a write of any size as long as its queue isn't full. Our adapters hand over one write at a time.
- **Use after close:** they refuse to write after the application has closed its sending side. Seastar itself refuses only once all earlier data is acknowledged.
- **Waiting for the end of the client's data:** Seastar has a call for that, which can wait for ever (see below). Our adapters read until the end instead.
- **Memory still in use:** a closed connection is kept until its last read, write or connect has returned.

## Known faults a workload of ours can meet

Masstree, memcached, H2O and Knot (a DNS server) run with 256 connections and small answers, SPDK with 16 connections and 4 open requests of 128 KiB on each. All but the last fault take a lost or reordered packet, or a client whose receive window is nearly full. We showed each one inside one program over a simulated link, without a network card.

- **After a burst of losses, one lost packet a timeout.** The client misses several packets in a row, and none of the later ones brings the repair about. Seastar then sends only the first one again. Each further one waits for a timeout of its own, 1 s at first and doubling up to 60 s. Of 10 lost packets, the acknowledgement of the first brought none of the others.
- **Window updates are ignored.** The client's program reads and so offers more room, or its window fills up, without acknowledging anything new. Seastar notices neither: of 3,072 bytes that had become allowed it sent 0, and it sent 1,460 bytes into a window that had closed. If a packet is lost after such an update, three duplicate acknowledgements don't make Seastar send it again; that waits for the timeout.
- **Acknowledgements are ignored while a packet of the client is missing.** A packet from the client is lost or overtaken while the server is sending. Until it arrives, the server sends nothing that the client's acknowledgements would allow (0 of 1,024 and 0 of 2,048 bytes). If both sides miss a packet at once, the connection can stand still until a timeout.
- **Late acknowledgement of a repair.** The client loses several packets in a row, for example in a write of 128 KiB to SPDK, and sends the first one again. Seastar acknowledges it only after up to 200 ms.
- **A missing acknowledgement.** New data from the client arrives together with the acknowledgement that makes the server send a lost packet again. That data isn't acknowledged until something else is sent, or the client sends it again (0 acknowledgements for 2,920 bytes).
- **Too much after a loss, 1.** The client loses a packet while only a few are under way (3 in our test). Seastar's limit for unacknowledged data can jump to about 2 GiB, and it sends new packets into the loss.
- **Too much after a loss, 2.** Packets are lost or reordered again right after a loss was repaired. Seastar sends a new packet for each duplicate acknowledgement and never the missing one: 7,300 bytes for the 3rd to the 8th.
- **Too much after a loss, 3.** The client loses at least two of many packets under way, and the first repair completes most of them (18 of 20). The same limit can jump to about 4 GiB.
- **A line in the log.** The server closes a connection before the client has acknowledged the last answer. Seastar logs an ignored error, because our adapter for all but memcached closes it a second time when it drops the connection.

## Other known faults

None of our five applications and their clients does what these take. Whoever adds an application should check them. "Read" means that we found it in the code and didn't show it.

**What the client does**
- It takes back a window it had offered, down to 0, while data is under way: when Seastar sends that data again, the program ends on an assertion.
- It keeps its window closed for about a minute and answers every question about it: Seastar resets the connection after 5 questions.
- It closes its sending side and then waits for an answer larger than its window: the rest never comes (0 of 3,072 bytes).
- It resets its connection while its window is closed: Seastar's timer for asking about the window goes on after the connection is gone.
- It resets its connection while the application waits for the end of its data: the application isn't told. The same if the client vanishes without an answer to the server's own close.
- It asks for a window scale above 14, which the standard forbids: Seastar doesn't limit it and can send more than the client offers.
- It sends more than 10,649 packets to a port nobody listens on, from an address that can't be resolved: Seastar stops refusing such packets for good, also for others.

**What the application does**
- It closes its sending side and reads the client's remaining data only after the client has closed, too: that data is gone (500 and 400 bytes in our tests).
- It leaves many packets unread and then reads: it gets them all as one piece (200 packets, 292,000 bytes). Freeing that piece needs stack for each packet; HAProxy, a load balancer, crashed on a very long one.
- It opens connections itself. Right after the start Seastar can send more than the other side offers (4,380 bytes instead of 2,000). An attempt that fails or is given up while the address is still being looked up can go on sending, and may use freed memory (read). If the other side starts with a closed window, the first data is never sent. If it doesn't know window scaling, Seastar tells it a wrong window.
- It lets clients send more than a thread has memory for: the program ends instead of dropping the packet.
- It changes its user or gets another such signal while Seastar runs on its `epoll` engine: the program ends on an assertion. Our launcher names the engine `linux-aio`, so `epoll` isn't used.

**How it is started**
- With the engine `io_uring`, Seastar's default: on a server without traffic, a thread that waits with a time limit isn't woken when the time is up. Masstree, memcached, H2O and Knot then don't notice the signal to stop until a new connection or request arrives. Our launcher now names `linux-aio`, which doesn't have this fault ([86295bf](https://github.com/rhea-io/stackbench/commit/86295bf43)). The first runs of Masstree, memcached and H2O (commit [03b756f](https://github.com/rhea-io/stackbench/commit/03b756fd8)) were made with it: every request was answered, but none of the three ended on its first signal.
- With `--hugepages` on a Mellanox card (`mlx5`): the start ends with "Cannot map DMA".
- With `--hugepages` on another card: the 128 bytes in front of each receive buffer belong to something else, and a driver that writes there destroys it. Packets that span several receive buffers corrupt the list of free ones, and the program ends on an assertion. That takes a card that merges packets (`--lro on`); I3 refuses the MTU that would do it, too.
- With more than one thread, if the network card or one of its queues can't be set up: the program hangs until it is killed.
- On a card that cuts large packets itself (TSO) but can't fill in the IPv4 checksum, such as `virtio`: the program ends on an assertion (read).

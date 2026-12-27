# Our changes to gVisor

Authors' release: [release-20261226.0](https://github.com/gvisor/gvisor/tree/release-20261226.0). Settings aren't listed here; they are in the launcher ([`launch/`](../../launch)).

This is `gvisor`: the authors' release and what it needs to run here. **None of the authors' source files is changed.** A second version, `gvisor-fixed`, will add repairs of the faults named at the end. It isn't ready yet.

| | Change | In `gvisor` | Commit |
|---|---|:-:|---|
| **Fixes** | none | | |
| **Integration** | | | |
| I1 | Build the TCP stack as a C library | ✓ | [e6fa03e](https://github.com/rhea-io/stackbench/commit/e6fa03effd6dd43144a29a7496112db1586e49d7) |
| I2 | Connect the stack to the network card | ✓ | [db8612b](https://github.com/rhea-io/stackbench/commit/db8612b0d268405b821d1e6aa67e27cc1d89224f) |
| I3 | Give C applications sockets and `epoll` | ✓ | [59f94d6](https://github.com/rhea-io/stackbench/commit/59f94d6195e3aa95854cc316e164266331fed1ac) |
| I5 | Let the launcher set the size of both buffers | ✓ | [efc6853](https://github.com/rhea-io/stackbench/commit/efc6853315fda18ff4e64be95c42f7114b636d32), [4609dc0](https://github.com/rhea-io/stackbench/commit/4609dc02420322274414205703c8757a2c2c3801) |
| I6 | Let the card split and join segments | ✓ | [58109b2](https://github.com/rhea-io/stackbench/commit/58109b2fe13524a378b16ad6c00206f97b1ffdfb), [9c8e20e](https://github.com/rhea-io/stackbench/commit/9c8e20e849142aaba87dcbd137746172f4b72d28) |
| **Improvements** | none | | |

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

## Known faults, not repaired in this version

- **After a burst of losses, TCP can need one timeout after another.** It resends a few segments, then waits for a full timeout before the next. We dropped 40 to 95 segments in a row between two copies of the stack in one program, with one processor for Go and an MTU of 1,500. In 19 of 293 tries this release needed 11 to 44 timeouts of about 0.2 s until all had been resent, in the others one.
- **A lost reply can be resent very late.** The timer that notices the loss starts again whenever the application writes, even if TCP can't send anything at that moment. A test with a simulated clock shows it in this release. In the version we used before, an older release with changes of ours, a busy DNS server (Knot) on a virtual link left a connection without an answer for up to 12.9 s.
- **After losses a connection can be left without a resend timer.** Whether the timer runs depends on an estimate of the packets under way, and that estimate can be 0 while data is still unacknowledged. A simulated test shows it in this release. Reported as [#18418](https://github.com/gvisor/gvisor/issues/18418).

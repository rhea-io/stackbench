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
  - A card on which the kernel splits or joins segments (TSO, GSO, GRO, LRO) is refused, so that the stack does all of TCP's work itself. `runsc` lets the card split them if it can.
- **Commit:** [db8612b](https://github.com/rhea-io/stackbench/commit/db8612b0d268405b821d1e6aa67e27cc1d89224f)

### I3 · Give C applications sockets and `epoll`
- **Reason:** the stack offers Go objects; the applications expect socket numbers and `epoll`.
- **Change:** an adapter that translates calls, errors and events. It holds no TCP logic. If the launcher sets a buffer size, as for the storage server (SPDK), it passes that on to the stack.
- **Commit:** [59f94d6](https://github.com/rhea-io/stackbench/commit/59f94d6195e3aa95854cc316e164266331fed1ac)

## Known faults, not repaired in this version

- **After a burst of losses, TCP can need one timeout after another.** It resends a few segments, then waits for a full timeout before the next. We dropped 40 to 95 segments in a row between two copies of the stack in one program, with one processor for Go and an MTU of 1,500. In 19 of 293 tries this release needed 11 to 44 timeouts of about 0.2 s until all had been resent, in the others one.
- **A lost reply can be resent very late.** The timer that notices the loss starts again whenever the application writes, even if TCP can't send anything at that moment. A test with a simulated clock shows it in this release. In the version we used before, an older release with changes of ours, a busy DNS server (Knot) on a virtual link left a connection without an answer for up to 12.9 s.
- **After losses a connection can be left without a resend timer.** Whether the timer runs depends on an estimate of the packets under way, and that estimate can be 0 while data is still unacknowledged. A simulated test shows it in this release. Reported as [#18418](https://github.com/gvisor/gvisor/issues/18418).

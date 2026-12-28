# Our changes to F-Stack

Authors' release: [v2.0](https://github.com/F-Stack/f-stack/tree/v2.0). Settings aren't listed here; they are in the launcher's settings file.

| | Change | In `fstack` | In `fstack-fixed` | Commit |
|---|---|:-:|:-:|---|
| **Fixes** | none | | | |
| **Integration** | | | | |
| I1 | Build a library with shared DPDK | ✓ | ✓ | [b110e0a](https://github.com/rhea-io/stackbench/commit/b110e0ad0) |
| I2 | Give the network card the same queue capacity as the other stacks | ✓ | ✓ | [a030e09](https://github.com/rhea-io/stackbench/commit/a030e09b7) |
| I3 | Let one application thread drive the network loop | ✓ | ✓ | [27b87cc](https://github.com/rhea-io/stackbench/commit/27b87cc54) |
| I4 | Build with Clang as well as GCC | ✓ | ✓ | [8aab6b6](https://github.com/rhea-io/stackbench/commit/8aab6b6bc) |
| **Improvements** | none | | | |

## Fixes

None.

## Integration

### I1 · Build a library with shared DPDK
- **Reason:** our applications use a shared build of DPDK 26.03. It lacks a private timer reset that F-Stack's bundled copy provides.
- **Change:** package the library, headers and licence notices, include the network bonding driver and use DPDK's public timer setup for a fresh primary process. Use `-O3` instead of `-O2` outside Debug and `MK_SSP=no` to disable stack protection. Keep three false compiler warnings nonfatal, each only in its own file.
- **Commit:** [b110e0a](https://github.com/rhea-io/stackbench/commit/b110e0ad0), [23cabf4](https://github.com/rhea-io/stackbench/commit/23cabf4dd)

### I2 · Give the network card the same queue capacity as the other stacks
- **Reason:** F-Stack normally requests space for 512 packets each way and lets the driver change that number. The other stacks have room for 1,024.
- **Change:** request 1,024 entries in each direction, reject a different capacity and report the actual queue and buffer pool sizes at startup.
- **Commit:** [a030e09](https://github.com/rhea-io/stackbench/commit/a030e09b7)

### I3 · Let one application thread drive the network loop
- **Reason:** the application needs control back after each poll, but F-Stack's loop runs until stopped. Stopping before the next scheduled send can leave replies waiting.
- **Change:** let one thread run a single pass in the authors' packet and timer order. Check eligibility on first entry, check ownership on every pass and submit queued packets once before cleanup.
- **Commit:** [27b87cc](https://github.com/rhea-io/stackbench/commit/27b87cc54)

### I4 · Build with Clang as well as GCC
- **Reason:** we build every stack with GCC for the measurements, and a second set with Clang beside it. Clang rejects a few of the authors' options and warns about sources that GCC accepts.
- **Change:** in the build files, for Clang alone, leave out three optimization options and two built-in macros, turn off two warnings that are off for GCC too, and keep six further warnings nonfatal, each by its name. The authors' sources are unchanged, and GCC's machine code is the same as before.
- **Commit:** [8aab6b6](https://github.com/rhea-io/stackbench/commit/8aab6b6bc)

## Improvements

None.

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

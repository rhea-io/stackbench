# Our changes to TAS

Authors' commit: [d3926ba](https://github.com/tcp-acceleration-service/tas/tree/d3926baf6ad65211dc724206a8420715eb5ab645). Settings aren't listed here; they are in the launcher's settings file.

TAS is a separate process that handles TCP on CPUs of its own. Applications reach it through shared memory.

| | Change | In `tas` | Commit |
|---|---|:-:|---|
| **Fixes** | none | | |
| **Integration** | | | |
| I1 | Build with CMake and Nix against shared DPDK | ✓ | [dfde7a5](https://github.com/rhea-io/stackbench/commit/dfde7a559) |
| I2 | Give the network card the same queue capacity as the other stacks | ✓ | [0020ab3](https://github.com/rhea-io/stackbench/commit/0020ab3ba) |
| I3 | Start the control thread on its own CPU, after the packet threads | ✓ | [a4d3d9a](https://github.com/rhea-io/stackbench/commit/a4d3d9ad3) |
| I4 | Let our socket adapters use the library | ✓ | [ade72c3](https://github.com/rhea-io/stackbench/commit/ade72c37b) |
| I5 | Count the CPU time spent on real work | ✓ | [514c132](https://github.com/rhea-io/stackbench/commit/514c132af), [4d6b88f](https://github.com/rhea-io/stackbench/commit/4d6b88f3a) |
| **Improvements** | none | | |

## Integration

### I1 · Build with CMake and Nix against shared DPDK
- **Reason:** the authors build with Make against an old DPDK and its kernel interface (KNI), which newer versions no longer have. All stacks here share DPDK 26.03.
- **Change:** add CMake and Nix build files, use DPDK's current names, and leave KNI out. The compiler flags are the authors' `-O3 -fno-omit-frame-pointer`; assertions are off, as in the release build of every stack here. None of them does work the program needs.
- **Commit:** [dfde7a5](https://github.com/rhea-io/stackbench/commit/dfde7a559)

### I2 · Give the network card the same queue capacity as the other stacks
- **Reason:** the authors fix the card's queues at 256 packets to receive and 128 to send; every stack here gets 1,024 each way. TAS also no longer recognised our card (mlx5) by its name in today's DPDK, so it spread connections over its cores with a smaller table.
- **Change:** add the options `--nic-rx-descriptor` and `--nic-tx-descriptor`, with the authors' sizes as defaults, let the packet buffers grow with them, and add the card's current names.
- **Commit:** [0020ab3](https://github.com/rhea-io/stackbench/commit/0020ab3ba)

### I3 · Start the control thread on its own CPU, after the packet threads
- **Reason:** TAS runs one control thread beside its packet threads. The authors give it no CPU of its own, and it can start before the packet threads are ready.
- **Change:** bind it to the next free CPU TAS was given, or leave it on the main one, wait for all packet threads, and print every thread's number.
- **Commit:** [a4d3d9a](https://github.com/rhea-io/stackbench/commit/a4d3d9ad3)

### I4 · Let our socket adapters use the library
- **Reason:** our applications reach every stack through an adapter, which has to poll TAS and hand its per-thread state from one thread to another. The library offers neither.
- **Change:** add `tas_sync()`, `tas_export_context()`, `tas_import_context()` and `tas_vfcntl()`. The existing calls behave as before.
- **Commit:** [ade72c3](https://github.com/rhea-io/stackbench/commit/ade72c37b)

### I5 · Count the CPU time spent on real work
- **Reason:** TAS polls all the time, so its CPUs always look busy.
- **Change:** count the cycles of the rounds that handled something and print them with TAS's own load report. A round of the control thread that only updated connections for congestion control counts just these updates: with many connections nearly every round has one due, but spends its time on looking at empty queues and at connections that aren't. Measurements before [4d6b88f](https://github.com/rhea-io/stackbench/commit/4d6b88f3a) counted such rounds whole, so their figure for the control thread is too high. Only compiled with `USEFUL_CPU`, which our build sets.
- **Commit:** [514c132](https://github.com/rhea-io/stackbench/commit/514c132af), [4d6b88f](https://github.com/rhea-io/stackbench/commit/4d6b88f3a)

## Limits of the original

- **64 KiB each way per connection.** TAS doesn't implement window scaling, so no more can be under way. The storage server (SPDK) runs with that, too: its requests of 128 KiB pass in pieces.
- **No abortive close.** TAS refuses the option for it (`SO_LINGER`), and SPDK goes without. When SPDK closes a connection, the client still gets all data TAS had accepted, then a normal end (FIN); on Linux it gets a reset and unsent data is dropped. TAS keeps the connection and its buffers until the client closes its side as well, and throws away what the client still sends.

## Known faults of the original

Each shows in a simulation on one machine, without a network card.

- **Late window update.** If a burst fills the receive buffer up to a rest smaller than one packet, TAS doesn't tell the sender when the application has made room again. A Linux client then waits for its own timer, 200 ms or more. Large writes to SPDK can cause this: 45 full packets leave 376 of 65,536 bytes.
- **F1:** TAS sends more than the peer accepts if the peer takes back receive window it had offered.
- **F2:** TAS refuses to free receive space, and the connection stands still, if the receive buffer is larger than the send buffer. Ours are equal.
- **F3:** three packets that only announce a new receive window, or that arrive while nothing is under way, count as a loss: TAS sends again what the peer already has and halves its rate.
- **F4:** an application's connection to TAS can fail at the start, because TAS reads memory it never set.
- **F5:** if an outgoing connection fails, its port stays taken; if it fails while TAS registers it, TAS goes on using freed memory. A repeated SYN without a timestamp ends an open connection.
- **F6:** if the queue from TAS to the application is full, the news that a connection opened, was accepted or closed is lost, and freed connections stay in a list.
- **F7:** TAS ignores a reset from the peer. The application never hears of it, and the connection keeps its buffers.
- **F8:** closing a listening socket does nothing: its port stays taken until the application ends.
- **F9:** a failed `epoll_ctl()` can lose its error number and still changes the count of watched sockets, and a failed move of a connection to another thread is reported as success.
- **F10:** if moving a connection to another thread fails, `errno` isn't set.
- **F11:** a socket whose send buffer is full is still reported as writable, so an application that waits for room spins.

# Our changes to VPP

Authors' release: [v26.10](https://github.com/FDio/vpp/tree/4acb320269bc4f3533e35c80afedac38853b2f60). Settings aren't listed here; they are in the launcher's settings file.

VPP is a separate process that handles TCP on CPUs of its own. Applications reach it through its library VCL and shared memory.

| | Change | In `vpp` | Commit |
|---|---|:-:|---|
| **Fixes** | none | | |
| **Faults our side avoids** | | | |
| A1 | Receive without waiting when a single call asks for it | ✓ | [dccec1c](https://github.com/rhea-io/stackbench/commit/dccec1cfa) |
| **Integration** | | | |
| I1 | Build with GCC and Nix against shared DPDK | ✓ | [054bc13](https://github.com/rhea-io/stackbench/commit/054bc1353), [4af2f7a](https://github.com/rhea-io/stackbench/commit/4af2f7a90) |
| I2 | Find the network card with DPDK 26.03's own macro | ✓ | [fd63194](https://github.com/rhea-io/stackbench/commit/fd63194bf) |
| I3 | Count the CPU time spent on real work | ✓ | [939ac63](https://github.com/rhea-io/stackbench/commit/939ac63cd) |
| I4 | Look for ready events before waiting | ✓ | [9c72e5b](https://github.com/rhea-io/stackbench/commit/9c72e5bd6) |
| I5 | Build with Clang as well as GCC | ✓ | [2050edd](https://github.com/rhea-io/stackbench/commit/2050edd6f), [207cdb6](https://github.com/rhea-io/stackbench/commit/207cdb6e6759041d1ad6604c453a30834ebaa8f9) |
| I6 | Keep source paths and generated API files with the debug symbols | ✓ | [76a59ba](https://github.com/rhea-io/stackbench/commit/76a59ba58ddce6ab5bfc9f8fb10f186f3b94c43f), [bf48ef6](https://github.com/rhea-io/stackbench/commit/bf48ef65f81e600af9687206e2221696ddad96dc), [a94ea84](https://github.com/rhea-io/stackbench/commit/a94ea84ae9fc21767344dfb5f43d8078be340502), [3e5a50e](https://github.com/rhea-io/stackbench/commit/3e5a50e487563776a5509e9623f4ec6353747bf1) |
| I7 | Record receive bursts and socket calls to pair with NIC captures | Optional | [111ce99](https://github.com/rhea-io/stackbench/commit/111ce9990641c205fef7820be6598b864f8603c9), [b33c70a](https://github.com/rhea-io/stackbench/commit/b33c70af2be431ada79a1979cf165aade77c51ee) |
| **Improvements** | none | | |

## Fixes

None. The code of VPP's TCP and of VCL is the authors', apart from the counting in I3.

## Faults our side avoids

### A1 · Receive without waiting when a single call asks for it
- **Problem:** an application can ask for one receive that doesn't wait (`MSG_DONTWAIT`). VCL answers with an error (`EAFNOSUPPORT`) even when data is there. If the application only wants to look at the data (`MSG_PEEK` as well), VCL waits when there is none.
- **Reason:** VCL knows only two kinds of receive, plain and `MSG_PEEK`. Whether it waits depends on the socket alone.
- **Change:** none in VPP. Our two adapters keep the flag from VCL. If the socket is one that waits, they switch that off for this call and then on again.
- **Test:** VCL's answers were simulated, on a socket that waits. We read two bytes into two buffers, then received and looked at an empty socket.

  | | Handed on to VCL | With our change |
  |---|---|---|
  | Bytes read into two buffers | 1 of 2 | 2 of 2 |
  | Receive, nothing there | error 97 (`EAFNOSUPPORT`) | error 11 (`EWOULDBLOCK`) |
  | Look, nothing there | waits | error 11 (`EWOULDBLOCK`) |

- **Side effect:** such a receive makes one more call into VCL, and two more on a socket that waits.
- **Upstream:** not fixed in v26.10.
- **Commit:** [dccec1c](https://github.com/rhea-io/stackbench/commit/dccec1cfa)

## Integration

### I1 · Build with GCC and Nix against shared DPDK
- **Reason:** VPP brings DPDK 26.07. Our shared build uses 26.03. VPP reads its version from Git and the system's name from `/etc/os-release`, and a build in Nix has neither. The authors prefer Clang. We build every C and C++ stack with GCC. What that costs or gains VPP isn't measured.
- **Change:** supply both names, leave out VPP's flags for hardening (`-fstack-protector`, `_FORTIFY_SOURCE`), which our build rule has off for every stack, leave out its Python bindings, which nothing here uses and which are installed with pip, and give VPP's plugin the driver headers it needs from DPDK.
- On Linux the plugin includes both PCI and VMBus headers even for a PCI card. VPP's build of [Shared DPDK 26.03](../../deps/libs/dpdk/CHANGES.md) enables the driver SDK and adds `bus/vmbus`. It passes `-j "$NIX_BUILD_CORES"` to `meson compile` so Meson respects Nix's limit on parallel jobs.
- **Commits:** [054bc13](https://github.com/rhea-io/stackbench/commit/054bc1353), [4af2f7a](https://github.com/rhea-io/stackbench/commit/4af2f7a90)

### I2 · Find the network card with DPDK 26.03's own macro
- **Reason:** VPP uses a macro (`RTE_BUS_DEVICE`) that DPDK 26.03 doesn't have.
- **Change:** use `RTE_DEV_TO_PCI`, which gives the same device.
- **Commit:** [fd63194](https://github.com/rhea-io/stackbench/commit/fd63194bf)

### I3 · Count the CPU time spent on real work
- **Reason:** VPP's workers poll all the time, so their CPUs always look busy.
- **Change:** count the cycles of the rounds that handled packets, events or timers and print them for each worker at exit. Only compiled with `STACKBENCH_USEFUL_CPU`, which our build sets.
- **Commit:** [939ac63](https://github.com/rhea-io/stackbench/commit/939ac63cd)

### I4 · Look for ready events before waiting
- **Reason:** VCL's `epoll_wait` waits even when it already has events. It hands them over only when its limit is reached; without a limit it can wait for ever. The authors [fixed it](https://github.com/FDio/vpp/commit/efa254c10) after v26.10.
- **Change:** none in VPP. The adapter of masstree, h2o, Knot and SPDK first asks without waiting and waits only if nothing is ready. The counter of useful CPU time did that before and leaves it to the adapter now. memcached's adapter never waits.
- **Test:** an event was there and the limit was 50 ms, with VCL's own code and no network card. Asked to wait at once, VCL took 50.1 ms; asked without waiting first, 0.04 ms or less.
- **Commit:** [9c72e5b](https://github.com/rhea-io/stackbench/commit/9c72e5bd6), [af5bd9b](https://github.com/rhea-io/stackbench/commit/af5bd9b8e)

### I5 · Build with Clang as well as GCC
- **Reason:** we build every stack with GCC for the measurements, and a second set with Clang beside it. VPP's release build optimizes its base library (`vppinfra`) at link time if a check of CMake's passes. With Clang the check fails in our build, because a tool that it asks for (`llvm-ar`) isn't there, and VPP leaves the optimization out without a word.
- **Change:** in the Nix file, switch that optimization on instead of leaving it to the check, and stop the build if the finished library shows no trace of it. Linking the library doesn't need the tool. The link names the level `-O3`; without it Clang takes `-O2` there, and GCC `-O3`. The authors' sources are unchanged, and GCC's build, where the check passes, has the same code as before.
- **Test:** VPP's own unit tests and the tests of our adapters gave the same results with both compilers. masstree, h2o, memcached and Knot answered every request right over VPP on a virtual network link. Nothing ran over a network card.
- **Commit:** [2050edd](https://github.com/rhea-io/stackbench/commit/2050edd6f), [207cdb6](https://github.com/rhea-io/stackbench/commit/207cdb6e6759041d1ad6604c453a30834ebaa8f9)

### I6 · Keep source paths and generated API files with the debug symbols
- We remove VPP's `-fdebug-prefix-map` so the line tables keep absolute paths under `/build/source/src` ([76a59ba](https://github.com/rhea-io/stackbench/commit/76a59ba58ddce6ab5bfc9f8fb10f186f3b94c43f)).
- VPP generates some of those files during the build. We save the API's C files and headers from `CMakeFiles` in a separate `apiSources` output and link it at `source/src/build` in the source tree so the debugger sees the files we compiled ([bf48ef6](https://github.com/rhea-io/stackbench/commit/bf48ef65f81e600af9687206e2221696ddad96dc), [a94ea84](https://github.com/rhea-io/stackbench/commit/a94ea84ae9fc21767344dfb5f43d8078be340502)).

### I7 · Record receive bursts and socket calls to pair with NIC captures
To match socket calls to NIC captures, VPP's worker records the time just before each receive burst that returns frames and how many frames it returned. It writes a stream of its own because VPP polls the card in a separate process from the application. For each read or write that transfers data, the adapter records the byte count and one timestamp, taken when a read returns and when a write is entered. The recording launcher leaves this off by default.

## Improvements

None.

## Known faults

Faults of the authors' version that stay in `vpp`. Each line says what an application must do to meet it, so check them when you add one. We showed the first eight with VPP's own TCP and VCL code and a simulated client and clock, and read the last three in the code. None of our five applications meets one that our adapters don't avoid, apart from the last, which has no effect. SPDK's case, 32 MiB each way with lost packets, late acknowledgements and closed windows, passed in all 14 variants. Then we let the client's window close inside a packet and lost the message that it was open again, once: in all 6,191 runs every byte was right, and VPP went on after 0.2 s if the window had closed only briefly, and after 12.8 s at most if it had been closed for up to 20 s. All this was simulated, not run over a network card.

- **Receives with `MSG_DONTWAIT`:** VCL rejects the flag, and ignores it together with `MSG_PEEK`. Our adapters avoid it (A1). An application meets this only if it calls VCL directly with `MSG_DONTWAIT`.
- **`epoll_wait` waits although events are ready:** our adapters avoid it (I4). An application meets this only if it calls VCL directly with a timeout other than 0 without asking with 0 first.
- **`epoll` goes silent after the client's end:** when the client closes its sending side, VCL reports that once and clears the socket's events, so later room to send and the end of the data aren't reported. An application meets this only if it keeps writing to the socket, or registers it for other events, after the client has closed its sending side.
- **Half-closed connections end on fixed timers:** VPP ends a connection 2 s after the client closed its sending side, and 30 s after the client acknowledged the server's end, while the application still holds the socket. An application meets this only if it closes its sending side and goes on reading, or keeps sending for more than 2 s after the client closed its sending side.
- **Progress doesn't extend the time for closing:** after a close, VPP gives unsent data until 2 s after the client's end or, without one, 60 s, even while the client acknowledges more all the time. An application meets this only if it closes a connection with so much unsent data that a slow client needs longer. In the test, 16,384 of 131,072 bytes arrived.
- **Few retries and a false end while closing:** at the same 2 s and 60 s VPP gives up on lost packets and closed windows, before its 8 retries are used. After the client's end it then sends a normal end instead of a reset, so the client takes the cut-off data for all of it. An application meets this only if it closes a connection with unacknowledged data while packets are lost or the client leaves its window closed for that long, and relies on all data or a reset arriving.
- **No error when the server's end isn't acknowledged:** 60 s after the application closed its sending side, VPP ends the connection without a reset, and 100 ms later it drops received data that wasn't read. An application meets this only if it closes its sending side and then expects an error or still reads, while the client doesn't acknowledge the end.
- **No packet buffer for the end:** if VPP has no free buffer for the first end of a connection that closed with unsent data, it doesn't notice later that the client acknowledged it. An application meets this only if it closes first, with unsent data, and VPP's 16,384 or more buffers are all in use as the last of it leaves.
- **`epoll` hides the client's end behind room to send:** an application meets this only if it asks for data and for room to send at once, and either does so without `EPOLLET` or adds the socket after the client closed its sending side.
- **`shutdown()` after the client's end does nothing:** VCL reports success but doesn't tell VPP, so the client gets no end. An application meets this only if it closes just its sending side after the client did, and doesn't close the socket.
- **Unset values where VPP compares card addresses:** VPP passes on a value that it never set when a client's packet carries a VLAN tag and the card filters addresses itself, and when it handles a single packet (`src/vnet/ethernet/node.c`). It has no effect: the result isn't used in either case, and Clang's machine code keeps every check.

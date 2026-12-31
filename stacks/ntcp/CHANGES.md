# Our changes to ntcp

Cargo and the flake pin upstream ntcp at [a6d23cc](https://github.com/minhuw/ntcp/commit/a6d23cc907f604694470ee59f50f0d8dbf3881f9). Selecting Clang leaves the Rust sources unchanged.

The ntcp server [requests TCP segmentation offload (TSO)](src/dpdk.rs#L311-L313) on its DPDK port ([cda9032](https://github.com/rhea-io/stackbench/commit/cda9032d473b78771524168b4861f3bdab2d6390)). It [uses TSO](src/dpdk.rs#L16-L22) only if the NIC supports the required offloads and every queue passes ntcp's check. Rhea's SPDK `tso-off` setting applies only to the client.

| | Change | In `ntcp` | Commit |
|---|---|:-:|---|
| **Integration** | | | |
| I1 | Build the C shim and DPDK with Clang as well as GCC | ✓ | [b1aae1b](https://github.com/rhea-io/stackbench/commit/b1aae1ba6) |
| I2 | Link ntcp's own static DPDK 26.03 and the SFC driver's `libatomic` | ✓ | [79f3eb0](https://github.com/rhea-io/stackbench/commit/79f3eb00594a68c0368e17a39bfc89008b154d8c) |
| I3 | Report failed or unavailable `mlx5` loss counters | ✓ | [6975cc1](https://github.com/rhea-io/stackbench/commit/6975cc1a256b5c17d1ed88cc1431f8af2839b7c5), [2e703ff](https://github.com/rhea-io/stackbench/commit/2e703ff94f02220436ba0a32ba838d1d4dfcf246) |
| I4 | Trace packet timing in DPDK on request | Optional | [5c94b89](https://github.com/rhea-io/stackbench/commit/5c94b8980ea3794a2e75a0e3cc5b8b631f53a876), [2b5c3f3](https://github.com/rhea-io/stackbench/commit/2b5c3f328dc16a0bc0c2ac906c5fa95a9ceec17c) |
| I5 | Record Masstree request latency on the DPDK port | Optional | [0ff42be](https://github.com/rhea-io/stackbench/commit/0ff42be4c403d148542cc232d7512dccf1b983aa), [1c8c860](https://github.com/rhea-io/stackbench/commit/1c8c860565b8598708aa0fb798ba54d22401e923) |

## Integration

### I1 · Build the C shim and DPDK with Clang as well as GCC
- **Change** — The Nix build accepts Clang. The [Cargo build and check hooks](https://github.com/rhea-io/stackbench/commit/cf616e819) give `cc-rs` and Cargo the chosen C compiler for `ntcp-io-dpdk`'s `shim.c` and the final link. Both the shim and DPDK [target the selected CPU](https://github.com/rhea-io/stackbench/commit/6693ed7bc) so they use the same instruction set. DPDK 26.03 and its `mlx5` driver still link statically.
- **Loopback tests** — In `libevent-mux`, `&REQUEST[2]` keeps the same offset and avoids Clang's warning about adding an integer to a string literal ([259853c](https://github.com/rhea-io/stackbench/commit/259853c34)). The memcached test sets `rmem_max` and `wmem_max` to 212,992 bytes each because the Nix sandbox lacks both kernel settings ([b880c8e](https://github.com/rhea-io/stackbench/commit/b880c8e8f)).
- **Results** — In Release tests with Clang 19.1.7 and the previous ntcp pin, `socket-mux`, `libevent-mux` and memcached passed their loopback tests. We checked that `dpdk_echo` and Masstree included `mlx5` and needed no DPDK shared library. No traffic went over a network card.
- **Commit** — [b1aae1b](https://github.com/rhea-io/stackbench/commit/b1aae1ba6)

### I2 · Link ntcp's own static DPDK 26.03 and the SFC driver's `libatomic`
- **Build** — The shim and `dpdk_echo` ([5cf6eed](https://github.com/rhea-io/stackbench/commit/5cf6eed616d61dbe1605a690e1fc3b5a11e9a46f)) link a separate static DPDK 26.03 built from ntcp's Nixpkgs recipe. We use StackBench's `rdma-core` because the `mlx5` driver must match the library in the application. Only I3 and the optional I4 apply patches from our shared DPDK directory.
- **Linker** — The SFC driver's 128-bit atomic operations need `libatomic`. We adjust its Meson check and add `-latomic` to `libdpdk.pc` when needed because `rustc` links with `-nodefaultlibs`.
- **Commit** — [79f3eb0](https://github.com/rhea-io/stackbench/commit/79f3eb00594a68c0368e17a39bfc89008b154d8c)

### I3 · Report failed or unavailable `mlx5` loss counters
- **Reason** — A cached count can hide packet loss. The kernel's port-wide count can include losses outside the measured queue.
- **Change** — All ntcp builds apply `mlx5-stats-fail-loud.patch`. If the driver cannot read `out_of_buffer`, it returns an error instead of a cached `imissed` count. Without a DevX queue counter the port still starts, and ntcp reports `rx_missed` as `null` with the reason.
- **Commits** — [6975cc1](https://github.com/rhea-io/stackbench/commit/6975cc1a256b5c17d1ed88cc1431f8af2839b7c5) (failed reads), [2e703ff](https://github.com/rhea-io/stackbench/commit/2e703ff94f02220436ba0a32ba838d1d4dfcf246) (missing counter)

### I4 · Trace packet timing in DPDK on request
- **Default** — We leave hardware receive timestamps off because they disable completion queue compression on `mlx5`.
- **Trace build** — `latency_trace` adds `stackbench-latency-trace.patch` and the tracer to DPDK's `ethdev` library to time packet reception and transmission.
- **Commits** — [5c94b89](https://github.com/rhea-io/stackbench/commit/5c94b8980ea3794a2e75a0e3cc5b8b631f53a876) (tracer), [2b5c3f3](https://github.com/rhea-io/stackbench/commit/2b5c3f328dc16a0bc0c2ac906c5fa95a9ceec17c) (timestamps off by default)

### I5 · Record Masstree request latency on the DPDK port
- **Reason** — To measure where a request spends time inside the server, we match packet arrivals to Masstree's request marks ([8e905c4](https://github.com/rhea-io/stackbench/commit/8e905c48403b6a8d7c5ee3b97201a2024d68b4df)).
- **Build** — The default shim omits the recorder. `launch-record.masstree.ntcp` passes `latency_record` through `socket-mux` ([6f84d98](https://github.com/rhea-io/stackbench/commit/6f84d98a72b6b34a0d881ae2ea49f141d214ca9b)) to enable the shim's `latency-record` feature and ntcp's arrival log. It leaves the DPDK trace patch in I4 off.
- **Run** — The [launcher](https://github.com/rhea-io/stackbench/commit/4b05389a8) requires one server thread. Recording requires `arrival_stamps=true`. With `record=null` we can turn stamps on or off to measure their cost without writing a recording.
- **Window** — We [clip stops to the recording window and finish short writes](https://github.com/rhea-io/stackbench/commit/d826808df) to exclude setup time and store complete sections. The recorder [counts the entries it stores](https://github.com/rhea-io/stackbench/commit/247a35a32) so it needs no duplicate counters.
- **Commits** — [0ff42be](https://github.com/rhea-io/stackbench/commit/0ff42be4c403d148542cc232d7512dccf1b983aa) (shim), [1c8c860](https://github.com/rhea-io/stackbench/commit/1c8c860565b8598708aa0fb798ba54d22401e923) (launcher)

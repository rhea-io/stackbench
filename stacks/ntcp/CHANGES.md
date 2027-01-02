# Our changes to ntcp

Cargo and the flake pin upstream ntcp at [03c4a4f](https://github.com/minhuw/ntcp/commit/03c4a4f85a45ec4f353808feaf39c92cbbf54c4e). Selecting Clang leaves the Rust sources unchanged.

The ntcp server [requests TCP segmentation offload (TSO)](src/dpdk.rs#L311-L313) on its DPDK port ([cda9032](https://github.com/rhea-io/stackbench/commit/cda9032d473b78771524168b4861f3bdab2d6390)). It [uses TSO](src/dpdk.rs#L16-L22) only if the NIC supports the required offloads and every queue passes ntcp's check. Rhea's SPDK `tso-off` setting applies only to the client.

| | Change | In `ntcp` | Commit |
|---|---|:-:|---|
| **Integration** | | | |
| I1 | Build the C shim and DPDK with Clang as well as GCC | ✓ | [b1aae1b](https://github.com/rhea-io/stackbench/commit/b1aae1ba6) |
| I2 | Link ntcp's own static DPDK 26.03 and the SFC driver's `libatomic` | ✓ | [79f3eb0](https://github.com/rhea-io/stackbench/commit/79f3eb00594a68c0368e17a39bfc89008b154d8c) |
| I3 | Report failed or unavailable `mlx5` loss counters | ✓ | [6975cc1](https://github.com/rhea-io/stackbench/commit/6975cc1a256b5c17d1ed88cc1431f8af2839b7c5), [2e703ff](https://github.com/rhea-io/stackbench/commit/2e703ff94f02220436ba0a32ba838d1d4dfcf246) |
| I4 | Leave hardware receive timestamps off by default | ✓ | [2b5c3f3](https://github.com/rhea-io/stackbench/commit/2b5c3f328dc16a0bc0c2ac906c5fa95a9ceec17c) |
| I5 | Measure where Masstree requests spend time | Optional | [4532bc4](https://github.com/rhea-io/stackbench/commit/4532bc460cd9a14341e3ce6af636b3c7bde8aa45), [80a1f4e](https://github.com/rhea-io/stackbench/commit/80a1f4e2980090158a0eecf284fb50eb13db1637), [75af75c](https://github.com/rhea-io/stackbench/commit/75af75cc22ce5ceac8293ccfed0254cc26ef788f) |
| I6 | Take the receive gap, both receive budgets and the TX flush threshold from `ntcp.json` | ✓ | [f05b16a](https://github.com/rhea-io/stackbench/commit/f05b16a78e70065d2ea88541d8fa766962a35cc0), [c44176f](https://github.com/rhea-io/stackbench/commit/c44176fd621a142f14373d78a64c5d5a6287ec4f) |

## Integration

### I1 · Build the C shim and DPDK with Clang as well as GCC
- **Change** — The Nix build accepts Clang. The [Cargo build and check hooks](https://github.com/rhea-io/stackbench/commit/cf616e819) give `cc-rs` and Cargo the chosen C compiler for `ntcp-io-dpdk`'s `shim.c` and the final link. Both the shim and DPDK [target the selected CPU](https://github.com/rhea-io/stackbench/commit/6693ed7bc) so they use the same instruction set. DPDK 26.03 and its `mlx5` driver still link statically.
- **Loopback tests** — In `libevent-mux`, `&REQUEST[2]` keeps the same offset and avoids Clang's warning about adding an integer to a string literal ([259853c](https://github.com/rhea-io/stackbench/commit/259853c34)). The memcached test sets `rmem_max` and `wmem_max` to 212,992 bytes each because the Nix sandbox lacks both kernel settings ([b880c8e](https://github.com/rhea-io/stackbench/commit/b880c8e8f)).
- **Results** — In Release tests with Clang 19.1.7 and the previous ntcp pin, `socket-mux`, `libevent-mux` and memcached passed their loopback tests. We checked that `dpdk_echo` and Masstree included `mlx5` and needed no DPDK shared library. No traffic went over a network card.
- **Commit** — [b1aae1b](https://github.com/rhea-io/stackbench/commit/b1aae1ba6)

### I2 · Link ntcp's own static DPDK 26.03 and the SFC driver's `libatomic`
- **Build** — The shim and `dpdk_echo` ([5cf6eed](https://github.com/rhea-io/stackbench/commit/5cf6eed616d61dbe1605a690e1fc3b5a11e9a46f)) link a separate static DPDK 26.03 built from ntcp's Nixpkgs recipe. We use StackBench's `rdma-core` because the `mlx5` driver must match the library in the application. From our shared DPDK directory we apply only I3 and `mlx5-print-in-force.patch`, which prints what an `mlx5` port really uses once it has started.
- **Linker** — The SFC driver's 128-bit atomic operations need `libatomic`. We adjust its Meson check and add `-latomic` to `libdpdk.pc` when needed because `rustc` links with `-nodefaultlibs`.
- **Commit** — [79f3eb0](https://github.com/rhea-io/stackbench/commit/79f3eb00594a68c0368e17a39bfc89008b154d8c)

### I3 · Report failed or unavailable `mlx5` loss counters
- **Reason** — A cached count can hide packet loss. The kernel's port-wide count can include losses outside the measured queue.
- **Change** — All ntcp builds apply `mlx5-stats-fail-loud.patch`. If the driver cannot read `out_of_buffer`, it returns an error instead of a cached `imissed` count. Without a DevX queue counter the port still starts, and ntcp reports `rx_missed` as `null` with the reason.
- **Commits** — [6975cc1](https://github.com/rhea-io/stackbench/commit/6975cc1a256b5c17d1ed88cc1431f8af2839b7c5) (failed reads), [2e703ff](https://github.com/rhea-io/stackbench/commit/2e703ff94f02220436ba0a32ba838d1d4dfcf246) (missing counter)

### I4 · Leave hardware receive timestamps off by default
- **Reason** — Hardware receive timestamps disable completion queue compression on `mlx5`.
- **Commit** — [2b5c3f3](https://github.com/rhea-io/stackbench/commit/2b5c3f328dc16a0bc0c2ac906c5fa95a9ceec17c)

### I5 · Measure where Masstree requests spend time

The shim records timestamps and counts for each drive that receives frames and each socket call that transfers bytes, so we can match them to packet arrivals and departures recorded by the NIC sniffer.
Recording is off unless selected at startup with `launch-record.masstree.ntcp`.
With the sniffer on and reads stamped as they return, server-internal time on Masstree rose by 8.65 % at p50 and 7.43 % at p99 at 714,082 requests/s (median of five layouts).

### I6 · Take the receive gap, both receive budgets and the TX flush threshold from `ntcp.json`
- **Reason** — Tuning trials vary them without rebuilding the server.
- **Change** — The optional `"settings"` object can give `receive_gap_ns`, `receive_budget`, `work_budget_receive` and `tx_flush_threshold`. The server refuses unknown names and non-integers. `ntcp-status.json` lists the values under `settings`. ntcp has no function to read `tx_flush_threshold`, so the file repeats the value given to its setter.

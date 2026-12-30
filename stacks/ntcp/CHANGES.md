# Our changes to ntcp

Cargo and the flake pin upstream ntcp at [35578ce](https://github.com/minhuw/ntcp/commit/35578ce8b4b6d0c68aa79e427e7ffcc60acfa936). Selecting Clang leaves the Rust sources unchanged.

| | Change | In `ntcp` | Commit |
|---|---|:-:|---|
| **Integration** | | | |
| I1 | Build the C shim and DPDK with Clang as well as GCC | ✓ | [b1aae1b](https://github.com/rhea-io/stackbench/commit/b1aae1ba6) |

## Integration

### I1 · Build the C shim and DPDK with Clang as well as GCC
- **Change** — The Nix build now accepts Clang. With that choice, `cc-rs` compiles `ntcp-io-dpdk`'s `shim.c` with Clang and Cargo uses Clang as its linker driver. DPDK 26.03 and its `mlx5` driver still link statically.
- **Loopback tests** — In `libevent-mux`, `&REQUEST[2]` keeps the same offset and avoids Clang's warning about adding an integer to a string literal ([259853c](https://github.com/rhea-io/stackbench/commit/259853c34)). The memcached test sets `rmem_max` and `wmem_max` to 212,992 bytes each because the Nix sandbox lacks both kernel settings ([b880c8e](https://github.com/rhea-io/stackbench/commit/b880c8e8f)).
- **Results** — In Release tests with Clang 19.1.7 and the previous ntcp pin, `socket-mux`, `libevent-mux` and memcached passed their loopback tests. We checked that `dpdk_echo` and Masstree included `mlx5` and needed no DPDK shared library. No traffic went over a network card.
- **Commit** — [b1aae1b](https://github.com/rhea-io/stackbench/commit/b1aae1ba6)

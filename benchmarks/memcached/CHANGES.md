# Our changes to memcached

We use [memcached 1.6.39](upstream.json). Both builds use the authors' cache, slab allocator and TCP protocols. The [stock build](stock.nix) uses plain libevent. Its only source patch supplies the release number that the authors' build normally reads from Git.

## Fixes

### F1 · Keep full pointers across a warm restart
- **Problem** — Our build omitted the pointer size. On 64-bit Linux, saving pointers in 32 bits could make the server crash after a restart.
- **Change** — Match the authors' `configure` results for pointer size, atomic operations and thread names.
- **Test** — Deleting a saved item after restart crashed the old build. Stock and the corrected build deleted it and served the other items.
- **Commit** — [b32c093](https://github.com/rhea-io/stackbench/commit/b32c0932130e840f3dfa1fedbfffe88d5e085aa0)

## Integration

### I1 · Let each worker accept its own TCP connections
- **Reason** — The authors' main thread accepts connections and hands them to workers. On some stacks only the worker that accepted a socket can use it. Two workers can even have the same socket number.
- **Change** — Each worker listens on the same port through libevent-mux and keeps its own connection table. A generation number prevents a delayed notification from reaching a new connection that reused the number. Linux control events stay separate from userspace sockets.
- **Test** — The [loopback test](../../tests/benchmarks/memcached/test_loopback.py) checks ASCII and binary replies on both builds. The [protocol test](tests/protocol.py) checks one listener per worker.
- **Commits** — [922a9a5](https://github.com/rhea-io/stackbench/commit/922a9a5dc1c48ace793131adad3dc60b98a1e3cd), [a2a234d](https://github.com/rhea-io/stackbench/commit/a2a234d8208db2013e9b36655f72cf2a63b5252d), [dca9eeb](https://github.com/rhea-io/stackbench/commit/dca9eebbd2ae3a0603be254b882dedd233e6e751), [616f44e](https://github.com/rhea-io/stackbench/commit/616f44eff6744195181c2ac7633a8f07b9ee4af4)

### I2 · Set TCP_NODELAY on each accepted socket
- **Reason** — Stock sets it on the listener. Our Linux connections inherited it, but our ntcp connections could still delay small writes.
- **Test** — The ntcp test checks the option by the first read on each connection.
- **Commit** — [79ce8ed](https://github.com/rhea-io/stackbench/commit/79ce8eddcdbdad56e386bbf75b367848f5286820)

## Improvements

### P1 · Count connections even after they close
- **Change** — `stats conns` identifies each open connection's worker. `stats owners` also reports how many TCP connections each worker has accepted since startup.
- **Test** — The protocol test checks the totals against the connections it opened, including the one used to ask for the counts.
- **Commits** — [b46234d](https://github.com/rhea-io/stackbench/commit/b46234d508e25b93e4b85cf134e8fa2125aeb193), [5737077](https://github.com/rhea-io/stackbench/commit/573707763d0ec51f638e58c3d1b097e85565012d)

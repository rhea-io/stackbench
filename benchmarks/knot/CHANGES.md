# Our changes to Knot DNS

We use [Knot DNS 3.6.2](upstream.json). The [stock build](stock.nix) runs the authors' daemon, `knotd`. **We run `knot-bench`, our TCP server around Knot's query engine**, including on Linux.

## Fixes

### F1 · Leave room for a burst of connections
- **Problem** — Clients connect at once. Our original listen backlog of 128 could delay handshakes on Linux and cause resets on IX.
- **Change** — `knot-bench` requests a backlog of 4,096. `knotd` requests 10. This queue holds connections waiting for a worker to accept them.
- **Commits** — [be76fbc](https://github.com/rhea-io/stackbench/commit/be76fbc486e2af04d4dd73efcf8cdc749e0a69db), [e9eea1f](https://github.com/rhea-io/stackbench/commit/e9eea1f4cc9bbc4b4dad19c0b917062ab192ddc3)

## Integration

### I1 · Serve ordinary DNS queries over TCP
- **Authors' code** — Knot parses the question, looks up the name in the zone and produces the answer through `process_query_layer`.
- **Our code** — Each worker accepts connections through socket-mux. We handle [message lengths and partial reads and writes](port/framing.c), the [event loop and deadlines](port/runtime.c), and the buffers. The original reason for replacing the whole server loop is unknown.
- **Limits** — The [query code](port/engine.c) excludes updates, zone transfers and TSIG. Those paths can duplicate sockets or start background or cryptographic work. At the client limit we close excess connections. `knotd` pauses acceptance and leaves them queued.
- **Test** — The [loopback test](../../tests/benchmarks/knot/test_loopback.py) runs both servers against the same zones and checks their different behavior at the limit. With TCP port sharing, `knotd` pins its own workers, so the test checks each thread's CPU mask.
- **Commits** — [3389228](https://github.com/rhea-io/stackbench/commit/3389228912f4432b848417513f42bca6f39c9479), [522f55c](https://github.com/rhea-io/stackbench/commit/522f55cd75474dd527c5426c236122fb3c961682), [e9eea1f](https://github.com/rhea-io/stackbench/commit/e9eea1f4cc9bbc4b4dad19c0b917062ab192ddc3), [a34ec2a](https://github.com/rhea-io/stackbench/commit/a34ec2a23cefc641e5010f35fce68e4b19b2c5b6)

### I2 · Check the zone separately from the load
- **Workload** — The [client](../../workloads/knot.toml) asks for A records for random names from a million-name zone, without recursion or EDNS.
- **Check** — The [standalone checker](../../launch/knot_names.py) can verify the expected address and 300-second TTL before load. In ordinary Rhea measurements, Xylem checks both fields on every matched reply.
- **Commit** — [b731f38](https://github.com/rhea-io/stackbench/commit/b731f389435a42409322eb519c3d7522b442d0a8)

## Improvements

### P1 · Answer a complete query in one turn
- **Change** — Our first loop waited separately for the length, body and reply. As in Knot's TCP handler, a worker now reads and answers one query per ready connection in the same turn when possible. It reuses its buffers and checks deadlines every two seconds.
- **Test** — The [framing test](tests/framing.c) splits queries and answers at every byte boundary.
- **Commit** — [77396cf](https://github.com/rhea-io/stackbench/commit/77396cfb9cc22f4cfb4ab9f545caed339e1018e4)

### P2 · Send consecutive small replies without waiting for an acknowledgement
- **Change** — We set `TCP_NODELAY` on accepted sockets. Stock leaves Nagle's algorithm enabled. With it, a delayed acknowledgement can hold up the second reply.
- **Test** — The [Linux test](tests/linux.py) sends pairs of queries on one connection and times their replies.
- **Commit** — [f92856e](https://github.com/rhea-io/stackbench/commit/f92856e49a85c1aec29d5020691c035f26e815e3)

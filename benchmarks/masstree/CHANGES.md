# Our changes to Masstree

Authors' version: [masstree-beta at 92593a9](https://github.com/kohler/masstree-beta/tree/92593a96f61ab33089e44f177181206d173f0db5). Settings aren't listed here; they are in the launcher ([`launch/`](../../launch)).

This is the server `mtd` as we run it on every stack. **The tree that holds the data, the rows and the protocol are the authors'.** We also build the authors' unchanged source, called `stock`, to compare with.

| | Change | Commit |
|---|---|---|
| **Fixes** | | |
| F1 | Keep serving when a client closes early | [7a478cb](https://github.com/rhea-io/stackbench/commit/7a478cb41cff3dc7c4b4f377982fff3250cf4dcc) |
| F2 | Keep serving when accepting a connection fails | [3a602a1](https://github.com/rhea-io/stackbench/commit/3a602a1710cfc8b44750ba1c2d65fb3f3180af30) |
| F3 | Don't send part of an answer again after a failed send | [483bf8e](https://github.com/rhea-io/stackbench/commit/483bf8e339ed86eb09bb9b3dd30f080d96188389) |
| **Integration** | | |
| I1 | Build the server for each stack | [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751), [771a8b3](https://github.com/rhea-io/stackbench/commit/771a8b3913088bfed27e37418de9447a08a4877a), [0a4a0b9](https://github.com/rhea-io/stackbench/commit/0a4a0b92d82635464740fa6c4fe637cd462a2d72), [94c113e](https://github.com/rhea-io/stackbench/commit/94c113e21c35993af46a9a10fee4aee748cb8bc9), [de487d7](https://github.com/rhea-io/stackbench/commit/de487d79babf5fd632715d181973e27e670c4486) |
| I2 | Send and receive through an adapter | [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751), [3441417](https://github.com/rhea-io/stackbench/commit/34414176721c202a3fed261e4581e013379439f5), [3a602a1](https://github.com/rhea-io/stackbench/commit/3a602a1710cfc8b44750ba1c2d65fb3f3180af30) |
| I3 | Let every worker accept its own connections | [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751), [206ba76](https://github.com/rhea-io/stackbench/commit/206ba761573f40c7e8cb8d92a7eec877c35b5db3), [efc9a21](https://github.com/rhea-io/stackbench/commit/efc9a217b0d85dd042680437d1687b6d7837c8e0), [c7e50a8](https://github.com/rhea-io/stackbench/commit/c7e50a8045a45c750fe058fe4b6d4ad9b9561180) |
| I4 | Let more new connections wait | [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751) |
| I5 | Start and stop the workers with the stack | [206ba76](https://github.com/rhea-io/stackbench/commit/206ba761573f40c7e8cb8d92a7eec877c35b5db3), [843f58d](https://github.com/rhea-io/stackbench/commit/843f58d28a5f2bbcecd5dc135676074834936628), [b9e7f3e](https://github.com/rhea-io/stackbench/commit/b9e7f3e62eb3995ec3b7fe1f879a39c5eeaf0270) |
| I6 | Serve TCP only | [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751) |
| I7 | Refuse options a stack can't offer | [206ba76](https://github.com/rhea-io/stackbench/commit/206ba761573f40c7e8cb8d92a7eec877c35b5db3), [3441417](https://github.com/rhea-io/stackbench/commit/34414176721c202a3fed261e4581e013379439f5) |
| I8 | Report when the server is ready, and what it does | [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751), [429cf16](https://github.com/rhea-io/stackbench/commit/429cf1641e56052089baef2e2175bdab2c47d6d5), [d25c025](https://github.com/rhea-io/stackbench/commit/d25c025a09a5f5acba2461bbd5a2931b99046b77), [f9f94e4](https://github.com/rhea-io/stackbench/commit/f9f94e4aed20d59c04b79dcd1417c92df17932a3) |
| I9 | A separate build for `io_uring` | [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751), [cff118a](https://github.com/rhea-io/stackbench/commit/cff118afcaf6c2f5861f238ae233fc9a9df27651), [2a79b0d](https://github.com/rhea-io/stackbench/commit/2a79b0da5cd7083da405f4b955b8f8a31ffa4520), [766bf95](https://github.com/rhea-io/stackbench/commit/766bf95c90eb2a1b565000f16a8ecf99adc1642c), [294a446](https://github.com/rhea-io/stackbench/commit/294a4461171e96dfe0f7f3067816ae3023fe087c) |
| **Improvements** | | |
| P1 | Ask for new events after one turn of each connection | [f56cd90](https://github.com/rhea-io/stackbench/commit/f56cd90210e72562069ec3df6a63a32ac67ab3f8) |

## Fixes

### F1 · Keep serving when a client closes early
- **Problem:** a client that closes its connection while answers are on the way can end the whole server.
- **Reason:** the system sends a signal (`SIGPIPE`) to a program that writes to a closed connection. Unless the program asks otherwise, the signal ends it.
- **Change:** ignore the signal. The write then fails and only that connection is closed.
- **Test:** on the kernel's stack, clients asked for 2,000 values each and reset their connection after the first byte of the answers. We ran each version six times.

  | | Authors' version | Ours |
  |---|---|---|
  | Server ended | by the second client, 6 of 6 runs | not within 100 clients, 0 of 6 runs |

- **Upstream:** not fixed in the version we use.
- **Commit:** [7a478cb](https://github.com/rhea-io/stackbench/commit/7a478cb41cff3dc7c4b4f377982fff3250cf4dcc)

### F2 · Keep serving when accepting a connection fails
- **Problem:** a connection that ends before the server accepts it can end the whole server.
- **Reason:** the authors' server stops on any failed `accept`.
- **Change:** go on when the connection was aborted, the call was interrupted or no connection is waiting. Other failures still end the server.
- **Test:** none of its own.
- **Upstream:** not fixed in [the version we use](https://github.com/kohler/masstree-beta/blob/92593a96f61ab33089e44f177181206d173f0db5/mtd.cc#L831).
- **Commit:** [3a602a1](https://github.com/rhea-io/stackbench/commit/3a602a1710cfc8b44750ba1c2d65fb3f3180af30)

### F3 · Don't send part of an answer again after a failed send
- **Problem:** if a send fails after part of the answers has left, the next one starts again from the first byte.
- **Reason:** the authors' server keeps the whole output after a failure and doesn't note what was sent.
- **Change:** a failed send is final. The rest of the output is dropped and the connection is closed.
- **Test:** none of its own.
- **Upstream:** not fixed in [the version we use](https://github.com/kohler/masstree-beta/blob/92593a96f61ab33089e44f177181206d173f0db5/kvio.cc#L74-L91).
- **Commit:** [483bf8e](https://github.com/rhea-io/stackbench/commit/483bf8e339ed86eb09bb9b3dd30f080d96188389)

## Integration

### I1 · Build the server for each stack
- **Reason:** the authors' build makes one server for the kernel's sockets. We link the same server with each stack in turn.
- **Change:** build files of our own that link the adapter of I2. What the authors' `configure` finds out about the machine is fixed to what it finds on 64-bit x86 Linux.
- **Same as the authors':** the default row type, the longest key (255 bytes), optimization level `-O3`, the memory allocator jemalloc, which their `configure` takes when it finds it, and large pages for the data. Large pages were off in our build until [de487d7](https://github.com/rhea-io/stackbench/commit/de487d79babf5fd632715d181973e27e670c4486).
- **Differs from the authors':** the checks for programming errors (assertions, preconditions and invariants) are left out, as in every program and stack we measure. The code is compiled for the processor of the machine that builds it.
- **Test:** before large pages were switched on in both builds, we compiled ours once with our fixed settings and once with those the authors' `configure` had written. All 36 object files were identical.
- **Commits:** [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751), [771a8b3](https://github.com/rhea-io/stackbench/commit/771a8b3913088bfed27e37418de9447a08a4877a) (fixed settings), [0a4a0b9](https://github.com/rhea-io/stackbench/commit/0a4a0b92d82635464740fa6c4fe637cd462a2d72) (processor), [94c113e](https://github.com/rhea-io/stackbench/commit/94c113e21c35993af46a9a10fee4aee748cb8bc9) (optimization level), [de487d7](https://github.com/rhea-io/stackbench/commit/de487d79babf5fd632715d181973e27e670c4486) (large pages)

### I2 · Send and receive through an adapter
- **Reason:** each stack has its own calls for sockets and events.
- **Change:** the server calls one adapter, which passes each call on to the stack. On Linux it calls the kernel.
- **Differs from the authors':** connections don't block. The server therefore tells "no data yet" from "the client has closed". If a connection takes no more data, the server gives the stack a turn and tries again; the authors' sleeps for a microsecond. An error event first goes to the adapter, which decides whether the connection is closed.
- **Commits:** [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751), [3441417](https://github.com/rhea-io/stackbench/commit/34414176721c202a3fed261e4581e013379439f5), [3a602a1](https://github.com/rhea-io/stackbench/commit/3a602a1710cfc8b44750ba1c2d65fb3f3180af30)

### I3 · Let every worker accept its own connections
- **Reason:** on several stacks a connection can only be used by the worker that accepted it.
- **Change:** each worker listens on the same port, accepts one connection per turn and answers its first message (the handshake). In the authors' server one thread does this and hands each connection to a worker.
- **Side effect:** the stack chooses the worker, so a client's wish for one in the handshake has no effect.
- **Test:** a client sent a request in the same packet as the handshake. The authors' server closed the connection; ours answered both.
- **Commits:** [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751), [206ba76](https://github.com/rhea-io/stackbench/commit/206ba761573f40c7e8cb8d92a7eec877c35b5db3), [efc9a21](https://github.com/rhea-io/stackbench/commit/efc9a217b0d85dd042680437d1687b6d7837c8e0), [c7e50a8](https://github.com/rhea-io/stackbench/commit/c7e50a8045a45c750fe058fe4b6d4ad9b9561180) (requests that come with the handshake)

### I4 · Let more new connections wait
- **Reason:** in our experiments 256 clients connect at once. The authors' server lets 100 connections wait to be accepted, so some could be refused or delayed.
- **Change:** let 4,096 wait.
- **Commit:** [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751)

### I5 · Start and stop the workers with the stack
- **Reason:** on some stacks a worker is a light thread of the stack, which the system can't cancel as the authors' server does.
- **Change:** the stack starts the workers. To stop, the server sets a flag, waits until every worker has sent its answers and closed its connections, and then ends the stack.
- **Side effect:** a worker with nothing to do looks at the flag at least every millisecond. In the authors' server it sleeps until something arrives.
- **Commits:** [206ba76](https://github.com/rhea-io/stackbench/commit/206ba761573f40c7e8cb8d92a7eec877c35b5db3), [843f58d](https://github.com/rhea-io/stackbench/commit/843f58d28a5f2bbcecd5dc135676074834936628), [b9e7f3e](https://github.com/rhea-io/stackbench/commit/b9e7f3e62eb3995ec3b7fe1f879a39c5eeaf0270)

### I6 · Serve TCP only
- **Reason:** the program should be the same on all stacks, and our workload uses TCP only. Of our 13 stacks, 11 don't offer UDP to the server.
- **Change:** the UDP threads aren't started. The authors' server starts one for each worker, with a port of its own. Without UDP requests these threads sleep.
- **Side effect:** a request over UDP isn't answered.
- **Commit:** [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751)

### I7 · Refuse options a stack can't offer
- **Reason:** writing logs would stop every worker that shares a thread with the one that writes. Some stacks also place their workers on processors themselves.
- **Change:** on such stacks the server refuses to start with logs, checkpoints, recovery, its built-in tests or a choice of processors. It answers a client's request for a checkpoint as an unknown command. A worker isn't interrupted while it changes the tree. Everything after `--` on the command line goes to the stack.
- **Commits:** [206ba76](https://github.com/rhea-io/stackbench/commit/206ba761573f40c7e8cb8d92a7eec877c35b5db3), [3441417](https://github.com/rhea-io/stackbench/commit/34414176721c202a3fed261e4581e013379439f5)

### I8 · Report when the server is ready, and what it does
- **Reason:** the measurement must not begin before every worker listens, and we check that every worker serves connections.
- **Change:** signal readiness, the beginning and the end to the program that runs the experiment. If asked, write each worker's number of accepted connections to a file twice a second. Special builds also record when requests arrive and answers leave.
- **Side effect:** the normal build counts each accepted connection, each request and each answer.
- **Commits:** [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751), [429cf16](https://github.com/rhea-io/stackbench/commit/429cf1641e56052089baef2e2175bdab2c47d6d5), [d25c025](https://github.com/rhea-io/stackbench/commit/d25c025a09a5f5acba2461bbd5a2931b99046b77) (connections), [f9f94e4](https://github.com/rhea-io/stackbench/commit/f9f94e4aed20d59c04b79dcd1417c92df17932a3) (times)

### I9 · A separate build for `io_uring`
- **Change:** a build in which the kernel completes sends and receives through `io_uring`. The launcher doesn't offer it. The other builds don't contain this code.
- **Commits:** [e2c83c2](https://github.com/rhea-io/stackbench/commit/e2c83c205f96a05f1137c14752b0a356f207e751), [cff118a](https://github.com/rhea-io/stackbench/commit/cff118afcaf6c2f5861f238ae233fc9a9df27651), [2a79b0d](https://github.com/rhea-io/stackbench/commit/2a79b0da5cd7083da405f4b955b8f8a31ffa4520), [766bf95](https://github.com/rhea-io/stackbench/commit/766bf95c90eb2a1b565000f16a8ecf99adc1642c), [294a446](https://github.com/rhea-io/stackbench/commit/294a4461171e96dfe0f7f3067816ae3023fe087c)

## Improvements

### P1 · Ask for new events after one turn of each connection
- **Problem:** with many requests waiting, a connection that becomes ready later waits until all the others have nothing left to do.
- **Reason:** the authors' server empties its list of ready connections before it asks for new ones. Some stacks also receive packets only when the server calls them. We measured up to 66 ms without a call, long enough for the card's queue to overflow.
- **Change:** serve one request of each ready connection, then ask again.
- **Test:** 256 connections were ready at once; the server learns of at most 100 at a time, as in the authors' version. The first 100 had 2,000 requests each, the other 156 one each. We ran our server with both loops.

  | | Authors' loop | Ours |
  |---|---|---|
  | Requests served for the first connection before the others got their answer | 2,000 | 2 or 3 |

- **Side effect:** under load the server asks for events more often. When nothing waits, it asks as often as before.
- **Upstream:** not changed in [the version we use](https://github.com/kohler/masstree-beta/blob/92593a96f61ab33089e44f177181206d173f0db5/mtd.cc#L1128).
- **Commit:** [f56cd90](https://github.com/rhea-io/stackbench/commit/f56cd90210e72562069ec3df6a63a32ac67ab3f8)

## Small differences

- The server prints more: the options it read, the time at which it listens, the interval of its memory clean-up and, at the end, how many requests it served.
- It refuses to start without a positive number of threads and a valid port.
- It sets the option for closing connections (`SO_LINGER`) to the system's default.
- One message about recovery from logs prints sizes as 32-bit numbers.
- The authors' test client has one more of their own tests on its list (`rw2g98`) and one message that says more. Our experiments don't use it.
- Comments, blank spaces, included headers and the list of files that Git ignores differ in places. The README has a section on the stack Caladan.
- We added tests, the build files and this list.

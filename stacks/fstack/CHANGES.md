# Our changes to F-Stack

Authors' release: [v2.0](https://github.com/F-Stack/f-stack/tree/v2.0). Settings aren't listed here; they are in the launcher's settings file.

| | Change | In `fstack` | In `fstack-fixed` | Commit |
|---|---|:-:|:-:|---|
| **Fixes** | | | | |
| F1 | Start reading the stack's options from the beginning | | ✓ | [027c452](https://github.com/rhea-io/stackbench/commit/027c4524f) |
| F2 | Preserve a zero tag on a socket event | | ✓ | [ec41e89](https://github.com/rhea-io/stackbench/commit/ec41e898e) |
| F3 | Avoid reading an unset address on receive | | ✓ | [0b0e359](https://github.com/rhea-io/stackbench/commit/0b0e359dc) |
| F4 | Report pending socket errors with Linux numbers | | ✓ | [8f8daa8](https://github.com/rhea-io/stackbench/commit/8f8daa84f) |
| F5 | Return zero after setting file flags | | ✓ | [057490a](https://github.com/rhea-io/stackbench/commit/057490a95) |
| F6 | Release each receive buffer once after an allocation failure | | ✓ | [9712dd9](https://github.com/rhea-io/stackbench/commit/9712dd9a4) |
| F7 | Keep the startup arguments intact until shutdown | | ✓ | [77f8bcc](https://github.com/rhea-io/stackbench/commit/77f8bcc54) |
| F8 | Report transmit buffer exhaustion without dropping the connection | | ✓ | [676549e](https://github.com/rhea-io/stackbench/commit/676549e1f) |
| **Integration** | | | | |
| I1 | Build a library with shared DPDK | ✓ | ✓ | [b110e0a](https://github.com/rhea-io/stackbench/commit/b110e0ad0) |
| I2 | Give the network card the same queue capacity as the other stacks | ✓ | ✓ | [a030e09](https://github.com/rhea-io/stackbench/commit/a030e09b7) |
| I3 | Let one application thread drive the network loop | ✓ | ✓ | [27b87cc](https://github.com/rhea-io/stackbench/commit/27b87cc54) |
| I4 | Build with Clang as well as GCC | ✓ | ✓ | [8aab6b6](https://github.com/rhea-io/stackbench/commit/8aab6b6bc) |
| **Improvements** | none | | | |

## Fixes

We ran the same tests on both versions on one machine. They called F-Stack directly and simulated socket and device operations where needed. No traffic went over a network card.

### F1 · Start reading the stack's options from the beginning
- **Problem:** F-Stack can reject valid startup options if the application stopped partway through reading its own options.
- **Reason:** resetting the argument number leaves the C library partway through a group of short options.
- **Change:** reset the position within the argument too.
- **Test:** we read just `x` from the application's `-xy`, then asked F-Stack to start as the primary process.

  | | Without the fix | With the fix |
  |---|---|---|
  | Valid requests accepted | 0 of 1 | 1 of 1 |

- **Side effect:** the C library also checks its option parsing environment again.
- **Upstream:** not fixed in [v2.0](https://github.com/F-Stack/f-stack/blob/v2.0/lib/ff_config.c#L1357).
- **Commit:** [027c452](https://github.com/rhea-io/stackbench/commit/027c4524f)

### F2 · Preserve a zero tag on a socket event
- **Problem:** an application can send an event to the wrong handler because the tag it receives isn't the one it registered.
- **Reason:** F-Stack treats zero as a missing tag and substitutes the socket number.
- **Change:** return the full tag even when it's zero.
- **Test:** we converted three read events for socket 42, tagged with one, a value wider than a socket number, and zero. We filled the output tag with ones before each conversion.

  | | Without the fix | With the fix |
  |---|---|---|
  | Tag returned for zero | `0xffffffff0000002a` | 0 |
  | Tags preserved | 2 of 3 | 3 of 3 |

- **Side effect:** applications that want the socket number as the tag must supply it when registering.
- **Upstream:** not fixed in [v2.0](https://github.com/F-Stack/f-stack/blob/v2.0/lib/ff_epoll.c#L242-L246).
- **Commit:** [ec41e89](https://github.com/rhea-io/stackbench/commit/ec41e898e)

### F3 · Avoid reading an unset address on receive
- **Problem:** asking for the sender's address can make F-Stack read uninitialized memory before it tries to receive a message.
- **Reason:** F-Stack checks a destination pointer needed only for sending before it checks the direction of the operation.
- **Change:** check the direction first.
- **Test:** we used the memory checker Valgrind to watch a receive on an empty socket with space for the sender's address. We turned optimization off so the compiler wouldn't remove the read. A preceding send with a destination was clean in both versions.

  | | Without the fix | With the fix |
  |---|---|---|
  | Decisions based on uninitialized data in the message converter | 1 | 0 |

- **Side effect:** sending still translates the destination address. The test requires Valgrind.
- **Upstream:** not fixed in [v2.0](https://github.com/F-Stack/f-stack/blob/v2.0/lib/ff_syscall_wrapper.c#L885).
- **Commit:** [0b0e359](https://github.com/rhea-io/stackbench/commit/0b0e359dc)

### F4 · Report pending socket errors with Linux numbers
- **Problem:** a Linux application can mistake a reset or a refused connection for a different error.
- **Reason:** when reading the pending error succeeds, F-Stack returns FreeBSD's error number. It translates only failures of the read itself.
- **Change:** translate the pending error too, then copy back only as many bytes as the caller requested.
- **Test:** we simulated a reset and a refusal, using a one-byte buffer for the refusal.

  | | Without the fix | With the fix |
  |---|---|---|
  | Connection reset | 54 | 104 |
  | Connection refused | 61 | 111 |

- **Side effect:** reading the error still clears it. A second read returned zero, and the byte beyond the short buffer stayed unchanged. Each of four calls made one kernel request, including a failed request that returned `EINVAL` without changing the buffer or its length.
- **Upstream:** not fixed in [v2.0](https://github.com/F-Stack/f-stack/blob/v2.0/lib/ff_syscall_wrapper.c#L978-L1002).
- **Commit:** [8f8daa8](https://github.com/rhea-io/stackbench/commit/8f8daa84f)

### F5 · Return zero after setting file flags
- **Problem:** a successful change of file flags can return the previous flags instead of zero.
- **Reason:** FreeBSD writes a result when it reads the flags but not when it sets them. F-Stack skips the step that normally clears the result before a system call.
- **Change:** clear the result before asking FreeBSD to read or change flags.
- **Test:** we read a socket's flags and then switched it to nonblocking mode.

  | | Without the fix | With the fix |
  |---|---|---|
  | Return value after a successful change | 2 | 0 |

- **Side effect:** reading flags still returns the values supplied by the kernel.
- **Upstream:** not fixed in [v2.0](https://github.com/F-Stack/f-stack/blob/v2.0/lib/ff_syscall_wrapper.c#L1606-L1611).
- **Commit:** [057490a](https://github.com/rhea-io/stackbench/commit/057490a95)

### F6 · Release each receive buffer once after an allocation failure
- **Problem:** when a packet spans several buffers and memory runs out, F-Stack can release the first buffer twice and leak the rest.
- **Reason:** FreeBSD releases the buffers it has accepted and breaks their links on the last release. F-Stack then tries to release the entire chain again from the beginning.
- **Change:** start at the first buffer FreeBSD couldn't accept.
- **Test:** we simulated a packet in three buffers. Allocation failed at the third buffer with shared references and at the second with unshared references.

  | | Without the fix | With the fix |
  |---|---|---|
  | Releases per shared buffer, failure at third | 2, 2, 1 | 1, 1, 1 |
  | Releases per unshared buffer, failure at second | 2, 0, 0 | 1, 1, 1 |

- **Side effect:** F-Stack still discards the packet. Only the cleanup changes.
- **Upstream:** not fixed in [v2.0](https://github.com/F-Stack/f-stack/blob/v2.0/lib/ff_dpdk_if.c#L2325-L2338).
- **Commit:** [9712dd9](https://github.com/rhea-io/stackbench/commit/9712dd9a4)

### F7 · Keep the startup arguments intact until shutdown
- **Problem:** a server can crash at shutdown because it frees the same startup argument twice.
- **Reason:** the packet processing library DPDK replaces its last argument pointer with the first. F-Stack later frees each entry in that same list.
- **Change:** give DPDK its own copy of the list of pointers, as the authors did after this release.
- **Test:** we simulated DPDK consuming four arguments and checked the pointers that F-Stack would free at shutdown.

  | | Without the fix | With the fix |
  |---|---|---|
  | Startup argument list | Two entries point to the same string | All four entries are distinct |

- **Side effect:** DPDK can still rearrange its own list. The argument strings themselves aren't copied.
- **Upstream:** fixed after v2.0. The F7 commit below links to the upstream fix.
- **Commit:** [77f8bcc](https://github.com/rhea-io/stackbench/commit/77f8bcc54)

### F8 · Report transmit buffer exhaustion without dropping the connection
- **Problem:** a full packet pool can break an established TCP connection.
- **Reason:** F-Stack returns `-1` to FreeBSD 15, which treats a negative output result as a request to drop the connection.
- **Change:** return the positive FreeBSD error `ENOBUFS` at either allocation failure.
- **Test:** we failed the first allocation and then the second in a two-buffer send. The test also rejected the Linux number 105 and the negative value −55.

  | | Without the fix | With the fix |
  |---|---|---|
  | First allocation failed | −1 | 55 |
  | Second allocation failed | −1 | 55 |

- **Side effect:** the packet is still discarded and counted. TCP can recover rather than abort.
- **Upstream:** not fixed in [v2.0](https://github.com/F-Stack/f-stack/blob/v2.0/lib/ff_dpdk_if.c#L3337-L3356).
- **Commit:** [676549e](https://github.com/rhea-io/stackbench/commit/676549e1f)

## Integration

### I1 · Build a library with shared DPDK
- **Reason:** our applications use a shared build of DPDK 26.03. It lacks a private timer reset that F-Stack's bundled copy provides.
- **Change:** package the library, headers and licence notices, include the network bonding driver and use DPDK's public timer setup for a fresh primary process. Use `-O3` instead of `-O2` outside Debug and `MK_SSP=no` to disable stack protection. Keep three false compiler warnings nonfatal, each only in its own file, and run the tests in both modes.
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

## Known faults of the original

`fstack` still has these faults; `fstack-fixed` repairs them. What we showed of them is simulated, as in the tests above.

- F1 can refuse valid startup options. It happens when an application stops reading its own options inside a group such as `-xy` and then starts F-Stack.
- F2 can give an event a wrong tag. It happens when an application registers a socket event with the tag 0. Neither adapter meets it: one registers the socket number as the tag, the other keeps a zero itself.
- F3 can read uninitialized memory. It happens when an application asks for the sender's address with `recvmsg`. F-Stack goes on in the same way whatever it finds there (read in the code).
- F4 returns FreeBSD socket errors. It happens when a client resets its connection, or the other side refuses one that the application opens, and the application then asks for the pending error (`SO_ERROR`). H2O distinguishes connection failures by number. Both [adapters](https://github.com/rhea-io/stackbench/commit/5f2977955) read the FreeBSD option directly and translate it once in either version.
- F5 can return old flags after a successful change. It happens when an application reads a socket's flags, then sets them, and takes only zero for success. Both adapters [return zero](https://github.com/rhea-io/stackbench/commit/f62d977fb) on success, as Masstree expects.
- F6 can release a receive buffer twice and leak others. It happens when a client's packet spans several receive buffers and memory runs out while F-Stack takes it in; which load uses up that memory isn't known. Two packets could then share a buffer, and an application could get wrong bytes. We conclude that from the double release and haven't shown it. Our own measurements wouldn't show a wrong byte, because the client doesn't compare the data. They don't meet the fault: our launcher gives every packet a single buffer.
- F7 can free an argument twice. It happens when an application stops F-Stack and lets it clean up, whatever its clients do. Both adapters [skip freeing the argument list](https://github.com/rhea-io/stackbench/commit/7f53c7f79) at process exit, retaining final packet submission, clock shutdown, other configuration cleanup, EAL cleanup and log closure.
- F8 can drop a connection on allocation failure. It happens when an application sends while every buffer is taken, by replies that the card hasn't sent or by requests that the application hasn't read (read in the code). Which load takes them all isn't known. Both versions keep the authors’ 16,384 buffers: the estimated 8,000 buffers for 16 SPDK connections at MTU 1500 do not demonstrate exhaustion.

## Known faults we don't repair

Both versions have these faults. We know them from the code and have no test for them.

- In large-buffer mode, TCP segmentation offload (TSO) can send a chain of buffers without requesting support for it from the card. It happens when F-Stack is started with `tso=1` on a card that offers TSO and the application sends more at once than one buffer holds. What the card then sends isn't known; if bytes were wrong, our measurements wouldn't show it. Neither version enables TSO here.
- The callback loop can dereference a null pointer if it runs out of memory at startup. It takes an application that hands its loop to F-Stack (`ff_run`). Our applications drive the loop one pass at a time and never enter the callback loop.

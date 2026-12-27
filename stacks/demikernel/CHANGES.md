# Our changes to Demikernel

Authors' commit: [4974d51](https://github.com/microsoft/demikernel/tree/4974d516f5a08bdd0652cd608f1f047adb17402f) (on `dev`). Settings aren't listed here; they are in the launcher's settings file.

Demikernel runs inside the application, on the thread that serves the requests, and drives the network card through DPDK (its library Catnip).

**SPDK doesn't run on it, and overload ends the process in the other four applications,** as a simulation shows: [see below](#what-doesnt-run).

| | Change | In `demikernel` | Commit |
|---|---|:-:|---|
| **Fixes** | none | | |
| **Faults our side avoids** | | | |
| A1 | Read each result where the library puts it | in our adapters | [9e04bd7](https://github.com/rhea-io/stackbench/commit/9e04bd7b3), [0aad94d](https://github.com/rhea-io/stackbench/commit/0aad94d22) |
| A2 | Ask for a client's address with a buffer of the right size | in our adapters | [bc7f289](https://github.com/rhea-io/stackbench/commit/bc7f28949), [6392594](https://github.com/rhea-io/stackbench/commit/63925942f) |
| A3 | Hand over only what the send buffer has room for | in our adapters | [18c43ae](https://github.com/rhea-io/stackbench/commit/18c43ae38), [9e4b187](https://github.com/rhea-io/stackbench/commit/9e4b1879c) |
| **Integration** | | | |
| I1 | Package Catnip for DPDK 26.03 | ✓ | [17779ae](https://github.com/rhea-io/stackbench/commit/17779ae93) |
| I2 | Configure the network port and TCP buffer limits | ✓ | [ed268ba](https://github.com/rhea-io/stackbench/commit/ed268baa7) |
| I3 | Collect ready operations in a nonblocking batch | ✓ | [cc53c74](https://github.com/rhea-io/stackbench/commit/cc53c740e) |
| I4 | Give C applications the bound address and a close that doesn't wait | ✓ | [9876da2](https://github.com/rhea-io/stackbench/commit/9876da2cf) |
| I5 | Tell C applications the segment size and the room to send | ✓ | [da9edfe](https://github.com/rhea-io/stackbench/commit/da9edfed7) |
| **Improvements** | none | | |

## What doesn't run

One fault of the authors' code is behind both. A read takes at most 8,192 bytes and has places for 20 packets. If more bytes wait on the connection, it hands over the end of a packet before its beginning and loses count of the bytes; once it has filled all 20 places, because that many packets wait or because the count is lost, the next one ends the process (`Receiver::pop`, "insufficient capacity"). We don't repair it here, and our adapters can't avoid it, because the authors' C call for a read has no size to pass.

We ran our adapter and the authors' library in a simulation on one machine, over a virtual network port, against a client that compared every byte. No traffic went over a network card.

- **SPDK:** the first write of 128 KiB ends the process, already with one connection and one open request. So we have no launcher for it. With 16 connections and half writes it ended after at most 8 of 1,600 requests. Reads alone work: 3,200 of 3,200 came back right.
- **Overload in masstree, memcached, h2o and Knot:** shown with a small program in their place, 256 connections and requests of 72 bytes at random times, at most 1,024 open on each connection.

  | Open per connection, at most | Requests per second | Result |
  |---|---|---|
  | 1,024 | 60,000 | process gone after 0.3 s, in 2 of 2 runs |
  | 1,024 | 40,000 | process gone after 0.4 to 0.6 s, in 5 of 5 |
  | 1,024 | 30,000 | process gone after 0.8 to 5.0 s, in 4 of 4 |
  | 1,024 | 24,000 | right for 40 s in 3 of 4; the fourth ended after the machine had held the server up for 0.1 s |
  | 20 | 60,000 | right for 40 s, in 1 of 1 |

  When requests come faster than the server answers, or the server is held up, the card's queue fills up and drops a packet. What follows on that connection waits until the lost packet has been sent again, and then all of it is handed over at once. With a compiler on the server's CPU, all 4 runs at 24,000 ended. A client that waits for each answer before its next request on a connection can't cause it.
- **The packet buffers can run out in overload, too:** the process then ends with "failed to clone mbuf", or its connections stand still. We saw both when the client put waiting requests together into full packets, once with at most 20 open per connection. We haven't looked into what holds the buffers.
- **A way around that we don't take:** a receive window below 20 packets would perhaps avoid the end of the process by a setting alone. But the authors never chose such a value, it would only hide the fault, and small packets can still be more than 20.

## Faults our side avoids

### A1 · Read each result where the library puts it
- **Fault:** one call can bring many results. The library places them 448 bytes apart, but the authors' C header says 444. A C program reads the first one right and every other one shifted.
- **Our adapters:** use 448, checked when they are compiled. This costs nothing per request.
- **Who meets it:** any C program that takes more than one result per call.
- **Commit:** [9e04bd7](https://github.com/rhea-io/stackbench/commit/9e04bd7b3) (socket-mux), [0aad94d](https://github.com/rhea-io/stackbench/commit/0aad94d22) (libevent-mux)

### A2 · Ask for a client's address with a buffer of the right size
- **Fault:** `demi_getpeername` believes the length it is given. With more than the 16 bytes of an IPv4 address it reads and writes behind the address.
- **Our adapters:** always pass 16 bytes of their own and copy what fits to the application.
- **Who meets it:** a program that passes a larger buffer, such as a `sockaddr_storage`, straight on.
- **Commit:** [bc7f289](https://github.com/rhea-io/stackbench/commit/bc7f28949) (socket-mux), [6392594](https://github.com/rhea-io/stackbench/commit/63925942f) (libevent-mux)

### A3 · Hand over only what the send buffer has room for
- **Fault:** the process ends when it runs out of its 8,191 packet buffers. A segment that waits to be sent or acknowledged takes 2, and 3 while the card still holds it. With a simulated card the end came at the 3,583rd waiting segment, or at the 2,389th if the card had finished none.
- **Our adapters:** ask for the room (I5) and hand over no more. They also keep at most one send open per connection, socket-mux 127 more in all: at most 383 segments with 256 connections.
- **Who meets it:** a program with thousands of segments under way, for example 64 KiB on each of 256 connections.
- **Commit:** [18c43ae](https://github.com/rhea-io/stackbench/commit/18c43ae38) (socket-mux), [9e4b187](https://github.com/rhea-io/stackbench/commit/9e4b1879c) (libevent-mux)

## Integration

### I1 · Package Catnip for DPDK 26.03
- **Reason:** the authors supply no list of exact dependency versions, and their Rust code doesn't compile against DPDK 26.03 in ten places. All stacks here share that version.
- **Change:** build with the authors' compiler (nightly of 2025-02-17), lock the dependencies, and use DPDK's new field names.
- **Commit:** [17779ae](https://github.com/rhea-io/stackbench/commit/17779ae93)

### I2 · Configure the network port and TCP buffer limits
- **Reason:** the authors ask the card for hash modes that ours doesn't have, and then it doesn't start. Every stack here gets a queue of 1,024 packets each way and, in the four small applications, 64 KiB each way per connection. The authors have no setting for these sizes.
- **Change:** ask only for what the card has, set both queues to 1,024, and accept a receive window, its scale and a limit for unsent and unacknowledged bytes. Without them the authors' values hold.
- **Commit:** [ed268ba](https://github.com/rhea-io/stackbench/commit/ed268baa7)

### I3 · Collect ready operations in a nonblocking batch
- **Reason:** our event loops must never wait. The authors' call with a waiting time of zero missed results that were ready at once and didn't let the timers go on.
- **Change:** such a call runs the network once and returns everything that is ready. Received data is handed over without a copy.
- **Commit:** [cc53c74](https://github.com/rhea-io/stackbench/commit/cc53c740e)

### I4 · Give C applications the bound address and a close that doesn't wait
- **Reason:** our applications listen on any address, ask which one they got, and go on reading after they have finished writing. The authors' close waits for the client, which would hold up every other connection.
- **Change:** accept such an address, name the bound one, and add a close that returns at once and an end of writing alone. The end of a connection takes as long as before.
- **Commit:** [9876da2](https://github.com/rhea-io/stackbench/commit/9876da2cf)

### I5 · Tell C applications the segment size and the room to send
- **Reason:** our event loops hand over one segment per send. The authors' interface names neither its size nor how much Demikernel is sure to take.
- **Change:** add `demi_tcp_mss` and `demi_tcp_send_room`: what the send buffer has left, or the send queue if no size is set. Both only read.
- **Commit:** [da9edfe](https://github.com/rhea-io/stackbench/commit/da9edfed7)

## Limits of the original

- **One segment per round trip.** A send is finished only when the client has acknowledged it. memcached's event loop hands over the next segment then, so an answer of several segments takes as many round trips. The other applications have up to 128 segments under way, over all connections.
- **No abortive close.** Our adapter refuses the option for it (`SO_LINGER`).

## Known faults of the original

The first group can meet our five applications if packets are lost or the server is overloaded. Our own measurements wouldn't show a wrong byte, because the client doesn't compare the data; a connection that stands still is noticed.

- **Reads end the process:** [see above](#what-doesnt-run). A client meets this if more than 20 packets or 8,192 bytes of its data can wait on one connection.
- **Wrong bytes with a right checksum at the end of the client's window:** if the window ends inside a segment, Demikernel writes the headers of the rest over the end of the part it has sent. If that part has to be sent again, it is wrong. A client meets this if answers fill its receive window, as SPDK's reads of 128 KiB do with a window of 64 KiB. Without a loss every byte was right in 6 of 6 runs of the simulation above. With the message lost that opens the window again, 200 of 3,200 requests stayed open in both runs, 1 connection stood still, and 6 and 4 bytes were wrong. In a simulation of the TCP code alone, a window that closed and opened again was enough, without any loss.
- **Data handed over while the client's window is closed is lost:** the send never finishes. The client has to leave as much unread as its whole window holds.
- **Lost bytes after overlapping packets:** if packets that arrived out of order overlap in part, up to the last bytes are lost and the connection can stand still. The client has to send data again in other pieces than the first time, after a loss.
- **Frames lost when the card's send queue is full:** Demikernel ignores that the card refused a frame. It is neither sent nor freed, so after some such moments no buffer is left. The server has to have more than 1,024 segments to send at once.

None of our applications meets the others:

- **A reset leaves the connection open:** waiting reads and sends never finish, its buffers aren't freed, and its timers go on. A client meets this if it resets a connection while the server still needs it; ours does so only when a run is over.
- **A reset before the server has accepted the connection isn't noticed:** the server gets a dead connection. A client has to connect and reset at once.
- **The end of a connection overtakes data:** the server has to close, or finish writing, while its data still waits for the client's window.
- **A failed handshake closes the listening socket:** the client has to start connecting and never answer.
- **A failed `connect()` keeps its port and ends the socket:** only a program that connects to others meets this. Such a program also gets the client's first window wrong if the other side scales it.
- **Packets for a closed port get no answer,** and a listening socket answers a reset with a reset. A client has to send to a port nobody listens on.
- **A segment size of 0, or one larger than the network allows, is taken as it is:** the client has to announce it.
- **Window scaling is offered to a client that didn't ask for it.**
- **A right checksum written as `0xFFFF` is refused:** a device on the way has to rewrite checksums in that form.

# Our changes to IX

Authors' version: commit [550bf28](https://github.com/ix-project/ix/tree/550bf28a4ddd5fafcec707a14acd502712a10dae), the newest one. Settings aren't listed here; they are in the launcher's settings file.

| | Change | In `ix` | Commit |
|---|---|:-:|---|
| **Fixes** | none | | |
| **Faults our side avoids** | | | |
| A1 | Report received data to IX only when all of it has been read | ✓ | [7c745a0](https://github.com/rhea-io/stackbench/commit/7c745a05d) |
| **Integration** | | | |
| I1 | Build IX as a C library | ✓ | [6c7a131](https://github.com/rhea-io/stackbench/commit/6c7a13184) |
| I2 | Run IX inside the application, without a kernel module | ✓ | [f7c6b11](https://github.com/rhea-io/stackbench/commit/f7c6b1142) |
| I3 | Map large memory pages directly | ✓ | [8c73178](https://github.com/rhea-io/stackbench/commit/8c731784b) |
| I4 | Drive the network card through DPDK | ✓ | [36d5266](https://github.com/rhea-io/stackbench/commit/36d52660b), [ca554a1](https://github.com/rhea-io/stackbench/commit/ca554a164) |
| I5 | Give C applications sockets and `epoll` | ✓ | [f2478ff](https://github.com/rhea-io/stackbench/commit/f2478ff82) |
| **Improvements** | none | | |

The authors fix a connection's buffers in the source: 64 KiB to send and 2.85 MiB to receive. No setting changes them. So every application sends from 64 KiB, the storage server (SPDK) too, which has 32 MiB each way on stacks that can take it; and the receive window is larger than the 64 KiB the other four applications get elsewhere.

## Fixes

None. The code of IX's TCP is the authors', line by line.

## Faults our side avoids

### A1 · Report received data to IX only when all of it has been read
- **Problem:** two faults of the authors' version. After a single lost packet, a server can read wrong request bytes. And a server that reads a packet's data in two parts loses that packet's buffer until the connection closes, so IX runs out of buffers after a few GiB.
- **Reason:** the application tells IX how much it has read, and IX then frees the packets' buffers. IX takes the packets it joins after a loss for one buffer with the length of the first one, and frees all of them when the first one has been read. And it forgets a report that covers only a part of a packet.
- **Change:** none in IX. Our socket layer adds up what the application reads and tells IX when nothing that arrived is left unread.
- **Test:** a simulated client and the real TCP code of IX, in one program, not over a network card. We lost the first of three packets and sent it again, then read them one by one. Then we read 64 KiB in pieces of 4 KiB, as the web server (h2o) does, and 1,000 small requests in two parts each.

  | | Each read reported | Reported when all is read |
  |---|---|---|
  | Buffers freed before they were read, after the loss | 2 of 2 | 0 of 2 |
  | Buffers lost, 64 KiB in pieces of 4 KiB | 13 of 46 | 0 of 46 |
  | Buffers lost, small requests in two parts | 1,000 of 1,000 | 0 of 1,000 |

- **Side effect:** the client may send more only when the server has read everything that is waiting. A client that has filled the 2.85 MiB waits until then. In a test over three full windows it went on each time, and all bytes were right.
- **Upstream:** not fixed.
- **Commit:** [7c745a0](https://github.com/rhea-io/stackbench/commit/7c745a05d)

## Integration

### I1 · Build IX as a C library
- **Reason:** IX ships as a program of its own that loads the application; our applications link a library, against the DPDK that all stacks share (26.03).
- **Change:** build files of our own. As the authors do, we compile with `-O3`; assertions are off, as for every stack.
- **Commit:** [6c7a131](https://github.com/rhea-io/stackbench/commit/6c7a13184)

### I2 · Run IX inside the application, without a kernel module
- **Reason:** IX needs Dune, a kernel module that doesn't exist for today's Linux.
- **Change:** start IX in the application's own process and call it directly. IX no longer sleeps for up to 10 ms when nothing arrives, because our applications ask for events without waiting.
- **Commit:** [f7c6b11](https://github.com/rhea-io/stackbench/commit/f7c6b1142)

### I3 · Map large memory pages directly
- **Reason:** IX maps its memory through Dune.
- **Change:** ask Linux for the same pages at the same addresses.
- **Commit:** [8c73178](https://github.com/rhea-io/stackbench/commit/8c731784b)

### I4 · Drive the network card through DPDK
- **Reason:** the authors wrote drivers for two families of Intel cards; ours is an NVIDIA ConnectX.
- **Change:** use DPDK's drivers and packet buffers instead, in the authors' numbers and sizes. As on all stacks, the card has 1,024 slots each way and doesn't merge packets. As the authors do, we drop packets with a bad checksum and spread TCP and UDP over the processors by address and port.
- **Corrected later:** the change also dropped IX's own answer to a client that closes first; the client waited for its end and IX kept the connection for good. IX sends the authors' reset again. Our first measurements (commit [063a276](https://github.com/rhea-io/stackbench/commit/063a276c4)) were made with this fault: none of the 256 connections, or of SPDK's 24, got its end. It acts only once a client closes.
- **Test:** `client_close`: 24 clients close after a request, and each gets one reset at the number it expects.
- **Commit:** [36d5266](https://github.com/rhea-io/stackbench/commit/36d52660b), [ca554a1](https://github.com/rhea-io/stackbench/commit/ca554a164)

### I5 · Give C applications sockets and `epoll`
- **Reason:** IX has an interface of its own, and its ports stand in a configuration file; our applications open ports while they run and expect socket calls.
- **Change:** open ports at run time, and a layer that offers socket calls and `epoll`. It holds no TCP logic.
- **Commit:** [f2478ff](https://github.com/rhea-io/stackbench/commit/f2478ff82)

## Improvements

None.

## Known faults

Faults of the authors' version that stay in `ix`. We showed them with the simulated client, unless we say otherwise. Each entry says what an application or its client has to do to meet the fault. Our five applications are the key-value stores masstree and memcached, the web server h2o, the DNS server Knot and the storage server SPDK. An ACK is the client's message that data has arrived; it also carries the window, the amount of data the client can still take.

- **F1:** after a loss, IX frees data that hasn't been read, and it loses buffers that are read in parts. *Met when* an application reports each read to IX, while more data waits or a packet is only partly read. Our side avoids both (A1).
- **F2:** when a client's window is closed, or smaller than one packet, IX stops sending and never asks whether it has opened again. The connection can then stand still for good. *Met when* the one ACK that opens the window is lost: masstree, memcached, h2o and Knot with hundreds of open requests on a connection; SPDK only after about 40 small answers before the first read, in a simulation.
- **F2a:** IX can overlook an ACK that only opens the client's window, and then sends nothing more until the client has sent two more packets. It compares the window in units of 1,024 bytes with a number of bytes. *Met when* exactly 1,024 bytes are left of the window, all data is acknowledged, and the client opens the window to at most 1 MiB and has no more to send: masstree, memcached, h2o and Knot with hundreds of open requests on a connection; SPDK only after about 40 small answers before the first read, in a simulation. In the one Run we made, SPDK's 24 connections all went on, and the slowest answer took 11.6 ms.
- **F3:** connections that are never fully opened stay for ever. *Met when* a client sends the first packet of a connection and never answers IX's reply. An attempt to connect to a machine that doesn't answer never ends either; our applications don't connect.
- **F4:** each newly sent packet restarts the timer that resends a lost one, so it never fires while a server keeps sending on a connection. *Met when* a packet is lost, three repeated ACKs don't report it, and further answers follow on the same connection. All five applications can meet it.
- **F5:** the first packet of a connection offers a window of 40,960 bytes instead of 65,535. *Met by* every client, but it only matters to one that sends more than that before IX's first ACK.
- **F6:** a client that connects to a port nobody listens on gets no refusal while the server listens on another one; it waits until it gives up. *Met when* a client uses a wrong port.
- **F7:** new data can be attached to a packet that is being sent again. The client then gets wrong bytes, or some are missing, or the connection stands still. *Met when* a packet is lost while the client's window is too small for sending it again at once: masstree, memcached, h2o and Knot with hundreds of open requests on a connection; SPDK only after about 40 small answers before the first read, in a simulation. Our own Runs wouldn't show it: our client doesn't compare what it gets, and SPDK's storage throws writes away.
- **F8:** a timer that is set while IX works through its timers can be lost, one of more than 268 s is written outside its table, and timers of no connection group read outside another. *Met by* every application, as each connection's timers are there: after an ordinary lost packet the connection can stand still for good (6 of 150 in a simulation of SPDK). The long timer takes a client that answers nothing until the seventh retry.
- **F9:** a failed attempt to connect loses a port and memory, and can end the program. *Met when* an application opens connections itself; ours don't.
- **F10:** when no packet buffer is free, IX loses an ACK it owes, and an arriving packet ends the program. *Met when* all 786,432 buffers are taken at once.
- **F11:** an application can't close only its sending side. *Met when* it calls `shutdown()` and goes on reading; none of ours does.
- A client that doesn't offer window scaling reads a wrong window, which can be 0 though there is room. *Met by* a client without this option; Linux and our client always offer it.

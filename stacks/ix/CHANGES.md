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

Faults of the authors' version that stay in `ix`. We showed each one with the simulated client.

- **F1:** after a loss, IX frees data that hasn't been read, and it loses buffers that are read in parts. Our side avoids both (A1).
- **F2:** when a client's receive window is closed, or smaller than one packet, IX stops sending and never asks whether it has opened again. If the client's message about that is lost, the connection stands still for good.
- **F3:** connections that are never fully opened stay for ever, and so does an attempt to connect to a machine that doesn't answer.
- **F4:** each newly sent packet restarts the timer that resends a lost one. While a server keeps sending on a connection, that timer never fires.
- **F5:** the first packet of a connection offers a receive window of 40,960 bytes instead of 65,535.
- **F6:** a client that connects to a port nobody listens on gets no refusal while the server listens on another one; it waits until it gives up.
- **F7:** a new reply can be attached to an older one that is being sent again. The client then gets wrong bytes, or some are missing. It takes a loss and a window too small for sending the old packet at once.
- **F8:** a timer that is set while IX works through its timers can be lost, and timers of no connection group read memory outside a table.
- **F9:** a failed attempt to connect loses a port and memory, and can end the program. Servers don't connect.
- **F10:** when no buffer is free, IX loses a pending acknowledgement, and an arriving packet ends the program. The pool of 786,432 buffers has to be empty for that.
- **F11:** IX closes every connection with a reset instead of a normal end, and can't close only its sending side.
- A client that doesn't offer window scaling reads a wrong receive window, which can be 0 though there is room. Linux always offers it.

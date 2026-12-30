# Our settings for Linux

`linux` uses the host kernel's network stack. We neither patch the kernel nor pin its version. The server whose settings we recorded in [14d78c7](https://github.com/rhea-io/stackbench/commit/14d78c7c091c073e475237c516ce1bfb039fe622) ran Ubuntu kernel 6.8.0-149. This page compares those settings with Ubuntu's defaults.

| | Setting | On our server | Commit or date |
|---|---|---|---|
| **Set by the launcher** | | | |
| L1 | TCP buffers of the four small applications | 64 KiB to send, 128 KiB to receive | [7b05ca7](https://github.com/rhea-io/stackbench/commit/7b05ca7d584404ae17fe7a7d708a2a65a94a3a62) |
| L2 | Largest buffers that the storage server (SPDK) can get | 32 MiB each way | [dac3536](https://github.com/rhea-io/stackbench/commit/dac35366fc0a139ff6f35f22586593cab518aa22) |
| L3 | CPUs of the application's threads | one fixed CPU for each | [9390869](https://github.com/rhea-io/stackbench/commit/9390869f5e48f0f38c5d326e73ea72d8c4c5c9a8), [82641e7](https://github.com/rhea-io/stackbench/commit/82641e7c006d2cecd28c873484194f45a4a5d3a5) |
| **Set on the test bed** | | | |
| T1 | Clock of the cores | 2.4 GHz, turbo off | 28 November 2026 |
| T2 | Clock of the uncore | 2.7 GHz | 28 November 2026 |
| T3 | Idle states of the CPU | only POLL and C1 | 28 November 2026 |
| T4 | The application's CPU | near the network card, not CPU 0, sibling thread idle | 28 November 2026 |
| T5 | Receive queues of the card | one, its interrupt on the application's CPU | 28 November 2026 |
| T6 | The card's queues between runs | rebuilt before each run | |
| T7 | Interrupts of other devices | not on the application's CPU | 27 December 2026 |
| T8 | Clearing memory at each allocation | off (`init_on_alloc=0`) | 14 December 2026 |
| T9 | Pause frames | off on both hosts | 28 December 2026 |
| T10 | Huge pages | reserved for other stacks | |

## Set by the launcher

The launcher ([`launch/`](../../launch)) names these values for each application, and the program that runs the measurements sets them. The applications' own settings aren't listed here; they are in the launcher too.

### L1 · TCP buffers of the four small applications
- **Setting:** `net.ipv4.tcp_wmem` is `4096 65536 65536` and `net.ipv4.tcp_rmem` is `4096 131072 131072`. This holds for the key-value stores masstree and memcached, the web server h2o and the name server Knot.
- **Without it:** a connection starts with 16 KiB to send and 128 KiB to receive, and Linux lets both grow.
- **Reason:** the stacks should have the same buffers, so that the four applications can be compared.
- **What fits in:** at first, half of the receive buffer is window, 64 KiB. The rest is for the kernel's own bookkeeping. Both limits count the kernel's memory, not the application's bytes, so they aren't exact.
- **Commit:** [7b05ca7](https://github.com/rhea-io/stackbench/commit/7b05ca7d584404ae17fe7a7d708a2a65a94a3a62)

### L2 · Largest buffers that the storage server (SPDK) can get
- **Setting:** `net.core.rmem_max` and `net.core.wmem_max` are 32 MiB. The two limits of L1 stay as Ubuntu has them.
- **Reason:** SPDK asks for buffers of a fixed size, for which our rule is 32 MiB on every stack. The kernel then no longer lets them grow, and cuts the request to these two limits. With the kernel's own 208 KiB, a connection had a window of 208 KiB.
- **Commit:** [dac3536](https://github.com/rhea-io/stackbench/commit/dac35366fc0a139ff6f35f22586593cab518aa22)

### L3 · CPUs of the application's threads
- **Setting:** the application runs only on the CPUs meant for it. With more than one thread, masstree, h2o and SPDK bind each thread to a CPU of its own. memcached and Knot have no option for that, so the launcher starts them with one thread only.
- **Reason:** otherwise the kernel would move the threads from one CPU to another.
- **Commits:** [9390869](https://github.com/rhea-io/stackbench/commit/9390869f5e48f0f38c5d326e73ea72d8c4c5c9a8) (masstree), [82641e7](https://github.com/rhea-io/stackbench/commit/82641e7c006d2cecd28c873484194f45a4a5d3a5) (memcached), [3e7f4b1](https://github.com/rhea-io/stackbench/commit/3e7f4b117f1d8e64c64510c3cc5e402d16c85897) (h2o), [b646f12](https://github.com/rhea-io/stackbench/commit/b646f127fbd2b39d650dca77398ddce49a0e9c1a) (SPDK), [2a7e075](https://github.com/rhea-io/stackbench/commit/2a7e075d77f39977c839d3cdd80280671e99d75e) (Knot)

## Set on the test bed

These settings aren't made by code in this repository. T1 to T5 are rules for every machine we measure on, since 28 November 2026.

### T1 · Clock of the cores
- **Setting:** the cores run at the CPU's base frequency, 2.4 GHz here. Turbo is off. The governor is `performance`, which the fixed clock needs.
- **Reason:** the clock is the same in every run. A stack on one CPU would also gain more from turbo than one on several.

### T2 · Clock of the uncore
- **Setting:** the uncore, the part of the CPU outside its cores, runs at the top of its stock range and never beyond: 2.7 GHz here.
- **Reason:** the clock is the same in every run.

### T3 · Idle states of the CPU
- **Setting:** the deep idle states are off. POLL and C1 are kept.
- **Reason:** the clock of T1 stays at its base only because these states are off. With them allowed, the CPU ran at 90 % of its base clock while awake.
- **Side effect:** it makes `linux` look better. The median (p50) is about 6 % lower than with the deep states allowed, and p99 is lower by about 3 % or more. Stacks that poll never sleep, so it doesn't touch them. We measured masstree with 45,000 requests per second, two starts each:

  | | Deep states allowed | Only POLL and C1 |
  |---|---|---|
  | p50 | 104.4 and 104.9 us | 98.1 us |
  | p99 | 1,010 and 1,013 us | 964 and 983 us |

### T4 · The application's CPU
- **Setting:** the application gets the first core near the network card that isn't CPU 0. The core's second hardware thread, its sibling, stays idle.
- **Reason:** CPU 0 has the timers, the kernel threads without a fixed CPU and other interrupts.

### T5 · Receive queues of the card
- **Setting:** the card has one receive queue, and its interrupt goes to the application's CPU. RFS and accelerated RFS are off. This holds for the stacks that use the kernel's driver.
- **Reason:** the server has one CPU for the application. Ubuntu would spread 20 queues over all CPUs. RFS and accelerated RFS are off because with one queue there is nothing to steer.

### T6 · The card's queues between runs
- **Setting:** the queues are rebuilt before each run.
- **Reason:** this drops what the adaptive interrupts have learned in the last run.

### T7 · Interrupts of other devices
- **Setting:** they are kept off the application's CPU.
- **Reason:** nothing of other devices may run on the CPU that we measure. They once took so much of it that the application had it for less than the 99 % of the time that our rule asks for.

### T8 · Clearing memory at each allocation
- **Setting:** with `init_on_alloc=0`, the kernel doesn't clear memory at each allocation. All other hardening of Ubuntu's stays on, the mitigations for CPU faults included.
- **Reason:** no reason was written down.

### T9 · Pause frames
- **Setting:** they are off on the ports of both hosts.
- **Reason:** with them, a full card would tell the sender to wait. A lost frame would turn into a delay, and our loss counters wouldn't show it.

### T10 · Huge pages
- **Setting:** some memory is reserved as huge pages.
- **Reason:** other stacks need them. The kernel's stack doesn't use them. One application does: the storage server (SPDK) keeps its own memory in them, also on `linux`.

## As Ubuntu has it

- **Network card:** adaptive interrupts, rings of 1,024, and TSO, GSO and GRO. The flags `rx_striding_rq` and `rx_no_csum_complete` are both off on this card.
- **TCP:** `cubic` and time stamps.
- **Queue discipline:** `mq` with `fq_codel`.
- **Socket limits:** all but those in L1 and L2. The limit for connections that wait to be accepted (`net.core.somaxconn`) is 4,096. If a load has more connections than the application lets wait, the launcher refuses to start, because all of them could come at once.
- **Not in use:** busy polling and RFS.

Until 28 December 2026, four of these differed from Ubuntu's without a reason (`rx_striding_rq` on, `rx_no_csum_complete` on, a single `fq_codel`, larger socket limits); they went back, so figures from before don't compare with later ones.

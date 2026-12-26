# Licenses

StackBench is a multi-license repository. **Every embedded codebase keeps its original license, and our changes to it
are under that same license.** This holds for a whole tree, for a patch, and for a single file copied or derived from
another project, wherever it lies.

Our own code is under the MIT license ([LICENSE](LICENSE)): `frameworks/`, `tests/`, `deps/`, `stacks/ntcp`,
`stacks/rdma`, the engines, clients and native code we wrote under `benchmarks/`, the Nix files, and the new files we
added inside the embedded trees. A file that began as a copy of an upstream file isn't ours: it keeps that file's license. The tables
below take precedence, and a file with its own `SPDX-License-Identifier` or license header is under what that line says.

**Exception: don't edit `stacks/seastar/include/seastar/http/retry_strategy.hh` and
`stacks/seastar/src/http/retry_strategy.cc`.** They are not open source but under the ScyllaDB Source Available License
1.0 ([text](LICENSES/ScyllaDB-Source-Available-1.0.md)), which limits their use and makes every modified version the
property of ScyllaDB. They are here byte for byte as Seastar ships them.

**Have the licenses checked before you publish binaries:** this repository holds source only, and a built program can
combine licenses that conflict: HAProxy or Knot DNS (GPL-2.0-or-later) with an Apache-2.0 stack (by the FSF's reading
only under GPL-3.0), a GPL program with F-Stack's BSD-4-Clause files, any program with Seastar's two ScyllaDB files.

StackBench has modified the embedded trees below, except where the last column says "none", from the date it gives until
now. Each `upstream.json` records the original revision, `nix build .#tests.upstream.<component>` lists every file we
changed or added against it, and the Git history holds the date of each change. Under Apache-2.0, GPL-2.0 and LGPL-2.1
each changed file says so itself, except two that have no comment to say it in: `stacks/seastar/.gitignore` (one line
dropped) and `benchmarks/haproxy/upstream/.gitattributes` (two lines dropped). Our changes to HAProxy, Knot DNS and
Manticore Search were patches until 2026-12-21, when they went into the trees.

## Embedded codebases

| Directory | Project | License (SPDX) | License text | Our changes since |
|---|---|---|---|---|
| `stacks/caladan` | Caladan | Apache-2.0 | `LICENSE` | 2026-10-06 |
| `stacks/demikernel` | Demikernel | MIT | `LICENSE.txt`, `NOTICE.md` | 2026-10-12 |
| `stacks/fstack` | F-Stack, with DPDK, FreeBSD, nginx and Redis | BSD-2-Clause; parts below | `LICENSE` | 2026-10-12 |
| `stacks/gvisor/upstream`, `stacks/gvisor/vendor/gvisor.dev` | gVisor | Apache-2.0 | `LICENSE`, `AUTHORS` | 2026-10-16 |
| `stacks/iip` | iip-dpdk | Apache-2.0 | `LICENSE` | 2026-10-10 |
| `stacks/iip/iip` | iip | Apache-2.0 | `LICENSE` | 2026-10-10 |
| `stacks/ix` | IX | MIT | `LICENSE` | 2025-11-29 |
| `stacks/mtcp` | mTCP | BSD-3-Clause | `license/mtcp.COPYING` | 2025-11-29 |
| `stacks/seastar` | Seastar | Apache-2.0 | `LICENSE`, `NOTICE` | 2026-10-09 |
| `stacks/tas` | TAS | MIT | `LICENSE` | 2025-11-29 |
| `stacks/vpp` | FD.io VPP | Apache-2.0 | `LICENSE` | 2026-10-10 |
| `benchmarks/h2o` | H2O | MIT | `LICENSE` | 2026-10-05 |
| `benchmarks/haproxy/upstream` | HAProxy | GPL-2.0-or-later with an exception for OpenSSL; most headers LGPL-2.1-only | `LICENSE`, `doc/gpl.txt`, `doc/lgpl.txt` | 2026-11-03 |
| `benchmarks/knot/upstream` | Knot DNS | GPL-2.0-or-later | `COPYING` | 2026-10-29 |
| `benchmarks/manticore/upstream` | Manticore Search | GPL-3.0-or-later | `LICENSE` | 2026-11-08 |
| `benchmarks/manticore/upstream/mcl` | Manticore Columnar Library | Apache-2.0 | `LICENSE`, `NOTICE` | none |
| `benchmarks/masstree` | Masstree | MIT-Click | `LICENSE` | 2025-11-29 |
| `benchmarks/memcached` | memcached | BSD-3-Clause | `LICENSE` | 2026-04-13 |
| `benchmarks/spdk/upstream` | SPDK | BSD-3-Clause | `LICENSE`, `licenses/` | 2026-10-05 |
| `benchmarks/spdk/upstream/isa-l` | ISA-L | BSD-3-Clause | `LICENSE` | none |

## Parts under another license than the tree around them

Paths are relative to the tree. Permissive single files that carry their full license in their own header are left out,
and so are our own new files, which are MIT.

| Tree | Part | License (SPDX) |
|---|---|---|
| `stacks/caladan` | `ksched/` (Linux kernel module) | `MODULE_LICENSE("GPL")`, no version named |
| | `iokernel/directpath/mlx5_ifc.h` | GPL-2.0-only OR Linux-OpenIB |
| | `base/list.c`, `inc/base/list.h` (CCAN) | MIT |
| | `apps/stream/stream.cc` | its own notice |
| | `apps/streamcluster/` (PARSEC; we don't build it) | none stated: "Copyright (C) 2008 Princeton University, All rights reserved" |
| `stacks/fstack` | `dpdk/` | BSD-3-Clause; `dpdk/kernel/` GPL-2.0; see `dpdk/license/` |
| | `freebsd/` | BSD-2-Clause, BSD-3-Clause, BSD-4-Clause and others, per file |
| | `freebsd/contrib/openzfs/` | CDDL-1.0; Linux parts GPL-2.0-or-later |
| | `freebsd/contrib/device-tree/` | GPL-2.0, in part OR BSD-2-Clause or MIT, per file |
| | `freebsd/contrib/dev/*/` (firmware) | the vendor's `LICENSE` in each directory |
| | `freebsd/contrib/zstd/` | BSD-3-Clause OR GPL-2.0-only |
| | `adapter/micro_thread/` | GPL-2.0-only |
| | `app/nginx-1.28.0/`, `app/redis-6.2.6/` | BSD-2-Clause; BSD-3-Clause |
| `stacks/gvisor` | `upstream/pkg/sync/`, `vendor/gvisor.dev/gvisor/pkg/sync/`: files that name "the LICENSE file" (from Go) | BSD-3-Clause, text in `upstream/pkg/sync/LICENSE` |
| | `vendor/golang.org/x/{sys,time}/`; `vendor/github.com/google/btree/` | BSD-3-Clause; Apache-2.0 |
| | `bridge/`, `include/` (our C API) | MIT; what `bridge/lifecycle.go` quotes from gVisor's `runsc`: Apache-2.0, notice in the file |
| `stacks/ix` | `dp/lwip/`, `inc/lwip/`, `dp/net/tcp*.c` (lwIP) | MIT AND BSD-3-Clause |
| | `sockets/` (ours, modelled on TAS; seven files from IX) | MIT, with TAS's notice in `sockets/LICENSE` |
| `stacks/mtcp` | `mtcp/tcp_rb_frag_queue.c`, `mtcp/tcp_sb_queue.c`, `mtcp/tcp_stream_queue.c` | BSD-3-Clause AND MIT-Click |
| | `mtcp/libccp/` | ISC, text in `mtcp/libccp/LICENSE.md` |
| `stacks/mtcp`, `stacks/tas` | `deps/cmake/` (our CMake utilities) | MIT |
| | `deps/cmake/test/test-dpdk/main.c` (DPDK's `helloworld`), `deps/cmake/dpdk/patches/` (patch to DPDK) | BSD-3-Clause |
| `stacks/seastar` | `include/seastar/http/mime_types.hh`, `src/http/mime_types.cc` | BSL-1.0, text in `LICENSES/BSL-1.0.txt` |
| | `include/seastar/http/retry_strategy.hh`, `src/http/retry_strategy.cc` | LicenseRef-ScyllaDB-Source-Available-1.0, text in `LICENSES/ScyllaDB-Source-Available-1.0.md`; see the exception above |
| `stacks/vpp` | `extras/bpf/af_xdp.bpf.c` | GPL-2.0-only OR Apache-2.0 |
| | `extras/deprecated/vom/test/vom_test.cpp` | EPL-1.0 |
| | `test/patches/scapy-*/` | as Scapy: GPL-2.0 |
| `benchmarks/h2o` | `deps/`: brotli, mruby, quicly, picotls, neverbleed, yaml and others | MIT |
| | `deps/hiredis/`; `deps/libyrmcds/` | BSD-3-Clause; BSD-2-Clause |
| | `deps/picotls/deps/cifra/`; `deps/picotls/deps/micro-ecc/` | CC0-1.0, single files BSD-3-Clause, CC-BY-4.0 and LGPL-2.1-or-later; BSD-2-Clause |
| | `deps/yaml/` build scripts (Autotools), `deps/yaml/doc/html/` (Doxygen scripts) | GPL-2.0-or-later, GPL-3.0-or-later, with their exceptions |
| `benchmarks/haproxy/upstream` | `addons/51degrees/dummy/{pattern,trie}/`; `addons/51degrees/dummy/v4hash/` | MPL-2.0-no-copyleft-exception; EUPL-1.2 |
| | `addons/wurfl/dummy/` | its own notice |
| | ebtree, cebtree, HPACK, QPACK, mjson, slz; xxhash; `src/systemd.c` | LGPL-2.1-only or MIT; BSD-2-Clause; MIT-0 |
| `benchmarks/knot/upstream` | `src/contrib/*/`, `src/redis/` | per directory, as `distro/pkg/deb/copyright` lists |
| `benchmarks/manticore/upstream` | `api/libsphinxclient/` | LGPL-3.0-or-later |
| | `src/lz4/`; `src/json/cJSON.*`, `src/http/http_parser.*`, `src/farmhash/` | BSD-2-Clause; MIT |
| | `component-licenses/` | texts of further components |
| `benchmarks/masstree` | `clp.c`, `clp.h` | GPL-2.0-only OR MIT-Click |
| `benchmarks/memcached` | `bipbuffer.*`, `itoa_ljust.*` | BSD-3-Clause, `LICENSE.bipbuffer`, `LICENSE.itoa_ljust` |
| | `crc32c.*`, `md5.*`; `murmur3_hash.*`; `xxhash.h` | Zlib; public domain; BSD-2-Clause |
| `benchmarks/spdk/upstream` | `include/spdk/tree.h`, `include/spdk/queue_extras.h`, `lib/util/base64_neon.c` | BSD-2-Clause |
| | `docker/` | Apache-2.0 |

## Patches and copied files

| Path | Follows | License (SPDX) |
|---|---|---|
| `benchmarks/clickhouse/patches` | ClickHouse; in `base/poco`: POCO, Copyright (c) 2005-2006, Applied Informatics Software Engineering GmbH and Contributors | Apache-2.0; BSL-1.0, text in `LICENSES/BSL-1.0.txt` |
| `benchmarks/{manticore,memcached,spdk}/patches`, `benchmarks/h2o/fuzz/gather-data.patch` | the tree they patch | as that tree |
| `deps/libs/dpdk/patches` | DPDK | BSD-3-Clause |
| `frameworks/libevent-mux/libevent-mux.patch` | libevent, Copyright (c) 2000-2007 Niels Provos, 2007-2012 Niels Provos and Nick Mathewson | BSD-3-Clause |
| `frameworks/socket-mux/src/dumpcap.c`, `frameworks/socket-mux/src/pdump.c` | DPDK's `app/dumpcap`, `app/pdump` | BSD-3-Clause |
| `benchmarks/spdk/src/nvmf_main.c`, `benchmarks/spdk/src/nvmf_perf.c`, `benchmarks/spdk/src/userspace_tcp/{userspace_tcp.c,sock_internal.h,sock_kernel.h}` | SPDK | BSD-3-Clause |
| `tests/trace/kernel` | Linux | GPL-2.0-only; files under include/uapi WITH Linux-syscall-note |
| `tests/trace/ebpf/collector.bpf.c` | ours | GPL-2.0-only OR MIT |
| `tests/trace/ebpf/linux_record.bpf.c` | ours | GPL-2.0-only OR MIT |
| `tests/provenance/upstream/linux-v6.12` | Linux | GPL-2.0-only, in part GPL-2.0-or-later |
| `tests/provenance/upstream/*` | the project each directory names | as that tree above; ntcp: MIT |

## Files we added to an embedded tree that keep its license

`tests.upstream.<component>` counts them as added, but they began as copies of the tree's own files, are patches to it,
or hold parts of its code.

| Tree | Files | From |
|---|---|---|
| `stacks/gvisor/upstream` | `pkg/**`; `stackbench/patches/` | generated from gVisor's templates by `stackbench/regenerate.py`; patches to gVisor |
| `stacks/iip` | `tests/rollback/` | patches to iip and iip-dpdk |
| `stacks/ix` | `examples/`, without `CMakeLists.txt` | `apps/` |
| | `ix.conf.client`, `ix.conf.server` | `ix.conf.sample` |
| | `sockets/{log.c,log.h,mem.c,mempool.c,mempool.h,syscall.h,bsyscall.h}` | `libix/`, `dp/core/log.c`, `inc/ix/log.h` |
| `stacks/mtcp` | `mtcp/`, without `mtcp/CMakeLists.txt`, `mtcp/mtcp_signal.h`, `mtcp/equal_flow_tp.c` and `mtcp/include/equal_flow_tp.h` | upstream's `mtcp/src/`, moved |
| | `config/mtcp_ll.conf`, `config/mtcp_ss.conf` | `config/sample_mtcp.conf` |
| `stacks/vpp` | `src/svm/timedwait.h`, `tests/svm_fifo_peek.c` | `src/svm/queue.c`; `src/plugins/unittest/svm_fifo_test.c` |
| `benchmarks/h2o` | `lib/common/socket/evloop/socket_mux.c.h` | `lib/common/socket/evloop/epoll.c.h` |
| `benchmarks/haproxy/upstream` | `src/ev_mux.c` | `src/ev_epoll.c` (GPL-2.0-or-later) |

## Crates that `stacks/rdma` builds with

Cargo fetches them at the versions of `stacks/rdma/Cargo.lock`; this repository holds none of them. The licenses are
what each crate's own `Cargo.toml` states.

| Crates | License (SPDX) | Used |
|---|---|---|
| `xylem-rdma` (from `github.com/minhuw/xylem`), `itoa`, `libc`, `serde`, `serde_core`, `serde_json` | MIT OR Apache-2.0 | linked |
| `memchr` | Unlicense OR MIT | linked |
| `zmij` | MIT | linked |
| `cc`, `find-msvc-tools`, `pkg-config`, `proc-macro2`, `quote`, `serde_derive`, `shlex`, `syn` | MIT OR Apache-2.0 | only while building |
| `unicode-ident` | (MIT OR Apache-2.0) AND Unicode-3.0 | only while building |

Full texts not named above: BSD-3-Clause in `stacks/fstack/dpdk/license/bsd-3-clause.txt`, GPL-2.0 in
`stacks/fstack/dpdk/license/gpl-2.0.txt`.

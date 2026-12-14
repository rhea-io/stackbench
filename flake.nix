{
  description = "Stackbench - Network stack benchmarking monorepo";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/1c8ba8d3f7634acac4a2094eef7c32ad9106532c";
    flake-utils.url = "github:numtide/flake-utils";

    # ntcp's source, Rust toolchain and DPDK recipe, with ntcp's own nixpkgs.
    ntcp.url = "github:minhuw/ntcp/f208e91a779e1143d8c20f64659da149a92d7431";
    # Python packaging
    pyproject-nix = {
      url = "github:pyproject-nix/pyproject.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    uv2nix = {
      url = "github:pyproject-nix/uv2nix";
      inputs.pyproject-nix.follows = "pyproject-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    pyproject-build-systems = {
      url = "github:pyproject-nix/build-system-pkgs";
      inputs.pyproject-nix.follows = "pyproject-nix";
      inputs.uv2nix.follows = "uv2nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # xylem, the latency measurement tool of the live tests' measure mode, with
    # its own nixpkgs and Rust toolchain; its ntcp input is stackbench's.
    xylem = {
      url = "github:minhuw/xylem/f1d056f50734998dad486461af4d00fda7e358db";
      inputs.ntcp.follows = "ntcp";
    };
  };

  outputs = { self, nixpkgs, flake-utils, ntcp, pyproject-nix, uv2nix, pyproject-build-systems, xylem }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};

        # ntcp of a debugInfo set: libs.native.rustflags (the shim's RUSTFLAGS) carry the
        # line tables. Not the Cargo profile's debug level: Cargo hashes that into -C
        # metadata (crate disambiguators, so symbol names and the fat-LTO object's
        # function order) and sets DEBUG, for which cc-rs builds ntcp-io-dpdk's shim.c
        # with frame pointers. RUSTFLAGS reach the target's crates only and stay out of
        # the hash; the status file's "build" still reports Cargo's profile (debug false).
        ntcpLineTables = stack: stack // {
          makeNtcp = options:
            let shim = stack.makeNtcp options; in
            assert pkgs.lib.assertMsg (shim.CARGO_PROFILE_RELEASE_DEBUG == "0")
              "benchmarks-symbols: ntcp's line tables are for Release only";
            shim.overrideAttrs (old: {
              postBuild = old.postBuild + ''
                $AR p "$archive" "$(cat rust-objects)" > lto.o
                $READELF -S -W lto.o | grep -q ' \.debug_info ' || { echo "the fat-LTO object has no debug info" >&2; exit 1; }
                rm lto.o
              '';
              passthru = old.passthru // {
                stackbenchBuild = old.passthru.stackbenchBuild // {
                  debug = true;
                  source = old.passthru.stackbenchBuild.source + ", RUSTFLAGS=${shim.RUSTFLAGS}, unstripped (flake.nix benchmarks-symbols)";
                };
              };
            });
        };

        demikernelOf = libs: import ./stacks/demikernel { inherit pkgs libs; };
        # demikernel of a debugInfo set. Its rustc (1.70 nightly) predates
        # debuginfo=line-tables-only (1.71), so the debug build takes debuginfo=1 (line
        # tables and function scopes). Its release profile aborts on panic, so its Rust
        # functions have no unwind tables, and with debug info LLVM writes their CFI into
        # .eh_frame (the module's CFI section, as other functions need unwinding): .text
        # keeps its addresses but every section after .eh_frame moves. The library is
        # therefore the measured build's, byte for byte, plus the debug build's .debug_*
        # sections: their line and inline information is about the same instructions at
        # the same addresses (only RIP displacements into the moved data differ); their
        # addresses of static data are not the library's. Its RUNPATH names the twin's
        # DPDK (a store path of the same length).
        demikernelWithDebugInfo = measured: debug: debug // {
          makeDemikernel = options:
            let
              m = measured.makeDemikernel options;
              d = debug.makeDemikernel options;
            in
            assert pkgs.lib.assertMsg (builtins.stringLength "${m.dpdk}" == builtins.stringLength "${d.dpdk}")
              "benchmarks-symbols: demikernel's DPDK store paths differ in length";
            pkgs.runCommand d.name
              {
                nativeBuildInputs = [ pkgs.binutils-unwrapped pkgs.python3 ];
                passthru = d.passthru;
              } ''
              cp -r ${d} $out
              chmod -R u+w $out
              substituteInPlace $out/lib/pkgconfig/demikernel.pc --replace-fail ${d} $out
              lib=$out/lib/libdemikernel.so
              cp --no-preserve=mode ${m}/lib/libdemikernel.so $lib
              python3 -I - "$lib" ${m.dpdk} ${d.dpdk} <<'PY'
              import sys
              path, old, new = sys.argv[1], sys.argv[2].encode(), sys.argv[3].encode()
              data = open(path, "rb").read()
              assert data.count(old) >= 1, "the measured library does not name its DPDK"
              open(path, "wb").write(data.replace(old, new))
              PY
              args=()
              for section in $(readelf -SW ${d}/lib/libdemikernel.so | sed -nE 's/^ *\[ *[0-9]+\] (\.debug_[a-z_]+) .*/\1/p'); do
                objcopy --dump-section "$section=$section.bin" ${d}/lib/libdemikernel.so scratch.so
                args+=(--add-section "$section=$section.bin")
              done
              [ ''${#args[@]} -gt 0 ] || { echo "the debug build has no debug sections" >&2; exit 1; }
              objcopy "''${args[@]}" $lib
              readelf -SW $lib | grep -q ' \.debug_line ' || { echo "no line tables in $lib" >&2; exit 1; }
            '';
        };

        # The libs (shared utilities: DPDK, stdenv selection, etc.) and network stacks of
        # one CPU (`machine`, deps/libs; null: the build host's). `debugInfo` (deps/libs):
        # every compile adds debug info and nothing is stripped; `symbols` is the set's
        # debugInfo twin (null in the twin itself).
        stacksFor = machine: debugInfo:
          let
            libs = import ./deps/libs { inherit pkgs machine debugInfo; };
            ntcpOf = import ./stacks/ntcp { inherit pkgs libs ntcp; };
          in
          {
            inherit libs;
            # Every benchmark links its C++ library, built for the same CPU.
            evalsync = import ./frameworks/evalsync {
              inherit pkgs pyproject-nix uv2nix pyproject-build-systems;
              stdenv = libs.native.stdenv pkgs.stdenv;
            };
            ix = import ./stacks/ix { inherit pkgs libs; };
            mtcp = import ./stacks/mtcp { inherit pkgs libs; };
            tas = import ./stacks/tas { inherit pkgs libs; };
            caladan = import ./stacks/caladan { inherit pkgs libs; };
            seastar = import ./stacks/seastar { inherit pkgs libs; };
            iip = import ./stacks/iip { inherit pkgs libs; };
            vpp = import ./stacks/vpp { inherit pkgs libs; };
            fstack = import ./stacks/fstack { inherit pkgs libs; };
            gvisor = import ./stacks/gvisor { inherit pkgs libs; };
            demikernel =
              if debugInfo then
                demikernelWithDebugInfo (stacksFor machine false).demikernel
                  (demikernelOf (libs // {
                    native = libs.native // {
                      rustflags = builtins.replaceStrings [ "debuginfo=line-tables-only" ] [ "debuginfo=1" ] libs.native.rustflags;
                    };
                  }))
              else demikernelOf libs;
            ntcpStack = if debugInfo then ntcpLineTables ntcpOf else ntcpOf;
            symbols = if debugInfo then null else stacksFor machine true;
          };
        native = stacksFor null false;
        inherit (native) libs evalsync ix mtcp tas caladan seastar iip vpp fstack gvisor demikernel ntcpStack;

        # Everything a run builds, of one build type (libs.buildType: the run's
        # one switch, tests/run.py --build-type): the stacks, frameworks,
        # benchmarks and the live test framework, of one CPU's stacks (stacksFor).
        tree = { libs, evalsync, ix, mtcp, tas, caladan, seastar, iip, vpp, fstack, gvisor, demikernel, ntcpStack, symbols }: build_type:
          let
            # Independent network interfaces share only executor support.
            stack-executor = import ./frameworks/stack-executor { inherit pkgs libs caladan seastar fstack demikernel build_type; };
            socket-mux = import ./frameworks/socket-mux {
              inherit pkgs libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor stack-executor build_type;
              ntcp = ntcpStack;
            };
            libevent-mux = import ./frameworks/libevent-mux {
              inherit pkgs libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor stack-executor build_type;
              ntcp = ntcpStack;
            };

            # Benchmarks
            masstree = import ./benchmarks/masstree { inherit pkgs libs evalsync socket-mux build_type; };
            masstree-trace = {
              linux = masstree.makeMasstree { backend = "linux"; latency_trace = true; };
              gvisor = masstree.makeMasstree { backend = "gvisor"; latency_trace = true; };
              ntcp = masstree.makeMasstree { backend = "ntcp"; latency_trace = true; };
              caladan = masstree.makeMasstree { backend = "caladan"; latency_trace = true; };
              epoll_uring = masstree.makeMasstree { backend = "epoll_uring"; latency_trace = true; };
              seastar = masstree.makeMasstree { backend = "seastar"; latency_trace = true; };
              fstack = masstree.makeMasstree { backend = "fstack"; latency_trace = true; };
              mtcp = masstree.makeMasstree { backend = "mtcp"; latency_trace = true; };
              iip = masstree.makeMasstree { backend = "iip"; latency_trace = true; };
              demikernel = masstree.makeMasstree { backend = "demikernel"; latency_trace = true; };
              ix = masstree.makeMasstree { backend = "ix"; latency_trace = true; };
              tas = masstree.makeMasstree { backend = "tas"; latency_trace = true; };
              vpp = masstree.makeMasstree { backend = "vpp"; latency_trace = true; };
              make = args: masstree.makeMasstree (args // { latency_trace = true; });
            };
            benchmarks-trace = {
              masstree = masstree-trace;
            };
            # Masstree of the twin set (stacksFor's symbols): every layer of the server
            # (mtd, socket-mux, stack-executor, the stack's library and daemons, DPDK with
            # its mlx5 PMD, jemalloc, Rust and Go code) built as this tree's, plus debug info
            # (C/C++: the compiler wrapper's -g; Rust: RUSTFLAGS -C debuginfo=line-tables-only;
            # Go: its DWARF kept), unstripped, for perf's symbol, srcline and inline views.
            # The code is this tree's: no optimisation level, frame pointers, sibling-call or
            # profiling switch differs (call stacks come from LBR, perf record --call-graph
            # lbr, so no frame pointers are needed). The twin is a separate libs, so this
            # tree's sources and derivations do not change.
            symbolsTree = tree symbols build_type;
            benchmarks-symbols.masstree = pkgs.lib.genAttrs
              [ "linux" "gvisor" "ntcp" "caladan" "seastar" "fstack" "mtcp" "iip" "demikernel" "ix" "tas" "vpp" ]
              (backend: symbolsTree.lib.masstree.${backend}.overrideAttrs (old: {
                postFixup = (old.postFixup or "") + ''
                  $READELF -S -W $out/bin/mtd | grep -q ' \.debug_line ' || { echo "mtd has no line tables" >&2; exit 1; }
                '';
              }));
            # SPDK's nvmf_tgt_userspace of the twin set, as masstree's: SPDK, socket-mux, the
            # stack's library and daemons (passthru backendLibs: tas-dp, vpp, iokerneld) and
            # DPDK with line tables. Leaf PCs of a record on the measured build resolve
            # through it only if the code is the same bytes: tests.text-identity compares the
            # executable sections (name, address, size, sha256) of the measured target and
            # the twin's, of every shared object either loads (DT_NEEDED, transitively), and
            # of every ELF of the stack's package and of DPDK (daemons, dlopen'd PMDs).
            # -march=native: both sides must be built on the same host.
            # Its ntcp shim skips its checks (c767): the loopback tests read
            # net.core.{r,w}mem_max from /proc, which some hosts' build sandboxes lack.
            # tests.text-identity shows the code is still the measured build's.
            spdkSymbolsTree = tree
              (symbols // {
                ntcpStack = symbols.ntcpStack // {
                  makeNtcp = options: (symbols.ntcpStack.makeNtcp options).overrideAttrs { doCheck = false; };
                };
              })
              build_type;
            benchmarks-symbols.spdk = pkgs.lib.genAttrs
              [ "ntcp" "linux" "ix" "mtcp" "iip" "seastar" "gvisor" "caladan" "tas" "vpp" ]
              (backend: spdkSymbolsTree.lib.spdk.${backend}.overrideAttrs (final: old: {
                postFixup = (old.postFixup or "") + ''
                  $READELF -S -W $out/bin/nvmf_tgt_userspace | grep -q ' \.debug_line ' || { echo "nvmf_tgt_userspace has no line tables" >&2; exit 1; }
                '';
                passthru = old.passthru // {
                  tests = (old.passthru.tests or { }) // {
                    text-identity = spdkTextIdentity spdk.${backend} final.finalPackage;
                  };
                };
              }));
            # The twin's measured counterpart as attributes, so that a mutant overrides twinApp.
            spdkTextIdentity = measured: twin:
              let
                roots = app: [ app.socketMuxPkgs app.custom_dpdk ]
                  ++ pkgs.lib.optional (pkgs.lib.isDerivation app.backendLibs) app.backendLibs;
              in
              pkgs.runCommand "${twin.name}-text-identity"
                {
                  nativeBuildInputs = [ pkgs.binutils-unwrapped pkgs.python3 ];
                  measuredApp = measured;
                  twinApp = twin;
                  measuredRoots = roots measured;
                  twinRoots = roots twin;
                } ''
                python3 -I ${spdkTextIdentityScript} "$measuredApp" "$twinApp" "$measuredRoots" "$twinRoots" | tee $out
              '';
            spdkTextIdentityScript = pkgs.writeText "spdk-text-identity.py" ''
              import hashlib, os, re, struct, subprocess, sys

              def elf_kind(path):
                  with open(path, "rb") as f:
                      head = f.read(18)
                  if len(head) < 18 or head[:4] != b"\x7fELF":
                      return None
                  assert head[4] == 2 and head[5] == 1, f"{path}: not ELF64 little-endian"
                  return struct.unpack_from("<H", head, 16)[0]

              def exec_sections(path):
                  with open(path, "rb") as f:
                      data = f.read()
                  shoff, = struct.unpack_from("<Q", data, 0x28)
                  shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
                  headers = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
                  strtab = headers[shstrndx]
                  out = []
                  for name, typ, flags, addr, offset, size, *_ in headers:
                      if flags & 0x4 and typ != 8:  # SHF_EXECINSTR, not SHT_NOBITS
                          end = data.index(b"\0", strtab[4] + name)
                          out.append((data[strtab[4] + name:end].decode(), addr, size,
                                      hashlib.sha256(data[offset:offset + size]).hexdigest()))
                  assert any(s[0] == ".text" for s in out), f"{path}: no .text"
                  return out

              def dynamic(path):
                  d = subprocess.run(["readelf", "-d", "-l", "-W", path], check=True, capture_output=True, text=True).stdout
                  needed = re.findall(r"\(NEEDED\)\s+Shared library: \[(.+?)\]", d)
                  dirs = [p for m in re.findall(r"\((?:RUNPATH|RPATH)\)\s+Library r(?:un)?path: \[(.*?)\]", d) for p in m.split(":") if p]
                  interp = re.findall(r"Requesting program interpreter: (.+?)\]", d)
                  return needed, dirs + [os.path.dirname(i) for i in interp]

              def closure(app):
                  # soname -> resolved path, the loader's way (RUNPATH of the object that needs it, then the interpreter's directory)
                  found, todo = {}, [(app, dynamic(app)[1])]
                  while todo:
                      obj, inherited = todo.pop()
                      needed, dirs = dynamic(obj)
                      for name in needed:
                          if name in found:
                              continue
                          hits = [os.path.join(d, name) for d in dirs + inherited if os.path.exists(os.path.join(d, name))]
                          assert hits, f"{obj}: {name} resolves nowhere"
                          found[name] = os.path.realpath(hits[0])
                          todo.append((found[name], inherited))
                  return found

              def tree(root):
                  files = {}
                  for d, _, names in os.walk(root):
                      for n in names:
                          p = os.path.join(d, n)
                          if not os.path.islink(p) and os.path.isfile(p) and elf_kind(p) in (2, 3):  # ET_EXEC, ET_DYN
                              files[os.path.relpath(p, root)] = p
                  return files

              measured_app, twin_app, measured_roots, twin_roots = sys.argv[1], sys.argv[2], sys.argv[3].split(), sys.argv[4].split()
              pairs = [("bin/nvmf_tgt_userspace", f"{measured_app}/bin/nvmf_tgt_userspace", f"{twin_app}/bin/nvmf_tgt_userspace")]
              failures = []
              m, t = closure(pairs[0][1]), closure(pairs[0][2])
              if m.keys() != t.keys():
                  failures.append(f"DT_NEEDED closure differs: measured only {sorted(m.keys() - t.keys())}, twin only {sorted(t.keys() - m.keys())}")
              pairs += [(name, m[name], t[name]) for name in sorted(m.keys() & t.keys())]
              assert len(measured_roots) == len(twin_roots), "the measured and twin builds have different roots"
              for mr, tr in zip(measured_roots, twin_roots):
                  mf, tf = tree(mr), tree(tr)
                  if mf.keys() != tf.keys():
                      failures.append(f"{mr} vs {tr}: ELF files differ: measured only {sorted(mf.keys() - tf.keys())}, twin only {sorted(tf.keys() - mf.keys())}")
                  pairs += [(f"{os.path.basename(mr)[33:]}/{rel}", mf[rel], tf[rel]) for rel in sorted(mf.keys() & tf.keys())]
              seen, compared, shared = set(), 0, 0
              for label, mp, tp in pairs:
                  if (mp, tp) in seen:
                      continue
                  seen.add((mp, tp))
                  if mp == tp:
                      shared += 1
                      continue
                  compared += 1
                  ms, ts = exec_sections(mp), exec_sections(tp)
                  if ms != ts:
                      failures.append(f"{label}: executable sections differ\n  measured {mp}: {ms}\n  twin     {tp}: {ts}")
                  else:
                      text = next(s for s in ms if s[0] == ".text")
                      print(f"same {label} .text {text[3]} ({', '.join(s[0] for s in ms)})")
              print(f"{compared} ELF pairs compared, {shared} shared store files")
              if failures:
                  print("\n".join(failures), file=sys.stderr)
                  sys.exit(1)
            '';
            h2o = import ./benchmarks/h2o { inherit pkgs libs evalsync socket-mux build_type; };
            spdk = import ./benchmarks/spdk { inherit pkgs libs evalsync socket-mux build_type; };
            memcached = import ./benchmarks/memcached { inherit pkgs libs evalsync libevent-mux build_type; };
            knot = import ./benchmarks/knot { inherit pkgs libs evalsync socket-mux build_type; };
            haproxy = import ./benchmarks/haproxy { inherit pkgs libs evalsync socket-mux build_type; };
            tensorflow-serving = import ./benchmarks/tensorflow-serving { inherit pkgs libs evalsync socket-mux build_type; };
            manticore = import ./benchmarks/manticore { inherit pkgs libs evalsync socket-mux build_type; };
            clickhouse = import ./benchmarks/clickhouse { inherit pkgs libs evalsync socket-mux build_type; };

            # Live test framework (NixOS guest, host tools, self-tests)
            tests = import ./tests {
              inherit pkgs evalsync stack-executor benchmarks-trace;
              inherit (nixpkgs.lib) nixosSystem;
              xylem = xylem.packages.${system}.default;
              benchmarks = { inherit knot haproxy tensorflow-serving manticore h2o masstree memcached clickhouse spdk; };
            };

            stackOf = make: { default = make { inherit build_type; }; inherit make; };
            ntcpBuild = ntcpStack.makeBuild { inherit build_type; };
          in
          {
            inherit tests benchmarks-trace benchmarks-symbols;

            stacks = {
              gvisor = stackOf gvisor.makeGvisor;
              ix = stackOf ix.makeIX;
              mtcp = stackOf mtcp.makeMTCP // { inherit (mtcp) tests; };
              tas = stackOf tas.makeTAS;
              caladan = stackOf caladan.makeCaladan;
              seastar = stackOf seastar.makeSeastar;
              iip = stackOf iip.makeIIP;
              vpp = stackOf vpp.makeVPP;
              fstack = stackOf fstack.makeFStack;
              demikernel = stackOf demikernel.makeDemikernel;
              # the shim and ntcp's DPDK example of the type
              ntcp = { default = ntcpBuild.shim; make = ntcpStack.makeNtcp; } // builtins.removeAttrs ntcpBuild [ "shim" ];
            };

            frameworks = {
              evalsync = evalsync.combined;
              stack-executor = {
                inherit (stack-executor) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp;
                make = stack-executor.makeStackExecutor;
              };
              libevent-mux = {
                inherit (libevent-mux) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp;
                make = libevent-mux.makeLibeventMux;
              };
              socket-mux = {
                inherit (socket-mux) default gvisor ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp linux lyco epoll_uring;
                make = socket-mux.makeSocketMux;
              };
            };

            benchmarks = {
              haproxy = {
                inherit (haproxy) default linux gvisor tas vpp fstack seastar mtcp ix demikernel caladan ntcp stock source tests;
                make = haproxy.makeHaproxy;
              };
              knot = {
                inherit (knot) default linux ix mtcp tas caladan seastar vpp iip fstack demikernel gvisor ntcp tests;
                make = knot.makeKnot;
              };
              clickhouse = {
                inherit (clickhouse) default linux ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor ntcp source;
                stock = clickhouse.stockReference;
                make = clickhouse.makeClickHouse;
              };
              inherit tensorflow-serving manticore;
              masstree = {
                inherit (masstree) default gvisor ix mtcp tas caladan seastar vpp iip fstack demikernel linux ntcp ntcp-rx-poll-window lyco epoll_uring;
                make = masstree.makeMasstree;
              };
              h2o = {
                inherit (h2o) default gvisor caladan seastar vpp iip fstack demikernel linux ix mtcp tas ntcp lyco;
                make = h2o.makeH2O;
              };
              spdk = {
                inherit (spdk) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp lyco;
                make = spdk.makeSpdk;
              };
              memcached = {
                inherit (memcached) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp;
                make = memcached.makeMemcached;
              };
            };

            lib = {
              inherit stack-executor socket-mux libevent-mux masstree h2o spdk memcached clickhouse knot haproxy;
            };
          };

        # The release tree is the flake's own; buildTypes.<name> is each type's.
        trees = builtins.mapAttrs (_: tree native) libs.buildType.switch;
        # Machines other than the build host (a bare-metal site's, tests/harness/bare.py):
        # machines.<cpu>.<build type>, every DPDK built for that CPU.
        machines = builtins.listToAttrs (map
          (cpu: { name = cpu; value = builtins.mapAttrs (_: tree (stacksFor cpu false)) libs.buildType.switch; })
          [ "skylake-avx512" ]);
        release = trees.release;

      in
      {
        # Use legacyPackages for nested structure (nix build .#stacks.ix, etc.)
        legacyPackages = {
          inherit (release) stacks frameworks tests benchmarks benchmarks-trace benchmarks-symbols;

          tools = {
            latency-trace = release.tests.traceTools;
            # The in-kernel latency tracer's patch series for Ubuntu's Noble kernel, as a plain store path.
            latency-trace-kernel-patches = builtins.path { path = ./tests/trace/kernel; name = "latency-trace-kernel-patches"; };
          };

          # nix build .#buildTypes.relwithdebinfo.benchmarks.h2o.ntcp
          buildTypes = trees;
          inherit machines;

          deps = {
            dpdk = libs.dpdk;
          };
        };

        # packages must contain only derivations (for nix flake check)
        packages = {
          default = evalsync.combined;
          evalsync-java = evalsync.java;
        };

        apps = {
          evalsyncli = {
            type = "app";
            program = "${evalsync.python}/bin/evalsyncli";
          };
          default = self.apps.${system}.evalsyncli;
        };

        # Export library functions for potential external consumers
        lib = {
          inherit evalsync libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor;
          inherit (release.lib) stack-executor socket-mux libevent-mux masstree h2o spdk memcached clickhouse knot haproxy;
          # The DPDK gate (tests/provenance/dpdk-gate.nix), a function of { pkgs, drvs, expectedFailures, ... };
          # stand-alone, so that other repositories (xylem) can also import the file alone.
          dpdkGate = import ./tests/provenance/dpdk-gate.nix;
          # The hardening gate (tests/provenance/hardening-gate.nix), a function of { pkgs, drvs,
          # expectedFailures, sourceRoots, ... }, stand-alone as dpdkGate; libs.native.stdenv is the
          # stdenv whose compiler wrapper carries the hook it requires.
          hardeningGate = import ./tests/provenance/hardening-gate.nix;
        };

        devShells.default = pkgs.mkShell {
          packages = [
            pkgs.cmake
            pkgs.ninja
            pkgs.pkg-config
            pkgs.nixpkgs-fmt
            pkgs.pre-commit
          ];

          shellHook = ''
            echo "Stackbench monorepo development environment"
            echo ""
            echo "Available packages:"
            echo "  nix build .#stacks.{ix,mtcp,tas,caladan}.default"
            echo "  nix build .#frameworks.{evalsync,socket-mux}"
            echo "  nix build .#deps.dpdk"
            echo "  nix build .#benchmarks.{masstree,h2o,spdk,memcached}.default"
            echo ""
            echo "Custom benchmark builds via .make function:"
            echo "  nix build --impure --expr '(builtins.getFlake \"path:.\").legacyPackages.x86_64-linux.benchmarks.masstree.make { backend = \"ix\"; profiling = true; }'"
            echo "  nix build --impure --expr '(builtins.getFlake \"path:.\").legacyPackages.x86_64-linux.benchmarks.memcached.make { profiling = true; }'"
            echo "  nix build --impure --expr '(builtins.getFlake \"path:.\").legacyPackages.x86_64-linux.benchmarks.memcached.make { sanitizer = \"address\"; }'"
            echo ""
            echo "Run 'pre-commit install' to set up git hooks"
          '';
        };
      }
    );
}

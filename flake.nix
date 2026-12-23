{
  description = "Stackbench - Network stack benchmarking monorepo";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/1c8ba8d3f7634acac4a2094eef7c32ad9106532c";
    flake-utils.url = "github:numtide/flake-utils";

    # ntcp's source, Rust toolchain and DPDK recipe, with ntcp's own nixpkgs.
    ntcp.url = "github:minhuw/ntcp/5657ef3e343bd1124e8cf8f0ccc5689dfd4291f0";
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
      url = "github:minhuw/xylem/7594e4c38263014e59a45e298431e900ede4e50c";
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

        # libs of a debugInfo set. intel-ipsec-mb's Makefile strips its library as it installs
        # it (install -s), where no dontStrip reaches: its line tables (nasm's -gdwarf and the
        # wrapper's -g) are gone before the fixup. The set's is installed as built, for every
        # DPDK (makeDPDK propagates it, ntcp's takes libs.intel-ipsec-mb).
        ipsecMbLineTables = libs:
          let
            stripped = libs.intel-ipsec-mb;
            intel-ipsec-mb = stripped.overrideAttrs (old: {
              postPatch = old.postPatch + ''
                substituteInPlace lib/Makefile --replace-fail "install -s -m" "install -m"
              '';
            });
            makeDPDK = args: (libs.makeDPDK args).overrideAttrs (old:
              assert pkgs.lib.assertMsg (builtins.elem stripped old.propagatedBuildInputs)
                "benchmarks-symbols: DPDK does not propagate deps/libs's intel-ipsec-mb";
              {
                propagatedBuildInputs = map (input: if input == stripped then intel-ipsec-mb else input) old.propagatedBuildInputs;
              });
          in
          libs // { inherit intel-ipsec-mb makeDPDK; dpdk = makeDPDK { }; };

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
        # addresses of static data are not the library's. text-identity.py compares the code
        # of the two (debugBuild) but for those displacements. Its RUNPATH names the twin's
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
                passthru = d.passthru // { debugBuild = d; };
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
            libsOf = import ./deps/libs { inherit pkgs machine debugInfo; };
            libs = if debugInfo then ipsecMbLineTables libsOf else libsOf;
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
            # The programs of a benchmark table, recorded with perf: benchmarks.<application>.<stack>'s
            # bin/<program>.
            tablePrograms = { masstree = "mtd"; memcached = "memcached"; h2o = "h2o"; spdk = "nvmf_tgt_userspace"; knot = "knot-bench"; };
            tableStacks = [ "linux" "gvisor" "ntcp" "caladan" "seastar" "fstack" "mtcp" "iip" "demikernel" "ix" "tas" "vpp" ];
            measuredPrograms = { inherit masstree memcached h2o spdk knot; };
            # Each of them of the twin set (stacksFor's symbols): every layer of the server (the
            # application, socket-mux or libevent-mux, stack-executor, the stack's library and
            # daemons, DPDK with its mlx5 PMD, masstree's jemalloc, SPDK, Knot's core, Rust and Go
            # code) built as this tree's, plus debug info (C/C++: the compiler wrapper's -g; Rust:
            # RUSTFLAGS -C debuginfo=line-tables-only; Go: its DWARF kept), unstripped, for perf's
            # symbol, srcline and inline views. The code is this tree's: no optimisation level,
            # frame pointers, sibling-call or profiling switch differs (call stacks come from LBR,
            # perf record --call-graph lbr, so no frame pointers are needed). The twin is a separate
            # libs, so this tree's sources and derivations do not change.
            # PCs of a record on the measured build resolve through it only if the code is the
            # same bytes: tests.text-identity (textIdentity) compares them. -march=native: both
            # sides must be built on the same host.
            symbolsTree = tree symbols build_type;
            benchmarks-symbols = builtins.mapAttrs
              (app: program: pkgs.lib.genAttrs tableStacks (stack: symbolsTree.lib.${app}.${stack}.overrideAttrs (final: old: {
                postFixup = (old.postFixup or "") + ''
                  elf=$out/bin/.${program}-wrapped
                  [ -e $elf ] || elf=$out/bin/${program}
                  $READELF -S -W $elf | grep -q ' \.debug_line ' || { echo "$elf has no line tables" >&2; exit 1; }
                '';
                passthru = old.passthru // {
                  tests = (old.passthru.tests or { }) // {
                    text-identity = textIdentity program measuredPrograms.${app}.${stack} final.finalPackage;
                  };
                };
              })))
              tablePrograms;
            # The executable sections of the measured program and the twin's, of every ELF of the
            # stack's package (daemons, plugins) and of its DPDK (dlopen'd PMDs), and of every shared
            # object these load, are the same, and every layer of the twin has line tables: what is
            # compared, printed and masked is in text-identity.py. The sides are attributes, so that
            # a mutant overrides one (twinApp).
            textIdentity = program: measured: twin:
              let
                # (socket-mux's backendLibs is "" and libevent-mux's null on linux)
                orNone = package: if pkgs.lib.isDerivation package then package else "";
              in
              pkgs.runCommand "${twin.name}-text-identity"
                {
                  nativeBuildInputs = [ (pkgs.python3.withPackages (ps: [ ps.pyelftools ])) ];
                  inherit program;
                  measuredApp = measured;
                  twinApp = twin;
                  measuredStack = orNone measured.backendLibs;
                  twinStack = orNone twin.backendLibs;
                  measuredDpdk = orNone measured.custom_dpdk;
                  twinDpdk = orNone twin.custom_dpdk;
                  measuredInputs = measured.buildInputs ++ measured.propagatedBuildInputs;
                  twinInputs = twin.buildInputs ++ twin.propagatedBuildInputs;
                  debugBuild = twin.backendLibs.debugBuild or "";
                } ''
                python3 -I ${./text-identity.py} test
                python3 -I ${./text-identity.py} | tee $out
              '';
            # All of one stack: nix build .#benchmarks-symbols-of.tas builds the twins and their
            # checks, and links them beside the measured programs. A check's output names every
            # file of both sides by its store path, so the closure of this one path holds all
            # that resolving a record takes: the programs, stacks (daemons too) and DPDKs.
            benchmarks-symbols-of = pkgs.lib.genAttrs tableStacks (stack: pkgs.linkFarm "benchmarks-symbols-${stack}"
              (pkgs.lib.concatMapAttrs
                (app: twins: {
                  "${app}/measured" = measuredPrograms.${app}.${stack};
                  "${app}/twin" = twins.${stack};
                  "${app}/text-identity" = twins.${stack}.tests.text-identity;
                })
                benchmarks-symbols));
            h2o = import ./benchmarks/h2o { inherit pkgs libs evalsync socket-mux build_type; };
            spdk = import ./benchmarks/spdk { inherit pkgs libs evalsync socket-mux build_type; };
            memcached = import ./benchmarks/memcached { inherit pkgs libs evalsync libevent-mux build_type; };
            knot = import ./benchmarks/knot { inherit pkgs libs evalsync socket-mux build_type; };
            haproxy = import ./benchmarks/haproxy { inherit pkgs libs evalsync socket-mux build_type; };
            tensorflow-serving = import ./benchmarks/tensorflow-serving { inherit pkgs libs evalsync socket-mux build_type; };
            manticore = import ./benchmarks/manticore { inherit pkgs libs evalsync socket-mux build_type; };
            clickhouse = import ./benchmarks/clickhouse { inherit pkgs libs evalsync socket-mux build_type; };

            # Live test framework (NixOS guest, host tools, self-tests); xylem built
            # for the tree's CPU (libs.native.march: "native" is its packages.default)
            tests = import ./tests {
              inherit pkgs libs evalsync stack-executor benchmarks-trace;
              inherit (nixpkgs.lib) nixosSystem;
              xylem = (xylem.lib.${system}.packagesFor libs.native.march).default;
              benchmarks = { inherit knot haproxy tensorflow-serving manticore h2o masstree memcached clickhouse spdk; };
            };

            stackOf = make: { default = make { inherit build_type; }; inherit make; };
            ntcpBuild = ntcpStack.makeBuild { inherit build_type; };
          in
          {
            inherit tests benchmarks-trace benchmarks-symbols benchmarks-symbols-of;
            # nix build .#launch.masstree.linux: how a cell starts on a server (tests/launch)
            inherit (tests) launch;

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
                inherit (knot) default linux ix mtcp tas caladan seastar vpp iip fstack demikernel gvisor ntcp stock tests;
                make = knot.makeKnot;
              };
              clickhouse = {
                inherit (clickhouse) default linux ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor ntcp source;
                stock = clickhouse.stockReference;
                make = clickhouse.makeClickHouse;
              };
              inherit tensorflow-serving manticore;
              masstree = {
                inherit (masstree) default gvisor ix mtcp tas caladan seastar vpp iip fstack demikernel linux ntcp ntcp-rx-poll-window lyco epoll_uring stock;
                make = masstree.makeMasstree;
              };
              h2o = {
                inherit (h2o) default gvisor caladan seastar vpp iip fstack demikernel linux ix mtcp tas ntcp lyco stock;
                make = h2o.makeH2O;
              };
              spdk = {
                inherit (spdk) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp lyco stock;
                make = spdk.makeSpdk;
              };
              memcached = {
                inherit (memcached) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp stock;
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
          inherit (release) stacks frameworks tests benchmarks benchmarks-trace benchmarks-symbols benchmarks-symbols-of launch;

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

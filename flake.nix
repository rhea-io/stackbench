{
  description = "Stackbench - Network stack benchmarking monorepo";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/1c8ba8d3f7634acac4a2094eef7c32ad9106532c";
    # Only the new Netstack release needs Go 1.27.4.
    gvisor-nixpkgs.url = "github:NixOS/nixpkgs/2578a3f6178e116798c9294895df1dba62eac78b";
    flake-utils.url = "github:numtide/flake-utils";

    # ntcp's source, Rust toolchain and DPDK recipe, with ntcp's own nixpkgs.
    ntcp.url = "github:minhuw/ntcp/b147a94ea6151e04a7634084c93a8307677968e5";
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

    # The RDMA engine of stacks/rdma, xylem's crate xylem-rdma, whose Cargo.toml there pins the same rev.
    xylem-rdma = {
      url = "github:minhuw/xylem/6c6b31a7b82a772109c3d8eb81a41e34834bbc7b";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, gvisor-nixpkgs, flake-utils, ntcp, pyproject-nix, uv2nix, pyproject-build-systems, xylem, xylem-rdma }:
    let
      inherit (nixpkgs) lib;
      apps = [ "masstree" "memcached" "h2o" "knot" "spdk" ];
      files = lib.genAttrs ([ "common" ] ++ apps)
        (name: builtins.fromTOML (builtins.readFile (./workloads + "/${name}.toml")));
      workload = common: app:
        let
          values = builtins.mapAttrs (_: builtins.mapAttrs (_: entry: entry.value)) (lib.recursiveUpdate common app);
          # How long a run measures isn't the workload: "run" is what an ordinary one takes, and its result names what it took.
          hashed = builtins.removeAttrs values [ "run" ];
        in
        values // { hash = builtins.substring 0 12 (builtins.hashString "sha256" (builtins.toJSON hashed)); };
      workloads = lib.genAttrs apps (app: workload files.common files.${app});
      row = reader: name: entry:
        "| ${reader} | `${name}` | `${builtins.toJSON entry.value}` | ${entry.reason} | ${entry.source} |\n";
      rows = reader: entries: lib.concatStrings (lib.mapAttrsToList (row reader) entries);
      table = file: ''
        ## ${file}.toml

        | Reader | Parameter | Value | Reason | Source |
        |---|---|---|---|---|
        ${lib.concatStrings (lib.mapAttrsToList rows files.${file})}
      '';
    in
    { inherit workloads; } // flake-utils.lib.eachDefaultSystem (system:
      let
        # (a symlinkJoin's result names what it joins, for benchmarks-symbols' sources)
        pkgs = nixpkgs.legacyPackages.${system} // {
          symlinkJoin = args: nixpkgs.legacyPackages.${system}.symlinkJoin
            (args // { passthru = (args.passthru or { }) // { joined = args.paths; }; });
        };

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
                [[ $($READELF -S -W lto.o) == *" .debug_info "* ]] || { echo "the fat-LTO object has no debug info" >&2; exit 1; }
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

        # libs for the SPDK of a debugInfo set: built in /build/spdk23, as DPDK has another
        # lib/log/log.c in /build/source, and line tables can't say whose they mean. A name of the
        # same length, so that the strings with it (__FILE__) move no address in the program.
        spdkDirectory = libs: libs // {
          selectStdenv = args: pkgs.stdenvAdapters.addAttrsToDerivation
            { postUnpack = "mv source spdk23; sourceRoot=spdk23"; }
            (libs.selectStdenv args);
        };

        # pkgs for the libs of a debugInfo set. clang's -g changes code (19.1.7: ten functions of
        # Knot's Seastar), -gline-tables-only doesn't: without variables, with every line and
        # inlined call (whose function's name lacks its namespace and parameters). It replaces the
        # -g that deps/libs/native gives each compiler wrapper.
        clangLineTables = pkgs // {
          overrideCC = stdenv: cc: pkgs.overrideCC stdenv (
            if !cc.isClang then cc
            else
              cc.override (old: {
                nixSupport = (old.nixSupport or { }) // {
                  cc-cflags = map (flag: if flag == "-g" then "-gline-tables-only" else flag) (old.nixSupport.cc-cflags or [ ]);
                };
              })
          );
        };

        demikernelOf = libs: import ./stacks/demikernel { inherit pkgs libs; };
        # demikernel of a debugInfo set. The debug build takes debuginfo=1 (line tables
        # and function scopes). Its release profile aborts on panic, so its Rust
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
              [[ $(readelf -SW $lib) == *" .debug_line "* ]] || { echo "no line tables in $lib" >&2; exit 1; }
            '';
        };

        # The libs (shared utilities: DPDK, stdenv selection, etc.) and network stacks of
        # one CPU (`machine`, deps/libs; null: the build host's). `debugInfo` (deps/libs):
        # every compile adds debug info and nothing is stripped; `symbols` is the set's
        # debugInfo twin (null in the twin itself). `compiler` (deps/libs): the set's.
        stacksFor = machine: debugInfo: compiler:
          let
            libsOf = import ./deps/libs { inherit machine debugInfo compiler; pkgs = if debugInfo then clangLineTables else pkgs; };
            libs = if debugInfo then ipsecMbLineTables libsOf else libsOf;
            ntcpOf = import ./stacks/ntcp { inherit pkgs libs ntcp; };
          in
          {
            inherit libs;
            # Every benchmark links its C++ library, built for the same CPU.
            evalsync = import ./frameworks/evalsync {
              inherit pkgs pyproject-nix uv2nix pyproject-build-systems;
              stdenv = libs.selectStdenv { };
            };
            ix = import ./stacks/ix { inherit pkgs libs; };
            mtcp = import ./stacks/mtcp { inherit pkgs libs; };
            tas = import ./stacks/tas { inherit pkgs libs; };
            caladan = import ./stacks/caladan { inherit pkgs libs; };
            seastar = import ./stacks/seastar { inherit pkgs libs; };
            iip = import ./stacks/iip { inherit pkgs libs; };
            vpp = import ./stacks/vpp { inherit pkgs libs; };
            fstack = import ./stacks/fstack { inherit pkgs libs; };
            gvisor = import ./stacks/gvisor {
              inherit libs;
              pkgs = pkgs // { inherit (gvisor-nixpkgs.legacyPackages.${system}) buildGo127Module; };
            };
            demikernel =
              if debugInfo then
                demikernelWithDebugInfo (stacksFor machine false compiler).demikernel
                  (demikernelOf (libs // {
                    native = libs.native // {
                      rustflags = builtins.replaceStrings [ "debuginfo=line-tables-only" ] [ "debuginfo=1" ] libs.native.rustflags;
                    };
                  }))
              else demikernelOf libs;
            ntcpStack = if debugInfo then ntcpLineTables ntcpOf else ntcpOf;
            rdma = import ./stacks/rdma { inherit pkgs libs ntcp xylem-rdma; };
            symbols = if debugInfo then null else stacksFor machine true compiler;
          }
          # Not ported yet. Refused by the set, as GCC's ClickHouse, Manticore, TensorFlow Serving and HAProxy
          # take some of them from Clang.
          // lib.optionalAttrs (compiler == "clang") (lib.genAttrs
            [ "ix" "mtcp" "tas" "caladan" "seastar" "iip" "vpp" "gvisor" ]
            (stack: throw "${stack} is not ported to Clang yet"));
        native = stacksFor null false "gcc";
        inherit (native) libs evalsync ix mtcp tas caladan seastar iip vpp fstack gvisor demikernel ntcpStack rdma;

        fixedStacks = [ "caladan" "fstack" "gvisor" "iip" "ix" "mtcp" "tas" ];
        fixedNames = map (stack: "${stack}-fixed") fixedStacks;
        # Everything a run builds, of one build type (libs.buildType: the run's
        # one switch, tests/run.py --build-type): the stacks, frameworks,
        # benchmarks and the live test framework, of one CPU's stacks (stacksFor).
        tree = inputs@{ libs, evalsync, ix, mtcp, tas, caladan, seastar, iip, vpp, fstack, gvisor, demikernel, ntcpStack, rdma, symbols, fixed ? false }: build_type:
          let
            # Independent network interfaces share only executor support.
            stack-executor = import ./frameworks/stack-executor { inherit pkgs libs caladan seastar iip fstack demikernel build_type fixedStacks; };
            socket-mux = import ./frameworks/socket-mux {
              inherit pkgs libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor rdma stack-executor build_type;
              defaultFixed = fixed;
              ntcp = ntcpStack;
            };
            libevent-mux = import ./frameworks/libevent-mux {
              inherit pkgs libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor stack-executor build_type;
              defaultFixed = fixed;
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
            tableStacks = [ "linux" "gvisor" "ntcp" "caladan" "seastar" "fstack" "mtcp" "iip" "demikernel" "ix" "tas" "vpp" ] ++ fixedNames;
            fixedPrograms = (tree (inputs // { fixed = true; }) build_type).lib;
            measuredPrograms = lib.mapAttrs (app: variants: variants // lib.genAttrs fixedNames
              (name: fixedPrograms.${app}.${lib.removeSuffix "-fixed" name})) { inherit masstree memcached h2o spdk knot; };
            # The same compilation supplies the normal server and all 30 other links. Only the
            # server target gets the launcher, including when CMake builds clients and tests too.
            orders = builtins.mapAttrs (app: program:
              let
                original = measuredPrograms.${app}.ntcp;
                # Match the compiler seed, self-RPATH (part of the build ID) and H2O's compiled-in
                # paths without making the ordinary build an input to the compilation.
                originalPath = builtins.unsafeDiscardStringContext original.outPath;
                elf = if app == "memcached" then ".memcached-wrapped" else program;
              in
              original.overrideAttrs (old: {
                NIX_OUTPATH_USED_AS_RANDOM_SEED = originalPath;
                postPatch = ''
                  export NIX_LDFLAGS="''${NIX_LDFLAGS//$out/${originalPath}}"
                  echo 'set_property(TARGET ${program} PROPERTY RULE_LAUNCH_LINK "${pkgs.python3}/bin/python3 ${./deps/libs/text_order.py}")' >> CMakeLists.txt
                '' + pkgs.lib.optionalString (app == "h2o") ''
                  substituteInPlace CMakeLists.txt \
                    --replace-fail 'H2O_ROOT="''${CMAKE_INSTALL_PREFIX}"' 'H2O_ROOT="${originalPath}"' \
                    --replace-fail 'H2O_CONFIG_PATH="''${CMAKE_INSTALL_FULL_SYSCONFDIR}/h2o.conf"' 'H2O_CONFIG_PATH="${originalPath}/etc/h2o.conf"'
                '';
                stripDebugList = [ "." ];
                preFixup = ''
                  mkdir $out/normal
                  ln -s ../bin $out/normal/bin
                '' + pkgs.lib.optionalString (app == "memcached") ''
                  for dir in $out/n{1..30}; do
                    wrapProgram $dir/bin/memcached --prefix LD_LIBRARY_PATH : ${evalsync.combined}/lib
                  done
                '';
                passthru = old.passthru // { inherit elf; };
              })) tablePrograms;
            # Each of them of the twin set (stacksFor's symbols): every layer of the server (the
            # application, socket-mux or libevent-mux, stack-executor, the stack's library and
            # daemons, DPDK with its mlx5 PMD, masstree's jemalloc, SPDK, Knot's core, Rust and Go
            # code) built as this tree's, plus debug info (C/C++: the compiler wrapper's -g, or
            # clangLineTables; Rust: RUSTFLAGS -C debuginfo=line-tables-only; Go: its DWARF kept),
            # unstripped, for perf's symbol, srcline and inline views. The code is this tree's: no
            # optimisation level, frame pointers, sibling-call or profiling switch differs (call
            # stacks come from LBR, perf record --call-graph lbr, so no frame pointers are needed).
            # The twin is a separate libs, so this tree's sources and derivations do not change.
            # PCs of a record on the measured build resolve through it only if the code is the
            # same bytes: tests.text-identity (textIdentity) compares them. -march=native: both
            # sides must be built on the same host.
            symbolsTree = tree symbols build_type;
            benchmarks-symbols = builtins.mapAttrs
              (app: program: pkgs.lib.genAttrs tableStacks (stack: withSources (lib.removeSuffix "-fixed" stack) (symbolsTree.lib.measuredPrograms.${app}.${stack}.overrideAttrs (final: old: {
                postFixup = (old.postFixup or "") + ''
                  elf=$out/bin/.${program}-wrapped
                  [ -e $elf ] || elf=$out/bin/${program}
                  [[ $($READELF -S -W $elf) == *" .debug_line "* ]] || { echo "$elf has no line tables" >&2; exit 1; }
                '';
                passthru = old.passthru // {
                  tests = (old.passthru.tests or { }) // {
                    text-identity = textIdentity program measuredPrograms.${app}.${stack} final.finalPackage;
                  };
                };
              }))))
              tablePrograms;
            # The twin with the sources its line tables name, in a directory for each component: each
            # package (application, framework, stack, library) that the set's compiler (-g...) built.
            #   /build/<X>/a.c is share/rhea/sources/<component>/<X>/a.c
            #   any other name is share/rhea/sources/<component>/<the name without a leading />:
            #   /rustc/<hash>/library/..., Go's <module>@<version>/... and bufio/bufio.go, and
            #   /nix/store/<package>/include/..., for which gcc, glibc, ... are components too.
            # The trees are the derivations' own, unpacked and patched; what a build generates is
            # missing. No path has different texts in two components of a twin. tests.sources
            # (symbols-sources.py) looks up every name.
            withSources = stack: twin:
              let
                inherit (pkgs) lib;
                components = sourceTrees stack twin;
                sources = pkgs.runCommand "${twin.name}-sources" { } (''
                  mkdir -p $out/share/rhea/sources
                  cd $out/share/rhea/sources
                '' + lib.concatMapStrings
                  ({ name, tree }: ''
                    mkdir -p ${name}
                    ln -s ${tree}/* ${name}/
                  '')
                  components + ''
                  # libevent-mux is lem/ in the libevent tree it is built in.
                  if [ -d libevent-mux ]; then
                    tree=$(basename libevent-mux/*) from=$(readlink libevent-mux/*)
                    rm libevent-mux/$tree
                    mkdir -p libevent-mux/$tree libevent/$tree
                    ln -s $from/* libevent/$tree/
                    mv libevent/$tree/lem libevent-mux/$tree/
                  fi
                '');
                complete = pkgs.symlinkJoin {
                  inherit (twin) name;
                  paths = [ twin sources ];
                  # The packages with headers in the closure of the twin and its DPDK.
                  postBuild = ''
                    cd $out/share/rhea/sources
                    for package in $(cat ${pkgs.closureInfo { rootPaths = [ twin ] ++ lib.filter lib.isDerivation [ twin.custom_dpdk ]; }}/store-paths); do
                      [ -d $package/include ] || continue
                      name=$(stripHash $package | sed -E 's/-dev$//; s/-[0-9].*//; s/-${stack}$//')
                      mkdir -p $name/nix/store
                      ln -s $package $name/nix/store/
                    done
                  '';
                  passthru = twin.passthru // {
                    inherit twin sources;
                    tests = twin.tests // {
                      sources = pkgs.runCommand "${twin.name}-sources-found"
                        { nativeBuildInputs = [ (pkgs.python3.withPackages (ps: [ ps.pyelftools ])) ]; } ''
                        python3 -I ${./symbols-sources.py} ${complete} ${twin.tests.text-identity} | tee $out
                      '';
                    };
                  };
                };
              in
              complete;
            # [{ name, tree }]: the components, and trees whose entries make up theirs.
            sourceTrees = stack: twin:
              let
                inherit (pkgs) lib;
                packages = map (item: item.package) (builtins.genericClosure {
                  startSet = [{ key = twin.drvPath; package = twin; }];
                  operator = item: map (package: { key = package.drvPath; inherit package; })
                    (builtins.filter lib.isDerivation (lib.concatMap (name: lib.toList (item.package.${name} or [ ]))
                      [ "buildInputs" "propagatedBuildInputs" "joined" "debugBuild" "custom_dpdk" ]));
                });
                built = builtins.filter (package: lib.any (lib.hasPrefix "-g") (package.stdenv.cc.nixSupport.cc-cflags or [ ])) packages;
                nameOf = package:
                  let name = lib.removeSuffix "-${stack}" (lib.getName package); in
                    { evalsync-cpp = "evalsync"; gvisor-netstack = "gvisor"; knot-native-core = "knot"; ntcp-mux = "ntcp"; }.${name} or name;
                patched = package: pkgs.stdenvNoCC.mkDerivation (builtins.intersectAttrs
                  (lib.genAttrs
                    (lib.splitString " " ("src srcs sourceRoot preUnpack unpackPhase postUnpack prePatch patches patchFlags patchPhase "
                      + "postPatch nativeBuildInputs cargoDeps cargoRoot cargoVendorDir"))
                    (_: null))
                  package.drvAttrs // {
                  name = "${nameOf package}-sources";
                  phases = [ "unpackPhase" "patchPhase" "installPhase" ];
                  installPhase = "mkdir $out; cp -r $NIX_BUILD_TOP/*/ $out";
                });
                named = name: lib.findFirst (package: nameOf package == name) null packages;
              in
              map (package: { name = nameOf package; tree = patched package; }) built
              ++ lib.optional (rustSourcesOf ? ${stack}) { name = "rust"; tree = rustSourcesOf.${stack}; }
              ++ lib.optionals (stack == "gvisor") [
                {
                  name = "go";
                  tree = pkgs.runCommand "go-sources" { } ''
                    mkdir -p $out/_
                    ln -s ${(named "gvisor").go}/share/go/src/* $out/
                    ln -s ${(named "gvisor").go}/share/go $out/_/GOROOT
                  '';
                }
                {
                  name = "gvisor";
                  tree = pkgs.runCommand "gvisor-module-sources" { source = "${patched (named "gvisor")}/source"; } ''
                    mkdir -p $out/stackbench.local $out/_
                    ln -s $source $out/stackbench.local/gvisor
                    ln -s ../stackbench.local $out/_/stackbench.local
                    sed -nE 's/^# (\S+) (v\S+).*/\1 \2/p' $source/vendor/modules.txt | while read -r module version; do
                      mkdir -p $out/$(dirname $module)
                      ln -s $source/vendor/$module $out/$module@$version
                    done
                  '';
                }
              ]
              # nixpkgs' Boost headers begin with #line 1 "include/boost/...", which names them below the
              # directory of the compile, and counts from the line after.
              ++ lib.optional (stack == "seastar") {
                name = "boost";
                tree = pkgs.runCommand "boost-sources" { } ''
                  mkdir $out
                  cp -r --no-preserve=mode ${lib.getDev (named "boost")}/include $out/
                  find $out/include -type f -exec sed -i '1{/^#line 1 /d}' {} +
                  for directory in source spdk23 libevent-${pkgs.libevent.version}-stable; do
                    mkdir -p $out/$directory/build
                    ln -s ../../include $out/$directory/build/include
                  done
                '';
              };
            # The standard library of a Rust stack's rustc (the release's rust-src), and its hash table, a
            # crate, where the release's build had it.
            rustSources = release: hash: crates: pkgs.runCommand "rust-sources" { } ''
              tar -xf ${pkgs.fetchurl { url = "https://static.rust-lang.org/dist/${release}.tar.xz"; inherit hash; }} --strip-components=1
              mkdir -p $out/rustc
              mv rust-src/lib/rustlib/src/rust $out/rustc/$(cat git-commit-hash)
              ${crates}
            '';
            rustSourcesOf = {
              ntcp = rustSources "rust-src-${ntcp.inputs.nixpkgs.legacyPackages.${system}.rustc.version}"
                "sha256-Px+bftSPRZb8h4ibezxhdHM2pVycItsasMaX4Krbd6o=" ''
                mkdir $out/rust
                ln -s $out/rustc/*/library/vendor $out/rust/deps
              '';
              demikernel = rustSources "2025-02-17/rust-src-nightly" "sha256-Juuacu9ZdYKIWCxohEV4gLLjlT/Vo4Nfk/ckZg1Ai4I=" ''
                mkdir -p $out/rust/deps
                tar -C $out/rust/deps -xf ${pkgs.fetchurl {
                  url = "https://static.crates.io/crates/hashbrown/hashbrown-0.15.2.crate";
                  sha256 = "bf151400ff0baff5465007dd2f3e717f3fe502074ca563069ce3a6629d07b289";
                }}
              '';
            };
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
            spdk = import ./benchmarks/spdk {
              inherit pkgs evalsync socket-mux build_type;
              libs = if libs.native.debugInfo then spdkDirectory libs else libs;
            };
            memcached = import ./benchmarks/memcached { inherit pkgs libs evalsync libevent-mux build_type; };
            knot = import ./benchmarks/knot { inherit pkgs libs evalsync socket-mux build_type; };
            haproxy = import ./benchmarks/haproxy { inherit pkgs libs evalsync socket-mux build_type; };
            tensorflow-serving = import ./benchmarks/tensorflow-serving { inherit pkgs libs evalsync socket-mux build_type; };
            manticore = import ./benchmarks/manticore { inherit pkgs libs evalsync socket-mux build_type; };
            clickhouse = import ./benchmarks/clickhouse { inherit pkgs libs evalsync socket-mux build_type; };

            launch = import ./launch { inherit pkgs evalsync orders workloads fixedNames; benchmarks = measuredPrograms; };

            # Live test framework (NixOS guest, host tools, self-tests); xylem built
            # for the tree's CPU (libs.native.march: "native" is its packages.default)
            tests = import ./tests {
              inherit pkgs libs evalsync stack-executor benchmarks-trace launch workload compilers;
              inherit (nixpkgs.lib) nixosSystem;
              xylem = (xylem.lib.${system}.packagesFor libs.native.march).default;
              benchmarks = { inherit knot haproxy tensorflow-serving manticore h2o masstree memcached clickhouse spdk; };
            };

            # (a stack's own default compiler is gcc)
            stackOf = make: { default = make { inherit build_type; inherit (libs) compiler; }; make = args: make ({ inherit (libs) compiler; } // args); };
            ntcpBuild = ntcpStack.makeBuild { inherit build_type; inherit (libs) compiler; };
          in
          {
            inherit tests benchmarks-trace benchmarks-symbols benchmarks-symbols-of;
            # nix build .#launch.masstree.linux: how a cell starts on a server (launch)
            inherit launch;

            stacks = {
              gvisor = stackOf gvisor.makeGvisor;
              # the C tests of both versions: nix build .#stacks.{ix,tas}.{default,fixed}.tests.simulated
              ix = stackOf ix.makeIX // { fixed = ix.makeIX { inherit build_type; inherit (libs) compiler; fixed = true; }; };
              mtcp = stackOf mtcp.makeMTCP;
              tas = stackOf tas.makeTAS // { fixed = tas.makeTAS { inherit build_type; inherit (libs) compiler; fixed = true; }; };
              caladan = stackOf caladan.makeCaladan;
              seastar = stackOf seastar.makeSeastar;
              iip = stackOf iip.makeIIP;
              vpp = stackOf vpp.makeVPP;
              fstack = stackOf fstack.makeFStack;
              demikernel = stackOf demikernel.makeDemikernel;
              # the shim and ntcp's DPDK example of the type
              ntcp = { default = ntcpBuild.shim; make = ntcpStack.makeNtcp; } // builtins.removeAttrs ntcpBuild [ "shim" ];
              rdma = stackOf rdma.makeRdma;
            };

            frameworks = {
              evalsync = evalsync.combined;
              stack-executor = {
                inherit (stack-executor) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp rdma;
                make = stack-executor.makeStackExecutor;
              };
              libevent-mux = {
                inherit (libevent-mux) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp;
                make = libevent-mux.makeLibeventMux;
              };
              socket-mux = {
                inherit (socket-mux) default gvisor ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp rdma linux lyco epoll_uring;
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
                inherit (masstree) default gvisor ix mtcp tas caladan seastar vpp iip fstack demikernel linux ntcp ntcp-rx-poll-window rdma lyco epoll_uring stock;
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
              inherit measuredPrograms stack-executor socket-mux libevent-mux masstree h2o spdk memcached clickhouse knot haproxy;
            };
          };

        # The release tree is the flake's own; buildTypes.<name> is each type's.
        trees = builtins.mapAttrs (_: tree native) libs.buildType.switch;
        # Machines other than the build host (a bare-metal site's, tests/harness/bare.py):
        # machines.<cpu>.<build type>, every DPDK built for that CPU; machines.<cpu>.clang as clang.
        machines = builtins.listToAttrs (map
          (cpu: { name = cpu; value = builtins.mapAttrs (_: tree (stacksFor cpu false "gcc")) libs.buildType.switch // { clang = clangOf cpu; }; })
          [ "skylake-avx512" "broadwell" ]);
        # The programs beside GCC's that Clang compiles: clang.<build type>. Not the four applications
        # whose Nix files pin compilers of their own, nor the live tests, which take them.
        clangStacks = machine: stacksFor machine false "clang";
        clangTrees = machine: builtins.mapAttrs (_: tree (clangStacks machine)) libs.buildType.switch;
        clangOf = machine: builtins.mapAttrs
          (_: set: {
            inherit (set) stacks frameworks benchmarks-trace benchmarks-symbols benchmarks-symbols-of launch;
            benchmarks = lib.genAttrs apps (app: set.benchmarks.${app});
            deps = { inherit ((clangStacks machine).libs) dpdk dpdk2603; };
          })
          (clangTrees machine);
        release = trees.release;
        # No program mixes compilers; tests.selftest builds this too.
        compilers = import ./deps/libs/compiler-gate.nix {
          inherit pkgs;
          sets = builtins.mapAttrs
            (_: lib.concatMapAttrs (type: set: lib.concatMapAttrs
              (app: variants: lib.mapAttrs' (stack: lib.nameValuePair "${type}.${app}.${stack}")
                (removeAttrs set.benchmarks.${app} [ "make" "tests" ] // lib.filterAttrs (stack: _: lib.hasSuffix "-fixed" stack) variants))
              set.lib.measuredPrograms))
            { gcc = trees; clang = clangTrees null; };
        };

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
          clang = clangOf null;

          deps = {
            dpdk = libs.dpdk;
          };
        };

        checks.compilers = compilers;
        checks.fstack-fixed = import ./tests/selftest/fstack-fixed.nix { inherit pkgs; inherit (release.lib) measuredPrograms; };
        checks.mtcp-fixed = import ./tests/selftest/mtcp-fixed.nix { inherit pkgs; inherit (release.lib) measuredPrograms; };
        checks.caladan = release.lib.measuredPrograms.masstree.caladan.backendLibs.tests.faults;
        checks.caladan-fixed = release.lib.measuredPrograms.masstree.caladan-fixed.backendLibs.tests.faults;
        # packages must contain only derivations (for nix flake check)
        packages = {
          workloads-table = pkgs.writeText "workloads.md" (lib.concatMapStrings table ([ "common" ] ++ apps));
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

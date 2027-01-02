{
  description = "Stackbench - Network stack benchmarking monorepo";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/1c8ba8d3f7634acac4a2094eef7c32ad9106532c";
    # Only the new Netstack release needs Go 1.27.4.
    gvisor-nixpkgs.url = "github:NixOS/nixpkgs/2578a3f6178e116798c9294895df1dba62eac78b";
    flake-utils.url = "github:numtide/flake-utils";

    # ntcp's source, Rust toolchain and DPDK recipe, with ntcp's own nixpkgs.
    ntcp.url = "github:minhuw/ntcp/66fed0109459e1f248909f62c62374b67264a46f";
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

        # Build SPDK in /build/spdk23 so its lib/log/log.c does not collide with
        # DPDK's /build/source/lib/log/log.c in line tables.
        spdkDirectory = libs: libs // {
          selectStdenv = args: pkgs.stdenvAdapters.addAttrsToDerivation
            { postUnpack = "mv source spdk23; sourceRoot=spdk23"; }
            (libs.selectStdenv args);
        };

        # The libs (shared utilities: DPDK, stdenv selection, etc.) and network stacks of
        # one CPU (`machine`, deps/libs; null: the build host's) and compiler.
        stacksFor = machine: compiler:
          let
            libs = import ./deps/libs { inherit pkgs machine compiler; };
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
            demikernel = import ./stacks/demikernel { inherit pkgs libs; };
            ntcpStack = import ./stacks/ntcp { inherit pkgs libs ntcp; };
            rdma = import ./stacks/rdma { inherit pkgs libs ntcp xylem-rdma; };
          };
        native = stacksFor null "gcc";
        inherit (native) libs evalsync ix mtcp tas caladan seastar iip vpp fstack gvisor demikernel ntcpStack rdma;

        tableBackends = [ "linux" "gvisor" "ntcp" "caladan" "seastar" "fstack" "mtcp" "iip" "demikernel" "ix" "tas" "vpp" ];
        fixedStacks = [ "caladan" "demikernel" "fstack" "gvisor" "iip" "ix" "mtcp" "seastar" "tas" ];
        fixedNames = map (stack: "${stack}-fixed") fixedStacks;
        # Everything a run builds, of one build type (libs.buildType: the run's
        # one switch, tests/run.py --build-type): the stacks, frameworks,
        # benchmarks and the live test framework, of one CPU's stacks (stacksFor).
        tree = inputs@{ libs, evalsync, ix, mtcp, tas, caladan, seastar, iip, vpp, fstack, gvisor, demikernel, ntcpStack, rdma, fixed ? false }: build_type:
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
            # The programs of a benchmark table, recorded with perf: benchmarks.<application>.<stack>'s
            # bin/<program>.
            tablePrograms = { masstree = "mtd"; memcached = "memcached"; h2o = "h2o"; spdk = "nvmf_tgt_userspace"; knot = "knot-bench"; };
            tableStacks = tableBackends ++ fixedNames;
            fixedPrograms = (tree (inputs // { fixed = true; }) build_type).lib;
            measuredPrograms = lib.mapAttrs (app: variants: variants // lib.genAttrs fixedNames
              (name: fixedPrograms.${app}.${lib.removeSuffix "-fixed" name})) { inherit masstree memcached h2o spdk knot; };
            # Layout k of an application on a stack: what takes a package that its launcher names (the application, the
            # stack's daemon, DPDK) to the same package with its functions shifted (deps/libs/layouts).
            layoutFor = programs: app: stack: number: libs.layouts.layout number tablePrograms.${app} programs.${app}.${stack};
            layout = layoutFor measuredPrograms;
            # Package full ELFs from each measured program and its providers with share/rhea/sources.
            fullOf = shift: pkg:
              if !lib.isDerivation pkg then pkg
              else if pkg ? joined then
                pkgs.symlinkJoin {
                  inherit (pkg) name;
                  paths = map (fullOf shift) pkg.joined;
                }
              else (shift pkg).full;
            benchmarks-symbols = lib.mapAttrs (app: _: lib.genAttrs tableStacks (stack:
              let
                backend = lib.removeSuffix "-fixed" stack;
                measured = measuredPrograms.${app}.${stack};
                components = sourceTrees backend measured;
                moved = libs.layouts.moved measured;
                input = name: lib.findSingle (pkg: lib.getName pkg == name)
                  (throw "benchmarks-symbols: missing ${app} ${name} input")
                  (throw "benchmarks-symbols: multiple ${app} ${name} inputs");
                jemalloc = input "jemalloc" measured.buildInputs;
                cpp = input "evalsync-cpp" (
                  if app == "spdk" then measured.buildInputs
                  else (input "evalsync-combined" measured.buildInputs).joined
                );
                roots = [ measured ]
                  ++ lib.filter lib.isDerivation [ measured.backendLibs measured.custom_dpdk ]
                  ++ lib.optional (app == "masstree") jemalloc
                  ++ moved;
                fullRoots = map (pkg: pkg.full) (lib.filter (pkg: !(pkg ? joined)) roots);
                # The adapters include these headers directly. Their paths in a static
                # archive need not be store references of the application that links it.
                headers = pkgs.closureInfo {
                  rootPaths = roots
                    ++ fullRoots
                    ++ lib.optional (builtins.elem backend [ "tas" "caladan" "vpp" ]) ./deps/useful-cpu
                    # stacks/vpp/default.nix also includes useful_cpu.h alone under a distinct store path.
                    ++ lib.optional (backend == "vpp") (lib.fileset.toSource {
                      root = ./deps/useful-cpu;
                      fileset = ./deps/useful-cpu/useful_cpu.h;
                    });
                };
                forLayout = shift:
                  let
                    fullApp = fullOf shift measured;
                    appLibs =
                      lib.optional (app == "masstree") "${fullOf shift jemalloc}/lib/libjemalloc.so.2"
                      ++ [ "${fullOf shift cpp}/lib/libevalsync.so" ];
                    ipsec = lib.optionalString (lib.elem libs.intel-ipsec-mb moved)
                      "${fullOf shift libs.intel-ipsec-mb}/lib/libIPSec_MB.so*";
                    moves = pkgs.writeText "header-moves"
                      (lib.concatMapStrings (package: "${package} ${shift package}\n") moved);
                    # Rhea collects sources across the selection, so only the application publishes this layout's trees and headers.
                    sources = pkgs.runCommand "${fullApp.name}-sources" { } (''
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
                      declare -A skip=()
                      for p in ${lib.escapeShellArgs fullRoots}; do skip[$p]=1; done
                      declare -A shifted=()
                      while read -r old new; do
                        shifted[$old]=$new
                      done < ${moves}
                      while read -r package; do
                        [ -z "''${skip[$package]:-}" ] || continue
                        [ -d "$package/include" ] || [ -d "$package/resource-root/include" ] || [ -f "$package/useful_cpu.h" ] || continue
                        name=$(stripHash "$package" | sed -E 's/-dev$//; s/-[0-9].*//; s/-${backend}$//')
                        target=''${shifted[$package]-$package}
                        mkdir -p "$name/nix/store"
                        ln -sT "$package" "$name/nix/store/''${target##*/}"
                      done < ${headers}/store-paths
                    '');
                  in
                  pkgs.symlinkJoin {
                    inherit (fullApp) name;
                    paths = [ fullApp sources ];
                    postBuild = ''
                      mkdir -p "$out/lib"
                      for library in ${lib.escapeShellArgs appLibs} ${ipsec}; do
                        [ -f "$library" ] || { echo "missing $library" >&2; exit 1; }
                        ln -sT "$library" "$out/lib/''${library##*/}"
                      done
                    '';
                    passthru = removeAttrs (measured.passthru or { }) [ "tests" ] // {
                      backendLibs = fullOf shift measured.backendLibs;
                      custom_dpdk = fullOf shift measured.custom_dpdk;
                    };
                  };
              in
              forLayout lib.id // lib.optionalAttrs (launch.${app} ? ${stack}) {
                layouts = lib.mapAttrs (key: _: forLayout (layout app stack (lib.toInt key))) launch.${app}.${stack}.layouts;
              })) tablePrograms;
            shiftedProgram = shift: package:
              let
                move = input: if lib.isDerivation input then shift input else input;
                passthru = lib.mapAttrs (_: move) (removeAttrs package.passthru [ "tests" ]);
              in
              shift package // passthru // { inherit passthru; };
            # [{ name, tree }]: the components, and trees whose entries make up theirs.
            sourceTrees = stack: program:
              let
                inherit (pkgs) lib;
                packages = map (item: item.package) (builtins.genericClosure {
                  startSet = [{ key = program.drvPath; package = program; }];
                  operator = item: map (package: { key = package.drvPath; inherit package; })
                    (builtins.filter lib.isDerivation (lib.concatMap (name: lib.toList (item.package.${name} or [ ]))
                      [ "buildInputs" "propagatedBuildInputs" "joined" "backendLibs" "custom_dpdk" ]));
                });
                built = builtins.filter (package: lib.any (lib.hasPrefix "-march=") (package.stdenv.cc.nixSupport.cc-cflags or [ ])) packages;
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
                  installPhase = ''
                    mkdir $out
                    cp -r $NIX_BUILD_TOP/*/ $out
                  '' + lib.optionalString (lib.getName package == "evalsync-cpp") ''
                    # protobuf_generate_cpp in cpp/CMakeLists.txt uses the basename of the proto.
                    mkdir -p $out/source/cpp/build
                    ${pkgs.protobuf}/bin/protoc -I $out/source/proto --cpp_out=$out/source/cpp/build $out/source/proto/sync.proto
                  '' + lib.optionalString (lib.getName package == "fstack") ''
                    # lib/Makefile's MHEADERS and MSRCS. makeobjops.awk prints the VPATH
                    # spelling in the output. Both generators accept missing input as empty.
                    freebsd=$NIX_BUILD_TOP/source/lib/../freebsd
                    cd "$out/source/lib"
                    for input in "$freebsd"/kern/{bus,device,linker}_if.m "$freebsd/opencrypto/cryptodev_if.m"; do
                      test -f "$input"
                      test -s "$input"
                      awk -f "$freebsd/tools/makeobjops.awk" "$input" -h
                    done
                    awk -f "$freebsd/tools/makeobjops.awk" "$freebsd/kern/linker_if.m" -c
                    awk -f "$freebsd/tools/makeobjops.awk" "$freebsd/opencrypto/cryptodev_if.m" -c
                    test -f "$freebsd/kern/vnode_if.src"
                    test -s "$freebsd/kern/vnode_if.src"
                    for mode in -p -q -h; do
                      awk -f "$freebsd/tools/vnode_if.awk" "$freebsd/kern/vnode_if.src" "$mode"
                    done
                    # machine_includes on x86_64 has MACHINE_CPUARCH=amd64 and X86_INCLUDES=1.
                    mkdir -p machine_include/{machine,x86}
                    cp -r "$freebsd"/amd64/include/* machine_include/machine/
                    cp -r "$freebsd"/x86/include/* machine_include/x86/
                  '' + lib.optionalString (builtins.elem (lib.getName package) [ "seastar" "seastar-fixed" ]) ''
                    # Seastar installs the Ragel headers. Generate metrics2.pb.* as in seastar_generate_protobuf.
                    gen=$out/source/build/gen
                    proto=$out/source/src/proto
                    mkdir -p $gen/include/seastar/http $gen/src/proto
                    ln -s ${package}/include/seastar/http/{chunk_parsers,request_parser,response_parser}.hh $gen/include/seastar/http/
                    ${pkgs.protobuf}/bin/protoc --cpp_out=$gen/src/proto -I$proto $proto/metrics2.proto
                  '' + lib.optionalString (lib.getName package == "vpp") ''
                    ln -sT ${package.apiSources} $out/source/src/build
                  '' + lib.optionalString (lib.getName package == "h2o-${stack}") ''
                    # CMakeLists.txt generates this header in the binary directory.
                    quicly=$out/source/deps/quicly
                    mkdir -p $out/source/build
                    $quicly/misc/probe2trace.pl -a tracer < $quicly/quicly-probes.d > $out/source/build/quicly-tracer.h
                  '' + lib.optionalString (lib.getName package == "knot-native-core") (
                    let flags = lib.filter (lib.hasInfix "fastparser") package.configureFlags; in
                    ''
                      case ${lib.escapeShellArg (lib.concatStringsSep " " flags)} in
                        "")
                          grep -Fq 'AS_IF([test -d ".git"], [enable_fastparser=no], [enable_fastparser=yes])' \
                            "$out/upstream/configure.ac" || { echo "unknown Knot fastparser default" >&2; exit 1; }
                          if [ -d "$out/upstream/.git" ]; then variant=t0; else variant=g2; fi ;;
                        --enable-fastparser|--enable-fastparser=yes) variant=g2 ;;
                        --disable-fastparser|--enable-fastparser=no) variant=t0 ;;
                        *) echo "unknown Knot fastparser flags" >&2; exit 1 ;;
                      esac
                      # src/libzscanner/Makefile.inc copies the pre-generated parser.
                      scanner=$out/upstream/src/libzscanner/scanner.c
                      cp $scanner.$variant $scanner
                    ''
                  ) + lib.optionalString (lib.getName package == "intel-ipsec-mb") ''
                    # NASM records lib/<isa> as compilation directory, with paths relative to lib/.
                    (
                      cd "$out/source/lib"
                      shopt -s nullglob
                      for isa in */; do
                        asm=("$isa"*.asm)
                        [ ''${#asm[@]} -gt 0 ] || continue
                        for folder in */; do
                          inputs=("$folder"*.asm "$folder"*.inc)
                          [ ''${#inputs[@]} -gt 0 ] || continue
                          mkdir -p "$isa$folder"
                          ln -sr -t "$isa$folder" "''${inputs[@]}"
                        done
                      done
                    )
                  '';
                });
                named = name: lib.findFirst (package: nameOf package == name) null packages;
              in
              map (package: { name = nameOf package; tree = patched package; }) built
              ++ lib.optional (rustSourcesOf ? ${stack}) { name = "rust"; tree = rustSourcesOf.${stack}; }
              ++ lib.optionals (stack == "gvisor") [
                { name = "gvisor-cgo"; tree = "${named "gvisor"}/share/gvisor-cgo"; }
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
              ++ lib.optional (stack == "demikernel") {
                name = "demikernel-dpdk-bindings";
                tree = program.backendLibs.dpdkBindings;
              }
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
            # The stack's Rust standard library and its dependencies at the paths in rustc's line tables.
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
              demikernel =
                let
                  # This nightly's rust-src has no vendor directory. These pins come from its library/Cargo.lock.
                  crate = name: version: sha256: pkgs.fetchurl {
                    url = "https://static.crates.io/crates/${name}/${name}-${version}.crate";
                    inherit sha256;
                  };
                  crates = [
                    (crate "addr2line" "0.24.2" "dfbe277e56a376000877090da837660b4427aad530e3028d44e0bffe4f89a1c1")
                    (crate "compiler_builtins" "0.1.146" "a97117b1434b79833f39a5fabdf82f890bd98c1988334dea1cb67f7e627fa311")
                    (crate "gimli" "0.31.1" "07e28edb80900c19c28f1072f2e8aeca7fa06b23cd4169cefe1af5aa3260783f")
                    (crate "hashbrown" "0.15.2" "bf151400ff0baff5465007dd2f3e717f3fe502074ca563069ce3a6629d07b289")
                    (crate "libc" "0.2.169" "b5aba8db14291edd000dfcc4d620c7ebfb122c613afb886ca8803fa4e128a20a")
                    (crate "memchr" "2.7.4" "78ca9ab1a0babb1e7d5695e3530886289c18cf2f87ec19a575a0abdce112e3a3")
                    (crate "miniz_oxide" "0.8.3" "b8402cab7aefae129c6977bb0ff1b8fd9a04eb5b51efc50a70bea51cda0c7924")
                    (crate "object" "0.36.7" "62948e14d923ea95ea2c7c86c71013138b66525b86bdc08d2dcc262bdb497b87")
                  ];
                in
                rustSources "2025-02-17/rust-src-nightly" "sha256-Juuacu9ZdYKIWCxohEV4gLLjlT/Vo4Nfk/ckZg1Ai4I=" ''
                  mkdir -p $out/rust/deps
                  for archive in ${lib.escapeShellArgs crates}; do
                    tar -C $out/rust/deps -xf "$archive"
                  done
                '';
            };
            # All of one stack: nix build .#benchmarks-symbols-of.tas links each measured program
            # beside its symbols package.
            benchmarks-symbols-of = pkgs.lib.genAttrs tableStacks (stack: pkgs.linkFarm "benchmarks-symbols-${stack}"
              (pkgs.lib.concatMapAttrs
                (app: symbols: {
                  "${app}/measured" = measuredPrograms.${app}.${stack};
                  "${app}/symbols" = symbols.${stack};
                })
                benchmarks-symbols));
            h2o = import ./benchmarks/h2o { inherit pkgs libs evalsync socket-mux build_type; };
            spdk = import ./benchmarks/spdk {
              inherit pkgs evalsync socket-mux build_type;
              libs = spdkDirectory libs;
            };
            memcached = import ./benchmarks/memcached { inherit pkgs libs evalsync libevent-mux build_type; };
            knot = import ./benchmarks/knot { inherit pkgs libs evalsync socket-mux build_type; };
            haproxy = import ./benchmarks/haproxy { inherit pkgs libs evalsync socket-mux build_type; };
            tensorflow-serving = import ./benchmarks/tensorflow-serving { inherit pkgs libs evalsync socket-mux build_type; };
            manticore = import ./benchmarks/manticore { inherit pkgs libs evalsync socket-mux build_type; };
            clickhouse = import ./benchmarks/clickhouse { inherit pkgs libs evalsync socket-mux build_type; };

            launch = import ./launch { inherit pkgs evalsync layout workloads fixedNames; benchmarks = measuredPrograms; };
            launch-record = import ./launch/record {
              inherit pkgs evalsync masstree h2o spdk fixedStacks workloads layoutFor shiftedProgram;
              fixedMasstree = fixedPrograms.masstree;
              fixedH2O = fixedPrograms.h2o;
              fixedSpdk = fixedPrograms.spdk;
            } // {
              # Reads marks.bin and sniff.bin after a run, and SPDK's pdus.bin. Not in launch/record, as every
              # recording launcher copies that directory and would change with this rule.
              reader =
                let
                  src = pkgs.lib.fileset.toSource {
                    root = ./.;
                    fileset = pkgs.lib.fileset.unions [
                      ./launch/sniffer/capture.hh
                      ./launch/sniffer/latency.cc
                      ./launch/sniffer/spdk.hh
                      ./launch/sniffer/events.cc
                      ./launch/record/linux_record.h
                      ./frameworks/record/sb_events.h
                    ];
                  };
                in
                pkgs.runCommandCC "stackbench-latency-reader" { } ''
                  mkdir -p $out/bin
                  $CXX -std=c++20 -O2 -Wall -Wextra -Werror ${src}/launch/sniffer/latency.cc -o $out/bin/stackbench-latency-split
                  $CXX -std=c++20 -O2 -Wall -Wextra -Werror ${src}/launch/sniffer/events.cc -o $out/bin/stackbench-latency-events
                '';
            };

            # Live test framework (NixOS guest, host tools, self-tests); xylem built
            # for the tree's CPU (libs.native.march: "native" is its packages.default)
            tests = import ./tests {
              inherit pkgs libs evalsync stack-executor launch workload;
              inherit (launch-record) recordTools;
              inherit (nixpkgs.lib) nixosSystem;
              xylem = (xylem.lib.${system}.packagesFor libs.native.march).default;
              benchmarks = { inherit knot haproxy tensorflow-serving manticore h2o masstree memcached clickhouse spdk; };
            };

            # (a stack's own default compiler is gcc)
            stackOf = make: { default = make { inherit build_type; inherit (libs) compiler; }; make = args: make ({ inherit (libs) compiler; } // args); };
            stackWithFixed = make: stackOf make // {
              fixed = make { inherit build_type; inherit (libs) compiler; fixed = true; };
            };
            ntcpBuild = ntcpStack.makeBuild { inherit build_type; inherit (libs) compiler; };

            stacks = {
              gvisor = stackWithFixed gvisor.makeGvisor;
              # nix build .#stacks.{ix,seastar,tas}.{default,fixed}.tests.simulated
              ix = stackWithFixed ix.makeIX;
              mtcp = stackWithFixed mtcp.makeMTCP;
              tas = stackWithFixed tas.makeTAS;
              caladan = stackWithFixed caladan.makeCaladan;
              seastar = stackWithFixed seastar.makeSeastar;
              iip = stackWithFixed iip.makeIIP;
              vpp = stackOf vpp.makeVPP;
              fstack = stackWithFixed fstack.makeFStack;
              demikernel = stackWithFixed demikernel.makeDemikernel;
              # the shim and ntcp's DPDK example of the type
              ntcp = { default = ntcpBuild.shim; inherit (stackOf ntcpStack.makeNtcp) make; } // builtins.removeAttrs ntcpBuild [ "shim" ];
              rdma = stackOf rdma.makeRdma;
            };

            frameworks = {
              evalsync = evalsync.combined;
              stack-executor = {
                inherit (stack-executor) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp rdma;
                # nix build .#frameworks.stack-executor.demikernel-fixed.tests.lifecycle
                demikernel-fixed = stack-executor.makeStackExecutor { backend = "demikernel"; fixed = true; };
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
              clickhouse = {
                inherit (clickhouse) default linux ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor ntcp source;
                stock = clickhouse.stockReference;
                make = clickhouse.makeClickHouse;
              };
              inherit tensorflow-serving manticore;
            } // lib.mapAttrs (app: variants: lib.attrsets.unionOfDisjoint variants (lib.getAttrs fixedNames measuredPrograms.${app})) {
              knot = {
                inherit (knot) default linux ix mtcp tas caladan seastar vpp iip fstack demikernel gvisor ntcp stock tests;
                make = knot.makeKnot;
              };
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

          in
          {
            inherit stacks frameworks benchmarks tests benchmarks-symbols benchmarks-symbols-of;
            checks = {
              application-compilers = applicationCompilers libs build_type benchmarks;
              fstack-fixed = import ./tests/selftest/fstack-fixed.nix { inherit pkgs measuredPrograms; };
              mtcp-fixed = import ./tests/selftest/mtcp-fixed.nix { inherit pkgs measuredPrograms; };
              caladan = measuredPrograms.masstree.caladan.backendLibs.tests.faults;
              caladan-fixed = measuredPrograms.masstree.caladan-fixed.backendLibs.tests.faults;
            };
            # nix build .#launch.masstree.linux: how a cell starts on a server (launch)
            inherit launch launch-record;

            lib = {
              inherit measuredPrograms stack-executor socket-mux libevent-mux masstree h2o spdk memcached clickhouse knot haproxy;
            };
          };

        # The other four applications have their own compiler policies. Check the named programs
        # against their factories and the wrappers of their cores and adapters, without building them.
        # TF Serving's variant replays its Bazel link, and ClickHouse's stock copies its core.
        applicationCompilers = libs: build_type: benchmarks:
          let
            check = app: variants:
              let
                programs = removeAttrs variants [ "make" "tests" "source" "model" "client" ];
                names = [ "default" "stock" ] ++ (if app == "haproxy" then lib.remove "iip" tableBackends else tableBackends);
                checkProgram = name: program:
                  let
                    label = "${libs.compiler}.${build_type}.${app}.${name}";
                    backend = if name == "default" then "linux" else name;
                    stock = name == "stock";
                    tf = app == "tensorflow-serving";
                    followsTree = if app == "haproxy" then backend != "seastar"
                      else builtins.elem backend [ "caladan" "demikernel" "fstack" "ix" "ntcp" ];
                    adapterCC = (libs.selectStdenv { compiler = if followsTree then libs.compiler else "clang"; }).cc;
                    coreCC = if app == "haproxy" then adapterCC else (libs.native.stdenv
                      (if app == "clickhouse" then pkgs.llvmPackages_21.stdenv else pkgs.llvmPackages_18.stdenv)).cc;
                    core = if tf then variants.stock.build else if app == "clickhouse" && stock then program.core else program;
                    owner = if tf then program.ownerCore else program;
                    find = layer: pred: lib.findSingle pred (throw "${label}: missing ${layer}") (throw "${label}: multiple ${layer} inputs");
                    mux = find "socket-mux" (input: input ? stackbenchLayers) owner.buildInputs;
                    adapter = builtins.head mux.joined;
                    executor = find "stack-executor" (input: input ? stackbench_backend) adapter.propagatedBuildInputs;
                    dpdk = if tf then owner.dpdk else program.custom_dpdk;
                    layers = [ adapter executor mux.custom_dpdk dpdk ] ++ lib.optional (backend != "linux") mux.backendLibs
                      ++ lib.optional tf owner;
                  in
                  assert lib.assertMsg (program.stackbenchVariantBuild.requested == libs.buildType.name build_type
                    && (if stock then program.drvPath != variants.linux.drvPath else
                      program.backend == backend && program.drvPath == (variants.make { inherit backend; }).drvPath))
                    "${label}: wrong build type, backend or factory result";
                  assert lib.assertMsg (core.stdenv.cc.drvPath == coreCC.drvPath) "${label}: wrong core compiler";
                  assert lib.assertMsg (stock || (adapter.stackbench_backend == backend && executor.stackbench_backend == backend
                    && lib.all (layer: layer.stdenv.cc.drvPath == adapterCC.drvPath) layers))
                    "${label}: wrong socket-mux backend or compiler";
                  {
                    drv = builtins.unsafeDiscardStringContext program.drvPath;
                    core = coreCC.name;
                    adapter = if stock then null else adapterCC.name;
                  };
              in
              assert lib.assertMsg (builtins.attrNames programs == lib.sort builtins.lessThan names)
                "${app}: unexpected variants ${builtins.toJSON (builtins.attrNames programs)}";
              assert lib.assertMsg ((variants.make { }).drvPath == variants.linux.drvPath) "${app}: factory default is not Linux";
              lib.mapAttrs checkProgram programs;
          in
          pkgs.writeText "application-compilers.json" (builtins.toJSON (lib.mapAttrs check
            (lib.getAttrs [ "haproxy" "clickhouse" "manticore" "tensorflow-serving" ] benchmarks)));

        # The release tree is the flake's own; buildTypes.<name> is each type's.
        trees = builtins.mapAttrs (_: tree native) libs.buildType.switch;
        # Machines other than the build host (a bare-metal site's, tests/harness/bare.py):
        # machines.<cpu>.<build type>, every DPDK built for that CPU; machines.<cpu>.clang as clang.
        machines = builtins.listToAttrs (map
          (cpu: { name = cpu; value = builtins.mapAttrs (_: tree (stacksFor cpu "gcc")) libs.buildType.switch // { clang = clangOf cpu; }; })
          [ "skylake-avx512" "broadwell" "znver2" ]);
        # clang.<build type> selects Clang throughout the five table programs. The other applications
        # retain their own toolchain APIs and core pins. Live tests belong to the default tree.
        clangStacks = machine: stacksFor machine "clang";
        clangTrees = machine: builtins.mapAttrs (_: tree (clangStacks machine)) libs.buildType.switch;
        clangOf = machine: builtins.mapAttrs
          (_: set: {
            inherit (set) stacks frameworks benchmarks benchmarks-symbols benchmarks-symbols-of launch launch-record checks;
            deps = { inherit ((clangStacks machine).libs) dpdk dpdk2603; };
          })
          (clangTrees machine);
        clang = clangOf null;
        release = trees.release;

      in
      {
        # Use legacyPackages for nested structure (nix build .#stacks.ix, etc.)
        legacyPackages = {
          inherit (release) stacks frameworks tests benchmarks benchmarks-symbols benchmarks-symbols-of launch launch-record;

          # nix build .#buildTypes.relwithdebinfo.benchmarks.h2o.ntcp
          buildTypes = trees;
          inherit machines clang;

          deps = {
            dpdk = libs.dpdk;
          };
        };

        checks = release.checks // lib.mapAttrs' (name: lib.nameValuePair "${name}-clang") clang.release.checks // {
          compilers = import ./deps/libs/compiler-gate.nix {
            inherit pkgs;
            # Walk the public variants of the five table programs, including default and stock.
            sets =
              assert lib.assertMsg (lib.unique apps == apps && lib.unique fixedStacks == fixedStacks)
                "compiler gate: duplicate application or fixed stack";
              builtins.mapAttrs
                (_: lib.concatMapAttrs (type: set: lib.concatMapAttrs
                  (app: variants: lib.mapAttrs' (stack: lib.nameValuePair "${type}.${app}.${stack}")
                    (removeAttrs variants [ "make" "tests" ]))
                  (lib.getAttrs apps set.benchmarks)))
                { gcc = trees; inherit clang; };
          };
        };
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

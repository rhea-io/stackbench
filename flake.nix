{
  description = "Stackbench - Network stack benchmarking monorepo";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/1c8ba8d3f7634acac4a2094eef7c32ad9106532c";
    # Only the new Netstack release needs Go 1.27.4.
    gvisor-nixpkgs.url = "github:NixOS/nixpkgs/2578a3f6178e116798c9294895df1dba62eac78b";
    flake-utils.url = "github:numtide/flake-utils";

    # ntcp's source, Rust toolchain and DPDK recipe, with ntcp's own nixpkgs.
    ntcp.url = "github:minhuw/ntcp/577564338f51747fc4e6e9bea709e76cd9040efa";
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

        # Cargo hashes RUSTFLAGS into -C extra-filename. In fat LTO that can swap
        # the order of two crates of the same name (memchr from std and from Cargo).
        # Keep the measured flags and let the Nix rustc wrapper add the line tables.
        # Changing the profile instead also changes crate IDs and makes cc-rs build
        # ntcp-io-dpdk's shim.c with frame pointers.
        ntcpLineTables = rustflags: stack: stack // {
          makeNtcp = options:
            let shim = stack.makeNtcp options; in
            # RelWithDebInfo already emits and checks Rust debug info. Keep Cargo's measured flags here too.
            if options.build_type == "RelWithDebInfo" then shim.overrideAttrs { RUSTFLAGS = rustflags; }
            else assert pkgs.lib.assertMsg (shim.CARGO_PROFILE_RELEASE_DEBUG == "0")
              "benchmarks-symbols: ntcp's line tables are for Release only";
            shim.overrideAttrs (final: old: {
              RUSTFLAGS = rustflags;
              NIX_RUSTFLAGS = "-C debuginfo=line-tables-only";
              postBuild = old.postBuild + ''
                $AR p "$archive" "$(cat rust-objects)" > lto.o
                [[ $($READELF -S -W lto.o) == *" .debug_info "* ]] || { echo "the fat-LTO object has no debug info" >&2; exit 1; }
                rm lto.o
              '';
              passthru = old.passthru // {
                stackbenchBuild = old.passthru.stackbenchBuild // {
                  debug = true;
                  source = old.passthru.stackbenchBuild.source
                  + ", RUSTFLAGS=${final.RUSTFLAGS}, NIX_RUSTFLAGS=${final.NIX_RUSTFLAGS}, unstripped (flake.nix benchmarks-symbols)";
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

        # pkgs for the libs of a debugInfo set. For Knot's Seastar, Clang 19.1.7's -g changes
        # ten functions and -gline-tables-only preserves them: without variables, with every line and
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
        # Keep Cargo's measured flags and profile as for ntcp. Demikernel's nightly
        # has no Nix rustc wrapper. In Release, override -C strip=debuginfo and keep
        # MIR inlining's no-debug behaviour even while emitting line tables.
        # With panic=abort, debug info adds CFI to .eh_frame. LLD puts it before
        # the code, so move it past the data and start the code at the measured
        # .init. text-identity.py checks this donor (debugBuild) as well as the
        # measured library with its .debug_* sections and the twin's DPDK path.
        demikernelWithDebugInfo = layouts: measured: debug: debug // {
          makeDemikernel = options:
            let
              m = measured.makeDemikernel options;
              # RelWithDebInfo keeps Cargo's debug sections with both GCC and Clang.
              # Use the twin's own library and DPDK. A graft would add those sections twice.
              profileDebug = m.CARGO_PROFILE_RELEASE_DEBUG == "2";
              d = (debug.makeDemikernel options).overrideAttrs (_: {
                inherit (m) RUSTFLAGS;
              } // pkgs.lib.optionalAttrs (!profileDebug) {
                RUSTC_WRAPPER = pkgs.writeShellScript "demikernel-rustc" ''
                  set -e
                  if [[ $CARGO_CRATE_NAME == demikernel ]]; then
                    init=$(objdump -h ${m}/lib/libdemikernel.so | awk '$2 == ".init" { print "0x" $4 }')
                    cat > "$TMPDIR/demikernel.ld" <<EOF
                  SECTIONS { .eh_frame : { *(.eh_frame) } } INSERT AFTER .bss;
                  SECTIONS { .init ''${init:?} : { KEEP(*(.init)) } } INSERT BEFORE .fini;
                  EOF
                    set -- "$@" -C "link-arg=-Wl,-T,$TMPDIR/demikernel.ld"
                  fi
                  exec "$@" -C debuginfo=line-tables-only -C strip=none -Zinline-mir-preserve-debug=no
                '';
              });
              wrap = number:
                let
                  # As backendLibs in the launcher's layout, including the empty shell argument for all programs.
                  real = if number == null then lib.id else layouts.layout number "''" m;
                  library = real m;
                  # Only the Release wrapper generates a demikernel.ld to retarget.
                  donor = if number == null then lib.id
                    else if profileDebug then layouts.layout number "''" d
                    else layouts.demikernelDonor number library d;
                  measuredDpdk = real m.dpdk;
                  dpdk = donor d.dpdk;
                  debugBuild = donor d;
                in
                assert lib.assertMsg (number == null || (library != m && debugBuild != d && measuredDpdk != m.dpdk && dpdk != d.dpdk))
                  "benchmarks-symbols: expected both Demikernel libraries and DPDKs to move";
                assert lib.assertMsg (builtins.stringLength "${measuredDpdk}" == builtins.stringLength "${dpdk}")
                  "benchmarks-symbols: demikernel's DPDK store paths differ in length";
                pkgs.runCommand d.name
                  {
                    nativeBuildInputs = [ pkgs.binutils-unwrapped pkgs.python3 ];
                    passthru = d.passthru // { inherit dpdk debugBuild; } // lib.optionalAttrs (number == null) { shifted = wrap; };
                  } ((if number == null then ''
                    cp -r ${d} $out
                    chmod -R u+w $out
                    substituteInPlace $out/lib/pkgconfig/demikernel.pc --replace-fail ${d} $out
                  '' else ''
                    mkdir -p $out/lib
                  '') + ''
                    lib=$out/lib/libdemikernel.so
                    ${if profileDebug then ''
                      ${lib.optionalString (number != null) "cp ${debugBuild}/lib/libdemikernel.so $lib"}
                      [[ $(readelf -d "$lib") == *"${dpdk}/lib"* ]] || { echo "the twin does not name its DPDK" >&2; exit 1; }'' else ''
                    cp --no-preserve=mode ${library}/lib/libdemikernel.so $lib
                    python3 -I - "$lib" ${measuredDpdk} ${dpdk} <<'PY'
                    import sys
                    path, old, new = sys.argv[1], sys.argv[2].encode(), sys.argv[3].encode()
                    data = open(path, "rb").read()
                    assert data.count(old) >= 1, "the measured library does not name its DPDK"
                    open(path, "wb").write(data.replace(old, new))
                    PY
                    args=()
                    while read -r section; do
                      objcopy --dump-section "$section=$section.bin" ${debugBuild}/lib/libdemikernel.so scratch.so
                      args+=(--add-section "$section=$section.bin")
                    done < <(readelf -SW ${debugBuild}/lib/libdemikernel.so | sed -nE 's/^ *\[ *[0-9]+\] (\.debug_[^[:space:]]+) .*/\1/p')
                    [ ''${#args[@]} -gt 0 ] || { echo "the debug build has no debug sections" >&2; exit 1; }
                    objcopy "''${args[@]}" $lib
                    ''}
                    [[ $(readelf -SW $lib) == *" .debug_line "* ]] || { echo "no line tables in $lib" >&2; exit 1; }
                    socket=$(nm -D --defined-only $lib | awk '$3 == "demi_socket" { print $1 }')
                    [[ $(addr2line -e $lib "0x''${socket:?}") == */src/*.rs:[1-9]* ]] || { echo "no Rust line for demi_socket in $lib" >&2; exit 1; }
                  '');
            in
            wrap null;
        };

        # The libs (shared utilities: DPDK, stdenv selection, etc.) and network stacks of
        # one CPU (`machine`, deps/libs; null: the build host's) and compiler. `symbols`
        # takes the measured build type and returns its unstripped twin. `symbolType` is
        # that type in the twin and null in the measured set.
        stacksFor = machine: compiler: symbolType:
          let
            debugInfo = symbolType != null;
            libsFor = pkgs: import ./deps/libs { inherit pkgs machine debugInfo compiler; };
            # Preserve RelWithDebInfo's -g: overriding it with -gline-tables-only changes
            # Clang's code in Masstree and DPDK. evalsync always builds as Release.
            evalsyncLibs = libsFor (if debugInfo then clangLineTables else pkgs);
            libsOf = if compiler == "clang" && symbolType == "RelWithDebInfo" then libsFor pkgs else evalsyncLibs;
            libs = if debugInfo then ipsecMbLineTables libsOf else libsOf;
            ntcpOf = import ./stacks/ntcp { inherit pkgs libs ntcp; };
          in
          {
            inherit libs;
            # Every benchmark links its C++ library, built for the same CPU.
            evalsync = import ./frameworks/evalsync {
              inherit pkgs pyproject-nix uv2nix pyproject-build-systems;
              # Even line tables change Clang 19's code in sync.pb.cc. Match the twin's switch
              # in the measured library too, then let the usual fixup strip it.
              stdenv =
                let env = evalsyncLibs.selectStdenv { }; in
                if compiler == "clang" && !debugInfo then
                  pkgs.stdenvAdapters.addAttrsToDerivation { NIX_CFLAGS_COMPILE = "-gline-tables-only"; } env
                else env;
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
                demikernelWithDebugInfo libs.layouts (stacksFor machine compiler null).demikernel
                  (demikernelOf libs)
              else demikernelOf libs;
            ntcpStack =
              if debugInfo then ntcpLineTables (stacksFor machine compiler null).libs.native.rustflags ntcpOf
              else ntcpOf;
            rdma = import ./stacks/rdma { inherit pkgs libs ntcp xylem-rdma; };
            symbols = if debugInfo then null else stacksFor machine compiler;
          };
        native = stacksFor null "gcc" null;
        inherit (native) libs evalsync ix mtcp tas caladan seastar iip vpp fstack gvisor demikernel ntcpStack rdma;

        tableBackends = [ "linux" "gvisor" "ntcp" "caladan" "seastar" "fstack" "mtcp" "iip" "demikernel" "ix" "tas" "vpp" ];
        fixedStacks = [ "caladan" "demikernel" "fstack" "gvisor" "iip" "ix" "mtcp" "seastar" "tas" ];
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
            tableStacks = tableBackends ++ fixedNames;
            fixedPrograms = (tree (inputs // { fixed = true; }) build_type).lib;
            measuredPrograms = lib.mapAttrs (app: variants: variants // lib.genAttrs fixedNames
              (name: fixedPrograms.${app}.${lib.removeSuffix "-fixed" name})) { inherit masstree memcached h2o spdk knot; };
            # Layout k of an application on a stack: what takes a package that its launcher names (the application, the
            # stack's daemon, DPDK) to the same package with its functions shifted (deps/libs/layouts).
            layoutFor = programs: app: stack: number: libs.layouts.layout number tablePrograms.${app} programs.${app}.${stack};
            layout = layoutFor measuredPrograms;
            # Each of them of the twin set (stacksFor's symbols): every layer of the server (the
            # application, socket-mux or libevent-mux, stack-executor, the stack's library and
            # daemons, DPDK with its mlx5 PMD, masstree's jemalloc, SPDK, Knot's core, Rust and Go
            # code) built as this tree's, plus debug info (C/C++: the compiler wrapper's -g, or
            # clangLineTables; Rust: ntcpLineTables and demikernelWithDebugInfo; Go: its DWARF kept),
            # unstripped, for perf's symbol, srcline and inline views. The code is this tree's: no
            # optimisation level, frame pointers, sibling-call or profiling switch differs (call
            # stacks come from LBR, perf record --call-graph lbr, so no frame pointers are needed).
            # To match the twin's code generation, measured Clang 19 builds use
            # -gline-tables-only for H2O's picotls.c (Release only) and evalsync's C++
            # library (built as Release for both Release and RelWithDebInfo benchmarks).
            # Fixup strips the line tables except for H2O on IX, where the linker does.
            # PCs of a record on the measured build resolve through it only if the code is the
            # same bytes: tests.text-identity (textIdentity) compares them. -march=native: both
            # sides must be built on the same host.
            symbolsTree = tree (symbols build_type) build_type;
            benchmarks-symbols = lib.mapAttrs (app: program: lib.genAttrs tableStacks (stack:
              let
                backend = lib.removeSuffix "-fixed" stack;
                measured = measuredPrograms.${app}.${stack};
                debug = symbolsTree.lib.measuredPrograms.${app}.${stack}.overrideAttrs (final: old: {
                  postFixup = (old.postFixup or "") + ''
                    elf=$out/bin/.${program}-wrapped
                    [ -e $elf ] || elf=$out/bin/${program}
                    [[ $($READELF -S -W $elf) == *" .debug_line "* ]] || { echo "$elf has no line tables" >&2; exit 1; }
                  '';
                  passthru = old.passthru // {
                    tests = (old.passthru.tests or { }) // {
                      text-identity = textIdentity program measured final.finalPackage;
                    };
                  };
                });
                numbered = key: launcher:
                  let
                    inherit (launcher) cell;
                    number = lib.toInt key;
                    launched = shiftedProgram (layout app stack number) measured;
                    twin = shiftedProgram (libs.layouts.layout number program debug) debug;
                    identity = (textIdentity program launched twin).overrideAttrs (old: {
                      # Check the unstripped program. text-identity checks its executable sections against the launcher's.
                      buildCommand = ''
                        python3 -I ${./deps/libs/layouts/check-number.py} ${./deps/libs/layouts/layouts.py} ${key} "$program" \
                          ${libs.layouts.kit program debug} ${debug} "$twinApp"
                      '' + old.buildCommand;
                    });
                  in
                  assert lib.assertMsg (cell.app == app && cell.stack == backend && cell.fixed == (stack != backend)
                    && cell.variant == "${identity.measuredApp}" && cell.variant != "${measured}"
                    && cell.paths == lib.optionalAttrs (backend != "linux") {
                      backendLibs = "${identity.measuredStack}";
                      custom_dpdk = "${identity.measuredDpdk}";
                    }) "benchmarks-symbols: ${app}.${stack} layout ${key} does not match its launch cell";
                  assert lib.assertMsg (libs.layouts.hasLayout key identity.measuredApp && libs.layouts.hasLayout key identity.twinApp)
                    "benchmarks-symbols: ${app}.${stack} layout ${key} has the wrong link number";
                  withSources app backend (twin // { tests.text-identity = identity; });
              in
              withSources app backend debug // lib.optionalAttrs (launch.${app} ? ${stack}) {
                layouts = lib.mapAttrs numbered launch.${app}.${stack}.layouts;
              })) tablePrograms;
            # A layout is a relink. Keep the build that supplied its objects for sourceTrees and static archives.
            shiftedProgram = shift: package:
              let
                move = input: if lib.isDerivation input then shift input else input;
                # backendLibs and custom_dpdk, and the SPDK library where present.
                passthru = lib.mapAttrs (_: move) (removeAttrs package.passthru [ "tests" ]);
              in
              shift package // passthru // {
                inherit shift passthru;
                unshifted = package;
                buildInputs = map move package.buildInputs;
                propagatedBuildInputs = map move package.propagatedBuildInputs;
              };
            # The twin with the sources its line tables name, in a directory for each component: each
            # package (application, framework, stack, library) that the set's compiler (-g...) built.
            #   /build/<X>/a.c is share/rhea/sources/<component>/<X>/a.c
            #   any other name is share/rhea/sources/<component>/<the name without a leading />:
            #   /rustc/<hash>/library/..., Go's <module>@<version>/... and bufio/bufio.go, and
            #   /nix/store/<package>/include/..., for which gcc, glibc, ... are components too.
            # The trees are the derivations' own, unpacked and patched; what a build generates is
            # missing. No path has different texts in two components of a twin. tests.sources
            # (symbols-sources.py) looks up every name.
            withSources = app: stack: twin:
              let
                inherit (pkgs) lib;
                build = twin.unshifted or twin;
                components = sourceTrees stack build;
                roots = app: [ app ] ++ lib.filter lib.isDerivation [ app.backendLibs app.custom_dpdk ];
                runtime = pkgs.closureInfo { rootPaths = roots twin; };
                moved = lib.optionals (twin ? unshifted) (libs.layouts.moved build);
                # SPDK takes evalsync-cpp directly. For the other apps, look through
                # evalsync-combined before shifting the provider to the twin's layout.
                appLibs =
                  let
                    input = name: lib.findSingle (pkg: lib.getName pkg == name)
                      (throw "benchmarks-symbols: missing ${app} ${name} input")
                      (throw "benchmarks-symbols: multiple ${app} ${name} inputs");
                    jemalloc = input "jemalloc" build.buildInputs;
                    cpp = input "evalsync-cpp" (
                      if app == "spdk" then build.buildInputs
                      else (input "evalsync-combined" build.buildInputs).joined
                    );
                    shift = twin.shift or lib.id;
                  in
                  lib.optional (app == "masstree") "${shift jemalloc}/lib/libjemalloc.so.2"
                  ++ [ "${shift cpp}/lib/libevalsync.so" ];
                # The adapters include these headers directly. Their paths in a static
                # archive need not be store references of the application that links it.
                headers = pkgs.closureInfo {
                  rootPaths = roots build ++ moved
                    ++ lib.optional (builtins.elem stack [ "tas" "caladan" "vpp" ]) ./deps/useful-cpu
                    # stacks/vpp/default.nix also includes useful_cpu.h alone under a distinct store path.
                    ++ lib.optional (stack == "vpp") (lib.fileset.toSource {
                      root = ./deps/useful-cpu;
                      fileset = ./deps/useful-cpu/useful_cpu.h;
                    });
                };
                moves = pkgs.writeText "header-moves" (lib.concatMapStrings (package: "${package} ${twin.shift package}\n") moved);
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
                  # The relink rewrites DWARF but drops include/. Install each link once, under the
                  # name in this layout, after symlinkJoin has assembled the component directories.
                  postBuild = ''
                    cd $out/share/rhea/sources
                    declare -A shifted=()
                    while read -r old new; do shifted[$old]=$new; done < ${moves}
                    while read -r package; do
                      [ -d "$package/include" ] || [ -d "$package/resource-root/include" ] || [ -f "$package/useful_cpu.h" ] || continue
                      name=$(stripHash "$package" | sed -E 's/-dev$//; s/-[0-9].*//; s/-${stack}$//')
                      target=''${shifted[$package]-$package}
                      mkdir -p "$name/nix/store"
                      ln -sT "$package" "$name/nix/store/''${target##*/}"
                    done < ${headers}/store-paths
                    mkdir -p "$out/lib"
                    for library in ${lib.escapeShellArgs appLibs}; do
                      [ -f "$library" ] || { echo "missing $library" >&2; exit 1; }
                      ln -sT "$library" "$out/lib/''${library##*/}"
                    done
                  '';
                  passthru = twin.passthru // {
                    inherit twin sources;
                    tests = twin.tests // {
                      sources = pkgs.runCommand "${twin.name}-sources-found"
                        { nativeBuildInputs = [ (pkgs.python3.withPackages (ps: [ ps.pyelftools ])) ]; } ''
                        set -o pipefail
                        python3 -I ${./symbols-sources.py} ${complete} ${twin.tests.text-identity} ${runtime}/store-paths ${moves} | tee $out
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
                      [ "buildInputs" "propagatedBuildInputs" "joined" "debugBuild" "backendLibs" "custom_dpdk" ]));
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
                    # Link only the assembly and include files that NASM's line tables name.
                    ${pkgs.python3.withPackages (ps: [ ps.pyelftools ])}/bin/python3 -I ${./symbols-sources.py} \
                      nasm ${package}/lib/libIPSec_MB.so $out/source/lib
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
                tree = twin.backendLibs.debugBuild.dpdkBindings;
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
            # The executable sections of the measured program and the twin's, of every ELF of the
            # stack's package (daemons, plugins) and of its DPDK (dlopen'd PMDs), and of every shared
            # object these load, are the same, and every layer of the twin has line tables: what is
            # compared, printed and masked is in text-identity.py. The sides are attributes, so that
            # a mutant overrides one (twinApp).
            textIdentity = program: measured: twin:
              let
                # (socket-mux's backendLibs is "" and libevent-mux's null on linux)
                orNone = package: if pkgs.lib.isDerivation package then package else "";
                inputsOf = package: package.buildInputs ++ package.propagatedBuildInputs;
                # Keep the inputs with .a and nix-support/ for the archive check. For numbered code use the
                # relink's transitive path map, including the dependencies whose nix-support/ it dropped.
                archiveInputs = package: inputsOf package ++ lib.optionals (package ? unshifted) (inputsOf package.unshifted);
                # Include providers behind joins (evalsync-cpp) and propagated libraries (intel-ipsec-mb).
                # For a numbered layout these are exactly the relinks, including the program. The
                # fixed inputs in layoutPaths have no second link to check against the ordinary one.
                measuredProviders = libs.layouts.moved (measured.unshifted or measured);
                twinProviders = libs.layouts.moved (twin.unshifted or twin);
                dependencyPairs =
                  let
                    pair = m: t:
                      assert lib.assertMsg (m.name == t.name && m.outputName == t.outputName)
                        "benchmarks-symbols: mismatched dependency outputs ${m} and ${t}";
                      [ "${(measured.shift or lib.id) m}" "${(twin.shift or lib.id) t}" ];
                  in
                  assert lib.assertMsg (builtins.length measuredProviders == builtins.length twinProviders)
                    "benchmarks-symbols: different dependency graphs for ${measured} and ${twin}";
                  lib.zipListsWith pair measuredProviders twinProviders;
                layoutPaths = package: moved:
                  let
                    # ntcp's static DPDK and Masstree's own jemalloc stay put across layout numbers,
                    # but each has distinct builds on the two sides.
                    unmoved = lib.optional (package.backend == "ntcp") package.unshifted.custom_dpdk
                      ++ lib.optionals (program == tablePrograms.masstree)
                        (lib.filter (input: lib.getName input == "jemalloc") package.unshifted.buildInputs);
                    runtimeInputs = moved ++ unmoved;
                    stack = package.unshifted.backendLibs;
                    donor = stack.debugBuild or null;
                  in {
                    # Pair each runtime path with its original output. `replaced` also includes other outputs and the donor.
                    runtime = map (input: "${package.shift input}") runtimeInputs;
                    ordinary = map (input: "${input}") runtimeInputs;
                    replaced = lib.concatMap (input: map (output: "${input.${output}}") input.outputs)
                      (moved ++ lib.optional (donor != null) donor);
                  } // lib.optionalAttrs (package.backend == "ntcp") {
                    # Static DPDK's own drivers still link the ordinary inputs that move with the application.
                    fixedDpdkInputs = map toString (lib.filter
                      (input: lib.elem input (inputsOf package.unshifted.custom_dpdk))
                      moved);
                  } // lib.optionalAttrs (package.backend == "demikernel") {
                    # The donor and the graft have the same name. Compare the two library links using
                    # only their own paths and dependencies, with the donor in place of the graft.
                    donorRuntime = map
                      (input: if input == donor then "${package.backendLibs.debugBuild}" else "${package.shift input}")
                      (libs.layouts.moved (stack.debugBuild or stack));
                  };
              in
              pkgs.runCommand "${twin.name}-text-identity"
                ({
                  nativeBuildInputs = [ (pkgs.python3.withPackages (ps: [ ps.pyelftools ])) ];
                  inherit program;
                  measuredApp = measured;
                  twinApp = twin;
                  measuredStack = orNone measured.backendLibs;
                  twinStack = orNone twin.backendLibs;
                  measuredDpdk = orNone measured.custom_dpdk;
                  twinDpdk = orNone twin.custom_dpdk;
                  measuredInputs = archiveInputs measured;
                  twinInputs = archiveInputs twin;
                  dependencyPairs = builtins.toJSON dependencyPairs;
                  symbolsSources = ./symbols-sources.py;
                  # Independent DWARF evidence for each relink, never used to authorise a path in code.
                  lineReferences = lib.optionalString (twin ? unshifted) (builtins.toJSON
                    (map (input: [ "${twin.shift input}" "${input}" ]) twinProviders));
                  layoutPaths = lib.optionalString (measured ? unshifted || twin ? unshifted)
                    (builtins.toJSON [ (layoutPaths measured measuredProviders) (layoutPaths twin twinProviders) ]);
                  debugBuild =
                    let donor = twin.backendLibs.debugBuild or null; in
                    assert lib.assertMsg
                      (twin.backend != "demikernel" ||
                      (lib.isDerivation donor && (!(twin ? unshifted) || donor != twin.unshifted.backendLibs.debugBuild)))
                      "benchmarks-symbols: missing or unshifted Demikernel debug donor";
                    orNone donor;
                } // lib.optionalAttrs (program == tablePrograms.masstree && libs.compiler == "clang") {
                  jemallocUnreachable = import ./jemalloc-unreachable.nix {
                    inherit pkgs;
                    twin = twin.unshifted or twin;
                  };
                } // lib.optionalAttrs (twin.backend == "demikernel" && !(twin ? unshifted)) {
                  donorInputs = builtins.toJSON (map (library: map toString (libs.layouts.moved library))
                    [ measured.backendLibs twin.backendLibs.debugBuild ]);
                }) ''
                set -o pipefail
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

            launch = import ./launch { inherit pkgs evalsync layout workloads fixedNames; benchmarks = measuredPrograms; };
            launch-record = import ./launch/record { inherit pkgs evalsync masstree workloads layoutFor shiftedProgram; };

            # Live test framework (NixOS guest, host tools, self-tests); xylem built
            # for the tree's CPU (libs.native.march: "native" is its packages.default)
            tests = import ./tests {
              inherit pkgs libs evalsync stack-executor benchmarks-trace launch workload;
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
            inherit stacks frameworks benchmarks tests benchmarks-trace benchmarks-symbols benchmarks-symbols-of;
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
          (cpu: { name = cpu; value = builtins.mapAttrs (_: tree (stacksFor cpu "gcc" null)) libs.buildType.switch // { clang = clangOf cpu; }; })
          [ "skylake-avx512" "broadwell" "znver2" ]);
        # clang.<build type> selects Clang throughout the five table programs. The other applications
        # retain their own toolchain APIs and core pins. Live tests belong to the default tree.
        clangStacks = machine: stacksFor machine "clang" null;
        clangTrees = machine: builtins.mapAttrs (_: tree (clangStacks machine)) libs.buildType.switch;
        clangOf = machine: builtins.mapAttrs
          (_: set: {
            inherit (set) stacks frameworks benchmarks benchmarks-trace benchmarks-symbols benchmarks-symbols-of launch launch-record checks;
            deps = { inherit ((clangStacks machine).libs) dpdk dpdk2603; };
          })
          (clangTrees machine);
        clang = clangOf null;
        release = trees.release;

      in
      {
        # Use legacyPackages for nested structure (nix build .#stacks.ix, etc.)
        legacyPackages = {
          inherit (release) stacks frameworks tests benchmarks benchmarks-trace benchmarks-symbols benchmarks-symbols-of launch launch-record;

          tools = {
            latency-trace = release.tests.traceTools;
            # The in-kernel latency tracer's patch series for Ubuntu's Noble kernel, as a plain store path.
            latency-trace-kernel-patches = builtins.path { path = ./tests/trace/kernel; name = "latency-trace-kernel-patches"; };
          };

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

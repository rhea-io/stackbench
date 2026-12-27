# build_type: the type of every build of this set without one of its own (libs.buildType).
{ pkgs, libs, evalsync, socket-mux, build_type ? "Release" }:

let
  lib = pkgs.lib;
  # The Knot DNS release vendored at upstream/ (upstream.json).
  version = "3.6.2";
  upstream = builtins.head (builtins.fromJSON (builtins.readFile ./upstream.json)).sources;
  defaultBuildType = build_type;
  nativeDeps = [ pkgs.gnutls pkgs.liburcu pkgs.lmdb pkgs.libedit ];
  # Upstream knotd (stock.nix).
  stock = import ./stock.nix { inherit pkgs lib libs build_type version upstream nativeDeps; };
  backends = [ "linux" "ix" "mtcp" "tas" "caladan" "seastar" "vpp" "iip" "fstack" "demikernel" "gvisor" "ntcp" ];
  makeKnot =
    { backend ? "linux"
    , profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? defaultBuildType
    , compiler ? "gcc"
    , local_dev ? false
    }:
      assert lib.assertMsg (builtins.elem backend backends) "Unsupported Knot backend";
      assert lib.assertMsg (compiler == "gcc" || !(builtins.elem backend [ "ix" "caladan" "fstack" "demikernel" ]))
        "This Knot backend requires GCC";
      let
        stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
        record = libs.buildType.follows {
          checked = !profiling;
          inherit build_type profiling;
          source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (benchmarks/knot)";
        };
        coreRecord = libs.buildType.follows {
          inherit build_type profiling;
          source = "configure CFLAGS=${libs.buildType.cflags build_type} (benchmarks/knot core)";
        };
        core = stdenv.mkDerivation {
          pname = "knot-native-core";
          inherit version;
          src = ./upstream;
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = nativeDeps;
          # (configure's own default is -g -O2)
          env.CFLAGS = libs.buildType.cflags build_type
            + " -ffunction-sections"
            + lib.optionalString profiling " -g -fno-omit-frame-pointer -fno-optimize-sibling-calls";
          dontUpdateAutotoolsGnuConfigScripts = true;
          postPatch = ''
            # Supply the release date of NEWS, which upstream/ omits (upstream.json).
            substituteInPlace configure \
              --replace-fail 'release_date=$(' 'release_date=2026-10-21 # $('
          '';
          # Knot's global names that a static DPDK of the ntcp variant defines as well (librte_fib's trie,
          # librte_vhost's fdset), renamed in config.h, which every core source and the port's engine
          # force-include.
          postConfigure = ''
            cat >> src/config.h <<'EOF'

            /* stackbench: names DPDK also defines (librte_fib, librte_vhost) */
            #define trie_create knot_trie_create
            #define trie_free knot_trie_free
            #define fdset_add knot_fdset_add
            #define fdset_init knot_fdset_init
            EOF
          '';
          configureFlags = [
            "--disable-documentation"
            "--disable-utilities"
            "--disable-modules"
            "--disable-shared"
            "--enable-static"
            "--enable-quic=no"
            "--enable-xdp=no"
            "--enable-redis=no"
            "--enable-systemd=no"
            "--enable-dbus=no"
            "--enable-cap-ng=no"
            "--enable-pkcs11=no"
            "--enable-maxminddb=no"
          ] ++ lib.optional (sanitizer != "") "--with-sanitizer=${sanitizer}";
          buildPhase = ''
            make -C src -j$NIX_BUILD_CORES libknotd.la libknot.la libzscanner.la
          '';
          installPhase = ''
            mkdir -p $out/lib $out/include/knot-source $out/share/licenses/knot
            cp src/.libs/{libknotd,libknot,libzscanner,libcontrib}.a $out/lib/
            (cd src; find . -name '*.h' -exec cp --parents '{}' $out/include/knot-source/ \;)
            cp COPYING $out/share/licenses/knot/
          '';
          doInstallCheck = true;
          installCheckPhase = ''
            runHook preInstallCheck
            for name in trie_create trie_free fdset_add fdset_init; do
              for archive in $out/lib/*.a; do
                if $NM -g $archive | grep -E " [A-Za-z] $name$"; then
                  echo "$archive still names $name"; exit 1
                fi
              done
              $NM -g --defined-only $out/lib/*.a | grep " T knot_$name$" > /dev/null || { echo "no knot_$name defined"; exit 1; }
            done
            echo "PASS knot's trie and fdset names renamed"
            runHook postInstallCheck
          '';
          dontStrip = true;
        };
        mux = socket-mux.makeSocketMux {
          inherit backend profiling tracepoint sanitizer build_type compiler local_dev;
          seastarPrivateAllocator = backend == "seastar";
        };
        # Older stacks expose their actual DPDK as an input rather than passthru.
        # Select by the mux's DPDK identity, including backend-specific options.
        nativeDpdkInputs = lib.unique (lib.filter
          (dep: lib.isDerivation dep && lib.getName dep == lib.getName mux.custom_dpdk)
          ((mux.backendLibs.buildInputs or [ ]) ++ (mux.backendLibs.propagatedBuildInputs or [ ])));
        custom_dpdk =
          if mux.backendLibs ? dpdk then mux.backendLibs.dpdk
          else if nativeDpdkInputs == [ ] then mux.custom_dpdk
          else assert builtins.length nativeDpdkInputs == 1; builtins.head nativeDpdkInputs;
        buildInfo = {
          schema_version = 2;
          inherit backend version;
          upstream_hash = upstream.hash;
          backendLibs = if backend == "linux" then null else toString mux.backendLibs;
          custom_dpdk = toString custom_dpdk;
        };
      in
      stdenv.mkDerivation {
        pname = "knot-${backend}";
        inherit version;
        src = libs.sourceOf ./.;
        stackbenchBackend = backend;
        dontStrip = backend == "ix" || record.debug;
        passthru = {
          inherit backend custom_dpdk;
          inherit (mux) backendLibs;
          stackbenchBuild = record;
          stackbenchVariantBuild = libs.buildType.variant {
            inherit build_type;
            layers = mux.stackbenchLayers // {
              app = record;
              knot_core = coreRecord;
              dpdk = libs.buildType.recordOf custom_dpdk;
            };
          };
        };
        NIX_ENFORCE_NO_NATIVE = 0;
        dontUpdateAutotoolsGnuConfigScripts = true;
        nativeBuildInputs = with pkgs; [ cmake ninja pkg-config python3 ];
        buildInputs = [ core mux evalsync.combined ] ++ nativeDeps;
        cmakeFlags = [
          "-DKNOT_CORE=${core}"
          "-DCMAKE_BUILD_TYPE=${build_type}"
          "-DKB_SELECTED_BACKEND=${backend}"
          "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"
          "-DSANITIZER=${sanitizer}"
          "-DPROFILING=${if profiling then "ON" else "OFF"}"
          "-DCMAKE_C_FLAGS=-ffunction-sections"
          "-DCMAKE_CXX_FLAGS=-ffunction-sections"
        ];
        postBuild = lib.optionalString (!profiling) (libs.buildType.check { inherit record; });
        postInstall = ''
          mkdir -p $out/libexec/knot $out/share/licenses/knot $out/share/knot
          printf '%s\n' ${lib.escapeShellArg (builtins.toJSON buildInfo)} > $out/share/knot/build.json
          cp framing-contract engine-contract $out/libexec/knot/
          ${lib.optionalString (backend == "linux") "cp owner-contract $out/libexec/knot/"}
          cp ${core}/share/licenses/knot/COPYING $out/share/licenses/knot/
          python3 ../tests/check_allocator.py $out/bin/knot-bench libknot_engine.a ${core}/lib/libknot.a \
            ${lib.optionalString (backend == "seastar") "--private-seastar ${mux.backendLibs}"}
        '';
        doCheck = true;
        checkPhase = ''ctest --output-on-failure'';
      };
  variants = lib.genAttrs backends (backend: makeKnot { inherit backend; });
  tests = {
    contracts = pkgs.runCommand "knot-contracts"
      {
        nativeBuildInputs = [ pkgs.python3 variants.linux ];
      } ''
      timeout 15 ${variants.linux}/libexec/knot/framing-contract
      timeout 15 ${variants.linux}/libexec/knot/engine-contract ${./tests/fixtures/example.test.zone}
      timeout 15 ${variants.linux}/libexec/knot/owner-contract ${./tests/fixtures/example.test.zone}
      python3 ${./tests/contracts.py} ${./.}
      touch $out
    '';
    linux = pkgs.runCommand "knot-linux-runtime"
      {
        nativeBuildInputs = [ evalsync.python variants.linux ];
      } ''
      export PYTHONPATH=${pkgs.python312Packages.dnspython}/${pkgs.python312.sitePackages}
      timeout 120 ${evalsync.python}/bin/python ${./tests/linux.py} ${variants.linux}/bin/knot-bench ${./tests/fixtures}
      touch $out
    '';
  };
in
variants // {
  inherit tests makeKnot stock;
  default = variants.linux;
}

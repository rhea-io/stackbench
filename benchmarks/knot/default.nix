{ pkgs, libs, evalsync, socket-mux }:

let
  lib = pkgs.lib;
  backends = [ "linux" "ix" "mtcp" "tas" "caladan" "seastar" "vpp" "iip" "fstack" "demikernel" "gvisor" ];
  makeKnot =
    { backend ? "linux"
    , profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , compiler ? (if backend == "seastar" then "clang" else "gcc")
    , local_dev ? false
    }:
    assert lib.assertMsg (builtins.elem backend backends) "Unsupported Knot backend";
    assert lib.assertMsg (compiler == "gcc" || !(builtins.elem backend [ "ix" "caladan" "fstack" "demikernel" ]))
      "This Knot backend requires GCC";
    let
      stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
      nativeDeps = [ pkgs.gnutls pkgs.liburcu pkgs.lmdb pkgs.libedit ];
      core = stdenv.mkDerivation {
        pname = "knot-native-core";
        version = "3.6.2";
        src = ./upstream;
        patches = [ ./patches/query-begin-allocation.patch ];
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = nativeDeps;
        env = lib.optionalAttrs (profiling || lib.toLower build_type == "debug") {
          CFLAGS = "${if lib.toLower build_type == "debug" then "-O0" else "-O2"} -g"
            + lib.optionalString profiling " -fno-omit-frame-pointer -fno-optimize-sibling-calls";
        };
        dontUpdateAutotoolsGnuConfigScripts = true;
        postPatch = ''
          # Supply the source.json release date without creating the omitted NEWS.
          substituteInPlace configure \
            --replace-fail 'release_date=$(' 'release_date=2026-10-21 # $('
        '';
        configureFlags = [
          "--disable-documentation" "--disable-utilities" "--disable-modules"
          "--disable-shared" "--enable-static" "--enable-quic=no" "--enable-xdp=no"
          "--enable-redis=no" "--enable-systemd=no" "--enable-dbus=no"
          "--enable-cap-ng=no" "--enable-pkcs11=no" "--enable-maxminddb=no"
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
        ((mux.backendLibs.buildInputs or []) ++ (mux.backendLibs.propagatedBuildInputs or [])));
      custom_dpdk = if mux.backendLibs ? dpdk then mux.backendLibs.dpdk
        else if nativeDpdkInputs == [] then mux.custom_dpdk
        else assert builtins.length nativeDpdkInputs == 1; builtins.head nativeDpdkInputs;
      buildInfo = {
        schema_version = 1;
        inherit backend;
        version = "3.6.2";
        release_sha256 = (builtins.fromJSON (builtins.readFile ./source.json)).release.sha256;
        backendLibs = if backend == "linux" then null else toString mux.backendLibs;
        custom_dpdk = toString custom_dpdk;
      };
    in stdenv.mkDerivation {
      pname = "knot-${backend}";
      version = "3.6.2";
      src = lib.cleanSource ./.;
      stackbenchBackend = backend;
      dontStrip = backend == "ix" || profiling || lib.toLower build_type == "debug";
      passthru = {
        inherit backend custom_dpdk;
        inherit (mux) backendLibs;
      };
      NIX_ENFORCE_NO_NATIVE = 0;
      dontUpdateAutotoolsGnuConfigScripts = true;
      nativeBuildInputs = with pkgs; [ cmake ninja pkg-config python3 ];
      buildInputs = [ core mux evalsync.combined ] ++ nativeDeps;
      cmakeFlags = [
        "-DKNOT_CORE=${core}" "-DCMAKE_BUILD_TYPE=${build_type}" "-DKB_SELECTED_BACKEND=${backend}"
        "-DSANITIZER=${sanitizer}" "-DPROFILING=${if profiling then "ON" else "OFF"}"
      ];
      preConfigure = ''python3 tests/check_source.py'';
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
    vmTools = pkgs.writeShellScriptBin "knot-test-python" ''
      export PYTHONPATH=${pkgs.python312Packages.dnspython}/${pkgs.python312.sitePackages}''${PYTHONPATH:+:$PYTHONPATH}
      exec ${evalsync.python}/bin/python "$@"
    '';
    contracts = pkgs.runCommand "knot-contracts" {
      nativeBuildInputs = [ pkgs.python3 variants.linux ];
    } ''
      timeout 15 ${variants.linux}/libexec/knot/framing-contract
      timeout 15 ${variants.linux}/libexec/knot/engine-contract ${./tests/fixtures/example.test.zone}
      timeout 15 ${variants.linux}/libexec/knot/owner-contract ${./tests/fixtures/example.test.zone}
      python3 ${./tests/contracts.py} ${./.}
      ${tests.vmTools}/bin/knot-test-python -B ${./tests}/mlx5_selftest.py
      ${tests.vmTools}/bin/knot-test-python -B ${./tests}/mlx5_control_test.py
      touch $out
    '';
    linux = pkgs.runCommand "knot-linux-runtime" {
      nativeBuildInputs = [ evalsync.python variants.linux ];
    } ''
      export PYTHONPATH=${pkgs.python312Packages.dnspython}/${pkgs.python312.sitePackages}
      timeout 120 ${evalsync.python}/bin/python ${./tests/linux.py} ${variants.linux}/bin/knot-bench ${./tests/fixtures}
      touch $out
    '';
  };
in variants // {
  inherit tests makeKnot;
  default = variants.linux;
}

# build_type: the type of every build of this set without one of its own (libs.buildType).
{ pkgs, libs, evalsync, libevent-mux, build_type ? "Release" }:

let
  defaultBuildType = build_type;

  makeMemcached =
    { backend ? "linux"
    , profiling ? false
    , sanitizer ? null
    , build_type ? defaultBuildType
    , compiler ? libs.compiler
    , local_dev ? false
      # The stack and its adapter with the recorder (frameworks/record): fstack, iip, seastar, ix, demikernel.
    , latency_record ? false
    }:
    let
      selectedStdenv = libs.selectStdenv { inherit compiler profiling build_type; sanitizer = if sanitizer == null then "" else sanitizer; };
      muxEvent = libevent-mux.makeLibeventMux {
        inherit backend profiling build_type compiler local_dev;
        poll_record = latency_record;
      };
      # The raw stack libevent-mux links (null on linux) and the DPDK it runs with: its own,
      # as an attribute or the one DPDK among its inputs, else the default DPDK of the raw
      # stack's configuration, which h2o's and masstree's socket-mux builds of it carry too.
      backendLibs = muxEvent.backendLibs;
      defaultDpdk = libs.makeDPDK { inherit compiler profiling build_type; sanitizer = ""; };
      nativeDpdkInputs = pkgs.lib.unique (pkgs.lib.filter
        (dep: pkgs.lib.isDerivation dep && pkgs.lib.getName dep == pkgs.lib.getName defaultDpdk)
        ((backendLibs.buildInputs or [ ]) ++ (backendLibs.propagatedBuildInputs or [ ])));
      custom_dpdk =
        if backendLibs == null then null
        else if backendLibs ? dpdk then backendLibs.dpdk
        else if nativeDpdkInputs == [ ] then defaultDpdk
        else assert builtins.length nativeDpdkInputs == 1; builtins.head nativeDpdkInputs;
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      sanitizerArgs = if sanitizer != null then "-DUSE_SANITIZER=${sanitizer}" else "";
      record = libs.buildType.follows {
        checked = !profiling;
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, benchmarks/memcached CMakeLists.txt's flags of the type";
      };
    in
    selectedStdenv.mkDerivation (finalAttrs: rec {
      pname = "memcached-${backend}" + pkgs.lib.optionalString latency_record "-record";
      stackbenchBackend = backend;
      version = "1.6.39";

      # The vendored tree, without the stock build's patches (stock.nix).
      src = pkgs.lib.cleanSourceWith {
        src = libs.sourceOf ./.;
        filter = path: _: path != toString ./patches;
      };

      # GNU strip corrupts the custom IX ELF layout; match the other IX consumers.
      # Debug info stays in the binary.
      dontStrip = backend == "ix" || record.debug;

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = [
        evalsync.combined
        muxEvent
      ];

      propagatedBuildInputs = [ evalsync.combined ];

      nativeBuildInputs = with pkgs; [
        pkg-config
        cmake
        ninja
        makeWrapper
        python3
      ];

      configurePhase = ''
        cmake -S . -B build -G Ninja \
          -DCMAKE_BUILD_TYPE=${build_type} \
          ${profilingArgs} \
          ${sanitizerArgs} \
          -DCMAKE_INSTALL_PREFIX=$out \
          -DCMAKE_PREFIX_PATH=${evalsync.combined}
      '';

      buildPhase = ''
        cmake --build build -j$NIX_BUILD_CORES
      '' + pkgs.lib.optionalString (!profiling) ''
        ${libs.buildType.check { inherit record; files = [ "build/compile_commands.json" ]; }}
      '';

      installPhase = ''
        cmake --install build
        wrapProgram $out/bin/memcached \
          --prefix LD_LIBRARY_PATH : ${evalsync.combined}/lib
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/memcached
        cp -r build $out/share/memcached/build
      '';

      # Caladan protocol tests need an externally provisioned runtime/NIC.
      doCheck = backend == "linux";
      checkPhase = ''
        ctest --test-dir build --output-on-failure --no-tests=error
      '';

      # The stack's runtime libraries and DPDK, which the guest needs beside memcached.
      passthru = {
        inherit backend backendLibs custom_dpdk;
        stackbenchBuild = record;
        stackbenchVariantBuild = libs.buildType.variant {
          inherit build_type;
          layers = muxEvent.stackbenchLayers // {
            app = record;
            dpdk = if custom_dpdk == null then null else libs.buildType.recordOf custom_dpdk;
          };
        };
      } // pkgs.lib.optionalAttrs (backend == "ntcp") {
        # memcached serving set/get over ntcp's in-process loopback-pair link,
        # and refusing a thread count other than its owners; no NIC:
        # nix build .#benchmarks.memcached.ntcp.tests.loopback
        tests.loopback = finalAttrs.finalPackage.overrideAttrs (old: {
          pname = "${old.pname}-loopback";
          doCheck = true;
          # The Nix sandbox lacks the net.core.rmem_max and wmem_max sysctls.
          checkPhase = ''
            cat > tests/ntcp-loopback.json <<'JSON'
            ${builtins.toJSON ((pkgs.lib.importJSON ./tests/ntcp-loopback.json) // { rmem_max = 212992; wmem_max = 212992; })}
            JSON
          '' + old.checkPhase;
        });
      };

      meta = with pkgs.lib; {
        description = "Memcached in-memory cache daemon with evalsync support (stackbench CMake build)";
        homepage = "https://memcached.org/";
        license = licenses.bsd3;
        platforms = platforms.linux;
        mainProgram = "memcached";
      };
    });
in
{
  inherit makeMemcached;
  default = makeMemcached { };
  linux = makeMemcached { backend = "linux"; };
  gvisor = makeMemcached { backend = "gvisor"; };
  ix = makeMemcached { backend = "ix"; };
  mtcp = makeMemcached { backend = "mtcp"; };
  tas = makeMemcached { backend = "tas"; };
  caladan = makeMemcached { backend = "caladan"; };
  seastar = makeMemcached { backend = "seastar"; };
  vpp = makeMemcached { backend = "vpp"; };
  iip = makeMemcached { backend = "iip"; };
  fstack = makeMemcached { backend = "fstack"; };
  demikernel = makeMemcached { backend = "demikernel"; };
  ntcp = makeMemcached { backend = "ntcp"; };
  debug = makeMemcached { build_type = "Debug"; };
  profile = makeMemcached { profiling = true; };
  stock = import ./stock.nix { inherit pkgs libs build_type; lib = pkgs.lib; };
}

{ pkgs, libs }:
let
  makeGvisor =
    { profiling ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , fixed ? false
    }:
      assert pkgs.lib.assertMsg (builtins.elem compiler [ "gcc" "clang" ])
        "gVisor: compiler must be gcc or clang";
      assert pkgs.lib.assertMsg (builtins.elem build_type [ "Debug" "Release" "RelWithDebInfo" ])
        "gVisor: build_type must be Debug, Release or RelWithDebInfo";
      assert pkgs.lib.assertMsg (sanitizer == "")
        "gVisor: sanitizer builds are not supported";
      let
        stdenv = libs.selectStdenv { inherit compiler profiling sanitizer build_type; };
        buildGoModule = pkgs.buildGo127Module.override { inherit stdenv; };
        # The library keeps its debug info (dontStrip) only for these.
        debug = profiling || libs.buildType.debug build_type;
      in
      buildGoModule {
        pname = "gvisor-netstack";
        version = "20261226.0";
        src = libs.sourceOf ./.;
        vendorHash = null;
        env.CGO_ENABLED = "1";
        # Go has no native target, so it gets the level of the CPU that every C compile here is
        # for (libs.native's wrapper adds -march): v4, the highest Go offers, with AVX-512, else
        # v3. Go's runtime refuses to start on a CPU below its level.
        preBuild = ''
          macros=$($CC -dM -E -x c /dev/null)
          export GOAMD64=v3
          if [ "$(grep -cE '__AVX512(F|BW|CD|DQ|VL)__ ' <<< "$macros")" = 5 ]; then GOAMD64=v4; fi
          echo "GOAMD64=$GOAMD64"
        '';
        # The build rule's -O3 for the cgo C code (libs.native's wrapper adds -march);
        # Go's default is -O2 -g. -g only where the debug info is kept: cgo's own
        # type probe compiles with -gdwarf-2 whatever CGO_CFLAGS say (cmd/cgo gccCmd).
        env.CGO_CFLAGS = (if build_type == "Debug" then "-O0 -g" else "-O3" + pkgs.lib.optionalString debug " -g")
          + pkgs.lib.optionalString profiling " -fno-omit-frame-pointer -fno-optimize-sibling-calls";
        buildPhase = ''
          runHook preBuild
          go build -mod=vendor ${pkgs.lib.optionalString fixed "-tags fixed"} -buildmode=c-shared -ldflags="-buildid=" \
            ${pkgs.lib.optionalString (build_type == "Debug") "-gcflags='all=-N -l'"} \
            -o libgvisor_netstack.so ./bridge
          runHook postBuild
        '';
        doCheck = true;
        checkPhase = ''
          runHook preCheck
          go test -c -mod=vendor -tags bridge_test${pkgs.lib.optionalString fixed ",fixed"} -o bridge.test ./bridge
          pushd bridge
          ${if fixed then ''
            ../bridge.test -test.timeout=180s
          '' else ''
            # The authors' code must still show each fault we repair. The burst test can't tell:
            # its real clock shows the fault only in some runs.
            burst=TestBurstLossIsRepairedWithoutATimeoutPerSegment
            timer=TestATimerRunsUntilEverythingIsAcknowledged
            twice=TestABurstLostTwiceTakesFewTimeouts
            probe=TestWritesDoNotPutOffTheLossProbe
            window=TestRepairStaysWithinTheCongestionWindow
            small=TestALostSegmentIsSentAgainIntoASmallWindow
            ../bridge.test -test.timeout=180s -test.skip="^($burst|$timer|$twice|$probe|$window|$small)$"
            for fault in "$timer" "$twice" "$probe" "$window" "$small"; do
              status=0
              ../bridge.test -test.timeout=90s -test.run="^$fault$" > fault.log 2>&1 || status=$?
              cat fault.log
              if [ "$status" = 0 ]; then
                echo "The authors' code no longer shows $fault. Check whether the repair is still needed." >&2
                exit 1
              fi
              test "$status" = 1
              grep -q "^--- FAIL: $fault " fault.log
              case "$fault" in
                "$timer")
                  grep -Eq 'timeouts to repair [0-9]+ lost segments, want at most 2$' fault.log
                  grep -q 'no timer runs after' fault.log
                  ;;
                "$twice") grep -q 'not everything acknowledged within a minute$' fault.log ;;
                "$probe") grep -Eq '0 segments sent again within the probe timeout of .+, want the probe$' fault.log ;;
                "$window")
                  grep -Eq '[0-9]+ segments sent again for [0-9]+ lost$' fault.log
                  grep -Eq '[0-9]+ segments under way beyond the congestion window$' fault.log
                  ;;
                "$small") grep -Eq "wasn't sent again within a minute into a window of [0-9]+ bytes$" fault.log ;;
              esac
            done
          ''}
          popd
          runHook postCheck
        '';
        installPhase = ''
          runHook preInstall
          install -Dm755 libgvisor_netstack.so "$out/lib/libgvisor_netstack.so"
          install -Dm644 include/gvisor_netstack.h "$out/include/gvisor_netstack.h"
          install -Dm644 upstream/LICENSE "$out/share/licenses/gvisor-netstack/LICENSE"
          install -Dm644 upstream/AUTHORS "$out/share/licenses/gvisor-netstack/AUTHORS"
          install -Dm644 upstream/pkg/sync/LICENSE "$out/share/licenses/gvisor-netstack/pkg/sync/LICENSE"
          for dep in github.com/google/btree golang.org/x/exp golang.org/x/sys golang.org/x/time; do
            install -Dm644 "vendor/$dep/LICENSE" "$out/share/licenses/gvisor-netstack/$dep/LICENSE"
            if [ -f "vendor/$dep/PATENTS" ]; then
              install -Dm644 "vendor/$dep/PATENTS" "$out/share/licenses/gvisor-netstack/$dep/PATENTS"
            fi
          done
          mkdir -p "$out/lib/pkgconfig"
          cat > "$out/lib/pkgconfig/gvisor-netstack.pc" <<PC
          prefix=$out
          libdir=\''${prefix}/lib
          includedir=\''${prefix}/include
          Name: gvisor-netstack
          Description: Standalone native gVisor Netstack
          Version: $version
          Libs: -L\''${libdir} -lgvisor_netstack
          Cflags: -I\''${includedir}
          PC
          runHook postInstall
        '';
        hardeningDisable = pkgs.lib.optional (build_type == "Debug") "fortify";
        # The -g of the C bridge stays in the library of the debug-info types.
        dontStrip = debug;
        # CGO_CFLAGS fix -O3 for every type but Debug; Go's gc compiles optimised.
        passthru.stackbenchBuild = libs.buildType.fixed {
          opt = if build_type == "Debug" then "-O0" else "-O3";
          inherit debug;
          source = "CGO_CFLAGS ${if build_type == "Debug" then "-O0 -g, gc -N -l" else "-O3${pkgs.lib.optionalString debug " -g"}, gc optimised"} (stacks/gvisor)";
        };
        meta = {
          description = "Standalone native gVisor Netstack C shared library";
          homepage = "https://gvisor.dev";
          license = pkgs.lib.licenses.asl20;
          platforms = [ "x86_64-linux" ];
        };
      };
in
{
  inherit makeGvisor;
  default = makeGvisor { };
}

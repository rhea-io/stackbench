{
  description = "IX project flake";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/1c8ba8d3f7634acac4a2094eef7c32ad9106532c";
    flake-utils.url = "github:numtide/flake-utils";
    libs = {
      url = "github:netstackbench/libs";
      inputs = {
        nixpkgs.follows = "nixpkgs";
        flake-utils.follows = "flake-utils";
      };
    };
  };

  outputs = { self, nixpkgs, flake-utils, libs }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};

        makeIX =
          { profiling ? false
          , tracepoint ? false
          , sanitizer ? ""
          , build_type ? "RelWithDebInfo"
          , compiler ? "gcc"
          }:
          let
            profilingArgs = if profiling then "-DPROFILING=ON" else "";
            tracepointArgs = if tracepoint then "-DTRACEPOINT=ON" else "";
            sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";

            # Use centralized stdenv selection logic from libs
            selectStdenv = libs.lib.${system}.selectStdenv;
            selectedStdenv = selectStdenv {
              inherit compiler profiling build_type sanitizer;
            };
          in
          selectedStdenv.mkDerivation rec {
            pname = "ix";
            version = "0.0.1";

            src = ./.;
            dontStrip = if pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;
            NIX_ENFORCE_NO_NATIVE = 0;

            custom_dpdk = libs.lib.${system}.makeDPDK {
              inherit profiling build_type compiler sanitizer;
            };

            buildInputs = with pkgs; [
              rdma-core
              numactl
              libconfig
              custom_dpdk
            ];

            propagatedBuildInputs = with pkgs; [
              custom_dpdk
              libconfig
              numactl
              lttng-ust
            ];

            nativeBuildInputs = with pkgs; [
              bash
              cmake
              ninja
              pkg-config
              rsync
              (python3.withPackages (ps: with ps; [ pyelftools meson ]))
            ];

            configurePhase = ''
              cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${profilingArgs} ${tracepointArgs} ${sanitizerArgs} -DCMAKE_INSTALL_PREFIX=$out -DNIX_BUILD=ON
            '';

            buildPhase = ''
              cmake --build build -j
            '';

            installPhase = ''
              cmake --install build
            '';
          };
        # Generate all test build combinations
        buildTypes = [ "Release" "Debug" "RelWithDebInfo" ];
        compilers = [ "gcc" "clang" ];
        profilingOptions = [ false true ];
        tracepointOptions = [ false true ];
        sanitizers = [ "" "address" "thread" ];

        # Helper to generate a package name from options
        mkName = { compiler, build_type, profiling, tracepoint, sanitizer }:
          let
            prof = if profiling then "prof" else "noprof";
            trace = if tracepoint then "trace" else "notrace";
            san = if sanitizer == "" then "nosan" else sanitizer;
            bt = pkgs.lib.strings.toLower build_type;
          in
          "${compiler}-${bt}-${prof}-${trace}-${san}";

        # Generate all combinations without sanitizers
        baseCombinations = pkgs.lib.flatten (
          map
            (compiler:
              map
                (build_type:
                  map
                    (profiling:
                      map
                        (tracepoint: {
                          inherit compiler build_type profiling tracepoint;
                          sanitizer = "";
                        })
                        tracepointOptions
                    )
                    profilingOptions
                )
                buildTypes
            )
            compilers
        );

        # Generate sanitizer combinations (Debug only)
        sanitizerCombinations = pkgs.lib.flatten (
          map
            (compiler:
              map
                (profiling:
                  map
                    (tracepoint:
                      map
                        (sanitizer: {
                          inherit compiler profiling tracepoint sanitizer;
                          build_type = "Debug";
                        })
                        (pkgs.lib.filter (s: s != "") sanitizers)
                    )
                    tracepointOptions
                )
                profilingOptions
            )
            compilers
        );

        allCombinations = baseCombinations ++ sanitizerCombinations;

        # Generate test packages
        testPackages = builtins.listToAttrs (
          map
            (opts: {
              name = mkName opts;
              value = makeIX opts;
            })
            allCombinations
        );

        # Aggregated test that depends on all combinations
        allTests = pkgs.runCommand "ix-all-tests"
          {
            buildInputs = builtins.attrValues testPackages;
          } ''
          echo "All IX build combinations succeeded!"
          echo "Total combinations tested: ${toString (builtins.length allCombinations)}"
          mkdir -p $out
          echo "${toString (builtins.attrNames testPackages)}" > $out/tested-combinations.txt
        '';

      in
      {
        packages = {
          default = makeIX { };
          all-tests = allTests;
        } // testPackages;

        lib = {
          makeIX = makeIX;
        };

        checks = {
          all-builds = allTests;
        };
      });
}

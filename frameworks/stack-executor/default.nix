{ pkgs, libs, caladan, seastar, fstack ? null, demikernel ? null }:
let
  makeStackExecutor =
    { backend ? "linux"
    , profiling ? false
    , build_type ? "RelWithDebInfo"
    , local_dev ? false
    , sanitizer ? ""
    , compiler ? "gcc"
    , seastarPrivateAllocator ? false
    , ...
    }:
      assert pkgs.lib.assertMsg (!seastarPrivateAllocator || backend == "seastar")
        "Private Seastar allocator is only available for the Seastar backend";
      let
        seastarLib = seastar.makeSeastar {
          inherit profiling sanitizer build_type compiler;
          privateAllocator = seastarPrivateAllocator;
        };
        stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
        backendLibs = pkgs.lib.optional (backend == "caladan")
          (caladan.makeCaladan { inherit profiling sanitizer build_type compiler; })
        ++ pkgs.lib.optional (backend == "seastar") seastarLib
        ++ pkgs.lib.optional (backend == "iip")
          (libs.makeDPDK { inherit profiling sanitizer build_type compiler; })
        ++ pkgs.lib.optional (backend == "fstack")
          (
            assert fstack != null;
            (fstack.makeFStack { inherit profiling sanitizer build_type compiler; }).dpdk
          )
        ++ pkgs.lib.optional (backend == "demikernel")
          (
            assert demikernel != null;
            (demikernel.makeDemikernel { inherit profiling sanitizer build_type compiler; }).dpdk
          );
      in
      stdenv.mkDerivation {
        pname = "stack-executor-${backend}";
        version = "0.0.1";
        src = pkgs.lib.cleanSource ./.;
        nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
        propagatedBuildInputs = backendLibs;
        stackbench_backend = backend;
        passthru.requiresWorkerExecution = builtins.elem backend [ "caladan" "seastar" "iip" "fstack" "demikernel" "gvisor" ];
        NIX_ENFORCE_NO_NATIVE = 0;
        dontStrip = backend == "ix" || pkgs.lib.toLower build_type == "debug";
        cmakeBuildType = build_type;
        cmakeFlags = [
          "-DBACKEND=${backend}"
          "-DPROFILING=${if profiling then "ON" else "OFF"}"
          "-DSANITIZER=${sanitizer}"
        ];
        postInstall = pkgs.lib.optionalString seastarPrivateAllocator ''
          for archive in "$out"/lib*/libstack_executor.a; do
            test -f "$archive" || continue
            ${pkgs.binutils}/bin/objcopy --redefine-syms=${seastarLib.nativeAllocatorSymbols} "$archive"
          done
        '' + pkgs.lib.optionalString local_dev ''
          mkdir -p $out/share/stack-executor
          cp -r . $out/share/stack-executor/build
        '';
      };
in
{
  inherit makeStackExecutor;
  default = makeStackExecutor { };
  gvisor = makeStackExecutor { backend = "gvisor"; };
  linux = makeStackExecutor { backend = "linux"; };
  ix = makeStackExecutor { backend = "ix"; };
  mtcp = makeStackExecutor { backend = "mtcp"; };
  tas = makeStackExecutor { backend = "tas"; };
  caladan = makeStackExecutor { backend = "caladan"; };
  seastar = makeStackExecutor { backend = "seastar"; };
  iip = makeStackExecutor { backend = "iip"; };
  fstack = makeStackExecutor { backend = "fstack"; };
  demikernel = makeStackExecutor { backend = "demikernel"; };
  vpp = makeStackExecutor { backend = "vpp"; };
}

{ pkgs, libs, evalsync }:

let
  prometheus-client-c = import ./prometheus-client-c.nix { inherit pkgs; };
in
let
  makeNfv =
    {
      mlx5 ? true,
      profiling ? false,
      sanitizer ? null,
      build_type ? "RelWithDebInfo",
    }:
    let
      profilingArgs = if profiling then [ "-DPROFILING=ON" ] else [ ];
      sanitizerArgs =
        if sanitizer != null then [ "-DUSE_SANITIZER=${sanitizer}" ] else [ ];
    in
    pkgs.stdenv.mkDerivation {
      pname = "vnf-benchmark";
      version = "0.1.0";

      # DPDK headers and l3fwd SSE paths require the same ISA flags as DPDK itself.
      NIX_ENFORCE_NO_NATIVE = 0;

      src = pkgs.lib.cleanSource ./.;

      dontStrip =
        if pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;

      nativeBuildInputs = with pkgs; [
        cmake
        ninja
        pkg-config
        makeWrapper
      ];

      buildInputs = [
        evalsync.combined
        libs.dpdk
        pkgs.libmicrohttpd
        pkgs.intel-cmt-cat
        prometheus-client-c
      ];

      propagatedBuildInputs = [ evalsync.combined ];

      cmakeFlags = [
        "-DCMAKE_BUILD_TYPE=${build_type}"
        "-DMLX5=${if mlx5 then "ON" else "OFF"}"
        "-DCMAKE_PREFIX_PATH=${evalsync.combined}"
      ]
      ++ profilingArgs
      ++ sanitizerArgs;

      postInstall = ''
        for f in $out/bin/*; do
          [ -f "$f" ] && [ -x "$f" ] || continue
          wrapProgram "$f" --prefix LD_LIBRARY_PATH : ${evalsync.combined}/lib
        done
      '';

      meta = with pkgs.lib; {
        description = "mem-io NFV DPDK workloads (VPN, Router, ACL, …) built against stackbench DPDK";
        license = licenses.bsd3;
        platforms = platforms.linux;
      };
    };
in
{
  inherit makeNfv;
  default = makeNfv { };
  debug = makeNfv { build_type = "Debug"; };
  profile = makeNfv { profiling = true; };
}

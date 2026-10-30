{ pkgs }:

let
  lib = pkgs.lib;
  version = "3.2.0";
  source = pkgs.fetchurl {
    name = "haproxy-${version}.tar.gz";
    url = "https://codeload.github.com/haproxy/haproxy/tar.gz/refs/tags/v${version}";
    hash = "sha256-ZR4iuDbLhG+iLj6HeBYpr1lotOBzfVILvQANQ5EWjjo=";
  };

  makeHaproxy = { backend ? "linux" }:
    assert lib.assertMsg (backend != "iip") "The HAProxy benchmark explicitly excludes the iip backend";
    assert lib.assertMsg (backend == "linux")
      "HAProxy socket-mux integration is not implemented for backend '${backend}'";
    assert lib.assertMsg pkgs.stdenv.hostPlatform.isLinux "The HAProxy benchmark currently requires Linux";
    pkgs.stdenv.mkDerivation {
      pname = "haproxy-${backend}";
      inherit version;
      src = source;

      # Future transport, poller, worker and evalsync changes belong in
      # reviewable patches against the upstream source, before enabling a backend.
      patches = [ ];

      makeFlags = [
        "TARGET=linux-glibc"
        "CC=${pkgs.stdenv.cc.targetPrefix}cc"
        "IGNOREGIT=1"
        "USE_LIBCRYPT="
        "USE_CRYPT_H="
        "USE_SLZ="
      ];
      buildFlags = [ "haproxy" ];
      installTargets = [ "install-bin" ];
      installFlags = [ "SBINDIR=${placeholder "out"}/bin" ];
      enableParallelBuilding = true;

      postInstall = ''
        mkdir -p "$out/share/licenses/haproxy/upstream-source"
        cp LICENSE doc/gpl.txt doc/lgpl.txt "$out/share/licenses/haproxy/"
        # The source and headers contain additional MIT and BSD copyright and
        # permission notices; retain them verbatim alongside the license texts.
        find src include -type f \( -name '*.c' -o -name '*.h' \) \
          -exec cp --parents -t "$out/share/licenses/haproxy/upstream-source" {} +
      '';

      passthru = {
        inherit backend source;
        stackbenchBackend = backend;
      };
      meta = {
        description = "HAProxy Linux benchmark baseline";
        homepage = "https://www.haproxy.org/";
        license = with lib.licenses; [ gpl2Plus lgpl21Only mit bsd2 ];
        platforms = lib.platforms.linux;
        mainProgram = "haproxy";
      };
    };

  linux = makeHaproxy { };
  patchProbe = linux.overrideAttrs (old: {
    pname = "haproxy-source-patch-probe";
    patches = old.patches ++ [ ./tests/fixtures/source-probe.patch ];
    buildPhase = ''
      runHook preBuild
      grep -Fx '/* stackbench patch probe: transport */' src/proto_tcp.c
      grep -Fx '/* stackbench patch probe: poller */' src/ev_epoll.c
      grep -Fx '/* stackbench patch probe: worker */' src/mworker.c
      runHook postBuild
    '';
    installPhase = ''touch "$out"'';
    postInstall = "";
  });
  rejectedBackends = [ "iip" "ix" "mtcp" "tas" "caladan" "seastar" "vpp" "fstack" "demikernel" "gvisor" "unknown" ];
  tests = {
    baseline = pkgs.runCommand "haproxy-linux-baseline" { } ''
      ${pkgs.python3}/bin/python3 ${./tests/baseline.py} ${linux}/bin/haproxy
      touch "$out"
    '';
    sanity = pkgs.runCommand "haproxy-linux-sanity" { } ''
      bash ${./tests/sanity.sh} ${linux}/bin/haproxy ${./tests/fixtures}
      touch "$out"
    '';
    factory =
      assert (makeHaproxy { }).drvPath == linux.drvPath;
      assert (makeHaproxy { backend = "linux"; }).drvPath == linux.drvPath;
      assert lib.all (backend: !(builtins.tryEval (makeHaproxy { inherit backend; }).drvPath).success) rejectedBackends;
      pkgs.runCommand "haproxy-factory-sanity" { } ''touch "$out"'';
    patches = patchProbe;
  };
in
{
  inherit linux source makeHaproxy tests;
  default = linux;
}

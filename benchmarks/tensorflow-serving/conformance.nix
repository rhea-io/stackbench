# Conformance tests of the socket-mux EventEngine against gRPC's EventEngine suite.
{ pkgs, lib, libs, socket-mux, engine }:

let
  stdenv = libs.selectStdenv { build_type = "RelWithDebInfo"; };

  # gRPC with its bundled third-party dependencies (abseil, protobuf,
  # BoringSSL, c-ares, re2, zlib, googletest); nixpkgs has 1.71.
  grpcVersion = "1.74.0";
  grpcSource = pkgs.fetchFromGitHub {
    owner = "grpc";
    repo = "grpc";
    rev = "v${grpcVersion}";
    fetchSubmodules = true;
    hash = "sha256-97+llHIubNYwULSD0KxEcGN+T8bQWufaEH6QT9oTgwg=";
  };

  ownerCore = engine.ownerCore { backend = "linux"; };

  # bin/tfs-engine-conformance: gRPC's timer, client and server EventEngine
  # tests against the engine (cxxSources and the linux owner core), with
  # PosixOracleEventEngine as the peer. Run it in a network namespace with
  # IPv6 loopback, e.g.
  #   unshare -Urn sh -c 'ip link set lo up; TFS_ENGINE_OWNERS=2 TFS_ENGINE_STATS=stats.json tfs-engine-conformance'
  # The check phase runs it the same way when the build sandbox has ::1.
  conformance = stdenv.mkDerivation {
    pname = "tfs-engine-conformance";
    version = grpcVersion;
    src = grpcSource;
    nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.jq ];

    postPatch = ''
      # The engine's gRPC-facing sources stay backend-neutral: no socket-mux
      # header, backend definition, gRPC internals or conditional code.
      for file in ${engine.cxxSources}/*; do
        if grep -nE 'socket_mux|USE_[A-Z]|src/core|^[[:space:]]*#[[:space:]]*(if|ifdef|elif|else)\b' "$file" ||
           grep -nE '^[[:space:]]*#[[:space:]]*ifndef' "$file" | grep -vE '#ifndef TFS_ENGINE(_[A-Z]+)*_H$'; then
          echo "conformance: backend-specific or internal code in $file" >&2
          exit 1
        fi
      done
      cp -r ${./conformance} tfs_conformance
      chmod -R u+w tfs_conformance
      echo 'add_subdirectory(tfs_conformance)' >> CMakeLists.txt
    '';

    cmakeFlags = [
      "-GNinja"
      "-DCMAKE_BUILD_TYPE=Release"
      "-DgRPC_BUILD_TESTS=ON"
      "-DgRPC_USE_SYSTEMD=OFF"
      "-DTFS_ENGINE_SOURCES=${engine.cxxSources}"
      "-DTFS_OWNER_CORE=${ownerCore}"
    ];

    # Only the conformance binary and what it links.
    buildPhase = ''
      runHook preBuild
      ninja -j$NIX_BUILD_CORES tfs-engine-conformance
      runHook postBuild
    '';

    doCheck = true;
    checkPhase = ''
      runHook preCheck
      if grep -qE '^0{31}1 [0-9a-f]+ [0-9a-f]+ [0-9a-f]+ [0-9a-f]+ +lo$' /proc/net/if_inet6 2>/dev/null; then
        set -o pipefail
        stats=$TMPDIR/conformance-stats.json
        TFS_ENGINE_OWNERS=2 TFS_ENGINE_STATS=$stats timeout 1800 ./tfs_conformance/tfs-engine-conformance \
          --gtest_filter='*' 2>&1 | tee conformance.log
        grep -q '^\[  PASSED  \] 12 tests\.$' conformance.log
        if grep -E '^\[ *(FAILED|SKIPPED) *\]' conformance.log; then exit 1; fi
        jq -e '.backend == "linux" and (.owners | length) == 2 and
               ([.owners[].accepted] | add) > 0 and ([.owners[].connected] | add) > 0 and
               ([.owners[].received_bytes] | add) > 0 and ([.owners[].sent_bytes] | add) > 0' "$stats"
        echo "conformance: sandbox run passed; stats $(cat "$stats")"
      else
        echo "conformance: no IPv6 loopback in the build sandbox; run bin/tfs-engine-conformance in a network namespace"
      fi
      runHook postCheck
    '';

    installPhase = ''
      runHook preInstall
      install -Dm755 tfs_conformance/tfs-engine-conformance "$out/bin/tfs-engine-conformance"
      if [ -e conformance.log ]; then install -Dm644 conformance.log "$out/share/tfs-engine-conformance/sandbox.log"; fi
      runHook postInstall
    '';

    passthru = { inherit grpcSource ownerCore; };
    meta.description = "gRPC ${grpcVersion} EventEngine conformance suite against the socket-mux engine (linux)";
  };
in
{
  tests = {
    inherit conformance;
  };
}

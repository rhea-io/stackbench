# The NixOS guest for one kernel, Caladan's ksched and fake_idle built for that
# kernel, and the guest agent (delivered as a root, not part of the system).
{ pkgs, nixosSystem }:
let
  inherit (pkgs) lib;

  makeSystem = kp: nixosSystem {
    modules = [
      ./configuration.nix
      {
        nixpkgs.pkgs = pkgs;
        boot.kernelPackages = kp;
      }
    ];
  };

  # Installed as lib/modules/<modDirVersion>/extra/{ksched,fake_idle}.ko.
  makeCaladanModules = kp: kp.kernel.stdenv.mkDerivation {
    pname = "caladan-ksched";
    version = kp.kernel.version;
    src = lib.fileset.toSource {
      root = ../../stacks/caladan/ksched;
      fileset = ../../stacks/caladan/ksched;
    };
    nativeBuildInputs = kp.kernel.moduleBuildDependencies;
    buildPhase = ''
      runHook preBuild
      make -C ${kp.kernel.dev}/lib/modules/${kp.kernel.modDirVersion}/build M=$PWD src=$PWD -j$NIX_BUILD_CORES modules
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm444 -t $out/lib/modules/${kp.kernel.modDirVersion}/extra ksched.ko fake_idle.ko
      runHook postInstall
    '';
  };

  # bin/stackbench-agent serves the host over virtio-serial; bin/stackbench-guest
  # holds the guest-side phases. The frames (protocol.py), owned commands
  # (process.py), the plugin interface (plugin.py), the Xylem load (load.py),
  # perf's report (perf_report.py) and the stacks (launch/stacks/) are shared with
  # the host harness.
  agent = pkgs.runCommand "stackbench-agent"
    {
      src = lib.fileset.toSource {
        root = ../..;
        fileset = lib.fileset.unions [
          ./agent
          ../harness/protocol.py
          ../harness/process.py
          ../harness/plugin.py
          ../harness/load.py
          ../harness/perf_report.py
          ../../launch/stacks
          ../stacks/frames.py
        ];
      };
    } ''
    lib=$out/lib/stackbench-agent
    install -Dm444 -t $lib $src/tests/guest/agent/*.py $src/tests/stacks/frames.py $src/tests/harness/{protocol,process,plugin,load,perf_report}.py
    install -Dm444 -t $lib/stacks $src/launch/stacks/*.py $src/launch/stacks/*.json
    mkdir -p $out/bin
    for tool in agent guest; do
      printf '#!%s\nexec %s -B -E -s %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.python3}/bin/python3 \
        $lib/$tool.py > $out/bin/stackbench-$tool
      chmod 555 $out/bin/stackbench-$tool
    done
  '';

  makeGuest = kp:
    let system = makeSystem kp; in {
      inherit system;
      inherit (system.config.system.build) toplevel;
      caladanModules = makeCaladanModules kp;
    };
in
{
  inherit agent makeGuest;
}

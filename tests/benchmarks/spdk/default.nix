# The SPDK plugin's derivations: the guest root (the guest module and its NVMe/TCP client, each
# variant's identity as evaluated for the build-identity checks, and bin/spdk-test-python, the
# client's interpreter), the measure-mode client root: the Linux variant (bin/spdk_nvmf_perf, SPDK's
# initiator over the client namespace's kernel TCP) and the measure-mode load root: xylem
# (bin/xylem). No sandbox test: the target needs EAL, which the build sandbox does not run
# (benchmarks/spdk/tests/runtime_smoke.py runs outside it).
{ pkgs, benchmarks, xylem }:
let
  inherit (pkgs) lib;
  spdk = benchmarks.spdk;

  # The variants of the stacks, with what the build checks compare: paths only (no build of any
  # variant follows from the guest root). Linux's socket-mux has no backendLibs ("").
  variants = lib.filterAttrs
    (name: value: lib.isDerivation value && (value.backend or null) == name)
    spdk;
  path = value: if value == null || value == "" then null else builtins.unsafeDiscardStringContext (toString value);
  builds = pkgs.writeText "stackbench-spdk-builds.json" (builtins.toJSON (lib.mapAttrs
    (name: value: {
      backend = value.backend or null;
      path = path value.outPath;
      backendLibs = path (value.backendLibs or null);
      custom_dpdk = path (value.custom_dpdk or null);
    })
    variants));

  guest = pkgs.runCommand "stackbench-spdk-guest" { } ''
    d=$out/share/stackbench-plugin
    install -Dm444 ${./guest.py} $d/guest.py
    install -Dm444 ${./spdk_client.py} $d/spdk_client.py
    install -Dm444 ${builds} $d/builds.json
    mkdir -p $out/bin
    printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.python3}/bin/python3 > $out/bin/spdk-test-python
    chmod 555 $out/bin/spdk-test-python
  '';
in
{
  inherit guest;

  # spdk_nvmf_perf of the Linux variant.
  client = spdk.linux;

  # xylem's package installs bin/xylem itself.
  load = xylem;
}

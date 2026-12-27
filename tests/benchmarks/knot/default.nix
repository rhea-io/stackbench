# The Knot plugin's derivations: the guest root (the guest module, its helpers,
# today's zone fixtures and bin/knot-test-python, the interpreter with evalsync
# and dnspython that runs the evalsync manager, the DNS client and the load's
# probe), the plugin's own sandbox test: whole cases of the real Linux variant
# and of upstream knotd (stock) on loopback, each server pinned by util-linux's
# taskset as in the guest, and the measure-mode load root:
# xylem (bin/xylem).
{ pkgs, evalsync, benchmarks, xylem }:
let
  inherit (pkgs) lib;
  fixtures = ../../../benchmarks/knot/tests/fixtures;
  dnspython = "${pkgs.python312Packages.dnspython}/${pkgs.python312.sitePackages}";

  guest = pkgs.runCommand "stackbench-knot-guest" { } ''
    d=$out/share/stackbench-plugin
    install -Dm444 ${./guest.py} $d/guest.py
    install -Dm444 ${../../../launch/knot_server.py} $d/knot_server.py
    for helper in knot_zones knot_client knot_peer knot_load; do
      install -Dm444 ${./.}/$helper.py $d/$helper.py
    done
    install -Dm444 ${fixtures}/example.test.zone $d/fixtures/example.test.zone
    install -Dm444 ${fixtures}/other.invalid.zone $d/fixtures/other.invalid.zone
    mkdir -p $out/bin
    printf '#!%s\nexport PYTHONPATH=%s''${PYTHONPATH:+:$PYTHONPATH}\nexec %s -s "$@"\n' ${pkgs.runtimeShell} \
      ${dnspython} ${evalsync.python}/bin/python > $out/bin/knot-test-python
    chmod 555 $out/bin/knot-test-python
    # The client VF's capture of a churn (guest.py, STACKBENCH_KNOT_CAPTURE on the host).
    ln -s ${pkgs.tcpdump}/bin/tcpdump $out/bin/knot-tcpdump
  '';

  src = lib.fileset.toSource {
    root = ../../..;
    fileset = lib.fileset.unions [ ../../harness ../../guest/agent ../../stacks ../../../launch/stacks ../../selftest ./. ];
  };

  selftest = pkgs.runCommand "stackbench-knot-selftest"
    {
      KNOT_VARIANT = benchmarks.knot.linux;
      KNOT_STOCK = benchmarks.knot.stock;
      KNOT_GUEST_ROOT = guest;
      KNOT_TASKSET = lib.getExe' pkgs.util-linux "taskset";
    } ''
    cp -r ${src} work
    chmod -R u+w work
    cd work/tests/benchmarks/knot
    PYTHONPATH=$PWD/../../../launch:$PWD/../..:$PWD/../../stacks ${guest}/bin/knot-test-python -B -m unittest -v test_loopback
    touch $out
  '';
in
{
  inherit guest selftest;

  # xylem's package installs bin/xylem itself.
  load = xylem;
}

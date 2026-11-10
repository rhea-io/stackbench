# The ntcp-lab plugin's derivation: the guest root, holding the guest module,
# its helpers (the driver, the echo peer, the run matrix and the verdicts) and
# bin/ntcp-lab-python, the interpreter of the driver and the echo peer. The
# variant is ntcp's dpdk_echo (.#stacks.ntcp.dpdkEcho).
{ pkgs }:
{
  guest = pkgs.runCommand "stackbench-ntcp-lab-guest" { } ''
    d=$out/share/stackbench-plugin
    install -Dm444 ${./guest.py} $d/guest.py
    install -Dm444 ${./ntcp_lab_driver.py} $d/ntcp_lab_driver.py
    install -Dm444 ${./ntcp_lab_echo.py} $d/ntcp_lab_echo.py
    install -Dm444 ${./ntcp_lab_runs.py} $d/ntcp_lab_runs.py
    install -Dm444 ${./ntcp_lab_verdicts.py} $d/ntcp_lab_verdicts.py
    mkdir -p $out/bin
    printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.python3}/bin/python3 > $out/bin/ntcp-lab-python
    chmod 555 $out/bin/ntcp-lab-python
  '';
}

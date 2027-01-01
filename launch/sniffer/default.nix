# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
# A diagnostic: the cell of `launcher`, started by that launcher itself, with nic_sniffer.c running beside it on one CPU
# more, the last of the input's "cpus". The scripts are text here, not .py files: launch/default.nix takes every .py
# under launch/ into its library, and the plain launcher must stay the same store path.
{ pkgs, launcher }:
let
  inherit (pkgs) lib;
  python = "${pkgs.python3}/bin/python3";
  sniffer = pkgs.runCommandCC "stackbench-nic-sniffer" { buildInputs = [ pkgs.rdma-core ]; } ''
    mkdir -p $out/bin
    $CC -O2 -Wall -Wextra -Werror -DETHTOOL='"${pkgs.ethtool}/bin/ethtool"' ${./nic_sniffer.c} \
      -o $out/bin/stackbench-nic-sniffer -libverbs
  '';
  launchScript = ''
    #!${python} -IB
    import json
    from signal import SIGTERM
    import subprocess
    import sys

    sys.path[:0] = ["${launcher.library}", "${../record}"]
    from parts import process
    from record import check_cpus

    given = json.load(sys.stdin)
    check_cpus(given["cpus"], len(given["cpus"]))
    *cpus, spare = given["cpus"]
    started = subprocess.run(["${launcher}/bin/stackbench-launch", *sys.argv[1:]], input=json.dumps(given | dict(cpus=cpus)),
                             stdout=subprocess.PIPE, text=True)
    if started.returncode:
        sys.exit(started.returncode)
    cell = json.loads(started.stdout)
    argv = ["${sniffer}/bin/stackbench-nic-sniffer", given["nic"]["pci"], given["nic"]["interface"], given["port"]]
    env = dict(SB_SNIFF=f"{given['dir']}/sniff.bin")
    # first: a runner takes the last process for the application. It writes up to 4 GiB after SIGTERM.
    cell["processes"].insert(0, process("nic-sniffer", argv, env, [spare], dict(log="sniffing "), SIGTERM)
                             | dict(stop_timeout_s=120))
    print(json.dumps(cell, indent=1))
  '';
  planScript = ''
    #!${python} -IB
    import json
    from pathlib import Path
    import sys

    sys.path.insert(0, "${launcher.library}")
    import plan

    sys.exit(plan.main(json.loads(${builtins.toJSON (builtins.toJSON launcher.cell)}), *sys.argv[1:],
                       delegate=str(Path(__file__).with_name("stackbench-launch")),
                       tools=json.loads(${builtins.toJSON (builtins.toJSON launcher.planTools)})))
  '';
in
pkgs.runCommand "${launcher.name}-sniffer"
{
  passAsFile = [ "launchScript" "planScript" ];
  inherit launchScript planScript;
  passthru = {
    inherit (launcher) cell;
    inherit sniffer;
    query = args: let plain = launcher.query args; in lib.recursiveUpdate plain { needs.cpus = plain.needs.cpus + 1; };
  };
} ''
  install -Dm555 "$launchScriptPath" "$out/bin/stackbench-launch"
  install -Dm555 "$planScriptPath" "$out/bin/stackbench-plan"
''

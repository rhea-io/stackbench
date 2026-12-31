# bin/stackbench-launch of each cell (launch.py): how the application of `benchmarks` on the stack starts on a
# server, for a runner outside the live tests (Rhea). A package per cell beside its variant, never a part of it: a
# launcher's edit builds no application, and the package holds the program alone, which names the variant and what
# the stack needs beside it by their store paths. The program is the live tests' own code: launch/stacks and each
# plugin's <app>_server.py.
{ pkgs, evalsync, benchmarks, layout, workloads, fixedNames ? [ ] }:
let
  inherit (pkgs) lib;
  queryLib = import ./query.nix { inherit lib; };

  # A cell for every application on every stack: app_<app>.py by stack_<stack>.py, found by their names. A new one of
  # either brings its cells with it.
  named = prefix: lib.concatMap
    (name: lib.optional (lib.hasPrefix prefix name) (lib.removeSuffix ".py" (lib.removePrefix prefix name)))
    (lib.attrNames (builtins.readDir ./.));
  applications = named "app_";
  stacks = named "stack_" ++ fixedNames;
  # The applications of a stack that doesn't serve every one. SPDK's first write of 128 KiB ends Demikernel's process
  # (stacks/demikernel/CHANGES.md); its repaired version has a name of its own here.
  only = { rdma = [ "masstree" ]; demikernel = [ "h2o" "knot" "masstree" "memcached" ]; };

  # iip: -m sets the port MTU and TSO size, not the TCP path MTU (1360). The engine
  # has 512 connections and 8192 packet buffers; each connection holds up to seven
  # queued or unacknowledged packets and advertises up to 1 MiB by default.
  # IIP_SOCKET_BUFFERS sets a 64 KiB receive window for the four small applications
  # (send stays 7 slots); SPDK's 32 MiB changes nothing in iip and is its window in iip-fixed.
  source = lib.fileset.toSource {
    root = ./..;
    fileset = lib.fileset.difference
      (lib.fileset.fileFilter (file: (file.hasExt "py" || file.hasExt "json") && file.name != "knot_names.py") ./.)
      ./record;
  };
  library = pkgs.runCommand "stackbench-launch-library" { } ''
    install -Dm444 -t $out ${source}/launch/*.py
    install -Dm444 -t $out/stacks ${source}/launch/stacks/*.py ${source}/launch/stacks/*.json
  '';

  # The zone knot-bench serves in every cell, which its clients' pattern and number of keys must match: another one is
  # these three.
  knotZone = workloads.knot.shared;
  knotZoneFile = pkgs.runCommand "stackbench-knot-zone" { } ''
    mkdir $out
    ${pkgs.python3}/bin/python3 -IB ${./knot_names.py} write $out --names ${toString knotZone.names} \
      --zone ${lib.escapeShellArg knotZone.zone} --pattern ${lib.escapeShellArg knotZone.pattern}
  '';
  # What an application reads of the store, the same for every stack and start (the cell's "data").
  data = { knot = { file = "${knotZoneFile}/${knotZone.zone}zone"; }; };

  # loopback.py with the clients of its gates beside it.
  loopback = pkgs.runCommand "stackbench-launch-loopback" { } ''
    install -Dm444 -t $out ${lib.fileset.toSource {
      root = ./..;
      fileset = lib.fileset.unions [
        ../tests/launch/loopback.py
        ../tests/benchmarks/masstree/masstree_client.py
        ../tests/benchmarks/memcached/memcached_client.py
        ../tests/benchmarks/h2o/h2o_client.py
        ./h2o_documents.py
        ./knot_names.py
      ];
    }}/{tests/launch,tests/benchmarks/*,launch}/*.py
  '';

  # number: null, or the layout of the application and of what it loads or is started beside it, its daemon.
  makeLaunch = app: stack: number:
    let
      backend = lib.removeSuffix "-fixed" stack;
      variant = benchmarks.${app}.${stack};
      ethdevRecord = variant.ethdev_record or false;
      shifted = if number == null then lib.id else layout app stack number;
      cell = lib.optionalAttrs (data ? ${app}) { data = data.${app}; } // {
        inherit app;
        stack = backend;
        fixed = backend != stack;
        workload = (workloads.${app}.server or { }) // workloads.${app}.shared;
        variant = "${shifted variant}";
        # What native.render() needs of the variant beside it (stacks.PASSTHRU_ROOTS): nothing on Linux and rdma.
        paths = lib.optionalAttrs (!(builtins.elem stack [ "linux" "rdma" ])) {
          backendLibs = "${shifted variant.backendLibs}";
          custom_dpdk = "${shifted variant.custom_dpdk}";
        };
      } // lib.optionalAttrs (builtins.elem backend [ "linux" "gvisor" ]) { ethtool = "${pkgs.ethtool}/bin/ethtool"; }
      // lib.optionalAttrs ethdevRecord { ethdev_analyse = "${./record/analyse.py}"; };
      query = queryLib.makeQuery {
        inherit app backend ethdevRecord;
        fixed = backend != stack;
        inherit (cell) workload;
      };
      planTools = {
        ip = "${pkgs.iproute2}/bin/ip";
        ethtool = "${pkgs.ethtool}/bin/ethtool";
        modprobe = "${pkgs.kmod}/bin/modprobe";
        insmod = "${pkgs.kmod}/bin/insmod";
        rmmod = "${pkgs.kmod}/bin/rmmod";
      };
      cellJson = builtins.toJSON (builtins.toJSON cell);
      toolsJson = builtins.toJSON (builtins.toJSON planTools);
      launchScript = ''
        #!${pkgs.python3}/bin/python3 -IB
        import json
        import sys

        sys.path.insert(0, "${library}")
        import launch

        sys.exit(launch.main(json.loads(${cellJson}), *sys.argv[1:]))
      '';
      planScript = ''
        #!${pkgs.python3}/bin/python3 -IB
        import json
        import sys

        sys.path.insert(0, "${library}")
        import plan

        sys.exit(plan.main(json.loads(${cellJson}), *sys.argv[1:], tools=json.loads(${toolsJson})))
      '';
      package = pkgs.runCommand
        ("stackbench-launch-${app}-${stack}" + lib.optionalString (number != null) "-layout-${toString number}")
        {
          passAsFile = [ "launchScript" "planScript" ];
          inherit launchScript planScript;
        } ''
        # Every program of the variant finds its libraries without a LD_LIBRARY_PATH: the runner sets none.
        for program in $(find ${cell.variant}/ -type f -perm -u+x -path '*bin/*'); do
          if env -i ${pkgs.glibc.bin}/bin/ldd $program 2>/dev/null | grep 'not found'; then
            echo "$program doesn't find its libraries" >&2
            exit 1
          fi
        done
        install -Dm555 "$launchScriptPath" "$out/bin/stackbench-launch"
        install -Dm555 "$planScriptPath" "$out/bin/stackbench-plan"
      '';
    in
    package // {
      inherit cell library planTools query;
      # The cell started as the launcher's output says, on loopback: `nix build
      # .#launch.masstree.linux.tests.loopback`. The kernel's stack alone serves there. None for spdk: it needs EAL,
      # which the build sandbox does not run (tests/benchmarks/spdk/default.nix).
      tests = lib.optionalAttrs (stack == "linux" && app != "spdk")
        {
          loopback = pkgs.runCommand "stackbench-launch-${app}-${stack}-loopback" { } ''
            timeout 300 ${evalsync.python}/bin/python -B ${loopback}/loopback.py ${package}/bin/stackbench-launch ${app}
            touch $out
          '';
        } // lib.optionalAttrs (stack == "rdma") {
        # The same in a VM with software RDMA (stacks/rdma tests/vm): nix build .#launch.masstree.rdma.tests.vm
        vm = pkgs.runCommand "stackbench-launch-${app}-${stack}-vm" { } ''
          mkdir work
          echo "${evalsync.python}/bin/python -B ${loopback}/loopback.py ${package}/bin/stackbench-launch ${app} \
            ${variant.backendLibs.peer}/bin/peer" > work/started.sh
          ${variant.backendLibs.vm}/bin/rdma-vm work started.sh || { cat work/console.log; exit 1; }
          install -Dm444 work/console.log $out
        '';
      };
    } // lib.optionalAttrs (number == null) {
      # nix build .#launch.knot.ntcp.layouts.\"7\"
      layouts = lib.listToAttrs (map (k: lib.nameValuePair (toString k) (makeLaunch app stack k)) (lib.range 1 60));
    };
in
lib.genAttrs applications (app: lib.genAttrs
  (lib.filter (stack: builtins.elem app (only.${stack} or applications)) stacks)
  (stack: makeLaunch app stack null))

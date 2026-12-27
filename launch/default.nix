# bin/stackbench-launch of each cell (launch.py): how the application of `benchmarks` on the stack starts on a
# server, for a runner outside the live tests (Rhea). A package per cell beside its variant, never a part of it: a
# launcher's edit builds no application, and the package holds the program alone, which names the variant and what
# the stack needs beside it by their store paths. The program is the live tests' own code: launch/stacks and each
# plugin's <app>_server.py.
{ pkgs, evalsync, benchmarks, orders, workloads, fixedNames ? [ ] }:
let
  inherit (pkgs) lib;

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
    fileset = lib.fileset.fileFilter (file: file.hasExt "py" && file.name != "knot_names.py") ./.;
  };
  library = pkgs.runCommand "stackbench-launch-library" { } ''
    install -Dm444 -t $out ${source}/launch/*.py
    install -Dm444 -t $out/stacks ${source}/launch/stacks/*.py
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

  makeLaunch = app: stack: order:
    let
      backend = lib.removeSuffix "-fixed" stack;
      variant = benchmarks.${app}.${stack};
      batch = orders.${app};
      cell = lib.optionalAttrs (data ? ${app}) { data = data.${app}; } // {
        inherit app;
        stack = backend;
        fixed = backend != stack;
        workload = (workloads.${app}.server or { }) // workloads.${app}.shared;
        variant = if order == null then "${variant}" else "${batch}/${order}";
        # What native.render() needs of the variant beside it (stacks.PASSTHRU_ROOTS): nothing on Linux and rdma.
        paths = lib.optionalAttrs (!(builtins.elem stack [ "linux" "rdma" ])) {
          backendLibs = "${variant.backendLibs}";
          custom_dpdk = "${variant.custom_dpdk}";
        };
      } // lib.optionalAttrs (builtins.elem backend [ "linux" "gvisor" ]) { ethtool = "${pkgs.ethtool}/bin/ethtool"; };
      package = pkgs.writeTextFile {
        name = "stackbench-launch-${app}-${stack}" + lib.optionalString (order != null) "-${order}";
        destination = "/bin/stackbench-launch";
        executable = true;
        # -I: neither the environment nor the caller's directory adds a module; -B: nothing is written.
        text = ''
          #!${pkgs.python3}/bin/python3 -IB
          import json
          import sys

          sys.path.insert(0, "${library}")
          import launch

          sys.exit(launch.main(json.loads(${builtins.toJSON (builtins.toJSON cell)}), *sys.argv[1:]))
        '';
        # Every program of the variant finds its libraries without a LD_LIBRARY_PATH: the runner sets none.
        checkPhase = ''
          for program in $(find ${cell.variant}/ -type f -perm -u+x -path '*bin/*'); do
            if env -i ${pkgs.glibc.bin}/bin/ldd $program 2>/dev/null | grep 'not found'; then
              echo "$program doesn't find its libraries" >&2
              exit 1
            fi
          done
        '';
      };
    in
    package // {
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
      } // lib.optionalAttrs (order == "normal") {
        # Only this test needs a separate compilation of the ordinary package.
        identical = pkgs.runCommand "${app}-normal-identical" { } ''
          cmp ${variant}/bin/${batch.elf} ${batch}/normal/bin/${batch.elf}
          touch $out
        '';
      };
    } // lib.optionalAttrs (stack == "ntcp" && order == null) {
      orders = lib.genAttrs ([ "normal" ] ++ map (n: "n${toString n}") (lib.range 1 30)) (makeLaunch app stack);
    };
in
lib.genAttrs applications (app: lib.genAttrs
  (lib.filter (stack: builtins.elem app (only.${stack} or applications)) stacks)
  (stack: makeLaunch app stack null))

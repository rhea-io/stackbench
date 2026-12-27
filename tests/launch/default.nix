# bin/stackbench-launch of each cell (launch.py): how the application of `benchmarks` on the stack starts on a
# server, for a runner outside the live tests (Rhea). A package per cell beside its variant, never a part of it: a
# launcher's edit builds no application, and the package holds the program alone, which names the variant and what
# the stack needs beside it by their store paths. The program is the live tests' own code: tests/stacks and each
# plugin's <app>_server.py.
{ pkgs, evalsync, benchmarks, orders, workloads }:
let
  inherit (pkgs) lib;

  # A cell for every application on every stack: app_<app>.py by stack_<stack>.py, found by their names. A new one of
  # either brings its cells with it.
  named = prefix: lib.concatMap
    (name: lib.optional (lib.hasPrefix prefix name) (lib.removeSuffix ".py" (lib.removePrefix prefix name)))
    (lib.attrNames (builtins.readDir ./.));
  applications = named "app_";
  stacks = named "stack_";
  # The applications of a stack that doesn't serve every one yet.
  only = { rdma = [ "masstree" ]; };

  source = lib.fileset.toSource {
    root = ./..;
    fileset = lib.fileset.unions [
      (lib.fileset.fileFilter (file: file.hasExt "py" && file.name != "loopback.py") ./.)
      ../stacks/__init__.py
      ../stacks/native.py
      ../stacks/platform.py
      ../benchmarks/masstree/masstree_server.py
      ../benchmarks/memcached/memcached_server.py
      ../benchmarks/h2o/h2o_server.py
      ../benchmarks/h2o/h2o_documents.py
      ../benchmarks/spdk/spdk_server.py
      ../benchmarks/knot/knot_server.py
    ];
  };
  library = pkgs.runCommand "stackbench-launch-library" { } ''
    install -Dm444 -t $out ${source}/launch/*.py ${source}/benchmarks/*/*.py
    install -Dm444 -t $out/stacks ${source}/stacks/*.py
  '';

  # The zone knot-bench serves in every cell, which its clients' pattern and number of keys must match: another one is
  # these three.
  knotZone = workloads.knot.shared;
  knotZoneFile = pkgs.runCommand "stackbench-knot-zone" { } ''
    mkdir $out
    ${pkgs.python3}/bin/python3 -IB ${../benchmarks/knot/knot_names.py} write $out --names ${toString knotZone.names} \
      --zone ${lib.escapeShellArg knotZone.zone} --pattern ${lib.escapeShellArg knotZone.pattern}
  '';
  # What an application reads of the store, the same for every stack and start (the cell's "data").
  data = { knot = { file = "${knotZoneFile}/${knotZone.zone}zone"; }; };

  # loopback.py with the clients of its gates beside it.
  loopback = pkgs.runCommand "stackbench-launch-loopback" { } ''
    install -Dm444 -t $out ${lib.fileset.toSource {
      root = ./..;
      fileset = lib.fileset.unions [
        ./loopback.py
        ../benchmarks/masstree/masstree_client.py
        ../benchmarks/memcached/memcached_client.py
        ../benchmarks/h2o/h2o_client.py
        ../benchmarks/h2o/h2o_documents.py
        ../benchmarks/knot/knot_names.py
      ];
    }}/{launch,benchmarks/*}/*.py
  '';

  makeLaunch = app: stack: batch: order:
    let
      variant = benchmarks.${app}.${stack};
      cell = lib.optionalAttrs (data ? ${app}) { data = data.${app}; } // {
        inherit app stack;
        workload = (workloads.${app}.server or { }) // workloads.${app}.shared;
        variant = if order == null then "${variant}" else "${batch}/${order}";
        # What native.render() needs of the variant beside it (stacks.PASSTHRU_ROOTS): nothing on Linux and rdma.
        paths = lib.optionalAttrs (!(builtins.elem stack [ "linux" "rdma" ])) {
          backendLibs = "${variant.backendLibs}";
          custom_dpdk = "${variant.custom_dpdk}";
        };
      } // lib.optionalAttrs (builtins.elem stack [ "linux" "gvisor" ]) { ethtool = "${pkgs.ethtool}/bin/ethtool"; };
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

          sys.exit(launch.main(json.loads(${builtins.toJSON (builtins.toJSON cell)})))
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
      orders = lib.genAttrs ([ "normal" ] ++ map (n: "n${toString n}") (lib.range 1 30)) (makeLaunch app stack batch);
    } // lib.optionalAttrs (app == "knot" && stack == "ntcp" && order == null) {
      shifts = lib.genAttrs ([ "normal" ] ++ map (n: "s${toString n}") (lib.range 1 24)) (makeLaunch app stack orders.shifts);
    };
in
lib.genAttrs applications (app: lib.genAttrs
  (lib.filter (stack: builtins.elem app (only.${stack} or applications)) stacks)
  (stack: makeLaunch app stack orders.${app} null))

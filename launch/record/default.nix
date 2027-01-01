# Wrap the native launcher of each recorder build and layout of Masstree and SPDK.
{ pkgs, evalsync, masstree, fixedMasstree, spdk, fixedSpdk, fixedStacks, workloads, layoutFor, shiftedProgram }:
let
  inherit (pkgs) lib;
  queryLib = import ../query.nix { inherit lib; };
  source = pkgs.lib.fileset.toSource {
    root = ../..;
    fileset = pkgs.lib.fileset.unions [
      ./linux_record.bpf.c
      ./linux_record.c
      ./linux_record.h
      ./test_sequence.c
      ./test_softirqs.c
      ./stackbench_latency_split.rs
      ../../deps/latency-record/latency_record.rs
    ];
  };
  recordTools = pkgs.runCommandCC "stackbench-latency-record"
    {
      nativeBuildInputs = [ pkgs.bpftools pkgs.rustc ];
      buildInputs = [ pkgs.libbpf pkgs.elfutils pkgs.zlib ];
    } ''
    dir=${source}/launch/record
    mkdir -p $out/bin
    rustc --edition 2024 -C opt-level=3 -C codegen-units=1 -C overflow-checks=on -D warnings \
      $dir/stackbench_latency_split.rs -o $out/bin/stackbench-latency-split
    ${pkgs.llvmPackages.clang-unwrapped}/bin/clang -O2 -g -Wall -Wextra -Werror \
      -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 -I${pkgs.libbpf}/include -I${pkgs.linuxHeaders}/include \
      -c $dir/linux_record.bpf.c -o linux_record.bpf.o
    bpftool gen skeleton linux_record.bpf.o name linux_record > linux_record.skel.h
    $CC -O2 -Wall -Wextra -Werror -I. $dir/linux_record.c -o $out/bin/stackbench-linux-record -lbpf -lelf -lz
    $CC -O2 -Wall -Wextra -Werror -I. $dir/test_softirqs.c -o test-softirqs -lbpf -lelf -lz
    ./test-softirqs

    $CC -O2 -Wall -Wextra -Werror $dir/test_sequence.c -o test-sequence
    ./test-sequence
  '';
  # It keeps 2^RECORD_BITS frames. SPDK's 128 KiB requests are about 4.3 M frames/s: 2^28 would be full after 63 s.
  sniffer = app: pkgs.runCommandCC "stackbench-nic-sniffer" { buildInputs = [ pkgs.rdma-core ]; } ''
    mkdir -p $out/bin
    $CC -O2 -Wall -Wextra -Werror -DETHTOOL='"${pkgs.ethtool}/bin/ethtool"' \
      -DRECORD_BITS=${if app == "spdk" then "29" else "28"} ${../sniffer/nic_sniffer.c} \
      -o $out/bin/stackbench-nic-sniffer -libverbs
  '';
  fill = toString workloads.masstree.client.keys;
  fixedBackends = lib.filter (backend: queryLib.meta.record ? ${backend}) fixedStacks;
  # The recorder builds of an application: on <backends>, and on those of them that have a fixed version.
  builds = make: makeFixed: backends:
    lib.mapAttrs (backend: _: make { inherit backend; latency_record = true; }) backends
    // lib.listToAttrs (map
      (backend: lib.nameValuePair "${backend}-fixed" (makeFixed { inherit backend; latency_record = true; }))
      (lib.filter (backend: backends ? ${backend}) fixedBackends));
  benchmarks = {
    masstree = builds masstree.makeMasstree fixedMasstree.makeMasstree queryLib.meta.record;
    # Beside the sniffer alone: linux.py's recorder needs the marks that mtd itself makes (benchmarks/masstree/record.hh).
    spdk = builds spdk.makeSpdk fixedSpdk.makeSpdk (lib.filterAttrs (_: info: info.sniffer or false) queryLib.meta.record);
  };
  layout = layoutFor benchmarks;
  native = import ../. {
    inherit pkgs evalsync workloads benchmarks layout;
    fixedNames = map (backend: "${backend}-fixed") fixedBackends;
  };
  recorder = app: stack: ordinary:
    let
      inherit (ordinary) backend;
      launch = native.${app}.${stack};
      defaultDelayMs = workloads.${app}.run.warmup_s * 1000;
      wrap = key: launcher:
        let
          inherit (launcher) cell;
          variant = if key == null then ordinary else shiftedProgram (layout app stack (lib.toInt key)) ordinary;
          name = "stackbench-launch-record-${app}-${stack}" + lib.optionalString (key != null) "-layout-${key}";
          query = queryLib.makeQuery {
            inherit app backend defaultDelayMs;
            inherit (cell) workload fixed;
            recorder = backend;
          };
          # mTCP's network thread shares the application's CPU, so its server also records who had that CPU.
          loader = lib.optionalString (backend == "mtcp") " ${recordTools}/bin/stackbench-linux-record";
          launchScript =
            if queryLib.meta.record.${backend}.sniffer or false then ''
              #!/bin/sh
              exec ${pkgs.python3}/bin/python3 -IB ${./.}/record.py ${launcher}/bin/stackbench-launch \
                ${backend} ${sniffer app}/bin/stackbench-nic-sniffer ${../stacks/meta.json}${loader}
            '' else assert app == "masstree" && backend == "linux"; ''
              #!/bin/sh
              exec ${pkgs.python3}/bin/python3 -IB ${./.}/linux.py ${launcher}/bin/stackbench-launch \
                ${recordTools}/bin/stackbench-linux-record ${recordTools}/bin/stackbench-latency-split \
                ${fill} ${toString defaultDelayMs} ${../stacks/meta.json}
            '';
          toolsJson = builtins.toJSON (builtins.toJSON launcher.planTools);
          planScript = ''
            #!${pkgs.python3}/bin/python3 -IB
            import json
            from pathlib import Path
            import sys

            sys.path.insert(0, "${launcher.library}")
            import plan

            sys.exit(plan.main(json.loads(${builtins.toJSON (builtins.toJSON cell)}), *sys.argv[1:],
                               delegate=str(Path(__file__).with_name("stackbench-launch")), recorder=True,
                               tools=json.loads(${toolsJson})))
          '';
        in
        assert lib.assertMsg
          (lib.all (info: builtins.isInt info.recorder_cpus && info.recorder_cpus >= 0)
            (builtins.attrValues queryLib.meta.record))
          "launch/record: recorder_cpus in launch/stacks/meta.json must be non-negative integers";
        assert lib.assertMsg
          (cell.app == app && cell.stack == backend && cell.fixed == (stack != backend)
            && cell.variant == "${variant}" && (key == null || cell.variant != "${ordinary}")
            && cell.paths == lib.optionalAttrs (backend != "linux") {
            backendLibs = "${variant.backendLibs}";
            custom_dpdk = "${variant.custom_dpdk}";
          }) "${name} does not match its launch cell";
        pkgs.runCommand name
          {
            passAsFile = [ "launchScript" "planScript" ];
            inherit launchScript planScript;
            passthru = { inherit cell variant query; inherit (launcher) tests; };
          } ''
          install -Dm555 "$launchScriptPath" "$out/bin/stackbench-launch"
          install -Dm555 "$planScriptPath" "$out/bin/stackbench-plan"
        '';
    in
    wrap null launch // {
      layouts = lib.genAttrs (map toString (lib.range 1 5)) (key: wrap key launch.layouts.${key});
    };
in
# Only the cells that the launcher has: SPDK has none on the original Demikernel.
{ inherit recordTools; } // lib.mapAttrs (app: builds: lib.mapAttrs (recorder app) (builtins.intersectAttrs native.${app} builds)) benchmarks

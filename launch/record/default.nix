# Wrap the native launcher of each recorder build and layout of Masstree, h2o and SPDK.
{ pkgs, evalsync, masstree, fixedMasstree, h2o, fixedH2O, spdk, fixedSpdk, fixedStacks, workloads, layoutFor, shiftedProgram }:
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
      buildInputs = [ pkgs.libbpf pkgs.elfutils pkgs.zlib pkgs.rdma-core ];
    } ''
    dir=${source}/launch/record
    mkdir -p $out/bin
    rustc --edition 2024 -C opt-level=3 -C codegen-units=1 -C overflow-checks=on -D warnings \
      $dir/stackbench_latency_split.rs -o $out/bin/stackbench-latency-split
    ${pkgs.llvmPackages.clang-unwrapped}/bin/clang -O2 -g -Wall -Wextra -Werror \
      -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 -I${pkgs.libbpf}/include -I${pkgs.linuxHeaders}/include \
      -c $dir/linux_record.bpf.c -o linux_record.bpf.o
    bpftool gen skeleton linux_record.bpf.o name linux_record > linux_record.skel.h
    $CC -O2 -Wall -Wextra -Werror -I. $dir/linux_record.c -o $out/bin/stackbench-linux-record -lbpf -lelf -lz -libverbs
    $CC -O2 -Wall -Wextra -Werror -I. $dir/test_softirqs.c -o test-softirqs -lbpf -lelf -lz -libverbs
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
  # Packs a kept run's files after it, and unpacks them for the reader: nix build .#launch-record.packer
  packer = pkgs.runCommandCC "stackbench-pack" { buildInputs = [ pkgs.zstd ]; } ''
    mkdir -p $out/bin
    $CXX -std=c++20 -O3 -Wall -Wextra -Werror ${./pack.cc} -o $out/bin/stackbench-pack -lzstd
  '';
  fill = toString workloads.masstree.client.keys;
  defaultDelayMs = workloads.masstree.run.warmup_s * 1000;
  fixedOf = make: lib.concatMapAttrs (backend: _: lib.optionalAttrs (lib.elem backend fixedStacks) {
    "${backend}-fixed" = make { inherit backend; latency_record = true; };
  }) queryLib.meta.record;
  builds = make: lib.mapAttrs (backend: _: make { inherit backend; latency_record = true; }) queryLib.meta.record;
  benchmarks.masstree = builds masstree.makeMasstree // fixedOf fixedMasstree.makeMasstree;
  benchmarks.h2o = builds h2o.makeH2O // fixedOf fixedH2O.makeH2O;
  # The launcher has no cell of SPDK on the original Demikernel (launch/default.nix).
  benchmarks.spdk = removeAttrs (builds spdk.makeSpdk) [ "demikernel" ] // fixedOf fixedSpdk.makeSpdk;
  # ebpf: with linux.py, not beside the sniffer.
  recorders = ebpf: benchmarks:
    let
      layout = layoutFor benchmarks;
      native = import ../. {
        inherit pkgs evalsync workloads benchmarks layout;
        fixedNames = lib.attrNames (fixedOf (_: null));
      };
    in
    lib.mapAttrs (app: lib.mapAttrs (recorder { inherit ebpf layout native; } app)) benchmarks;
  recorder = { ebpf, layout, native }: app: stack: ordinary:
    let
      inherit (ordinary) backend;
      launch = native.${app}.${stack};
      wrap = key: launcher:
        let
          inherit (launcher) cell;
          variant = if key == null then ordinary else shiftedProgram (layout app stack (lib.toInt key)) ordinary;
          name = "stackbench-launch-record-${app}-${stack}" + lib.optionalString ebpf "-ebpf"
            + lib.optionalString (key != null) "-layout-${key}";
          query = queryLib.makeQuery {
            inherit app backend defaultDelayMs;
            inherit (cell) workload fixed;
            recorder = if ebpf then "ebpf" else backend;
          };
          # mTCP's network thread shares the application's CPU; on masstree ntcp's marks-set modes and F-Stack's keep-frames
          # also record who had it.
          loader = lib.optionalString (backend == "mtcp" || (lib.elem backend [ "ntcp" "fstack" ] && app == "masstree"))
            " ${recordTools}/bin/stackbench-linux-record";
          launchScript =
            if !ebpf then assert queryLib.meta.record.${backend}.sniffer; ''
              #!/bin/sh
              exec ${pkgs.python3}/bin/python3 -IB ${./.}/record.py ${launcher}/bin/stackbench-launch \
                ${app} ${backend} ${sniffer app}/bin/stackbench-nic-sniffer ${../stacks/meta.json}${loader}
            '' else assert app == "masstree" && backend == "linux"; ''
              #!/bin/sh
              exec ${pkgs.python3}/bin/python3 -IB ${./.}/linux.py ${launcher}/bin/stackbench-launch \
                ${recordTools}/bin/stackbench-linux-record ${recordTools}/bin/stackbench-latency-split \
                ${fill} ${toString defaultDelayMs} ${../stacks/meta.json}
            '';
          toolsJson = builtins.toJSON (builtins.toJSON launcher.planTools);
          planner = if ebpf then "plan" else "pack";
          planScript = ''
            #!${pkgs.python3}/bin/python3 -IB
            import json
            from pathlib import Path
            import sys

            sys.path[:0] = ["${launcher.library}", "${./.}"]
            import ${planner}

            sys.exit(${planner}.main(json.loads(${builtins.toJSON (builtins.toJSON cell)}), *sys.argv[1:],
                               delegate=str(Path(__file__).with_name("stackbench-launch")),
                               ${if ebpf then "recorder=\"ebpf\"" else "packer=\"${packer}/bin/stackbench-pack\""},
                               tools=json.loads(${toolsJson})))
          '';
        in
        assert lib.assertMsg
          (lib.all
            (info: builtins.isInt info.recorder_cpus && info.recorder_cpus >= 0
              && lib.all
                (modes: lib.all (m: !(m ? recorder_cpus) || (builtins.isInt m.recorder_cpus && m.recorder_cpus >= 0))
                  (builtins.attrValues modes))
                (builtins.attrValues (info.calibration or { })))
            (builtins.attrValues queryLib.meta.record ++ [ queryLib.meta.record.linux.ebpf ]))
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
  sniffed = recorders false benchmarks;
in
sniffed // {
  inherit recordTools packer;
  masstree = sniffed.masstree // {
    # Linux's finer view: mtd's own marks and the kernel's events between them.
    linux = sniffed.masstree.linux // {
      ebpf = (recorders true {
        masstree.linux = masstree.makeMasstree { backend = "linux"; linux_record = true; };
      }).masstree.linux;
    };
  };
}

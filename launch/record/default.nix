# Wrap the native Masstree launcher of each recorder build and layout.
{ pkgs, evalsync, masstree, workloads, layoutFor, shiftedProgram }:
let
  inherit (pkgs) lib;
  source = pkgs.lib.fileset.toSource {
    root = ../..;
    fileset = pkgs.lib.fileset.unions [ ./linux_record.bpf.c ./linux_record.c ./linux_record.h ./test_kstat.c ./test_sequence.c
      ./stackbench_latency_split.rs ../../deps/latency-record/latency_record.rs ];
  };
  recordTools = pkgs.runCommandCC "stackbench-latency-record" {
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
    printf '\004\0\0\0\024\0\0\0\003\0\0\0GNU\0%020d' 0 > notes
    sed 's|/sys/kernel/notes|notes|' $dir/linux_record.c > test-linux-record.c
    $CC -O2 -Wall -Wextra -Werror -I. -I$dir test-linux-record.c -o test-linux-record -lbpf -lelf -lz
    if ./test-linux-record 1 0 1 unused 2>error; then exit 1; fi
    grep -F 'unknown kernel build ID 3030303030303030303030303030303030303030' error

    $CC -O2 -Wall -Wextra -Werror $dir/test_sequence.c -o test-sequence
    ./test-sequence

    $CC -O2 -Wall -Wextra -Werror -I. $dir/test_kstat.c -o test-kstat -lbpf -lelf -lz
    ./test-kstat qualified
    ./test-kstat long
    reject_kstat() {
      if ./test-kstat "$1" 2>error; then exit 1; fi
      grep -F "$2" error
    }
    reject_kstat header 'load vmlinux BTF'
    reject_kstat missing 'missing kstat variable'
    for bad in pointer tag; do reject_kstat "$bad" 'expected kstat of type struct kernel_stat'; done
    reject_kstat field 'missing kstat.softirqs'
    for bad in scalar short; do reject_kstat "$bad" 'kstat.softirqs must be an array of at least 10 counters'; done
    for bad in wide signed float; do reject_kstat "$bad" 'kstat.softirqs elements must be unsigned 32-bit integers'; done
  '';
  fill = toString workloads.masstree.client.keys;
  scripts = { linux = "linux.py"; ntcp = "record.py"; };
  benchmarks.masstree = lib.mapAttrs (backend: _: masstree.makeMasstree { inherit backend; latency_record = true; }) scripts;
  layout = layoutFor benchmarks;
  native = import ../. { inherit pkgs evalsync workloads benchmarks layout; };
  recorder = backend: script:
    let
      ordinary = benchmarks.masstree.${backend};
      launch = native.masstree.${backend};
      wrap = key: launcher:
        let
          inherit (launcher) cell;
          variant = if key == null then ordinary else shiftedProgram (layout "masstree" backend (lib.toInt key)) ordinary;
          name = "stackbench-launch-record-masstree-${backend}" + lib.optionalString (key != null) "-layout-${key}";
        in
        assert lib.assertMsg (cell.app == "masstree" && cell.stack == backend && !cell.fixed
          && cell.variant == "${variant}" && (key == null || cell.variant != "${ordinary}")
          && cell.paths == lib.optionalAttrs (backend == "ntcp") {
            backendLibs = "${variant.backendLibs}";
            custom_dpdk = "${variant.custom_dpdk}";
          }) "${name} does not match its launch cell";
        pkgs.writeTextFile {
          inherit name;
          destination = "/bin/stackbench-launch";
          executable = true;
          text = ''
            #!/bin/sh
            exec ${pkgs.python3}/bin/python3 -IB ${./.}/${script} ${launcher}/bin/stackbench-launch \
              ${recordTools}/bin/stackbench-linux-record ${recordTools}/bin/stackbench-latency-split ${fill}
          '';
          passthru = { inherit cell variant; inherit (launcher) tests; };
        };
    in
    wrap null launch // {
      layouts = lib.genAttrs (map toString (lib.range 1 5)) (key: wrap key launch.layouts.${key});
    };
in
{
  inherit recordTools;
  masstree = lib.mapAttrs recorder scripts;
}

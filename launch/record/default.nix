# bin/stackbench-launch of masstree on ntcp with the latency recorder (stacks/ntcp/src/record.rs) in its build: record.py
# around the cell's own launcher (launch), which stays as it is.
{ pkgs, evalsync, masstree, workloads, orders }:
let
  source = pkgs.lib.fileset.toSource {
    root = ../..;
    fileset = pkgs.lib.fileset.unions [ ./linux_record.bpf.c ./linux_record.c ./linux_record.h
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
  '';
  fill = toString workloads.masstree.client.keys;
  variant = masstree.makeMasstree { backend = "ntcp"; latency_record = true; };
  benchmarks.masstree.ntcp = variant;
  cell = (import ../. { inherit pkgs evalsync workloads benchmarks; orders = orders benchmarks; }).masstree.ntcp;
  ntcp = launch: pkgs.writeTextFile {
    name = "stackbench-launch-record-masstree-ntcp";
    destination = "/bin/stackbench-launch";
    executable = true;
    text = ''
      #!/bin/sh
      exec ${pkgs.python3}/bin/python3 -IB ${./.}/record.py ${launch}/bin/stackbench-launch \
        ${recordTools}/bin/stackbench-linux-record ${recordTools}/bin/stackbench-latency-split ${fill}
    '';
    passthru = { inherit variant; inherit (launch) tests; };
  };
in
{
  inherit recordTools;
  masstree.linux = let
    linux = masstree.makeMasstree { backend = "linux"; latency_record = true; };
    launch = (import ../. { inherit pkgs evalsync workloads; orders = { }; benchmarks.masstree.linux = linux; }).masstree.linux;
  in pkgs.writeTextFile {
    name = "stackbench-launch-record-masstree-linux";
    destination = "/bin/stackbench-launch";
    executable = true;
    text = ''
      #!/bin/sh
      exec ${pkgs.python3}/bin/python3 -IB ${./.}/linux.py ${launch}/bin/stackbench-launch \
        ${recordTools}/bin/stackbench-linux-record ${recordTools}/bin/stackbench-latency-split ${fill}
    '';
    passthru.variant = linux;
  };
  masstree.ntcp = ntcp cell // {
    orders = builtins.mapAttrs (_: ntcp) cell.orders;
  };
}

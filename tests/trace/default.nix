# Stackbench opt-in per-request latency breakdown tools:
# - stackbench-ebpf-trace (CO-RE eBPF collector, Nix-sandbox-safe, no /sys/kernel/btf/vmlinux)
# - stackbench-trace-ctrl (mmap control window helper: init/open/close/pulse)
# - stackbench-trace-join (offline joiner; its 5-bucket sum == latency check is an arithmetic self-check)
# - stackbench-latency-split (offline breakdown of a latency recorder's file, deps/latency-record: a program of its own)
{ pkgs }:
let
  inherit (pkgs) lib;

  src = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [
      ./ebpf
      ./join.py
      ./stackbench_latency_split.rs
      ../../deps/latency-record/latency_record.rs
    ];
  };
in
pkgs.stdenv.mkDerivation {
  pname = "stackbench-latency-trace";
  version = "0.1.0";
  inherit src;
  sourceRoot = "${src.name}/tests/trace";

  nativeBuildInputs = [
    pkgs.bpftools
    pkgs.rustc
  ];

  buildInputs = [
    pkgs.libbpf
    pkgs.elfutils
    pkgs.zlib
  ];

  # Hardening flags are handled explicitly; BPF target is built via unwrapped clang.
  buildPhase = ''
    runHook preBuild

    # 1. Compile CO-RE eBPF object (no vmlinux.h / no /sys/kernel/btf/vmlinux required)
    ${pkgs.llvmPackages.clang-unwrapped}/bin/clang \
      -O2 -g -Wall -Wextra -Werror \
      -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 \
      -Iebpf \
      -I${pkgs.libbpf}/include \
      -I${pkgs.linuxHeaders}/include \
      -c ebpf/collector.bpf.c \
      -o collector.bpf.o

    # 2. Generate libbpf skeleton header
    bpftool gen skeleton collector.bpf.o > collector.skel.h

    # 3. Compile userspace eBPF loader/collector
    $CC -O2 -Wall -Wextra -Werror \
      -I. -Iebpf \
      ebpf/stackbench_ebpf_trace.c \
      -o stackbench-ebpf-trace \
      -lbpf -lelf -lz

    # 4. Compile trace window controller helper
    $CC -O2 -Wall -Wextra -Werror \
      -Iebpf \
      ebpf/stackbench_trace_ctrl.c \
      -o stackbench-trace-ctrl

    # 5. Compile -O3 C11 offline trace joiner
    $CC -O3 -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -pthread \
      -Iebpf \
      ebpf/stackbench_trace_join.c \
      -o stackbench-trace-join \
      -lm

    # 6. Compile the offline breakdown of a latency recorder's file
    rustc --edition 2024 -C opt-level=3 -C codegen-units=1 -C overflow-checks=on -D warnings \
      stackbench_latency_split.rs \
      -o stackbench-latency-split

    ${pkgs.llvmPackages.clang-unwrapped}/bin/clang -O2 -g -Wall -Wextra -Werror \
      -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 -Iebpf \
      -I${pkgs.libbpf}/include -I${pkgs.linuxHeaders}/include \
      -c ebpf/linux_record.bpf.c -o linux_record.bpf.o
    bpftool gen skeleton linux_record.bpf.o name linux_record > linux_record.skel.h
    $CC -O2 -Wall -Wextra -Werror -I. -Iebpf ebpf/linux_record.c \
      -o stackbench-linux-record -lbpf -lelf -lz

    runHook postBuild
  '';

  # The collector's window flush against a fake skeleton .bss: no BPF, no root
  doCheck = true;
  checkPhase = ''
    runHook preCheck
    $CC -O2 -Wall -Wextra -Werror \
      -I. -Iebpf \
      ebpf/test_ebpf_flush.c \
      -o test-ebpf-flush \
      -lbpf -lelf -lz
    ./test-ebpf-flush

    printf '\004\0\0\0\024\0\0\0\003\0\0\0GNU\0%020d' 0 > notes
    sed 's|/sys/kernel/notes|notes|' ebpf/linux_record.c > test-linux-record.c
    $CC -O2 -Wall -Wextra -Werror -I. -Iebpf test-linux-record.c -o test-linux-record -lbpf -lelf -lz
    if ./test-linux-record 1 0 1 unused 2>error; then exit 1; fi
    grep -F 'unknown kernel build ID 3030303030303030303030303030303030303030' error
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall

    mkdir -p $out/bin $out/libexec
    install -m 0755 stackbench-ebpf-trace $out/bin/stackbench-ebpf-trace
    install -m 0755 stackbench-linux-record $out/bin/stackbench-linux-record
    install -m 0755 stackbench-trace-ctrl $out/bin/stackbench-trace-ctrl
    install -m 0755 stackbench-trace-join $out/bin/stackbench-trace-join
    install -m 0755 stackbench-latency-split $out/bin/stackbench-latency-split
    install -m 0755 join.py $out/libexec/stackbench-trace-join.py

    runHook postInstall
  '';

  meta = {
    description = "Stackbench opt-in per-request latency breakdown eBPF collector, ctrl helper, and offline joiner";
    platforms = [ "x86_64-linux" ];
  };
}

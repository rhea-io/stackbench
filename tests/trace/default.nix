# Stackbench opt-in per-request latency breakdown tools:
# - stackbench-ebpf-trace (CO-RE eBPF collector, Nix-sandbox-safe, no /sys/kernel/btf/vmlinux)
# - stackbench-trace-ctrl (mmap control window helper: init/open/close/pulse)
# - stackbench-trace-join (offline joiner & 5-bucket conservation analyzer)
{ pkgs }:
let
  inherit (pkgs) lib;

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./ebpf
      ./join.py
    ];
  };
in
pkgs.stdenv.mkDerivation {
  pname = "stackbench-latency-trace";
  version = "0.1.0";
  inherit src;

  nativeBuildInputs = [
    pkgs.bpftools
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
      -target bpf -D__TARGET_ARCH_x86 \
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

    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall

    mkdir -p $out/bin $out/libexec
    install -m 0755 stackbench-ebpf-trace $out/bin/stackbench-ebpf-trace
    install -m 0755 stackbench-trace-ctrl $out/bin/stackbench-trace-ctrl
    install -m 0755 join.py $out/libexec/stackbench-trace-join.py

    cat > $out/bin/stackbench-trace-join <<EOF
    #!${pkgs.runtimeShell}
    exec ${pkgs.python3}/bin/python3 -B -E -s $out/libexec/stackbench-trace-join.py "\$@"
    EOF
    chmod 0755 $out/bin/stackbench-trace-join

    runHook postInstall
  '';

  meta = {
    description = "Stackbench opt-in per-request latency breakdown eBPF collector, ctrl helper, and offline joiner";
    platforms = [ "x86_64-linux" ];
  };
}

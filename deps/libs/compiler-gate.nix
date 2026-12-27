# No program mixes compilers (compiler_gate.py). Reads the programs' .drv files and builds none of them.
# sets: { gcc, clang } = { <label> = program; }; a program whose stack refuses the compiler is not in the set.
{ pkgs, sets }:
let
  inherit (pkgs) lib;
  drvOf = program: builtins.tryEval (builtins.unsafeDiscardOutputDependency program.drvPath);
in
pkgs.runCommand "compiler-gate"
{
  __structuredAttrs = true;
  sets = builtins.mapAttrs
    (_: programs: builtins.mapAttrs (_: drv: drv.value) (lib.filterAttrs (_: drv: drv.success) (builtins.mapAttrs (_: drvOf) programs)))
    sets;
  # What nixpkgs builds with its own GCC, whichever compiler the set has: libraries, tools, and evalsync's
  # Python environment. Caladan's rdma-core-private-headers is rdma-core's configure step, no code.
  nixpkgs = lib.concatMap (lib.splitString " ") [
    "CUnit autoconf autogen automake bash bash-interactive bear binutils boost bzip2 c-ares cargo"
    "cargo-auditable cmake coreutils cppzmq dash demikernel-rust-toolchain-nightly diffutils doxygen elfutils"
    "evalsync-env expand-response-params fmt gettext git glibc gmp-with-cxx gnu-config gnugrep gnutls go"
    "gperftools gtest hwloc jansson jq libaio libarchive libbpf libbsd libconfig libedit libelf libhugetlbfs"
    "libmd libnl libpcap libsodium libtool liburcu liburing lksctp-tools lmdb lndir lttng-ust lz4"
    "make-binary-wrapper-hook meson nasm ncurses ninja numactl openssl pciutils perl pkg-config protobuf"
    "python3 python3.12-flake8 python3.12-ply python3.12-pyelftools python3.12-sphinx python3.12-tomli"
    "python3.12-tomli-w ragel rdma-core rdma-core-private-headers rsync rust-bindgen-hook rustc rustfmt"
    "util-linux-minimal valgrind xfsprogs yaml-cpp yasm zeromq zlib zstd"
  ] ++ map (package: builtins.unsafeDiscardStringContext package.drvPath) [
    # h2o's allocator (Masstree's jemalloc is ours), and a hook of Demikernel's build that compiles nothing
    pkgs.jemalloc
    pkgs.rustPlatform.cargoSetupHook
  ];
  nativeBuildInputs = [ pkgs.python3 ];
} ''
  python3 -I ${./compiler_gate.py} "$NIX_ATTRS_JSON_FILE" | tee "$out"
''

# Upstream SPDK v23.05's NVMe-oF target (build/bin/nvmf_tgt) on SPDK's posix
# sock (kernel TCP): its own main, reactors and networking, unmodified.
#
# src: SPDK v23.05 with its isa-l submodule in place, fetched from upstream.json
# (the vendored tree's upstream, pristine), and the patches below. Everything
# else is the linux variant's spdk derivation (default.nix): its stdenv, DPDK
# (socket-mux's custom_dpdk for linux, DPDK 25.07, not SPDK's DPDK submodule),
# inputs and Nix-side build flags (-O3, the native CPU's AVX-512, no stack
# protector or _FORTIFY_SOURCE: its postPatch), with its configure options
# without our switches (--enable-profiling, --enable-worker-execution,
# --enable-native-execution, --enable-dpdk-26-03, which pristine configure
# does not know).
# linux: the set's linux variant (its spdk derivation and DPDK); build_type: its type.
{ pkgs, lib, libs, linux, build_type }:

let
  upstreamSources = (lib.importJSON ./upstream.json).sources;
  fetchSource = dir: libs.fetchUpstream (lib.findFirst (s: s.dir == dir)
    (throw "upstream.json: no source at ${dir}")
    upstreamSources);

  # v23.05
  spdkSrc = fetchSource "upstream";
  # The isa-l submodule at the commit v23.05 records: configure requires
  # isa-l/autogen.sh (and then disables ISA-L without nasm, as for the variants).
  isalSrc = fetchSource "upstream/isa-l";

  dpdk = linux.custom_dpdk;
  # The linux variant's records of its SPDK and DPDK layers.
  layers = linux.stackbenchVariantBuild.layers;

  # The vendored tree's fixes for current DPDK, as patches of the pristine tree;
  # the rest of those commits is left out (app_copy_opts' external_dpdk_init,
  # a field of our external EAL initialization):
  # - stock-current-dpdk.patch (of 4e6c947cc): env.mk links rte_log (its own
  #   library in current DPDK) and the DPDK governor includes
  #   rte_power_cpufreq.h (rte_power.h's split: DPDK 25.07 has no rte_power.h).
  # - stock-exact-dpdk-24.11-25.07.patch (8fb6af345): pci_dpdk.c takes the
  #   22.11 PCI function table for exactly 24.11.0 and 25.07.0, as SPDK v25.09
  #   does (v23.05 refuses every DPDK from 24.x on when EAL starts).
  patches = [
    ./patches/stock-current-dpdk.patch
    ./patches/stock-exact-dpdk-24.11-25.07.patch
  ];
in
linux.spdk.overrideAttrs (old: {
  pname = "spdk-stock";
  src = spdkSrc;
  postUnpack = ''
    rmdir "$sourceRoot/isa-l"
    cp -r ${isalSrc} "$sourceRoot/isa-l"
    chmod -R u+w "$sourceRoot/isa-l"
  '';
  inherit patches;
  configureFlags = [ "--with-dpdk=${dpdk}" "--disable-unit-tests" ]
    ++ lib.optional (lib.toLower build_type == "debug") "--enable-debug";

  installPhase = ''
    runHook preInstall
    install -Dm755 build/bin/nvmf_tgt "$out/bin/nvmf_tgt"
    runHook postInstall
  '';

  # What the plugin's configuration needs: the Malloc bdev and the posix sock.
  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    nm $out/bin/nvmf_tgt > target.symbols
    # (rpc_bdev_malloc_create and posix_sock_create are file-local: t.)
    grep -q ' t rpc_bdev_malloc_create$' target.symbols || { echo "nvmf_tgt has no Malloc bdev module" >&2; exit 1; }
    grep -q ' t posix_sock_create$' target.symbols || { echo "nvmf_tgt has no posix sock module" >&2; exit 1; }
    runHook postInstallCheck
  '';

  passthru = {
    inherit spdkSrc isalSrc patches;
    custom_dpdk = dpdk;
    # SPDK is the app: its own build fixes its flags (the variants' spdk layer).
    stackbenchBuild = layers.spdk;
    stackbenchVariantBuild = libs.buildType.variant {
      inherit build_type;
      layers = { app = layers.spdk; inherit (layers) dpdk; };
    };
  };

  meta = {
    description = "SPDK v23.05 nvmf_tgt, upstream networking (posix sock, kernel TCP; stock reference)";
    homepage = "https://spdk.io/";
    license = lib.licenses.bsd3;
    platforms = lib.platforms.linux;
    mainProgram = "nvmf_tgt";
  };
})

let
  root = ../../..;
  pinned = builtins.getFlake ("git+file://" + toString root);
  # Import the working tree so untracked native patches are included too.
  live = (import (root + /flake.nix)).outputs (pinned.inputs // { self = pinned; });
  pkgs = pinned.inputs.nixpkgs.legacyPackages.x86_64-linux;
  target = live.legacyPackages.x86_64-linux.benchmarks.spdk.vpp;
in
pkgs.stdenv.mkDerivation {
  name = "spdk-native-pinned-lifecycle";
  src = ./.;
  nativeBuildInputs = [ pkgs.pkg-config ];
  buildInputs = [ target.spdk target.socketMuxPkgs.custom_dpdk pkgs.numactl pkgs.libbsd pkgs.libarchive ];
  dontConfigure = true;
  NIX_ENFORCE_NO_NATIVE = 0;
  buildPhase = ''
    $CC -std=gnu11 -O2 -DNDEBUG -Wall -Wextra -Werror \
      $(pkg-config --cflags spdk_event spdk_env_dpdk) native_pinned_lifecycle.c \
      -Wl,--wrap=spdk_env_thread_launch_pinned \
      -Wl,--wrap=spdk_env_thread_wait_all -Wl,--wrap=spdk_thread_poll \
      -Wl,--start-group $(pkg-config --libs --static spdk_event spdk_env_dpdk spdk_syslibs) \
      -Wl,--end-group -o native_pinned_lifecycle
  '';
  installPhase = ''install -Dm755 native_pinned_lifecycle $out/bin/native_pinned_lifecycle'';
}

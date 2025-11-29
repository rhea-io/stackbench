{ pkgs }:
let
  # Note: glibc is always built with GCC (even in clangStdenv), so we use GCC-compatible flags here.
  # The -fno-optimize-sibling-calls and -fno-shrink-wrap flags are GCC-specific but valid since
  # glibc's build system uses GCC regardless of the stdenv.
  profilingClangGlibc = pkgs.glibc.overrideAttrs (old: {
    configureFlagsArray = [ "CFLAGS=-O2 -g -gdwarf -fno-omit-frame-pointer -fno-optimize-sibling-calls -fno-shrink-wrap" ];
    dontStrip = true;
  });

  # Get the major version for the clang resource directory path
  # The lib directory uses just the major version (e.g., "19" not "19.1.7")
  clangMajorVersion = builtins.head (builtins.splitVersion pkgs.llvmPackages.release_version);

  mkExtraBuildCommands0 = cc: ''
    rsrc="$out/resource-root"
    mkdir "$rsrc"
    ln -s "${cc.lib}/lib/clang/${clangMajorVersion}/include" "$rsrc"
    echo "-resource-dir=$rsrc" >> $out/nix-support/cc-cflags
  '';
  mkExtraBuildCommands = cc: mkExtraBuildCommands0 cc + ''
    ln -s "${pkgs.llvmPackages.compiler-rt.out}/lib" "$rsrc/lib"
    ln -s "${pkgs.llvmPackages.compiler-rt.out}/share" "$rsrc/share"
  '';

  profilingClang = pkgs.wrapCCWith rec {
    cc = pkgs.llvmPackages.clang-unwrapped;
    libc = profilingClangGlibc;
    extraPackages = [
      pkgs.llvmPackages.compiler-rt
    ];
    bintools = pkgs.wrapBintoolsWith {
      bintools = pkgs.binutils-unwrapped;
      libc = profilingClangGlibc;
    };
    extraBuildCommands = mkExtraBuildCommands cc;
  };
in
(pkgs.overrideCC pkgs.clangStdenv profilingClang)

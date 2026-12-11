# The one CPU every C, C++ and Rust compile of the libs, stacks, frameworks and
# benchmarks targets: `march`, "native" (the build host's) or a -march name of
# another machine (deps/libs's `machine`). No application's instruction set
# depends on the stack it links.
#
# `debugInfo`: every compile also emits debug info (-g; Rust: line tables) and
# nothing is stripped, with the code of the build without it (gcc's and
# rustc's debug info do not change code generation): the flake's
# benchmarks-symbols.
{ pkgs, march, debugInfo ? false }:
{
  inherit march debugInfo;

  # A stdenv whose compiler wrapper targets `march`. The wrapper appends its
  # nix-support/cc-cflags after the command line, so -march=${march} is the last
  # -march of every compile (a build's own -march=nehalem or x86-64-v3 included)
  # and is never stripped: NIX_ENFORCE_NO_NATIVE filters the command line only.
  # NIX_ENFORCE_NO_NATIVE=0 keeps a build's own -march/-mtune=native as well.
  # With debugInfo, the wrapper's -g follows the command line's flags as well
  # (a build's own -g0 included), out of sight of every build's flag strings and
  # compile commands, and a setup hook of the stdenv sets dontStrip after the
  # derivation's environment: a dontStrip attribute would lose to a layer's own
  # (jemalloc's and ntcp's DPDK set theirs in overrideAttrs).
  # The build rule has compiler hardening off: every derivation of the stdenv
  # has hardeningDisable "all" (an empty NIX_HARDENING_ENABLE: no wrapper
  # hardening flags), and the wrapper's cc-wrapper-hook (no-hardening-cc-hook.sh)
  # fails any compile whose command line still has one, a build system's own.
  stdenv = stdenv:
    let
      withCC = pkgs.overrideCC stdenv (stdenv.cc.override (old: {
        nixSupport = (old.nixSupport or { }) // {
          cc-cflags = (old.nixSupport.cc-cflags or [ ]) ++ [ "-march=${march}" ] ++ pkgs.lib.optional debugInfo "-g";
        };
        extraBuildCommands = (old.extraBuildCommands or "") + ''
          [ ! -e $out/nix-support/cc-wrapper-hook ] || { echo "the wrapper already has a cc-wrapper-hook" >&2; exit 1; }
          cp ${./no-hardening-cc-hook.sh} $out/nix-support/cc-wrapper-hook
        '';
      }));
      keepDebugInfo = pkgs.makeSetupHook { name = "keep-debug-info"; } (pkgs.writeText "keep-debug-info.sh" ''
        dontStrip=1
      '');
    in
    pkgs.stdenvAdapters.addAttrsToDerivation { NIX_ENFORCE_NO_NATIVE = 0; hardeningDisable = [ "all" ]; }
      (if debugInfo then withCC.override (old: { extraNativeBuildInputs = old.extraNativeBuildInputs ++ [ keepDebugInfo ]; }) else withCC);

  # The RUSTFLAGS of every Cargo build: they reach the --target crates only (no
  # build script or proc macro), and replace the target rustflags of
  # cargoSetupHook's config, so those come first.
  # With debugInfo, line tables (and inline info) through RUSTFLAGS, never
  # through a Cargo profile's debug level (see the flake's benchmarks-symbols).
  rustflags = "-C target-feature=-crt-static -C target-cpu=${march}"
    + pkgs.lib.optionalString debugInfo " -C debuginfo=line-tables-only";
}

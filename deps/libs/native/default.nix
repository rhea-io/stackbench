# The one CPU every C, C++ and Rust compile of the libs, stacks, frameworks and
# benchmarks targets: `march`, "native" (the build host's) or a -march name of
# another machine (deps/libs's `machine`). No application's instruction set
# depends on the stack it links.
#
# Every compile emits full debug info (-g; Rust: -C debuginfo=2 -C strip=none),
# and fixup never strips (`dontStrip=1`) so static archives and `full` keep
# debug info. A late postPhases phase captures `$layoutKit` for relinkable
# packages, then finalizes `$full` and `$out` via `layouts.finalize`.
{ pkgs, layouts, march }:
let
  inherit (pkgs) lib;
  keepDebugInfo = pkgs.makeSetupHook { name = "keep-debug-info"; } (pkgs.writeText "keep-debug-info.sh" ''
    dontStrip=1
  '');
in
{
  inherit march;

  # A stdenv whose compiler wrapper targets `march` and appends `-g`. The wrapper
  # appends its nix-support/cc-cflags after the command line, so `-march=${march}`
  # is the last -march of every compile (a build's own -march=nehalem or x86-64-v3
  # included) and is never stripped: NIX_ENFORCE_NO_NATIVE filters the command
  # line only. NIX_ENFORCE_NO_NATIVE=0 keeps a build's own -march/-mtune=native
  # as well. The wrapper's `-g` follows the command line's flags as well (a
  # build's own -g0 included), out of sight of every build's flag strings and
  # compile commands, and a setup hook of the stdenv sets dontStrip=1 after the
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
          cc-cflags = (old.nixSupport.cc-cflags or [ ]) ++ [ "-march=${march}" "-g" ];
        };
        extraBuildCommands = (old.extraBuildCommands or "") + ''
          [ ! -e $out/nix-support/cc-wrapper-hook ] || { echo "the wrapper already has a cc-wrapper-hook" >&2; exit 1; }
          cp ${./no-hardening-cc-hook.sh} $out/nix-support/cc-wrapper-hook
        '';
      }));
      base = pkgs.stdenvAdapters.addAttrsToDerivation
        { NIX_ENFORCE_NO_NATIVE = 0; hardeningDisable = [ "all" ]; }
        (withCC.override (old: {
          extraNativeBuildInputs = (old.extraNativeBuildInputs or [ ]) ++ [ keepDebugInfo ];
        }));
    in
    base.override (prev: {
      mkDerivationFromStdenv = stdenv':
        let
          mkDerivation = prev.mkDerivationFromStdenv stdenv';
        in
        fnOrAttrs: (mkDerivation fnOrAttrs).overrideAttrs (finalAttrs: prevAttrs:
          let
            baseOutputs = prevAttrs.outputs or [ "out" ];
            passthru = finalAttrs.passthru or { };
            backend = finalAttrs.stackbenchBackend or passthru.stackbenchBackend or null;
            backendLibs = passthru.backendLibs or finalAttrs.backendLibs or null;
            relinkable =
              lib.getName finalAttrs != "jemalloc"
              && !(lib.elem "-Ddefault_library=static" (finalAttrs.mesonFlags or [ ]))
              && !(passthru ? shifted || finalAttrs ? shifted);
            caladanLib =
              if backend == "caladan"
                && stdenv'.cc.isGNU
                && backendLibs != null
                && (backendLibs.cmakeBuildType or null) == "Release"
              then backendLibs
              else null;
            recorder = layouts.recorder stdenv'.cc.bintools caladanLib;
            prevCflagsBefore = prevAttrs.NIX_CFLAGS_COMPILE_BEFORE or null;
          in
          {
            outputs = baseOutputs ++ [ "full" ] ++ lib.optional relinkable "layoutKit";
            setOutputFlags = prevAttrs.setOutputFlags or (baseOutputs != [ "out" ]);
            NIX_CFLAGS_COMPILE_BEFORE =
              if relinkable then
                "-B${recorder}/bin/"
                + lib.optionalString (prevCflagsBefore != null && toString prevCflagsBefore != "") " ${toString prevCflagsBefore}"
              else
                prevCflagsBefore;
            postPhases = lib.toList (prevAttrs.postPhases or [ ]) ++ [ "stackbenchFinalizePhase" ];
            stackbenchFinalizePhase =
              lib.optionalString relinkable ''
                ${layouts.tool} kit "$out" "$layoutKit"
              '' + layouts.finalize finalAttrs;
          }
        );
    });

  # The RUSTFLAGS of every Cargo build: they reach the --target crates only (no
  # build script or proc macro), and replace the target rustflags of
  # cargoSetupHook's config, so those come first. Full debug info is emitted
  # through RUSTFLAGS without Cargo profile switches.
  rustflags = "-C target-feature=-crt-static -C target-cpu=${march} -C debuginfo=2 -C strip=none";
}

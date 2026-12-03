# The one CPU every C, C++ and Rust compile of the libs, stacks, frameworks and
# benchmarks targets: `march`, "native" (the build host's) or a -march name of
# another machine (deps/libs's `machine`). No application's instruction set
# depends on the stack it links.
{ pkgs, march }:
{
  inherit march;

  # A stdenv whose compiler wrapper targets `march`. The wrapper appends its
  # nix-support/cc-cflags after the command line, so -march=${march} is the last
  # -march of every compile (a build's own -march=nehalem or x86-64-v3 included)
  # and is never stripped: NIX_ENFORCE_NO_NATIVE filters the command line only.
  # NIX_ENFORCE_NO_NATIVE=0 keeps a build's own -march/-mtune=native as well.
  stdenv = stdenv:
    pkgs.stdenvAdapters.addAttrsToDerivation { NIX_ENFORCE_NO_NATIVE = 0; }
      (pkgs.overrideCC stdenv (stdenv.cc.override (old: {
        nixSupport = (old.nixSupport or { }) // {
          cc-cflags = (old.nixSupport.cc-cflags or [ ]) ++ [ "-march=${march}" ];
        };
      })));

  # The RUSTFLAGS of every Cargo build: they reach the --target crates only (no
  # build script or proc macro), and replace the target rustflags of
  # cargoSetupHook's config, so those come first.
  rustflags = "-C target-feature=-crt-static -C target-cpu=${march}";
}

# `machine`: the CPU every compile of these libs and their consumers (native.nix,
# and every DPDK's pkg-config -march) is built for: null, the build host's
# (-march=native), or a -march name such as "skylake-avx512" (DPDK's
# cpu_instruction_set) for machines other than the build host.
# `debugInfo`: native/default.nix's (the flake's benchmarks-symbols).
# `compiler`: "gcc" or "clang", of every C and C++ compile that names none itself.
{ pkgs, machine ? null, debugInfo ? false, compiler ? "gcc" }:

let
  native = import ./native { inherit pkgs debugInfo; march = if machine == null then "native" else machine; };
  selectStdenv = args: native.stdenv (import ./select-stdenv { inherit pkgs; } ({ inherit compiler; } // args));
  dpdkOf = import ./dpdk { inherit pkgs selectStdenv intel-ipsec-mb; };
  makeDPDK = args: dpdkOf ({ inherit compiler; } // args // pkgs.lib.optionalAttrs (machine != null) {
    dpdk_option = "${args.dpdk_option or ""} -Dcpu_instruction_set=${machine}";
  });
  intel-ipsec-mb = import ./intel-ipsec-mb { inherit pkgs; stdenv = selectStdenv { }; };
  likwid = import ./likwid { inherit pkgs; };
  profile-stdenv = import ./profile-stdenv { inherit pkgs; };
  profile-clang-stdenv = import ./profile-clang-stdenv { inherit pkgs; };
  buildType = import ./build-type { inherit pkgs; };
  layouts = import ./layouts { inherit pkgs; };
  # `dir`'s sources (cleanSource) without its own Nix files: a derivation whose
  # recipe sits in its source changes with its build only, not with every edit
  # of the recipe.
  sourceOf = dir: pkgs.lib.cleanSourceWith {
    src = pkgs.lib.cleanSource dir;
    filter = path: type: !(type == "regular" && dirOf path == toString dir
      && (pkgs.lib.hasSuffix ".nix" path || baseNameOf path == "CHANGES.md"));
  };
  # One source of a vendored component's upstream.json, fetched. upstream.json is
  # { "sources": [ { dir, url, rev, fetch, hash, include?, exclude? } ] }: the tree
  # vendored at `dir` (relative to the component) came from `url` at `rev`;
  # `fetch` "git" checks out the rev (no submodules: a vendored submodule is a
  # source of its own; export-subst expanded, with commit ids of 12 digits,
  # export-ignore kept), "archive" unpacks the archive `url` names, which ends in
  # its extension (export-subst expanded, export-ignore dropped); `hash` is that fetcher's; `include` and
  # `exclude` are globs over upstream paths: what the vendored tree keeps.
  # An archive the server makes on demand is no "archive" if it expands %h: the
  # digits git abbreviates to grow with the server's repository, and the hash breaks.
  fetchUpstream = source:
    if source.fetch == "git" then
      pkgs.fetchgit {
        inherit (source) url rev hash;
        fetchSubmodules = false;
        # The hook runs after the checkout, before .git is removed.
        preFetch = ''
          export NIX_PREFETCH_GIT_CHECKOUT_HOOK='git -C "$out" -c core.abbrev=12 archive HEAD | tar -x -C "$out"'
        '';
      }
    else if source.fetch == "archive" then pkgs.fetchzip { inherit (source) url hash; }
    else throw "upstream.json: ${source.url}: fetch is \"git\" or \"archive\", not \"${source.fetch}\"";
in
{
  inherit compiler native sourceOf fetchUpstream makeDPDK intel-ipsec-mb selectStdenv likwid profile-stdenv profile-clang-stdenv buildType layouts;

  # Default DPDK package
  dpdk = makeDPDK { };
  dpdk2603 = makeDPDK { version = "26.03"; build_type = "Release"; };
}

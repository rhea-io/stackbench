# `machine`: the CPU every compile of these libs and their consumers (native.nix,
# and every DPDK's pkg-config -march) is built for: null, the build host's
# (-march=native), or a -march name such as "skylake-avx512" (DPDK's
# cpu_instruction_set) for machines other than the build host.
# `debugInfo`: native/default.nix's (the flake's benchmarks-symbols).
{ pkgs, machine ? null, debugInfo ? false }:

let
  native = import ./native { inherit pkgs debugInfo; march = if machine == null then "native" else machine; };
  selectStdenv = args: native.stdenv (import ./select-stdenv { inherit pkgs; } args);
  dpdkOf = import ./dpdk { inherit pkgs selectStdenv intel-ipsec-mb; };
  makeDPDK = args: dpdkOf (args // pkgs.lib.optionalAttrs (machine != null) {
    dpdk_option = "${args.dpdk_option or ""} -Dcpu_instruction_set=${machine}";
  });
  intel-ipsec-mb = import ./intel-ipsec-mb { inherit pkgs; stdenv = native.stdenv pkgs.stdenv; };
  likwid = import ./likwid { inherit pkgs; };
  profile-stdenv = import ./profile-stdenv { inherit pkgs; };
  profile-clang-stdenv = import ./profile-clang-stdenv { inherit pkgs; };
  buildType = import ./build-type { inherit pkgs; };
  # `dir`'s sources (cleanSource) without its own Nix files: a derivation whose
  # recipe sits in its source changes with its build only, not with every edit
  # of the recipe.
  sourceOf = dir: pkgs.lib.cleanSourceWith {
    src = pkgs.lib.cleanSource dir;
    filter = path: type: !(type == "regular" && dirOf path == toString dir && pkgs.lib.hasSuffix ".nix" path);
  };
  # One source of a vendored component's upstream.json, fetched. upstream.json is
  # { "sources": [ { dir, url, rev, fetch, hash, include?, exclude? } ] }: the tree
  # vendored at `dir` (relative to the component) came from `url` at `rev`;
  # `fetch` "git" checks out the rev (no submodules: a vendored submodule is a
  # source of its own), "archive" unpacks the archive `url` names, which ends in
  # its extension (export-subst expanded, export-ignore dropped); `hash` is that fetcher's; `include` and
  # `exclude` are globs over upstream paths: what the vendored tree keeps.
  fetchUpstream = source:
    if source.fetch == "git" then pkgs.fetchgit { inherit (source) url rev hash; fetchSubmodules = false; }
    else if source.fetch == "archive" then pkgs.fetchzip { inherit (source) url hash; }
    else throw "upstream.json: ${source.url}: fetch is \"git\" or \"archive\", not \"${source.fetch}\"";
in
{
  inherit native sourceOf fetchUpstream makeDPDK intel-ipsec-mb selectStdenv likwid profile-stdenv profile-clang-stdenv buildType;

  # Default DPDK package
  dpdk = makeDPDK { };
}

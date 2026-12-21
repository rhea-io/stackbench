# The upstream report of every vendored component, a directory of stacks/ or benchmarks/ with an
# upstream.json (deps/libs fetchUpstream): per source, its vendored tree against the upstream
# libs.fetchUpstream fetches (report.py). It reports and never judges: it fails only when a fetch
# fails or an upstream.json is malformed. `all` links every component's report, and its `summary`
# is their summary lines.
{ pkgs, libs }:
let
  inherit (pkgs) lib;

  componentsOf = root: lib.mapAttrs (name: _: root + "/${name}")
    (lib.filterAttrs (name: type: type == "directory" && builtins.pathExists (root + "/${name}/upstream.json"))
      (builtins.readDir root));
  stacks = componentsOf ../../stacks;
  benchmarks = componentsOf ../../benchmarks;
  components = stacks // benchmarks;

  fields = [ "dir" "url" "rev" "fetch" "hash" "include" "exclude" ];
  required = [ "dir" "url" "rev" "fetch" "hash" ];
  isStrings = v: builtins.isList v && lib.all builtins.isString v;

  # upstream.json's sources, each checked against the format.
  sourcesOf = component:
    let
      file = "${baseNameOf (dirOf component)}/${baseNameOf component}/upstream.json";
      json = lib.importJSON (component + "/upstream.json");
      fail = msg: throw "${file}: ${msg}";
      check = source:
        let
          names = builtins.attrNames source;
          unknown = lib.subtractLists fields names;
          missing = lib.subtractLists names required;
          at = "source ${builtins.toJSON (source.dir or null)}";
          parts = lib.splitString "/" source.dir;
        in
        if !builtins.isAttrs source then fail "a source is not an object"
        else if unknown != [ ] then fail "${at}: unknown field(s) ${toString unknown}"
        else if missing != [ ] then fail "${at}: missing field(s) ${toString missing}"
        else if !lib.all (f: builtins.isString source.${f}) required then fail "${at}: ${toString required} are strings"
        else if !lib.all (f: isStrings (source.${f} or [ ])) [ "include" "exclude" ] then fail "${at}: include and exclude are lists of globs"
        else if source.fetch != "git" && source.fetch != "archive" then fail "${at}: fetch is \"git\" or \"archive\", not \"${source.fetch}\""
        else if builtins.match "[0-9a-f]{40}" source.rev == null then fail "${at}: rev ${source.rev} is not a full commit"
        else if source.dir != "." && lib.any (p: p == "" || p == "." || p == "..") parts then fail "${at}: dir is \".\" or a relative path"
        else if !builtins.pathExists (component + "/${source.dir}") || builtins.readFileType (component + "/${source.dir}") != "directory" then fail "${at}: dir does not exist"
        else source;
      sources = map check json.sources;
    in
    if !builtins.isAttrs json || builtins.attrNames json != [ "sources" ] || !builtins.isList json.sources || json.sources == [ ] then fail "is { \"sources\": [ ... ] }"
    else if lib.unique (map (s: s.dir) sources) != map (s: s.dir) sources then fail "two sources share a dir"
    else sources;

  report = name: component:
    let
      sources = pkgs.writeText "upstream-${name}.json" (builtins.toJSON (map
        (source: {
          inherit (source) dir url rev;
          include = source.include or null;
          exclude = source.exclude or [ ];
          tree = "${libs.fetchUpstream source}";
        })
        (sourcesOf component)));
      # The component as the flake has it: git-tracked files only.
      vendored = builtins.path { path = component; name = "${name}-vendored"; };
    in
    pkgs.runCommand "stackbench-upstream-${name}" { nativeBuildInputs = [ pkgs.python3 pkgs.diffutils ]; } ''
      python3 -I ${./report.py} ${name} ${sources} ${vendored} > $out
    '';
  reports = lib.mapAttrs report components;

  collisions = builtins.attrNames (builtins.intersectAttrs stacks benchmarks) ++ lib.optional (components ? all) "all";
in
assert lib.assertMsg (collisions == [ ]) "tests.upstream: component names collide: ${toString collisions}";
reports // {
  all = pkgs.runCommand "stackbench-upstream-all" { } ''
    mkdir $out
    ${lib.concatStrings (lib.mapAttrsToList (name: r: ''
      ln -s ${r} $out/${name}
      sed '/^$/,$d' ${r} >> $out/summary
    '') reports)}
    touch $out/summary
  '';
}

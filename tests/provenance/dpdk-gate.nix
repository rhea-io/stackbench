# The DPDK gate: every DPDK derivation in the build closure of `drvs` carries the mlx5 stats
# fail-loud patch (by content hash) and is built for the native CPU with meson buildtype release.
# Stand-alone (it names no path outside itself): xylem imports this one file by rev.
#
#   pkgs                 any nixpkgs (runCommand, python3).
#   drvs                 { <label> = derivation; }: the roots. Their .drv files are inputs of the check
#                        (unsafeDiscardOutputDependency), whose build walks their inputDrvs closure, as
#                        nix-store -qR on the .drv does; nothing of them is built.
#   expectedFailures     [ { name; reasons = [ <reason> ... ]; card ? "<why>"; } ], keyed on the DPDK
#                        derivation's name or pname. The check passes only if the observed set of
#                        (derivation, reason) failures equals the listed set: an unlisted failure and
#                        a listed one that no longer occurs (stale) both fail it.
#   failLoudPatchSha256  sha256 (hex) of mlx5-stats-fail-loud.patch's content.
#   nonDpdkNames         Python regexes (full match) of derivation names that contain "dpdk" but are
#                        no DPDK build; every name they exclude is listed in the report.
#
# Reasons: no-metadata (no passthru.stackbenchDpdk = { version; machine; buildtype; }),
# metadata-mismatch (the derivation's own -Dmachine/-Dcpu_instruction_set/-march, -Dbuildtype/
# mesonBuildType or version differ from its metadata), fail-loud-patch-missing, not-native (machine
# is not "native"), not-release (meson buildtype is not "release"). Without metadata, machine and
# buildtype are read from the derivation's own flags, and count as failing when it has none.
#
# A DPDK derivation is any derivation in the closure whose name contains "dpdk" (any case), except
# fixed-output ones (source fetches) and nonDpdkNames. A DPDK compiled inside a derivation of
# another name is not seen.
#
# Returns the check derivation: its output is the report; its build fails with the report on any
# mismatch. passthru.metadata is the metadata found, by .drv path. A malformed expectedFailures
# entry or stackbenchDpdk throws at evaluation.
{ pkgs
, drvs
, expectedFailures ? [ ]
, failLoudPatchSha256 ? "61acf7722d0abcff896640b2d1cdc49ad03fd5d264fe4ce030360ecf4794a2ba"
, nonDpdkNames ? [
    "dpdk-configure-script-.*" # stackbench's copy of configure_dpdk.sh
    "demikernel-dpdk-bindings-.*" # demikernel's Rust bindings crate source
    "ntcp-io-dpdk-.*" # ntcp's Rust I/O crate source
  ]
, name ? "dpdk-gate"
}:
let
  inherit (pkgs) lib;
  reasons = [ "no-metadata" "metadata-mismatch" "fail-loud-patch-missing" "not-native" "not-release" ];

  entry = e:
    let
      keys = builtins.attrNames e;
      unknown = lib.subtractLists [ "name" "reasons" "card" ] keys;
    in
    if !(builtins.isAttrs e && e ? name && e ? reasons && builtins.isString e.name && builtins.isList e.reasons) then
      throw "dpdk-gate: an expectedFailures entry must be { name; reasons = [ ... ]; card ? ...; }: ${builtins.toJSON e}"
    else if unknown != [ ] then
      throw "dpdk-gate: expectedFailures entry ${e.name} has unknown keys ${builtins.toJSON unknown}"
    else if e.reasons == [ ] || lib.subtractLists reasons e.reasons != [ ] then
      throw "dpdk-gate: expectedFailures entry ${e.name}: reasons ${builtins.toJSON e.reasons} must be a non-empty subset of ${builtins.toJSON reasons}"
    else e;

  # Metadata is passthru, which no .drv file holds: the attribute graph of the roots, walked here.
  # A DPDK only reached through a string (its drvPath interpolated) has no attributes to read, so
  # the build-time walk finds it without metadata and fails it.
  isDrv = v: builtins.isAttrs v && (v.type or null) == "derivation";
  inner = v:
    if isDrv v then [ v ]
    else if builtins.isList v then lib.concatMap inner v
    else if builtins.isAttrs v then lib.concatMap inner (builtins.attrValues v)
    else [ ];
  node = d: { key = builtins.unsafeDiscardStringContext d.drvPath; inherit d; };
  nodes = builtins.genericClosure {
    startSet = map node (builtins.attrValues drvs);
    operator = n: map node (inner (n.d.drvAttrs or { }));
  };
  metaOf = d: (d.passthru or { }).stackbenchDpdk or null;
  checkMeta = key: m:
    if builtins.isAttrs m && builtins.attrNames m == [ "buildtype" "machine" "version" ]
      && lib.all builtins.isString (builtins.attrValues m)
    then builtins.mapAttrs (_: builtins.unsafeDiscardStringContext) m
    else throw "dpdk-gate: ${key}: passthru.stackbenchDpdk must be { version; machine; buildtype; } of strings, got ${builtins.toJSON m}";
  metadata = builtins.listToAttrs (map (n: { name = n.key; value = checkMeta n.key (metaOf n.d); })
    (builtins.filter (n: metaOf n.d != null) nodes));

  script = pkgs.writeText "dpdk-gate.py" ''
    import hashlib, json, os, re, sys

    attrs = json.load(open(sys.argv[1]))
    gate = attrs["gate"]
    out = sys.argv[2]


    class Drv:
        """A .drv file (ATerm), read element by element: strings, and lists and tuples as lists."""

        def __init__(self, path):
            self.text = open(path).read()
            m = re.compile(r"(Derive|DrvWithVersion)\(").match(self.text)
            if not m:
                raise SystemExit(f"dpdk-gate: {path}: unknown .drv form {self.text[:20]!r}")
            self.pos = m.end()
            if m.group(1) == "DrvWithVersion":
                self.item()

        def item(self):
            v = self.value()
            if self.text[self.pos] == ",":
                self.pos += 1
            return v

        def value(self):
            text, pos = self.text, self.pos
            c = text[pos]
            if c == '"':
                pos += 1
                parts = []
                while text[pos] != '"':
                    if text[pos] == "\\":
                        n = text[pos + 1]
                        parts.append({"n": "\n", "r": "\r", "t": "\t"}.get(n, n))
                        pos += 2
                    else:
                        end = pos
                        while text[end] not in '"\\':
                            end += 1
                        parts.append(text[pos:end])
                        pos = end
                self.pos = pos + 1
                return "".join(parts)
            if c in "[(":
                close = "]" if c == "[" else ")"
                self.pos += 1
                items = []
                while text[self.pos] != close:
                    items.append(self.item())
                self.pos += 1
                return items
            raise SystemExit(f"dpdk-gate: cannot parse a .drv at offset {pos}")


    def input_drvs(path):
        d = Drv(path)
        d.item()  # outputs
        return [e[0] for e in d.item()]


    def derivation(path):
        """The outputs and env of a .drv: Derive(outputs, inputDrvs, inputSrcs, system, builder, args, env)."""
        d = Drv(path)
        items = [d.item() for _ in range(7)]
        return items[0], dict(items[6])


    def strings(v):
        if isinstance(v, str):
            yield v
        elif isinstance(v, list):
            for x in v:
                yield from strings(x)
        elif isinstance(v, dict):
            for x in v.values():
                yield from strings(x)


    def tokens(values, pattern):
        found = set()
        for s in values:
            for m in re.finditer(pattern, s):
                found.add(m.group(1).strip("\"'"))
        return found


    store_name = lambda p: os.path.basename(p).split("-", 1)[1]
    edges = {}
    closures = {}
    for label, root in gate["roots"].items():
        seen, todo = set(), [root]
        while todo:
            d = todo.pop()
            if d in seen:
                continue
            seen.add(d)
            if d not in edges:
                edges[d] = input_drvs(d)
            todo += edges[d]
        closures[label] = seen
    benches = {}
    for label, paths in closures.items():
        for p in paths:
            benches.setdefault(p, []).append(label)

    rows, excluded = [], []
    for path in sorted(benches):
        if not path.endswith(".drv") or "dpdk" not in store_name(path).lower():
            continue
        name = store_name(path)[:-len(".drv")]
        outputs, env = derivation(path)
        a = json.loads(env["__json"]) if "__json" in env else env
        if any(len(o) == 4 and o[3] for o in outputs):
            excluded.append((path, "fixed-output (a source fetch)"))
            continue
        rule = next((r for r in gate["nonDpdkNames"] if re.fullmatch(r, name)), None)
        if rule is not None:
            excluded.append((path, f"nonDpdkNames {rule}"))
            continue
        patches = a.get("patches") or []
        if isinstance(patches, str):
            patches = patches.split()
        hashes = {}
        for p in patches:
            hashes[p] = hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.isfile(p) else "unavailable"
        values = list(strings(a))
        machines = tokens(values, r"(?:-Dcpu_instruction_set=|-Dmachine=|-march=)(\S+)")
        buildtypes = tokens(values, r"(?:-Dbuildtype=|--buildtype=)(\S+)")
        if a.get("mesonBuildType"):
            buildtypes.add(a["mesonBuildType"])
        meta = gate["metadata"].get(path)
        fails = []
        if meta is None:
            fails.append("no-metadata")
            machine = next(iter(machines)) if len(machines) == 1 else ("unset" if not machines else "ambiguous " + " ".join(sorted(machines)))
            buildtype = next(iter(buildtypes)) if len(buildtypes) == 1 else ("unset" if not buildtypes else "ambiguous " + " ".join(sorted(buildtypes)))
            version = a.get("version", "unknown")
        else:
            machine, buildtype, version = meta["machine"], meta["buildtype"], meta["version"]
            if machines - {machine} or buildtypes - {buildtype} or a.get("version", version) != version:
                fails.append("metadata-mismatch")
        patched = gate["failLoudPatchSha256"] in hashes.values()
        if not patched:
            fails.append("fail-loud-patch-missing")
        if machine != "native":
            fails.append("not-native")
        if buildtype != "release":
            fails.append("not-release")
        rows.append(dict(path=path, name=a.get("name", name), pname=a.get("pname"), version=version,
                         patched=patched, machine=machine, buildtype=buildtype, meta=meta is not None,
                         machines=sorted(machines), buildtypes=sorted(buildtypes), hashes=hashes,
                         benches=sorted(benches[path]), fails=fails))

    listed = {(e["name"], r): e for e in gate["expectedFailures"] for r in e["reasons"]}
    errors = []
    for row in rows:
        names = {row["name"], row["pname"]} - {None}
        for r in row["fails"]:
            if not any((n, r) in listed for n in names):
                errors.append(f"UNLISTED FAILURE: {row['path']} ({row['name']}): {r}; benches {' '.join(row['benches'])}")
    for (n, r), e in sorted(listed.items()):
        if not any(r in row["fails"] and n in {row["name"], row["pname"]} for row in rows):
            errors.append(f"STALE ENTRY: {{ name = {n}; reasons has {r}; card = {e.get('card', '-')}; }}: no DPDK derivation named {n} fails with {r}")

    lines = [f"DPDK gate: {len(gate['roots'])} roots, {len(rows)} DPDK derivations, fail-loud patch sha256 {gate['failLoudPatchSha256']}"]
    for row in rows:
        lines.append(f"{row['path']}")
        lines.append(f"  name {row['name']} version {row['version']} patched {'yes' if row['patched'] else 'no'} machine {row['machine']} buildtype {row['buildtype']} metadata {'yes' if row['meta'] else 'no'}")
        lines.append(f"  own flags: machine {row['machines'] or '-'} buildtype {row['buildtypes'] or '-'}")
        for p, h in row["hashes"].items():
            lines.append(f"  patch {store_name(p)} sha256 {h}")
        lines.append(f"  benches {' '.join(row['benches'])}")
        lines.append(f"  failures {' '.join(row['fails']) or '-'}")
    lines.append("excluded (name contains dpdk, not a DPDK build):")
    for p, why in excluded:
        lines.append(f"  {p}: {why}")
    lines.append("expected failures:")
    for e in gate["expectedFailures"]:
        lines.append(f"  {e['name']}: {' '.join(e['reasons'])} ({e.get('card', '-')})")
    lines += errors or ["result: OK"]
    report = "\n".join(lines) + "\n"
    if errors:
        sys.stderr.write(report)
        sys.exit(1)
    sys.stdout.write(report)
    open(out, "w").write(report)
  '';
in
pkgs.runCommand name
{
  __structuredAttrs = true;
  gate = {
    # The .drv files and their sources (unsafeDiscardOutputDependency), not the roots' outputs. Not
    # exportReferencesGraph: of a .drv it also exports every derivation's outputs, which must exist.
    roots = builtins.mapAttrs (_: d: builtins.unsafeDiscardOutputDependency d.drvPath) drvs;
    expectedFailures = map entry expectedFailures;
    inherit metadata failLoudPatchSha256 nonDpdkNames;
  };
  nativeBuildInputs = [ pkgs.python3 ];
  passthru = { inherit metadata; };
} ''
  python3 -I ${script} "$NIX_ATTRS_JSON_FILE" "$out"
''

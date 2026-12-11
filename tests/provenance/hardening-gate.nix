# The hardening gate: no derivation of ours in the build closure of `drvs` is built with compiler
# hardening. Stand-alone (it names no path outside itself): xylem imports this one file by rev.
#
#   pkgs              any nixpkgs (runCommand, python3).
#   drvs              { <label> = derivation; }: the roots. Their .drv files are inputs of the check
#                     (unsafeDiscardOutputDependency), whose build walks their inputDrvs closure, as
#                     nix-store -qR on the .drv does; nothing of them is built.
#   expectedFailures  [ { name; reasons = [ <reason> ... ]; card ? "<why>"; } ], keyed on the
#                     derivation's name or pname. The check passes only if the observed set of
#                     (derivation, reason) failures equals the listed set: an unlisted failure and a
#                     listed one that no longer occurs (stale) both fail it.
#   sourceRoots       paths: a derivation whose own attributes name a path below one of them (src,
#                     patches, ...; a cleanSource's origSrc) is ours.
#   hookName          the store name of the compiler wrapper's no-hardening hook (deps/libs/native's
#                     no-hardening-cc-hook.sh, an input source of the wrapper's .drv).
#
# Ours: a derivation whose stdenv's C compiler wrapper carries the hook (deps/libs/native's stdenv,
# which every derivation built to the build rule uses), or that has another mark of the build rule:
# NIX_ENFORCE_NO_NATIVE=0, RUSTFLAGS with -C target-cpu (libs.native.rustflags), a
# passthru.stackbenchBuild record or a source below sourceRoots (the last two found by an evaluation
# walk of the roots' attributes, for derivations whose stdenv has a C compiler). Fixed-output
# derivations (fetches) are never ours.
#
# Reasons: hardening-on (NIX_HARDENING_ENABLE absent, which the wrapper's setup hook reads as its
# default flags, or not empty), unhooked (ours, but its stdenv's compiler wrapper has no hook),
# foreign-compiler (a C compiler wrapper without the hook among its direct inputs, or the last value
# of a compiler variable, CC, CXX, CC_<target>, CXX_<target>, HOST_CC, HOST_CXX, TARGET_CC,
# TARGET_CXX or *_LINKER, in its own attributes or in a direct input named as a setup hook
# ("...hook..."), as nixpkgs' Cargo hooks set cc-rs's and rustc's: compiles through it escape the
# hook). cc-rs compiles with HOST_CC when the target is the host.
#
# What the hook checks and this gate does not: the hook fails every compile through the wrapper
# whose whole command line (the wrapper's flags and the build system's) has -fstack-protector*,
# -D_FORTIFY_SOURCE (not =0), -fzero-call-used-regs (not =skip), -fstack-clash-protection or
# -fhardened; this gate makes sure every derivation of ours compiles through it.
# Not seen: a derivation of ours reached only through a string (its drvPath interpolated) with none
# of the marks; a compiler run by absolute path past the wrapper; hardening a source turns on
# itself (#define _FORTIFY_SOURCE, attributes, pragmas).
#
# Returns the check derivation: its output is the report; its build fails with the report on any
# mismatch. passthru.declared is the evaluation walk's derivations of ours, by .drv path. A
# malformed expectedFailures entry throws at evaluation.
{ pkgs
, drvs
, expectedFailures ? [ ]
, sourceRoots ? [ ]
, hookName ? "no-hardening-cc-hook.sh"
, name ? "hardening-gate"
}:
let
  inherit (pkgs) lib;
  reasons = [ "hardening-on" "unhooked" "foreign-compiler" ];

  entry = e:
    let
      keys = builtins.attrNames e;
      unknown = lib.subtractLists [ "name" "reasons" "card" ] keys;
    in
    if !(builtins.isAttrs e && e ? name && e ? reasons && builtins.isString e.name && builtins.isList e.reasons) then
      throw "hardening-gate: an expectedFailures entry must be { name; reasons = [ ... ]; card ? ...; }: ${builtins.toJSON e}"
    else if unknown != [ ] then
      throw "hardening-gate: expectedFailures entry ${e.name} has unknown keys ${builtins.toJSON unknown}"
    else if e.reasons == [ ] || lib.subtractLists reasons e.reasons != [ ] then
      throw "hardening-gate: expectedFailures entry ${e.name}: reasons ${builtins.toJSON e.reasons} must be a non-empty subset of ${builtins.toJSON reasons}"
    else e;

  # Records and sources are attributes, which no .drv file holds: the attribute graph of the
  # roots, walked here.
  roots = map toString sourceRoots;
  below = p: lib.any (r: p == r || lib.hasPrefix "${r}/" p) roots;
  isDrv = v: builtins.isAttrs v && (v.type or null) == "derivation";
  inner = v:
    if isDrv v then [ v ]
    else if builtins.isList v then lib.concatMap inner v
    else if builtins.isAttrs v then lib.concatMap inner (builtins.attrValues v)
    else [ ];
  # The paths below sourceRoots that a derivation's own attributes name (not other derivations').
  sources = v:
    if builtins.isPath v then lib.optional (below (toString v)) (toString v)
    else if isDrv v then [ ]
    else if builtins.isAttrs v && v ? origSrc then lib.optional (below (toString v.origSrc)) (toString v.origSrc)
    else if builtins.isList v then lib.concatMap sources v
    else if builtins.isAttrs v then lib.concatMap sources (builtins.attrValues v)
    else [ ];
  node = d: { key = builtins.unsafeDiscardStringContext d.drvPath; inherit d; };
  nodes = builtins.genericClosure {
    startSet = map node (builtins.attrValues drvs);
    operator = n: map node (inner (n.d.drvAttrs or { }));
  };
  marks = d:
    lib.optional ((d.passthru or { }) ? stackbenchBuild) "stackbenchBuild"
    ++ lib.optional (sources (d.drvAttrs or { }) != [ ]) "source";
  declared = builtins.listToAttrs (map (n: { name = n.key; value = marks n.d; })
    (builtins.filter (n: (n.d.stdenv.hasCC or false) && marks n.d != [ ]) nodes));

  script = pkgs.writeText "hardening-gate.py" ''
    import json, os, re, sys

    attrs = json.load(open(sys.argv[1]))
    gate = attrs["gate"]
    out = sys.argv[2]


    class Drv:
        """A .drv file (ATerm), read element by element: strings, and lists and tuples as lists."""

        def __init__(self, path):
            self.text = open(path).read()
            m = re.compile(r"(Derive|DrvWithVersion)\(").match(self.text)
            if not m:
                raise SystemExit(f"hardening-gate: {path}: unknown .drv form {self.text[:20]!r}")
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
            raise SystemExit(f"hardening-gate: cannot parse a .drv at offset {pos}")


    def derivation(path):
        """Derive(outputs, inputDrvs, inputSrcs, system, builder, args, env): outputs, input .drv
        paths, input sources and attributes (a structured-attrs derivation's from its __json)."""
        d = Drv(path)
        items = [d.item() for _ in range(7)]
        env = dict(items[6])
        a = json.loads(env["__json"]) if "__json" in env else env
        return dict(outputs=items[0], inputs=[e[0] for e in items[1]], srcs=items[2], attrs=a)


    def strings(v):
        if isinstance(v, str):
            yield v
        elif isinstance(v, list):
            for x in v:
                yield from strings(x)
        elif isinstance(v, dict):
            for x in v.values():
                yield from strings(x)


    store_name = lambda p: os.path.basename(p).split("-", 1)[1]
    drvs = {}
    benches = {}
    for label, root in gate["roots"].items():
        seen, todo = set(), [root]
        while todo:
            p = todo.pop()
            if p in seen:
                continue
            seen.add(p)
            if p not in drvs:
                drvs[p] = derivation(p)
            todo += drvs[p]["inputs"]
        for p in seen:
            benches.setdefault(p, []).append(label)
    producer = {o[1]: p for p, d in drvs.items() for o in d["outputs"] if len(o) >= 2 and o[1]}

    def fixed(d):
        return any(len(o) == 4 and o[3] for o in d["outputs"])

    def wrapper(p):
        return drvs[p]["attrs"].get("wrapperName") == "CC_WRAPPER"

    def hooked_wrapper(p):
        d = drvs[p]
        return any(store_name(s) == gate["hookName"] for s in d["srcs"]) and any(
            "nix-support/cc-wrapper-hook" in s for s in strings(d["attrs"]))

    def stdenv_wrappers(d):
        s = producer.get(d["attrs"].get("stdenv"))
        return [] if s is None else [w for w in drvs[s]["inputs"] if wrapper(w)]

    assignment = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z0-9_]+)=(/nix/store/[a-z0-9]{32}-[^/\s\"']+)/bin/")

    def compiler_variable(name):
        return name in ("CC", "CXX", "HOST_CC", "HOST_CXX", "TARGET_CC", "TARGET_CXX") or name.startswith(("CC_", "CXX_")) or name.endswith("_LINKER")

    def selected_compilers(path):
        """The .drv paths of the C compiler wrappers that the last value of a compiler variable names,
        in a derivation's own attributes and in those of its direct inputs named as setup hooks."""
        d = drvs[path]
        values = list(strings(d["attrs"]))
        for x in d["inputs"]:
            if "hook" in store_name(x):
                values += strings(drvs[x]["attrs"])
        found = set()
        for s in values:
            last = {}
            for m in assignment.finditer(s):
                if compiler_variable(m.group(1)):
                    last[m.group(1)] = m.group(2)
            for out in last.values():
                w = producer.get(out)
                if w is not None and wrapper(w):
                    found.add(w)
        return found

    rows = []
    for path in sorted(benches, key=store_name):
        d = drvs[path]
        a = d["attrs"]
        if fixed(d) or wrapper(path):
            continue
        cc = stdenv_wrappers(d)
        hooked = any(hooked_wrapper(w) for w in cc)
        how = []
        if hooked:
            how.append("hook")
        if str(a.get("NIX_ENFORCE_NO_NATIVE")) == "0":
            how.append("native")
        rustflags = a.get("RUSTFLAGS") or (a.get("env") or {}).get("RUSTFLAGS") or ""
        if "target-cpu=" in rustflags:
            how.append("rustflags")
        how += gate["declared"].get(path, [])
        if not how:
            continue
        fails = []
        hardening = a.get("NIX_HARDENING_ENABLE")
        if hardening is None or hardening.strip():
            fails.append("hardening-on")
        if not hooked:
            fails.append("unhooked")
        foreign = sorted({w for w in d["inputs"] if wrapper(w)} | selected_compilers(path))
        foreign = [w for w in foreign if not hooked_wrapper(w)]
        if foreign:
            fails.append("foreign-compiler")
        cargo = "cargoDeps" in a or "cargoBuildType" in a
        cpu = re.search(r"target-cpu=(\S+)", rustflags)
        rows.append(dict(path=path, name=a.get("name", store_name(path)[:-len(".drv")]), pname=a.get("pname"),
                         how=how, hardening=hardening, compilers=[store_name(w) for w in cc],
                         foreign=[store_name(w) for w in foreign],
                         rust=(cpu.group(1) if cpu else "none") if cargo else None,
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
            errors.append(f"STALE ENTRY: {{ name = {n}; reasons has {r}; card = {e.get('card', '-')}; }}: no derivation of ours named {n} fails with {r}")
    missing = sorted(set(gate["declared"]) - {row["path"] for row in rows})
    for p in missing:
        errors.append(f"NOT IN THE BUILD CLOSURE: {p}, declared ours by the evaluation walk")

    lines = [f"Hardening gate: {len(gate['roots'])} roots, {len(drvs)} derivations, {len(rows)} of ours, hook {gate['hookName']}"]
    for row in rows:
        lines.append(f"{row['path']}")
        hardening = "absent (the wrapper's defaults)" if row["hardening"] is None else repr(row["hardening"])
        lines.append(f"  name {row['name']} ours by {' '.join(row['how'])} NIX_HARDENING_ENABLE {hardening}")
        compiler = ["  compiler", " ".join(row["compilers"]) or "-"]
        if row["foreign"]:
            compiler += ["foreign"] + row["foreign"]
        if row["rust"]:
            compiler += ["rust target-cpu", row["rust"]]
        lines.append(" ".join(compiler))
        lines.append(f"  benches {' '.join(row['benches'])}")
        lines.append(f"  failures {' '.join(row['fails']) or '-'}")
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
    # The .drv files and their sources (unsafeDiscardOutputDependency), not the roots' outputs.
    roots = builtins.mapAttrs (_: d: builtins.unsafeDiscardOutputDependency d.drvPath) drvs;
    expectedFailures = map entry expectedFailures;
    inherit declared hookName;
  };
  nativeBuildInputs = [ pkgs.python3 ];
  passthru = { inherit declared; };
} ''
  python3 -I ${script} "$NIX_ATTRS_JSON_FILE" "$out"
''

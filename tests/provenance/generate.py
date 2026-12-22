#!/usr/bin/env python3
"""The per-stack data-path provenance table, read from code by the readers of tests/provenance/spec/<stack>.json.

Each setting has a reader for our value and one for stock's: a regex whose captures (joined, optionally mapped)
are the value, over a file of the repository or a pinned file under tests/provenance/upstream (a stack's import
commit or an upstream rev, its sha256 in manifest.json), the
absence of a regex (we never set it; the value is then its default reader's), or a runtime, manual or n/a
marker, which reads nothing and prints "unread" or "n/a". The generator refuses, naming the setting, when a
reader does not match exactly once, a justification names no setting or cites by line number, a setting
that differs from stock has no justification and is not in expected_failures.json, a justification or an
expected failure is stale (its setting no longer differs, or no longer fails), an expected failure names no
card, or an upstream file does not hash to its manifest.

    generate.py [--repo ROOT] [--out DIR] [--observed NAME=PATH ...]
                [--rhea rhea_datapath.csv --render render_values.csv]

writes DIR/provenance.json and DIR/provenance.csv; --observed hands an observation reader its run's file
(e.g. ntcp_status=server_workdir/ntcp_status.json). --rhea joins Rhea's data-path CSV on a row's "rhea"
(stack x side x setting, every profile): its intent, its fact with the fact's timing tag, and whether that fact
records the measurement window; and a window-valid fact that contradicts its intent fails as "intent not
applied" unless expected_failures.json lists it ("kind": "intent") with a card. --rhea needs --render, the
campaign's render_values.csv (profile, stack, role, key, value, rhea_rev, plan_id; Rhea writes it from the
campaign's archived plans): a row's "render" key, joined on (profile, stack, role, key) in every profile that
renders the stack, is then our value, and the deviation check runs on it. An empty value is a key the render
does not pass; the stack's default (the mapping's "default" reader) applies. A render key no spec row names is
reported, not failed. An expected failure with "mode" "native" or "render" holds only in that mode. A justification
lists the modes whose value it is the reason for ("modes": "native", "render" or both) and holds only in them; its
text and cites are checked in either mode.
"""
import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

PROVENANCE = "tests/provenance"
UPSTREAM = f"{PROVENANCE}/upstream"
STACKS = ("gvisor", "seastar", "mtcp", "ix", "iip", "ntcp", "linux", "caladan", "tas", "vpp",
          "demikernel", "fstack")
CATEGORIES = ("S", "H", "R", "arguable")
UNREAD = "unread"
NO_OBSERVATION = "no runtime observation"
CARD = re.compile(r"^c\d+$")
# A justification names a mechanism through a cite the generator resolves to file:line, never a line in its text.
LINE_IN_TEXT = re.compile(r"[\w./-]+\.\w+:\d+")
DIFFERS = (True, False, "n/a", "value only", "pending", "fact")
READERS = ("regex", "absent", "runtime", "manual", "none")
MODES = ("native", "render")
RENDER_COLUMNS = ("profile", "stack", "role", "key", "value", "rhea_rev", "plan_id")
COLUMNS = ("stack", "setting", "category", "category_note", "our_value", "our_source", "our_reader",
           "stock_value", "stock_source", "stock_reader", "differs",
           "differs_basis", "chosen_or_inherited", "chosen_basis", "justification", "justification_cites",
           "observation", "observation_detail", "observation_checked", "observed_value", "upstream_note", "rhea_intent",
           "rhea_fact", "rhea_window_valid", "expected_failure_card")
# Rhea's data-path CSV (--rhea): a fact records the measurement window when its timing tag says so. A pre-run
# fact (facts.json runtime) is taken after the tuner and before the stack and agents start: it holds for a
# tuner-set knob unless the stack or an agent changes that knob after start (rhea_app_set.json).
WINDOW_TAGS = ("window-start", "window-end", "startup", "tune-time readback")
BOOLEAN = {"on": "on", "true": "on", "off": "off", "false": "off"}


class SpecError(Exception):
    """A spec disagrees with the tree it reads."""


def require(condition, message):
    if not condition:
        raise SpecError(message)


def ntcp_tso(path):
    """ntcp_status.json's TSO as every member applied it: each member's "tcp_segmentation" block, which must
    agree with the top-level "tso"."active" (stacks/ntcp/src/status.rs) on every member."""
    status = json.loads(Path(path).read_text())
    active = status["tso"]["active"]
    require(isinstance(active, bool), f"{path}: tso.active is {active!r}")
    members = status["members"]
    require(members, f"{path}: no members")
    blocks = [member["tcp_segmentation"] for member in members]
    for i, block in enumerate(blocks):
        require((block is not None) == active,
                f"{path}: tso.active is {json.dumps(active)} but members[{i}].tcp_segmentation is {json.dumps(block)}")
    return json.dumps({"tso.active": active, "members[].tcp_segmentation": blocks}, sort_keys=True)


OBSERVERS = {"ntcp_tso": ntcp_tso}


class Rhea:
    """Rhea's rows by (stack, side, setting), each with its timing tag and whether it records the window."""

    def __init__(self, path, app_set):
        with open(path, newline="") as f:
            self.rows = list(csv.DictReader(f))
        app = {(a["stack"], a["setting"]) for a in app_set}
        self.by = {}
        for r in self.rows:
            # The timing tag is the field's last bracket (an earlier one may be a key, e.g. coalesce['tx']).
            r["tag"] = (re.findall(r"\[([^\]]*)\]", r["fact_field"]) or [""])[-1]
            r["valid"] = r["tag"].startswith(WINDOW_TAGS) or (
                r["tag"].startswith("pre-run") and r["channel"] == "tuner" and (r["stack"], r["setting"]) not in app)
            self.by.setdefault((r["stack"], r["side"], r["setting"]), []).append(r)

    def join(self, stack, rhea):
        """(intent, fact, window-valid) of a spec row's Rhea setting in every profile, "; "-joined."""
        found = self.by.get((stack, rhea["side"], rhea["setting"]))
        require(found, f"Rhea has no {rhea['side']} row {rhea['setting']!r} for {stack}")
        return tuple("; ".join(f"{r['profile']}: {f(r)}" for r in found) for f in (
            lambda r: r["value"], lambda r: f"{r['fact_example']} [{r['tag']}]", lambda r: "yes" if r["valid"] else "no"))

    def not_applied(self):
        """[(stack, profile, side, setting, intent, fact)] where a window-valid fact contradicts its intent (both
        on/off or both integers; other values are not compared)."""
        out = []
        for r in self.rows:
            fact = r["fact_example"].split(": ", 1)[-1].strip()
            intent, seen = BOOLEAN.get(r["value"].strip().lower()), BOOLEAN.get(fact.lower())
            if intent is None and r["value"].strip().isdigit() and fact.isdigit():
                intent, seen = r["value"].strip(), fact
            if r["valid"] and intent and seen and intent != seen:
                out.append((r["stack"], r["profile"], r["side"], r["setting"], r["value"], r["fact_example"]))
        return out


class Render:
    """The campaign's rendered values (render_values.csv) by (profile, stack, role, key)."""

    def __init__(self, path):
        path = Path(path)
        require(path.is_file(), f"the campaign's render values {path} are missing")
        with open(path, newline="") as f:
            reader = csv.DictReader(f)
            require(tuple(reader.fieldnames or ()) == RENDER_COLUMNS,
                    f"{path}: columns {reader.fieldnames}, not {list(RENDER_COLUMNS)}")
            rows = list(reader)
        self.by, self.profiles, self.used = {}, {}, set()
        for r in rows:
            key = (r["profile"], r["stack"], r["role"], r["key"])
            require(key not in self.by, f"{path}: {'/'.join(key)} listed twice")
            self.by[key] = r
            self.profiles.setdefault(r["stack"], set()).add(r["profile"])

    def values(self, stack, render):
        """[(profile, value, row)] of a render key in every profile that renders the stack."""
        require(stack in self.profiles, f"the render renders no {stack}")
        out = []
        for profile in sorted(self.profiles[stack]):
            key = (profile, stack, render["role"], render["key"])
            require(key in self.by, f"the render has no {render['role']} {render['key']!r} for {stack} in {profile}")
            self.used.add(key)
            out.append((profile, self.by[key]["value"].strip(), self.by[key]))
        return out

    def unmapped(self):
        """[(stack, role, key, profiles)] of the render keys no spec row names."""
        out = {}
        for key in sorted(set(self.by) - self.used):
            out.setdefault(key[1:], []).append(key[0])
        return [(*k, profiles) for k, profiles in sorted(out.items())]


class Tree:
    """The repository at root and the upstream files its manifest pins; remembers every file it read."""

    def __init__(self, root):
        self.root = Path(root)
        self.manifest = json.loads((self.root / UPSTREAM / "manifest.json").read_text())
        self.read = {f"{UPSTREAM}/manifest.json"}
        self.texts = {}

    def verify(self):
        """Every pinned upstream file hashes to its manifest entry, and none is unlisted."""
        failures = []
        for name in sorted(self.manifest):
            try:
                self.excerpt(name)
            except SpecError as e:
                failures.append(f"upstream {name}: {e}")
        on_disk = {str(p.relative_to(self.root / UPSTREAM)) for p in (self.root / UPSTREAM).rglob("*") if p.is_file()}
        failures += [f"upstream {name}: not in manifest.json" for name in sorted(on_disk - set(self.manifest) -
                                                                                   {"manifest.json"})]
        return failures

    def excerpt(self, name):
        """(text, upstream line of each excerpt line) of a manifest entry, its sha256 checked."""
        if name not in self.texts:
            entry = self.manifest.get(name)
            require(entry is not None, f"{name} is not in {UPSTREAM}/manifest.json")
            path = self.root / UPSTREAM / name
            require(path.is_file(), f"{UPSTREAM}/{name} is missing")
            self.read.add(f"{UPSTREAM}/{name}")
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            require(digest == entry["sha256"], f"{UPSTREAM}/{name} sha256 {digest} != manifest {entry['sha256']}")
            text = data.decode()
            ranges = entry.get("lines") or [[1, text.count("\n") + 1]]
            lines = [n for first, last in ranges for n in range(first, last + 1)]
            self.texts[name] = (text, lines)
        return self.texts[name]

    def files(self, reader):
        """[(label, text, upstream line of each line)] a reader reads."""
        if "excerpt" in reader:
            require("file" not in reader, "a reader names a file or an excerpt, not both")
            text, lines = self.excerpt(reader["excerpt"])
            return [(f"upstream/{reader['excerpt']}", text, lines)]
        require("file" in reader, f"reader {reader} names no file or excerpt")
        paths = sorted(self.root.glob(reader["file"])) if "*" in reader["file"] else [self.root / reader["file"]]
        require(paths and all(p.is_file() for p in paths), f"{reader['file']} is missing")
        out = []
        for path in paths:
            name = str(path.relative_to(self.root))
            self.read.add(name)
            text = path.read_text()
            out.append((name, text, None))
        return out

    def find(self, reader, regex):
        hits = []
        for label, text, lines in self.files(reader):
            for m in re.finditer(regex, text, re.M):
                n = text.count("\n", 0, m.start()) + 1
                hits.append((f"{label}:{lines[n - 1] if lines else n}", m))
        return hits

    def where(self, reader):
        return f"upstream/{reader['excerpt']}" if "excerpt" in reader else reader["file"]

    def match(self, reader):
        """(value, file:line) of a regex reader's captures (", "-joined), which must match exactly once; its
        "map" translates the value (e.g. a Go field's type to its zero value) and must know it."""
        hits = self.find(reader, reader["regex"])
        require(len(hits) == 1, f"/{reader['regex']}/ matches {len(hits)} times in {self.where(reader)}")
        source, m = hits[0]
        require(m.re.groups >= 1, f"/{reader['regex']}/ captures nothing")
        value = ", ".join(" ".join(g.split()) for g in m.groups())
        if "map" in reader:
            require(value in reader["map"], f"/{reader['regex']}/ read {value!r}, which its map does not name")
            value = reader["map"][value]
        return value, source

    def cite(self, cite):
        hits = self.find(cite, cite["regex"])
        require(len(hits) == 1, f"cite /{cite['regex']}/ matches {len(hits)} times in {self.where(cite)}")
        return hits[0][0]


def read(tree, reader):
    """{value, source, kind} of a reader."""
    kinds = [k for k in READERS if k in reader]
    require(len(kinds) == 1, f"reader {reader} has kinds {kinds}, not one of {READERS}")
    kind = kinds[0]
    if kind == "regex":
        value, source = tree.match(reader)
        return dict(value=value, source=source, kind="static")
    if kind == "absent":
        hits = tree.find(reader, reader["absent"])
        require(not hits, f"/{reader['absent']}/ is set at {', '.join(h[0] for h in hits)}")
        never = f"never set (no /{reader['absent']}/ in {tree.where(reader)})"
        if "default" not in reader:
            return dict(value="unset", source=never, kind="absent")
        default = read(tree, reader["default"])
        require(default["kind"] == "static", f"default {reader['default']} reads nothing")
        return dict(value=default["value"], source=f"{never}; default {default['source']}", kind="absent")
    if kind == "none":
        return dict(value="n/a", source=reader["none"], kind="none")
    require(reader[kind], f"{kind} reader without its reason")
    return dict(value=UNREAD, source=f"{kind}: {reader[kind]}", kind=kind)


def rendered(tree, render, stack, mapping):
    """{value, source, kind, profiles} of a row's render key: per profile the rendered value, or where the
    render passes none, the stack's default its mapping reads."""
    profiles = []
    for profile, value, r in render.values(stack, mapping):
        source, passed = f"render {profile} (plan {r['plan_id']}, rhea {r['rhea_rev']})", value != ""
        if not passed:
            require("default" in mapping,
                    f"the render passes no {mapping['key']!r} in {profile} and the spec names no default")
            default = read(tree, mapping["default"])
            require(default["kind"] == "static", f"default {mapping['default']} reads nothing")
            value, source = default["value"], f"{source}: not passed; default {default['source']}"
        profiles.append((profile, value, source, passed))
    values = {v for _, v, _, _ in profiles}
    value = values.pop() if len(values) == 1 else "; ".join(f"{p}: {v}" for p, v, _, _ in profiles)
    return dict(value=value, source="; ".join(s for _, _, s, _ in profiles), kind="render", profiles=profiles)


def observation(entry, observed):
    """(key, detail, checked, observed value) of a setting's runtime observation."""
    obs = entry["observation"]
    if obs == NO_OBSERVATION:
        return NO_OBSERVATION, "", "", ""
    require(isinstance(obs, dict) and obs.get("key") and obs.get("checked"),
            f"observation {obs!r} is neither {NO_OBSERVATION!r} nor {{key, checked}}")
    value = UNREAD
    if "reader" in obs:
        require(obs["reader"] in OBSERVERS, f"observation reader {obs['reader']!r} is not one of {sorted(OBSERVERS)}")
        if obs["input"] in observed:
            value = OBSERVERS[obs["reader"]](observed[obs["input"]])
    return obs["key"], "; ".join(obs.get("detail", ())), obs["checked"], value


def row(tree, spec, entry, justification, observed, rhea, render):
    setting = entry["setting"]
    require(entry.get("category") in CATEGORIES, f"category {entry.get('category')!r} is not one of {CATEGORIES}")
    require(entry["category"] != "arguable" or entry.get("category_note"), "an arguable category needs its note")
    our, stock = read(tree, entry["our"]), read(tree, entry["stock"])
    both = our["kind"] in ("static", "absent") and stock["kind"] in ("static", "absent")
    if "render" in entry:
        require(entry["render"].get("role") and entry["render"].get("key"), "a render mapping names its role and key")
        if "default" in entry["render"]:
            # Read in either mode, so that it fails where it drifts.
            require(read(tree, entry["render"]["default"])["kind"] == "static", "a render default reads a value")
        if render:
            # The campaign's value replaces our tree's, whose reader still has to match.
            our = rendered(tree, render, spec["stack"], entry["render"])
    if "differs" in entry:
        # "value only": the values differ but the behaviour does not (the note says why); "pending": stock is
        # not read yet (the note says where it will be); "fact": our vendored tree's value, which is not a
        # deviation (the note says why). None is a deviation.
        require(entry["differs"] in DIFFERS and entry.get("differs_note"),
                f"a spec's differs is one of {DIFFERS} with its differs_note")
        differs, differs_basis = entry["differs"], f"spec: {entry['differs_note']}"
    elif our["kind"] == "render":
        require(stock["kind"] in ("static", "absent"), f"differs is not computable (stock {stock['kind']}) and the spec gives none")
        apart = [p for p, v, _, _ in our["profiles"] if v != stock["value"]]
        differs, differs_basis = bool(apart), "computed from the render" + (f": {', '.join(apart)}" if apart else "")
    else:
        require(both, f"differs is not computable (our {our['kind']}, stock {stock['kind']}) and the spec gives none")
        differs, differs_basis = our["value"] != stock["value"], "computed"
    if our["kind"] == "render":
        passed = any(p for _, _, _, p in our["profiles"])
        chosen, chosen_basis = ("chosen", "computed: the render passes it") if passed else (
            "inherited", "computed: the render passes none")
    elif "chosen_or_inherited" in entry:
        require(not both, "chosen_or_inherited is computed for readers on both sides; drop it from the spec")
        require(entry["chosen_or_inherited"] in ("chosen", "inherited"), "chosen_or_inherited is chosen or inherited")
        chosen, chosen_basis = entry["chosen_or_inherited"], "spec"
    else:
        # Our code chose what it sets and inherits what it never sets; a vendored stack tree inherits what
        # upstream has, and chose whatever it changed.
        require(our["kind"] in ("static", "absent"), f"chosen_or_inherited is not computable from our {our['kind']} reader")
        vendored = any(tree.where(entry["our"]).startswith(p) for p in spec.get("vendored", ()))
        if vendored:
            chosen, chosen_basis = "inherited" if differs is False else "chosen", "computed: vendored tree"
        elif our["kind"] == "absent":
            chosen, chosen_basis = "inherited", "computed: never set by us"
        else:
            chosen, chosen_basis = "chosen", "computed: our code"
    text, cites = "", ""
    if justification is not None:
        modes = justification.get("modes")
        require(isinstance(modes, list) and modes and len(set(modes)) == len(modes) and set(modes) <= set(MODES),
                f"a justification's modes {json.dumps(modes)} is not a list of distinct modes of {MODES}")
        text = justification["text"]
        require(text and not LINE_IN_TEXT.search(text),
                "a justification's text names mechanisms through its cites, never by file:line")
        cites = "; ".join(tree.cite(c) for c in justification.get("cites", ()))
        # Checked in either mode, so that it fails where it drifts; the reason only for the values of its modes.
        if ("render" if render else "native") not in modes:
            text, cites = "", ""
    key, detail, checked, observed_value = observation(entry, observed)
    joined = ("",) * 3
    if "rhea" in entry:
        joined = rhea.join(spec["stack"], entry["rhea"]) if rhea else (UNREAD,) * 3
    return dict(stack=spec["stack"], setting=setting, category=entry["category"],
                category_note=entry.get("category_note", ""), our_value=our["value"], our_source=our["source"],
                our_reader=our["kind"], stock_value=stock["value"], stock_source=stock["source"],
                stock_reader=stock["kind"], differs=differs, differs_basis=differs_basis,
                chosen_or_inherited=chosen, chosen_basis=chosen_basis, justification=text, justification_cites=cites,
                observation=key, observation_detail=detail, observation_checked=checked, observed_value=observed_value,
                # Background only: upstream's value where stock is our import; it drives nothing.
                upstream_note=entry.get("upstream_note", ""), rhea_intent=joined[0], rhea_fact=joined[1], rhea_window_valid=joined[2], expected_failure_card="")


def generate(root, observed=None, rhea=None, render=None):
    """(rows, failures, files read, notes) of the repository at root; rhea is the path of Rhea's data-path CSV,
    render that of the campaign's render_values.csv, which rhea needs."""
    observed = observed or {}
    require(bool(rhea) == bool(render), "--rhea and --render go together: the render is our value under --rhea")
    if render:
        render = Render(render)
    mode = "render" if render else "native"
    tree = Tree(root)
    failures = tree.verify()
    justifications = json.loads((tree.root / PROVENANCE / "justifications.json").read_text())
    expected = json.loads((tree.root / PROVENANCE / "expected_failures.json").read_text())
    tree.read |= {f"{PROVENANCE}/justifications.json", f"{PROVENANCE}/expected_failures.json",
                  f"{PROVENANCE}/rhea_app_set.json"}
    if rhea:
        rhea = Rhea(rhea, json.loads((tree.root / PROVENANCE / "rhea_app_set.json").read_text()))
    rows, found = [], set()
    for stack in STACKS:
        name = f"{PROVENANCE}/spec/{stack}.json"
        tree.read.add(name)
        spec = json.loads((tree.root / name).read_text())
        if spec.get("stack") != stack:
            failures.append(f"{name}: stack {spec.get('stack')!r}")
            continue
        for pin in spec.get("pins", ()):
            try:
                value, source = tree.match(pin)
                require(value == pin["value"], f"{source} pins {value}, but the spec reads upstream {pin['value']}")
                require(any(n.startswith(pin["upstream"] + "/") for n in tree.manifest),
                        f"no upstream file under {pin['upstream']}")
                require(len(pin["value"]) != 40 or pin["upstream"].endswith(pin["value"]),
                        f"{pin['upstream']} is not the files of rev {pin['value']}")
            except SpecError as e:
                failures.append(f"{stack} pin {pin.get('upstream')}: {e}")
        mine = justifications.get(stack, {})
        for entry in spec["rows"]:
            setting = entry["setting"]
            if (stack, setting) in found:
                failures.append(f"{stack}/{setting}: listed twice")
                continue
            found.add((stack, setting))
            try:
                rows.append(row(tree, spec, entry, mine.get(setting), observed, rhea, render))
            except (SpecError, KeyError) as e:
                failures.append(f"{stack}/{setting}: {e}")
    for stack, settings in sorted(justifications.items()):
        failures += [f"{stack}/{setting}: justified, but no such setting"
                     for setting in sorted(settings) if (stack, setting) not in found]
    # A justification is the reason for a deviation, so it holds only where differs is true: where differs is false,
    # or the spec's n/a, value only, pending or fact (none a deviation; its differs_note says why), it is stale.
    failures += [f"{r['stack']}/{r['setting']}: stale justification: differs is {json.dumps(r['differs'])} "
                 f"({r['differs_basis']})" for r in rows if r["justification"] and r["differs"] is not True]
    # An intent Rhea's facts contradict fails as a deviation does; an expected entry ("kind": "intent") names its
    # setting and side, and its stack and profile or "*". Without the CSV these entries are not evaluated.
    failures += [f"{e.get('stack')}/{e.get('setting')}: expected failure mode {e['mode']!r} is not one of {MODES}"
                 for e in expected if e.get("mode", mode) not in MODES]
    intents = [e for e in expected if e.get("kind") == "intent"]
    expected = [e for e in expected if e.get("kind") != "intent" and e.get("mode", mode) == mode]
    if rhea:
        def matches(e, f):
            return all(e.get(k, "*") in ("*", v) for k, v in zip(("stack", "profile", "side", "setting"), f))
        bad = rhea.not_applied()
        for f in bad:
            hit = [e for e in intents if matches(e, f)]
            if not hit:
                failures.append(f"{f[0]}/{f[1]}/{f[2]}/{f[3]}: intent not applied (intent {f[4]!r}, fact {f[5]!r})")
            elif not CARD.match(str(hit[0].get("card", ""))):
                failures.append(f"{f[0]}/{f[3]}: expected intent failure names no card")
        failures += [f"{e.get('stack', '*')}/{e['setting']}: stale expected intent failure ({e.get('card')}): "
                     f"Rhea's facts no longer contradict it" for e in intents if not any(matches(e, f) for f in bad)]
    cards = {}
    for e in expected:
        key = (e.get("stack"), e.get("setting"))
        if not CARD.match(str(e.get("card", ""))):
            failures.append(f"{key[0]}/{key[1]}: expected failure names no card")
        if key in cards:
            failures.append(f"{key[0]}/{key[1]}: expected failure listed twice")
        cards[key] = e.get("card")
    open_ = {(r["stack"], r["setting"]) for r in rows if r["differs"] is True and not r["justification"]}
    failures += [f"{s}/{n}: differs from stock with no justification" for s, n in sorted(open_ - set(cards))]
    for s, n in sorted(set(cards) - open_):
        why = "no such setting" if (s, n) not in found else "no longer an unjustified deviation"
        failures.append(f"{s}/{n}: stale expected failure ({cards[(s, n)]}): {why}")
    for r in rows:
        r["expected_failure_card"] = cards.get((r["stack"], r["setting"]), "") or ""
    notes = [f"render key {stack}/{role}/{key} ({', '.join(profiles)}) has no spec row"
             for stack, role, key, profiles in render.unmapped()] if render else []
    return rows, failures, tree.read, notes


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo", default=Path(__file__).resolve().parents[2], type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--observed", action="append", default=[], metavar="NAME=PATH")
    parser.add_argument("--rhea", type=Path, help="Rhea's data-path CSV (rhea_datapath.csv) of the campaign")
    parser.add_argument("--render", type=Path, help="the campaign's render_values.csv; --rhea needs it")
    args = parser.parse_args(argv)
    observed = dict(o.split("=", 1) for o in args.observed)
    try:
        rows, failures, _, notes = generate(args.repo, observed, args.rhea, args.render)
    except SpecError as e:
        print(f"provenance: {e}", file=sys.stderr)
        return 1
    for note in notes:
        print(f"provenance: note: {note}", file=sys.stderr)
    for failure in failures:
        print(f"provenance: {failure}", file=sys.stderr)
    if failures:
        return 1
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "provenance.json").write_text(json.dumps(dict(
            mode="render" if args.render else "native", columns=COLUMNS, rows=rows, notes=notes), indent=1) + "\n")
        with open(args.out / "provenance.csv", "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())

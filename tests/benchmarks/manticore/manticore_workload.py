"""Manticore's correctness workload and its answers, generated at build time
(default.nix: .#tests.benchmarks.manticore.workload and the guest root's
expected.json) and judged in the guest (guest.py, manticore_verdicts).

    python3 manticore_workload.py <out dir>   writes setup.json, queries.json and expected.json

setup.json holds the SQL statements the client runs in order over HTTP /sql:
DROP TABLE IF EXISTS docs, CREATE TABLE docs(title text, body text, gid int),
then INSERTs of DOCS documents whose title and body are Zipf-distributed words
(lowercase [a-z0-9], single spaces). queries.json ([{name, sql}]) holds the
term, group, and, rows queries (termNN, groupNN, andNN, rowsNN) of the fixed
templates below; expected.json ({name: {kind, value}}) their answers, computed
here from the generated documents, never from a server.

Standard library only; deterministic for a given SEED and Python.
"""
from itertools import accumulate
import json
from pathlib import Path
import random
import sys

DOCS, VOCAB, BODY, TITLE, GROUPS, BATCH = 20000, 5000, 30, 5, 100, 200
SEED = 42
LIMIT = 1000
# Queries of each class: (count, name prefix).
TERMS, GROUPS_QUERIES, ANDS, ROWS = 12, 8, 6, 4
# A term query's word is in MIN_TERM_DOCS..MAX_TERM_DOCS documents.
MIN_TERM_DOCS, MAX_TERM_DOCS = 20, 900
# The query mariadb runs over the MySQL listener (a count query).
MYSQL_QUERY = "and00"

TERM_SQL = ("SELECT id FROM docs WHERE MATCH('{}') ORDER BY id ASC LIMIT 1000 "
            "OPTION ranker=none, max_matches=1000")
GROUP_SQL = ("SELECT gid, COUNT(*) AS c FROM docs WHERE MATCH('{}') GROUP BY gid ORDER BY gid ASC LIMIT 1000 "
             "OPTION max_matches=1000")
AND_SQL = "SELECT COUNT(*) AS c FROM docs WHERE MATCH('{}')"
ROWS_SQL = ("SELECT id, title FROM docs WHERE id BETWEEN {} AND {} ORDER BY id ASC LIMIT 1000 "
            "OPTION max_matches=1000")


def word(rank):
    return f"w{rank:05d}"


def documents(seed=SEED):
    """(rng after the documents, [(id, title, body, gid)])."""
    rng = random.Random(seed)
    # Zipf weights 1/rank, accumulated once (what choices() would do on every call)
    weights = list(accumulate(1.0 / r for r in range(1, VOCAB + 1)))
    ranks = list(range(1, VOCAB + 1))
    docs = []
    for doc_id in range(1, DOCS + 1):
        title = [word(r) for r in rng.choices(ranks, cum_weights=weights, k=TITLE)]
        body = [word(r) for r in rng.choices(ranks, cum_weights=weights, k=BODY)]
        docs.append((doc_id, " ".join(title), " ".join(body), rng.randrange(GROUPS)))
    return rng, docs


def generate(seed=SEED):
    """(setup, queries, expected) of the workload."""
    rng, docs = documents(seed)
    postings = {}
    for doc_id, title, body, _ in docs:
        for w in set(title.split()) | set(body.split()):
            postings.setdefault(w, set()).add(doc_id)
    gids = {d[0]: d[3] for d in docs}
    titles = {d[0]: d[1] for d in docs}
    setup = ["DROP TABLE IF EXISTS docs", "CREATE TABLE docs(title text, body text, gid int)"]
    for i in range(0, DOCS, BATCH):
        rows = ",".join(f"({d},'{t}','{b}',{g})" for d, t, b, g in docs[i:i + BATCH])
        setup.append(f"INSERT INTO docs(id,title,body,gid) VALUES {rows}")
    rare = sorted(w for w, s in postings.items() if MIN_TERM_DOCS <= len(s) <= MAX_TERM_DOCS)
    frequent = sorted(postings, key=lambda w: (-len(postings[w]), w))[5:200]
    queries, expected = [], {}

    def add(name, sql, kind, value):
        queries.append(dict(name=name, sql=sql))
        expected[name] = dict(kind=kind, value=value)

    for i, w in enumerate(rng.sample(rare, TERMS)):
        add(f"term{i:02d}", TERM_SQL.format(w), "ids", sorted(postings[w]))
    for i in range(GROUPS_QUERIES):
        ws = rng.sample(frequent, 3)
        counts = {}
        for d in set().union(*(postings[w] for w in ws)):
            counts[gids[d]] = counts.get(gids[d], 0) + 1
        add(f"group{i:02d}", GROUP_SQL.format(" | ".join(ws)), "groups",
            {str(k): v for k, v in sorted(counts.items())})
    for i in range(ANDS):
        a, b = rng.sample(frequent[:60], 2)
        add(f"and{i:02d}", AND_SQL.format(f"{a} {b}"), "count", len(postings[a] & postings[b]))
    for i in range(ROWS):
        lo = rng.randrange(1, DOCS - LIMIT)
        add(f"rows{i:02d}", ROWS_SQL.format(lo, lo + LIMIT - 1), "rows",
            [[d, titles[d]] for d in range(lo, lo + LIMIT)])
    check_expected(expected)
    return setup, queries, expected


def check_expected(expected):
    """The bounds of the query templates, held by the generated answers."""
    for name, answer in expected.items():
        kind, value = answer["kind"], answer["value"]
        if kind == "ids" and not MIN_TERM_DOCS <= len(value) <= LIMIT:
            raise ValueError(f"{name}: {len(value)} matching documents")
        if kind == "groups" and not 1 <= len(value) <= LIMIT:
            raise ValueError(f"{name}: {len(value)} groups")
        if kind == "count" and value < 1:
            raise ValueError(f"{name}: no matching document")
        if kind == "rows" and not 1 <= len(value) <= LIMIT:
            raise ValueError(f"{name}: {len(value)} rows")
    if MYSQL_QUERY not in expected or expected[MYSQL_QUERY]["kind"] != "count":
        raise ValueError(f"no count query {MYSQL_QUERY}")


def write(out, seed=SEED):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    setup, queries, expected = generate(seed)
    (out / "setup.json").write_text(json.dumps(setup))
    (out / "queries.json").write_text(json.dumps(queries))
    (out / "expected.json").write_text(json.dumps(expected))
    return len(setup), len(queries)


# ---------------------------------------------------------------------------
# Answers
# ---------------------------------------------------------------------------

def rows_of(body):
    """The rows of one raw /sql?mode=raw body (one result set without an error)."""
    data = json.loads(body)
    if isinstance(data, list):
        if len(data) != 1:
            raise ValueError(f"{len(data)} result sets")
        data = data[0]
    if not isinstance(data, dict):
        raise ValueError("not a result set")
    if data.get("error"):
        raise ValueError(f"server error: {data['error']}")
    return data["data"]


def normalize(kind, rows):
    if kind == "ids":
        return [int(r["id"]) for r in rows]
    if kind == "groups":
        return {str(int(r["gid"])): int(r["c"]) for r in rows}
    if kind == "count":
        if len(rows) != 1:
            raise ValueError(f"{len(rows)} rows for a count")
        return int(rows[0]["c"])
    if kind == "rows":
        return [[int(r["id"]), r["title"]] for r in rows]
    raise ValueError(f"unknown answer kind {kind!r}")


def answer_problem(expected, name, body):
    """None if <body> answers query <name> as expected.json says, else the problem."""
    if name not in expected:
        return f"{name}: not a query of the workload"
    if not isinstance(body, str):
        return f"{name}: no response body"
    kind, value = expected[name]["kind"], expected[name]["value"]
    try:
        got = normalize(kind, rows_of(body))
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        return f"{name}: unreadable response ({error}): {body[:200]!r}"
    if got != value:
        return f"{name}: wrong answer {str(got)[:160]} != {str(value)[:160]}"
    return None


if __name__ == "__main__":
    statements, count = write(*sys.argv[1:2])
    print(f"manticore workload: {DOCS} documents in {statements} setup statements, {count} queries (seed {SEED})")

#!/usr/bin/env python3
"""rxdiag.py LOG [--ring 1024] [--utc] [--rows]: what stopped Seastar's receiving before the first loss, from the
"rxdiag" lines that a server built with Seastar_RX_DIAG prints when it ends (stacks/seastar rx_diag.hh).

Times are UTC (hh:mm:ss.mmm) by the server's clock, and seconds since its recorder's start. The verdict's rules are
README's: they were fixed before the first Run."""
import argparse
import datetime
import sys

PARTS = {"app": "SPDK's own code", "write": "a write", "read": "a read", "reactor": "reactor (pollers, timers, tasks)",
         "rx": "TCP input", "merge": "copying data beyond a gap", "tx": "sending", "stats": "reading the port's counters"}
LETTERS = dict(zip("awrRimts", PARTS))
BINS = ("0.1-0.2", "0.2-0.5", "0.5-1", "1-2", "2-5", "5-10", "10-100", ">100")
NAMES = list(PARTS)
DRAIN = 4  # load / (1 - load) at 80 %
PAUSE_US, SHORT_US = 1000.0, 500.0  # one gap that fills the ring by itself; one that can't (1,024 frames at line rate)


def gap(words):
    v = [float(x) for x in words]
    return dict(at=v[0], us=v[1], spent=dict(zip(NAMES, v[2:10])), writes=int(v[10]), wbytes=int(v[11]), reads=int(v[12]),
                rbytes=int(v[13]), waiting=int(v[14]), off=v[15], window=v[16], slept=int(v[17]), preempted=int(v[18]),
                minor=int(v[19]), major=int(v[20]))


def read(path):
    d = dict(gaps=[], stats=[], losses=[], rows=[], flights={}, head=None, ended=False)
    for line in open(path, errors="replace"):
        if "rxdiag " not in line:
            continue
        w = line[line.index("rxdiag ") + 7:].split()
        kind, rest = w[0], w[1:]
        if kind == "1":
            d["head"] = {k: float(v) for k, v in (x.split("=") for x in rest)}
            d["head"]["begin_unix_ns"] = int(dict(x.split("=") for x in rest)["begin_unix_ns"])
        elif kind in ("bursts", "backlogs"):
            d[kind] = [int(x) for x in rest]
        elif kind == "gaps":
            d["bins"] = [int(x) for x in rest]
        elif kind in ("tcp", "kept"):
            d[kind] = rest
        elif kind == "gap":
            d["gaps"].append(gap(rest))
        elif kind == "stats":
            d["stats"].append((float(rest[0]), float(rest[1]), int(rest[2])))
        elif kind == "loss":
            d["losses"].append(dict(at=float(rest[0]), frames=int(rest[1]), segments=int(rest[2]), distance=int(rest[3]),
                                    port=int(rest[4]), flight=int(rest[5])))
        elif kind == "row":
            v = [float(x) for x in rest]
            d["rows"].append(dict(at=v[0], us=v[1], frames=v[2], polls=v[3], empty=v[4], full=v[5], bins=v[6:14],
                                  spent=dict(zip(NAMES, v[14:22])), writes=v[22], wbytes=v[23], reads=v[24], rbytes=v[25],
                                  beyond=v[26], bbytes=v[27], timeouts=v[28], fast=v[29], resent=v[30], farthest=v[31],
                                  blog=(v[32], v[33], int(v[34])), longest=gap(rest[35:])))
        elif kind == "flight":
            number, last, frames = int(rest[0]), float(rest[1]), int(rest[2])
            polls = []  # oldest first: time, frames, empties before it, letter, frames taken out before it
            for x in reversed(rest[4:]):
                back, what = x.split(":")
                letter = what[-1] if what[-1].isalpha() else ""
                what = what.rstrip("awrRimts")
                n, _, more = what.partition("+")
                polls.append([last - float(back), int(n), int(more or 0), letter])
            before = frames - sum(p[1] for p in polls)
            for p in polls:
                p.append(before)
                before += p[1]
            d["flights"][number] = polls
        elif kind == "end":
            d["ended"] = True
    return d


def why(g):
    """What a gap was spent on; whether the thread ran."""
    top = sorted(g["spent"].items(), key=lambda x: -x[1])
    text = ", ".join(f"{PARTS[k]} {v / 1e3:.2f} ms" for k, v in top if v >= 0.1 * g["us"]) or "?"
    if g["window"] > 0:
        # Seastar's timer thread takes the CPU 2,000 times a second for some us each: only a share of the gap counts
        off = min(g["off"], g["us"])
        if off >= 0.5 * g["us"]:
            how = "slept in a system call" if g["slept"] else "another thread had the CPU"
            text = f"NOT RUNNING {off / 1e3:.2f} ms ({how}; {g['slept']} sleeps, {g['preempted']} preemptions), in: {text}"
        else:
            text += f"; off the CPU {off / 1e3:.2f} ms"
    if g["writes"] or g["reads"]:
        text += f"; {g['writes']} writes {g['wbytes'] >> 10} KiB, {g['reads']} reads {g['rbytes'] >> 10} KiB"
    if g["major"] or g["minor"]:
        text += f"; page faults {g['minor']}+{g['major']}"
    return text


def led_to(d, full, least):
    """The longest time without a poll of <least> us or more that can have led to a ring full at <full>. The clients' crowd
    comes after a pause, not in it: at 80 % load what a pause of P held up is worked off 4 P after its end."""
    found = [g for g in d["gaps"] if g["us"] >= least and g["at"] < full <= g["at"] + (1 + DRAIN) * g["us"]]
    return max(found, key=lambda g: g["us"], default=None)


def name(steps, full):
    """The word for a ring full at <full>, from the times without a poll before it, (start, us) each. A long one that ended
    more than 4 times its length earlier didn't fill the ring by itself: NEITHER, even if the backlog never ended since."""
    near = max((us for at, us in steps if full <= at + (1 + DRAIN) * us), default=0)
    longest = max((us for _, us in steps), default=0)
    if near >= PAUSE_US:
        return "PAUSE"
    return "NEITHER" if longest >= PAUSE_US else "BOTH" if longest >= SHORT_US else "BACKLOG"


def verdict(d, loss, ring):
    """How the ring filled before <loss>: (word, text). The frame beyond the gap came into the ring behind <ring> others:
    what was lost came while the server had taken out all but <ring> of the frames before it, or a little earlier."""
    polls = d["flights"].get(loss["flight"])
    if not polls:
        return "NO HISTORY", "its polls were not kept"
    reopened = next((i for i, p in enumerate(polls) if p[4] + p[1] > loss["frames"] - ring), None)
    if not reopened:
        return "NO HISTORY", "it begins too late"
    # the backlog: back to the last poll that found less than a full burst
    first = reopened
    while first and polls[first - 1][1] == 32:
        first -= 1
    seen = next(i for i, p in enumerate(polls) if p[4] + p[1] > loss["frames"])
    steps = [(polls[i][0] - polls[i - 1][0], i) for i in range(max(1, first), seen + 1) if not polls[i][2]]
    before = [s for s in steps if s[1] <= min(reopened + 2, seen)]
    if not before:
        return "NO HISTORY", "no poll before it"
    longest, i = max(before)
    span = polls[reopened][0] - polls[max(0, first - 1)][0]
    out = polls[reopened][4] - polls[max(0, first - 1)][4]
    over = sum(s for s, _ in before if s >= 100)
    letter = polls[i][3]
    text = (f"ring full at {polls[reopened][0] / 1e6:.6f} s; backlog since {span / 1e3:.2f} ms, {out} frames taken out meanwhile "
            f"({out / span * 1e3 if span else 0:.0f}/ms); longest time without a poll in it {longest / 1e3:.3f} ms"
            f"{' (' + PARTS[LETTERS[letter]] + ')' if letter else ''} at {polls[i - 1][0] / 1e6:.6f} s; "
            f"in gaps over 0.1 ms {over / 1e3:.2f} ms")
    pause = led_to(d, polls[reopened][0], SHORT_US)
    known = [(polls[i - 1][0], s) for s, i in before]
    if pause:
        known.append((pause["at"], pause["us"]))
        text = (f"{pause['us'] / 1e3:.3f} ms without a poll, over {(polls[reopened][0] - pause['at'] - pause['us']) / 1e3:.2f} ms "
                f"before the ring was full: {why(pause)}; {text}")
    return name(known, polls[reopened][0]), text


def ring_full(d, loss, ring):
    """When the ring was full before <loss>, else the loss's own time."""
    polls = d["flights"].get(loss["flight"]) or []
    return next((p[0] for p in polls if p[4] + p[1] > loss["frames"] - ring), loss["at"])


def judged(d, begin, end):
    """The number of the loss that began the episode in the window from <begin> to <end>, or None: the first loss in the
    window, and back from it as long as data beyond a gap came within the second before. Without one in the window, the
    last before it, if its episode goes on into the window."""
    busy = [r["at"] + r["us"] for before, r in zip([dict(beyond=0), *d["rows"]], d["rows"]) if r["beyond"] > before["beyond"]]
    losses = [l["at"] for l in d["losses"]]
    i = next((i for i, t in enumerate(losses) if begin <= t < end), None)
    if i is None:
        i = max((i for i, t in enumerate(losses) if t < begin), default=None)
        if i is None or not any(begin <= t < end for t in busy):
            return None
    while i and any(losses[i] - 1e6 <= t < losses[i] for t in busy):
        i -= 1
    return i


def pauses(d, ring, since, until):
    """The times of 1 ms or more without a poll under load: (those before the first loss that led to none, the one or more
    that led to the first, those after it). Within an episode a loss has no record of its own, so the last aren't judged."""
    long = [g for g in d["gaps"] if g["us"] >= PAUSE_US and since <= g["at"] < until]
    if not d["losses"]:
        return long, [], []
    full = ring_full(d, d["losses"][0], ring)
    before = [g for g in long if g["at"] < full]
    led = [g for g in before if full <= g["at"] + (1 + DRAIN) * g["us"]]
    return [g for g in before if g not in led], led, [g for g in long if g["at"] >= full]


def main():
    a = argparse.ArgumentParser()
    a.add_argument("log")
    a.add_argument("--ring", type=int, default=0)
    a.add_argument("--longest", type=int, default=8)
    a.add_argument("--window", type=float, nargs=2, metavar=("BEGIN", "END"),
                   help="the measured window, Unix seconds by the server's clock: also judge the loss that began its episode")
    a.add_argument("--rows", action="store_true", help="every 100 ms")
    o = a.parse_args()
    d = read(o.log)
    if not d["head"]:
        sys.exit("no rxdiag lines: not the diagnosis version, or the server didn't end by itself")
    h = d["head"]
    ring = o.ring or (int(h["ring"]) if h["ring"] > 0 else 1024)

    def when(us):
        t = datetime.datetime.fromtimestamp(h["begin_unix_ns"] / 1e9 + us / 1e6, datetime.timezone.utc)
        return f"{t:%H:%M:%S}.{t.microsecond // 1000:03d} ({us / 1e6:.3f} s)"
    if not d["ended"]:
        print("INCOMPLETE: the last line is missing")
    measured = {1: "the card's count", 0: "NOT measured by this card", -1: "not an mlx5 port"}[int(h["missed_measured"])]
    rows = d["rows"]
    if rows:
        load = [r for r, before in zip(rows[1:], rows) if r["frames"] - before["frames"] > 1000]
        print(f"traffic {when(rows[0]['at'])} to {when(rows[-1]['at'] + rows[-1]['us'])}"
              + (f"; under load from {when(load[0]['at'])}" if load else ""))
    print(f"ring {ring}; frames lost at the port, whole life: {int(h['missed'])} ({measured})")
    b = d["bursts"]
    print(f"polls {sum(b)}: empty {b[0]}, 1-31 frames {sum(b[1:32])}, full {b[32]}; frames {sum(n * x for n, x in enumerate(b))}")
    # a target without a connection polls the card only with its accept poller, every 10 ms: only rows under load count
    last = rows[-1]["bins"] if rows else [0] * 8
    start = load[0]["bins"] if rows and load else last
    print("times without a poll, ms, under load: " + ("  ".join(f"{n}: {y - x:.0f}" for n, x, y in zip(BINS, start, last) if y > x) or "none over 0.1")
          + "   (whole life: " + "  ".join(f"{n}: {x}" for n, x in zip(BINS, d["bins"]) if x) + ")")
    print("backlogs (full bursts on end), frames: " + "  ".join(
        f"{32 << (i - 1)}{'' if i == 1 else '+'}: {x}" for i, x in enumerate(d["backlogs"]) if x))
    print("TCP " + " ".join(d["tcp"]) + "   kept " + " ".join(d["kept"]))

    whole = {}  # a backlog longer than its row is in several: its last state counts
    for r in rows:
        if r["blog"][2] > whole.get(r["blog"][0], (0, 0, 0))[2]:
            whole[r["blog"][0]] = r["blog"]
    events = []
    seen, longest = set(), []
    for g in d["gaps"] + [r["longest"] for r in rows]:
        if g["us"] > 0 and g["at"] not in seen:
            seen.add(g["at"])
            longest.append(g)
    longest.sort(key=lambda g: -g["us"])
    first = d["losses"][0]["at"] if d["losses"] else float("inf")
    print(f"\nLONGEST TIMES WITHOUT A POLL{' before the first loss' if d['losses'] else ''}")
    for g in [g for g in longest if g["at"] <= first][:o.longest]:
        ring_text = f"; {g['waiting']} frames in the ring after it" if g["waiting"] >= 0 else ""
        print(f"  {when(g['at'])} {g['us'] / 1e3:7.3f} ms: {why(g)}{ring_text}")
    if d["stats"]:
        s = sorted(d["stats"], key=lambda x: -x[1])
        mean = sum(x[1] for x in s) / len(s)
        print(f"\nTHE PORT'S COUNTERS, read by the stack every 2 s: {len(s)} times, mean {mean:.1f} us, longest "
              + ", ".join(f"{x[1]:.1f} us at {when(x[0])}" for x in s[:3]))
        for (t0, _, m0), (t1, _, m1) in zip(d["stats"], d["stats"][1:]):
            if m1 > m0:
                print(f"  first frames lost by the port's count between {when(t0)} and {when(t1)}: {m1 - m0}")
                break
    if rows and load:
        since, until = load[0]["at"], load[-1]["at"] + load[-1]["us"]
        none, led, after = pauses(d, ring, since, until)
        clean = (min(until, first) - since) / 1e6
        print(f"\nPAUSES of 1 ms or more under load: {len(none)} without a loss after them, {len(led)} that led to the first loss, "
              f"in {clean:.1f} s before the first loss{'' if d['losses'] else ' (there was none)'}; {len(after)} after it (not judged)")
        parts = {}
        for g in none:
            parts.setdefault(PARTS[max(g["spent"], key=g["spent"].get)], []).append(g)
        for part, gaps in sorted(parts.items(), key=lambda x: -len(x[1])):
            print(f"  without a loss, {part}: {len(gaps)}, longest {max(g['us'] for g in gaps) / 1e3:.3f} ms, "
                  f"most frames in the ring after one {max(g['waiting'] for g in gaps)} of {ring}")
    print("\nLONGEST BACKLOGS")
    for t, us, n in sorted(whole.values(), key=lambda x: -x[2])[:o.longest]:
        print(f"  {when(t)} {us / 1e3:7.3f} ms, {n} frames ({n / us * 1e3 if us else 0:.0f}/ms){'  after the first loss' if t > first else ''}")
    print("\nLOSSES (first segment beyond a gap after 0.1 s without one)")
    for i, l in enumerate(d["losses"][:12]):
        word, text = verdict(d, l, ring)
        print(f"  {i + 1}. {when(l['at'])} client port {l['port']}, {l['distance']} bytes missing or late: {word}: {text}")
        events.append((l["at"], f"loss {i + 1}: {word}"))
    if len(d["losses"]) > 12:
        print(f"  ... {len(d['losses'])} in all")
    if not d["losses"]:
        print("  none")
    if d["losses"]:
        events += [(g["at"], f"{g['us'] / 1e3:.3f} ms without a poll: {why(g)}") for g in longest
                   if g["us"] >= SHORT_US and first - 5e6 <= g["at"] <= first + 1e5]
        events += [(t, f"backlog of {n} frames, {us / 1e3:.2f} ms") for t, us, n in whole.values()
                   if n >= 512 and first - 1e5 <= t <= first + 1e5]
        events += [(t, f"port's counters read, {us:.1f} us, lost so far {m}") for t, us, m in d["stats"]
                   if first - 5e6 <= t <= first + 5e6]
        print("\nIN ORDER, around the first loss")
        for t, text in sorted(events)[:60]:
            print(f"  {when(t)} {(t - first) / 1e3:+10.2f} ms  {text}")
        word, _ = verdict(d, d["losses"][0], ring)
        print(f"\nANSWER: the first loss came with a {word}")
        # how often a loss that has nothing to do with them would come so soon after a pause
        since = load[0]["at"] if rows and load else 0.0
        near = sum((1 + DRAIN) * g["us"] for g in d["gaps"] if g["us"] >= SHORT_US and since <= g["at"] < first)
        if first > since:
            print(f"by chance a loss at any moment before it would have been called PAUSE or BOTH in {min(1, near / (first - since)):.1%}")
        if int(d["kept"][1].split("/")[0].split("=")[1]) > int(d["kept"][1].split("/")[1]):
            print("CAUTION: more long gaps than were kept")
        if o.window:
            begin, end = (x * 1e6 - h["begin_unix_ns"] / 1e3 for x in o.window)
            i = judged(d, begin, end)
            if i is None:
                print("WINDOW: no frame with data was lost in it")
            else:
                l = d["losses"][i]
                print(f"WINDOW: loss {i + 1}, {(l['at'] - begin) / 1e6:+.3f} s from its beginning, began the episode in it: {verdict(d, l, ring)[0]}")
    else:
        print("\nANSWER: no frame with data was lost")
    if o.rows:
        print("\n100 ms from           frames/ms  full%  empty%  beyond  resent  timeouts  longest gap ms  backlog  CPU %: " + " ".join(NAMES))
        zero = dict(frames=0, polls=0, empty=0, full=0, beyond=0, resent=0, timeouts=0, spent=dict.fromkeys(NAMES, 0))
        for before, r in zip([zero, *rows], rows):
            n, ms = (lambda k: r[k] - before[k]), r["us"] / 1e3
            print(f"{when(r['at'])} {n('frames') / ms:8.0f} {100 * n('full') / n('polls'):6.1f} {100 * n('empty') / n('polls'):6.1f} "
                  f"{n('beyond'):7.0f} {n('resent'):6.0f} {n('timeouts'):6.0f} {r['longest']['us'] / 1e3:10.3f} {r['blog'][2]:10d}   "
                  + " ".join(f"{100 * (r['spent'][k] - before['spent'][k]) / r['us']:.0f}" for k in NAMES))


main()

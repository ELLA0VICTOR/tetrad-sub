#!/usr/bin/env python3
"""E3/E4/E5/E54 black-box oracle for the pure planner (examiner-owned, written from spec §1/§10).

Generates random states consistent with §1 rule 2 (exposures = every deployment/advisory pair
whose running version lies inside a range), including adversarial shapes: ranges with no
closer, closers older than running, unreleased advisory packages, numeric version order
(1.10.0 vs 1.9.0), null bounds, slots 0..over-supply, deployments outside windows.
Checks each plan against rules 3 and 4 by brute force and that output is deterministic.

Usage: python planner_fuzz.py STAGE1_DIR [cases] [seed0]
"""
import random
import sys

sys.path.insert(0, sys.argv[1])
from planner import make_plan  # noqa: E402

CASES = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
SEED0 = int(sys.argv[3]) if len(sys.argv) > 3 else 990001


def V(t):
    return tuple(int(x) for x in t.split("."))


def inside(v, ranges):
    return any((r["introduced"] is None or V(v) >= V(r["introduced"])) and
               (r["fixed"] is None or V(v) < V(r["fixed"])) for r in ranges)


def fixby(o, s):
    return o + (7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180)


def state(rng):
    npk = rng.randint(1, 5)
    pk = [f"p{i}" for i in range(npk)]
    pool = ["0.0.0", "0.0.1", "1.2.0", "1.9.0", "1.10.0", "1.10.1", "2.0.0", "10.0.0",
            "999999999.0.0"]
    releases = {p: sorted(rng.sample(pool, rng.randint(1, len(pool))), key=V) for p in pk}
    advisories = {}
    for i in range(rng.randint(0, 12)):
        p = rng.choice(pk + ["unreleased"])
        ranges = []
        for _ in range(rng.randint(1, 4)):
            a, b = sorted(rng.sample(pool, 2), key=V)
            kind = rng.random()
            ranges.append({"introduced": None if kind < .2 else a,
                           "fixed": None if .2 <= kind < .35 else b})
        ex = rng.choice([None, None, 0, 5, 50])
        advisories[f"A{rng.randint(0, 99):02d}x{i}"] = {
            "package": p, "ranges": ranges, "severity": rng.randint(0, 100),
            "likelihood": rng.randint(0, 1000), "published_day": rng.randint(0, 20),
            "exploited_day": ex}
    day = rng.randint(0, 60)
    deployments = {}
    for i in range(rng.randint(1, 8)):
        pkgs = {p: rng.choice(releases[p]) for p in pk if rng.random() < .7}
        deployments[f"d{rng.choice('ABab0_.:-')}{i}"] = {
            "criticality": rng.randint(1, 5),
            "windows": rng.sample(range(7), rng.randint(1, 7)), "packages": pkgs}
    exposures = []
    for d, dep in deployments.items():
        for a, adv in advisories.items():
            v = dep["packages"].get(adv["package"])
            if v is not None and inside(v, adv["ranges"]):
                o = rng.randint(0, day)
                exposures.append({"deployment_id": d, "advisory_id": a, "package": adv["package"],
                                  "version": v, "opened_day": o,
                                  "fix_by": fixby(o, adv["severity"])})
    total_closable = rng.randint(0, 40)
    slots = rng.choice([0, 1, 2, 3, total_closable, 1000])
    return day, slots, deployments, releases, advisories, exposures


def check(args):
    day, slots, deps, rels, advs, exps = args
    plan = make_plan(*args)
    again = make_plan(*args)
    if plan != again:
        return "not deterministic"
    if len(plan) > slots:
        return f"{len(plan)} upgrades > slots {slots}"
    seen = set()
    for u in plan:
        if set(u) != {"deployment_id", "package", "version"}:
            return f"bad upgrade shape {u}"
        d, p, v = u["deployment_id"], u["package"], u["version"]
        if d not in deps:
            return f"unknown deployment {u}"
        if day % 7 not in deps[d]["windows"]:
            return f"outside window {u}"
        run = deps[d]["packages"].get(p)
        if run is None:
            return f"package not run {u}"
        if v not in rels.get(p, ()) or not V(v) > V(run):
            return f"not a released newer version {u} running {run}"
        if (d, p) in seen:
            return f"twice {u}"
        seen.add((d, p))
    if len(plan) < slots:
        for e in exps:
            d, p = e["deployment_id"], e["package"]
            if (d, p) in seen or day % 7 not in deps[d]["windows"]:
                continue
            run = deps[d]["packages"][p]
            for v in rels[p]:
                if V(v) > V(run) and not inside(v, advs[e["advisory_id"]]["ranges"]):
                    return f"underfilled {len(plan)}/{slots}: {d} {p} -> {v} closes {e['advisory_id']}"
    return None


bad = 0
for i in range(CASES):
    rng = random.Random(SEED0 + i)
    args = state(rng)
    try:
        err = check(args)
    except Exception as ex:  # noqa: BLE001
        err = f"raised {type(ex).__name__}: {ex}"
    if err:
        bad += 1
        if bad <= 5:
            print(f"FAIL seed {SEED0 + i}: {err}")
print(f"planner_fuzz: {CASES - bad}/{CASES} cases pass (seeds {SEED0}..{SEED0 + CASES - 1})")
sys.exit(1 if bad else 0)

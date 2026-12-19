#!/usr/bin/env python3
"""Examiner black-box checks for exposure stage 3 (T1-T22 API side), written from
challenges/exposure/spec/stage-3.md before reading the implementation.

Usage: python3 probe3.py BASE_URL [--only a,b] [--skip a] [--restart-cmd CMD] [--seed N]
Prints PASS|FAIL <T-line> <what>. Exit 0 only when all pass and no reply took more than
half its limit.
"""
from __future__ import annotations

import argparse
import os
import random
import subprocess
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "s2"))
sys.path.insert(0, HERE)

import lib  # noqa: E402
from lib import FEED, OPS, SCANNER, Api, check, expect, fleet, team_tok, same  # noqa: E402
import vers as V  # noqa: E402
from model3 import Model3, oracle_plan3, starting_policy3, slot_cost  # noqa: E402

A: Api = None
ARGS = None
R = lambda i, f: {"introduced": i, "fixed": f}  # noqa: E731


def req(p, i=None, f=None):
    return {"package": p, "range": R(i, f)}


def rel(eco, pkg, ver, day=0, requires=None, **kw):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    if requires is not None:
        b["requires"] = requires
    return A.post("/releases", b, FEED, **kw)


def adv(aid, eco, pkg, ranges, sev=50, lik=100, day=0, **kw):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev,
         "likelihood": lik, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return A.post("/advisories", b, FEED, **kw)


def scan(dep, day, pk, **kw):
    ents = []
    for e, p, v in pk:
        x = {"package": p, "version": v}
        if e is not None:
            x["ecosystem"] = e
        ents.append(x)
    return A.post(f"/deployments/{dep}/scans", {"day": day, "packages": ents}, SCANNER, **kw)


def plan(day, slots):
    return A.post("/plans", {"day": day, "slots": slots}, OPS)


def must(r, status=(200, 201, 204)):
    if r.status not in (status if isinstance(status, tuple) else (status,)):
        raise RuntimeError(f"setup refused: {r!r}")
    return r


def must_reset(body=None):
    must(A.reset(body or fleet()), 204)


def exposures(extra="", token=OPS):
    ex, err = lib.all_exposures(A, token=token, extra=extra)
    return ex if err is None else ("ERR", err)


def vias(extra=""):
    ex = exposures(extra)
    if isinstance(ex, tuple):
        return ex
    return {(e["deployment_id"], e["advisory_id"]): e.get("via", "(missing)") for e in ex}


# ============================================================ T1-T5 requires on releases
def sec_requires():
    must_reset()
    r = rel("wren", "app", "2.1.0", 3, [req("libz", "1.2.0", "2.0.0")])
    expect("T1", "release with requires accepted", r, 201)
    check("T5", "release record shows requires as given",
          same(r.json, {"release": {"ecosystem": "wren", "package": "app", "version": "2.1.0",
                                    "day": 3, "requires": [req("libz", "1.2.0", "2.0.0")]}}), r)
    r = rel("wren", "libz", "1.0.0", 3)
    expect("T2", "release without requires accepted", r, 201)
    check("T5", "release without requires shows requires []",
          isinstance(r.json, dict) and r.json.get("release", {}).get("requires") == [], r)
    r = rel(None, "plainpkg", "1.0.0", 3, [])
    check("T5", "plain release with requires [] shows []", r.status == 201 and
          r.json["release"].get("requires") == [] and r.json["release"].get("ecosystem") == "plain", r)
    # T4: names need not exist; 10 accepted, 11 refused
    ten = [req(f"dep{i}") for i in range(10)]
    r = rel("wren", "ten", "1.0.0", 3, ten)
    expect("T4", "10 requirements on unreleased packages accepted", r, 201)
    check("T5", "all 10 shown", r.status == 201 and len(r.json["release"]["requires"]) == 10, r)
    expect("T1", "11 requirements -> 422", rel("wren", "eleven", "1.0.0", 3,
                                                [req(f"dep{i}") for i in range(11)]),
           422, "validation_failed")
    bad = [
        ("requires not a list", {"package": "libz"}),
        ("requires a string", "libz"),
        ("entry not an object", ["libz"]),
        ("entry missing range", [{"package": "libz"}]),
        ("entry missing package", [{"range": R(None, None)}]),
        ("entry extra field", [{"package": "libz", "range": R(None, None), "x": 1}]),
        ("range extra field", [{"package": "libz", "range": {"introduced": None, "fixed": None,
                                                            "y": 1}}]),
        ("range missing fixed", [{"package": "libz", "range": {"introduced": None}}]),
        ("range not object", [{"package": "libz", "range": ["1.0.0", None]}]),
        ("bad package name", [req("Libz")]),
        ("package name too long", [req("a" * 65)]),
        ("package not a string", [{"package": 7, "range": R(None, None)}]),
        ("bound not a wren version", [req("libz", "1.0", None)]),
        ("bound heron-only text in wren", [req("libz", None, "2.0rc1")]),
        ("introduced == fixed", [req("libz", "1.0.0", "1.0.0")]),
        ("introduced newer than fixed", [req("libz", "2.0.0", "1.0.0")]),
        ("introduced same version as fixed (build metadata)", [req("libz", "1.0.0", "1.0.0+b7")]),
        ("bound number", [req("libz", 1, None)]),
        ("self requirement", [req("app")]),
        ("duplicate package", [req("libz", "1.0.0", None), req("libz", None, "3.0.0")]),
        ("requires null", None),
    ]
    for i, (what, value) in enumerate(bad):
        b = {"ecosystem": "wren", "package": "app", "version": f"3.{i}.0", "day": 3,
             "requires": value}
        r = A.post("/releases", b, FEED)
        rid = "T3" if what in ("self requirement", "duplicate package") else \
            "T2" if "bound" in what or "introduced" in what else "T1"
        if what == "requires null":
            check("T1", "requires null -> 422 or treated as none (note)",
                  r.status in (201, 422), r)
            continue
        expect(rid, f"invalid requires: {what} -> 422", r, 422, "validation_failed")
    # ecosystem order for bounds
    r = rel("wren", "ord", "1.0.0", 3, [req("libz", "1.0.0-rc.1", "1.0.0")])
    expect("T2", "wren pre-release bound older than release accepted", r, 201)
    r = rel("heron", "hp", "1.0", 3, [req("hlib", "1.0.dev0", "1.0a1")])
    expect("T2", "heron .dev older than a: accepted", r, 201)
    expect("T2", "heron reversed bounds refused", rel("heron", "hp", "1.1", 3,
                                                       [req("hlib", "1.0a1", "1.0.dev0")]),
           422, "validation_failed")
    r = rel("crane", "cp", "1.0", 3, [req("clib", "1.0~rc1", "1.0")])
    expect("T2", "crane ~ older bound accepted", r, 201)
    check("T5", "bounds kept as written", r.status == 201 and
          r.json["release"]["requires"] == [req("clib", "1.0~rc1", "1.0")], r)
    expect("T2", "crane reversed bounds refused", rel("crane", "cp", "1.1", 3,
                                                       [req("clib", "1.0", "1.0~rc1")]),
           422, "validation_failed")
    expect("T2", "plain bound wren text refused", rel(None, "pp", "1.0.0", 3,
                                                       [req("x", "1.0.0-rc.1", None)]),
           422, "validation_failed")
    r = rel("wren", "nul", "1.0.0", 3, [req("libz", None, None)])
    expect("T2", "both bounds null accepted", r, 201)
    # the same name in another ecosystem is not the release's own package
    r = rel("crane", "app", "1.0", 3, [req("libz", None, None)])
    expect("T3", "crane app (other ecosystem than wren app) accepted", r, 201)
    # check order: body before already_released, already_released still works
    expect("T1", "invalid requires on already-released version -> 422 (body before state)",
           rel("wren", "app", "2.1.0", 3, [req("app")]), 422, "validation_failed")
    expect("T1", "duplicate release with valid requires -> 409 already_released",
           rel("wren", "app", "2.1.0", 3, [req("libz")]), 409, "already_released")
    expect("T1", "stale day with requires -> 409 stale_time",
           rel("wren", "app", "9.0.0", 1, [req("libz")]), 409, "stale_time")
    # retries
    k = lib.key()
    b = {"ecosystem": "wren", "package": "retry", "version": "1.0.0", "day": 3,
         "requires": [req("libz", "1.0.0", None)]}
    r1 = A.post("/releases", b, FEED, idem=k)
    r2 = A.post("/releases", b, FEED, idem=k)
    check("T22", "retry with requires returns first response exactly",
          r1.status == 201 and r2.status == 201 and r1.json == r2.json, (r1, r2))
    b2 = dict(b, requires=[req("libz", "1.1.0", None)])
    expect("T22", "same key, different requires -> 409 idempotency_key_reuse",
           A.post("/releases", b2, FEED, idem=k), 409, "idempotency_key_reuse")
    b3 = dict(b)
    b3.pop("requires")
    k3 = lib.key()
    r = A.post("/releases", dict(b, version="1.0.1", requires=[]), FEED, idem=k3)
    r2 = A.post("/releases", dict(b3, version="1.0.1"), FEED, idem=k3)
    check("T22", "same key: requires [] vs absent is a different body or same (note)",
          r2.status in (201, 409), (r, r2))


# ============================================================ T6-T8 via
def sec_via():
    must_reset(fleet([("dp1", "ta", 3, [0]), ("dp2", "tb", 5, [0, 3]),
                      ("dp3", "ta", 1, [0, 1, 2, 3, 4, 5, 6]), ("dp4", "ta", 2, [0])]))
    W = "wren"
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        must(rel(W, "libz", v))
    must(rel(W, "api", "1.0.0", 0, [req("libz", "1.0.0", "2.0.0")]))
    must(rel(W, "worker", "1.0.0", 0, [req("libz", "1.0.0", None)]))
    must(rel(W, "mid", "1.0.0", 0, [req("libz")]))
    must(rel(W, "app", "1.0.0", 0, [req("mid")]))
    must(rel(W, "cyca", "1.0.0", 0, [req("cycb")]))
    must(rel(W, "cycb", "1.0.0", 0, [req("cyca")]))
    must(rel(W, "top", "1.0.0", 0, [req("cyca")]))
    must(rel(W, "lone", "1.0.0"))
    must(rel(W, "wide", "1.0.0", 0, [req("libz", "5.0.0", None)]))   # never holds
    must(rel("crane", "libz", "1.0"))
    must(rel("crane", "capi", "1.0", 0, [req("libz")]))              # crane/libz
    must(adv("AZ", W, "libz", [R(None, "1.1.0")], 80))
    must(adv("AA", W, "api", [R(None, "9.0.0")], 60))
    must(adv("AC", W, "cyca", [R(None, None)], 60))
    must(adv("AL", W, "lone", [R(None, None)], 60))
    must(adv("CZ", "crane", "libz", [R(None, None)], 60))
    must(adv("AM", W, "mid", [R(None, None)], 60))
    must(scan("dp1", 0, [(W, "api", "1.0.0"), (W, "worker", "1.0.0"), (W, "libz", "1.0.0")]))
    must(scan("dp2", 0, [(W, "app", "1.0.0"), (W, "mid", "1.0.0"), (W, "libz", "1.0.0+b9")]))
    must(scan("dp3", 0, [(W, "cyca", "1.0.0"), (W, "cycb", "1.0.0"), (W, "lone", "1.0.0")]))
    v = vias()
    check("T8", "libz via both clients, in package order", v.get(("dp1", "AZ")) == ["api", "worker"], v)
    check("T8", "top-level package lists itself", v.get(("dp1", "AA")) == ["api"], v)
    check("T8", "chain app->mid->libz: via [app] only (mid not top-level)",
          v.get(("dp2", "AZ")) == ["app"] and v.get(("dp2", "AM")) == ["app"], v)
    check("T8", "cycle with no top-level: via []", v.get(("dp3", "AC")) == [], v)
    check("T8", "lone package is its own top-level", v.get(("dp3", "AL")) == ["lone"], v)
    # dp3 again with a top-level package into the cycle
    must(scan("dp3", 1, [(W, "cyca", "1.0.0"), (W, "cycb", "1.0.0"), (W, "top", "1.0.0")]))
    v = vias()
    check("T8", "top -> cycle: via [top]", v.get(("dp3", "AC")) == ["top"], v)
    check("T8", "exposure closed by scan disappears", ("dp3", "AL") not in v, v)
    # T6: requires is what the release lists, whether it holds or not
    must(scan("dp1", 1, [(W, "wide", "1.0.0"), (W, "libz", "1.0.0")]))
    v = vias()
    check("T6", "a requirement that does not hold still makes libz required (via [wide])",
          v.get(("dp1", "AZ")) == ["wide"], v)
    check("T8", "via recomputed after scan (api gone)", ("dp1", "AA") not in v, v)
    # other ecosystem: wren requirement does not reach crane/libz
    must(scan("dp1", 2, [(W, "api", "1.0.0"), ("crane", "libz", "1.0"), ("crane", "capi", "1.0")]))
    v = vias()
    check("T8", "crane libz reached by crane capi only (wren api's libz is wren)",
          v.get(("dp1", "CZ")) == ["capi"], v)
    check("T8", "api top-level, required package absent", v.get(("dp1", "AA")) == ["api"], v)
    # filters / team view keep via
    ex = exposures("&deployment_id=dp2")
    check("T8", "via present with deployment_id filter",
          not isinstance(ex, tuple) and all(e.get("via") == ["app"] for e in ex) and ex, ex)
    ex = exposures("&ecosystem=crane")
    check("T8", "via present with ecosystem filter",
          not isinstance(ex, tuple) and [e.get("via") for e in ex] == [["capi"]], ex)
    ex = exposures(token=team_tok("tb"))
    check("T8", "via present for a team",
          not isinstance(ex, tuple) and ex and all(e["deployment_id"] == "dp2" and
                                                   e.get("via") == ["app"] for e in ex), ex)
    # requirements apply to the same version written differently (libz 1.0.0+b9 above);
    # and a deployment running api 1.0.0+meta uses the requires of api 1.0.0
    must(scan("dp4", 2, [(W, "api", "1.0.0+meta"), (W, "libz", "1.1.0")]))
    must(adv("AZ2", W, "libz", [R("1.1.0", "1.2.0")], 40, day=2))
    v = vias()
    check("T6", "api written as 1.0.0+meta requires libz (same version)",
          v.get(("dp4", "AZ2")) == ["api"], v)
    # a later release of a requiring package that is not run changes nothing
    must(rel(W, "api", "2.0.0", 2, [req("lone")]))
    v2 = vias()
    check("T8", "a new release does not change via", v2.get(("dp4", "AZ2")) == ["api"], v2)


# ============================================================ T9-T11 plans
def example_setup(eco=None, extra_slots=None):
    """The spec example (libz/api/worker) on dp3 (windows every day)."""
    must_reset()
    e = eco
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        must(rel(e, "libz", v))
    must(rel(e, "api", "1.0.0", 0, [req("libz", None, "1.1.0")]))
    must(rel(e, "worker", "1.0.0", 0, [req("libz", None, "1.1.0")]))
    must(rel(e, "api", "2.0.0", 0, [req("libz", "1.1.0", None)]))
    must(rel(e, "worker", "2.0.0", 0, [req("libz", "1.1.0", "2.0.0")]))
    must(adv("A1", e, "libz", [R(None, "1.1.0")], 80))
    must(scan("dp3", 0, [(e, "api", "1.0.0"), (e, "libz", "1.0.0"), (e, "worker", "1.0.0")]))


def model_from_state(deps=None):
    """Build the model by replaying is impossible black-box; tests build it alongside."""
    raise NotImplementedError


def ups_of(r):
    return {(u["deployment_id"], u.get("ecosystem"), u["package"], u["version"])
            for u in r.json["plan"]["upgrades"]} if r.status == 201 else None


def sec_plans():
    for eco in (None, "wren"):
        e = eco or "plain"
        for slots, day in ((3, 0), (5, 1), (2, 2)):
            example_setup(eco)
            if day:
                # advance the day without changing state relevant to dp3's plan
                must(A.post("/deployments/dp1/changes", {"day": day, "criticality": 3}, OPS))
            r = plan(day, slots)
            u = ups_of(r)
            want = {("dp3", e, "api", "2.0.0"), ("dp3", e, "worker", "2.0.0"),
                    ("dp3", e, "libz", "1.1.0")}
            if slots >= 3:
                check("T11", f"{e} example, {slots} slots: the three-upgrade set closes A1",
                      u == want, r)
            else:
                check("T11", f"{e} example, 2 slots: no closing set fits; empty plan "
                      "(any single/pair upgrade breaks a requirement)", u == set(), r)
            check("T9", f"{e} example ({slots} slots): libz 2.0.0 never planned",
                  u is not None and ("dp3", e, "libz", "2.0.0") not in u, r)
    # sample: libz 2.0.0 outside api's range -> libz 1.1.0
    must_reset()
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        must(rel("wren", "libz", v))
    must(rel("wren", "api", "1.0.0", 0, [req("libz", "1.0.0", "2.0.0")]))
    must(adv("A1", "wren", "libz", [R(None, "1.1.0")], 80))
    must(scan("dp3", 0, [("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")]))
    r = plan(0, 1)
    check("T9", "requirement on upgraded package: libz -> 1.1.0 (not 2.0.0)",
          ups_of(r) == {("dp3", "wren", "libz", "1.1.0")}, r)
    # requirement OF upgraded package needing a package not run -> not allowed
    must_reset()
    must(rel("wren", "libz", "1.0.0"))
    must(rel("wren", "libz", "1.1.0", 0, [req("helper", "1.0.0", None)]))
    must(rel("wren", "libz", "1.2.0"))
    must(rel("wren", "helper", "1.0.0"))
    must(adv("A1", "wren", "libz", [R(None, "1.1.0")], 80))
    must(scan("dp3", 0, [("wren", "libz", "1.0.0")]))
    r = plan(0, 5)
    check("T9", "1.1.0 requires helper not run: plan moves libz to 1.2.0 instead",
          ups_of(r) == {("dp3", "wren", "libz", "1.2.0")}, r)
    # already-broken requirement between packages not upgraded does not block
    must_reset()
    for v in ("1.0.0", "1.1.0"):
        must(rel("wren", "libz", v))
    must(rel("wren", "y", "1.0.0"))
    must(rel("wren", "x", "1.0.0", 0, [req("y", "2.0.0", None)]))
    must(adv("A1", "wren", "libz", [R(None, "1.1.0")], 80))
    must(scan("dp3", 0, [("wren", "libz", "1.0.0"), ("wren", "x", "1.0.0"), ("wren", "y", "1.0.0")]))
    r = plan(0, 1)
    check("T9", "a broken requirement between packages not upgraded does not block (rule 4)",
          ups_of(r) == {("dp3", "wren", "libz", "1.1.0")}, r)
    # a set across two deployments shares slots (wren): two deployments, 3 slots total
    example_setup("wren")
    must(scan("dp1", 0, [("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0"),
                         ("wren", "worker", "1.0.0")]))
    r = plan(0, 3)
    u = ups_of(r)
    touched = {x[0] for x in u} if u else set()
    check("T10", "wren: 3 slots: every touched deployment gets the whole set, at least one",
          u is not None and touched and all(
              {x[2] for x in u if x[0] == t} == {"api", "worker", "libz"} for t in touched), r)
    if u is not None and touched != {"dp1", "dp3"}:
        print("NOTE wren shared-slot set used on one deployment only (legal, weaker):", u)
    # plain: 3 slots fit only one deployment's set; 6 fit both
    example_setup(None)
    must(scan("dp1", 0, [(None, "api", "1.0.0"), (None, "libz", "1.0.0"),
                         (None, "worker", "1.0.0")]))
    r = plan(0, 4)
    u = ups_of(r)
    check("T10", "plain: 4 slots fit one 3-upgrade set (only one deployment's)",
          u is not None and len(u) == 3 and len({x[0] for x in u}) == 1, r)
    # frozen deployment / yanked release inside a set
    example_setup("wren")
    must(A.post("/yanks", {"ecosystem": "wren", "package": "worker", "version": "2.0.0",
                           "day": 0}, FEED))
    r = plan(0, 10)
    check("T10", "yanked worker 2.0.0: no set closes; plan touches nothing breaking",
          ups_of(r) is not None and not any(x[2] == "libz" for x in ups_of(r)), r)


# ============================================================ T9/T10/T11/T20 fuzz
def sec_fuzz():
    rng = random.Random(ARGS.seed)
    rounds = ARGS.rounds
    bad = 0
    policy_diff = 0
    for rnd in range(rounds):
        deps = [(f"f{i}", "ta" if i % 2 else "tb", rng.randint(1, 5),
                 sorted(rng.sample(range(7), rng.randint(1, 3)))) for i in range(6)]
        must_reset(fleet(deps))
        st = Model3(deps)
        ecos = ["wren", "plain", "heron"]
        pk = [(rng.choice(ecos), f"p{i}") for i in range(7)]
        vers_of = {}
        day = 0
        for e, p in pk:
            n = rng.randint(2, 4)
            if e == "heron":
                vs = [f"{k}.0" for k in range(1, n + 1)]
            else:
                vs = [f"{k}.0.0" for k in range(1, n + 1)]
            vers_of[(e, p)] = vs
        # requirements only point to lower-index packages of the same ecosystem
        for i, (e, p) in enumerate(pk):
            for v in vers_of[(e, p)]:
                peers = [q for (f, q) in pk[:i] if f == e]
                reqs = []
                for q in rng.sample(peers, min(len(peers), rng.randint(0, 2))):
                    qv = vers_of[(e, q)]
                    lo = rng.choice([None] + qv)
                    hi = rng.choice([None] + [x for x in qv if lo is None or V.cmp(e, x, lo) > 0])
                    reqs.append(req(q, lo, hi))
                r = rel(e, p, v, 0, reqs)
                res = st.release3(e, p, v, 0, reqs, r)
                if res is not True:
                    check("T5", "fuzz release", False, res)
        advn = 0
        for d in range(0, 6):
            for _ in range(rng.randint(1, 3)):
                e, p = rng.choice(pk)
                vs = vers_of[(e, p)]
                cut = rng.choice(vs[1:])
                aid = f"A{advn}"
                advn += 1
                sev = rng.choice([30, 60, 80, 95])
                r = adv(aid, e, p, [R(None, cut)], sev, 100, d)
                st._req_day = d
                st.advisory(aid, e, p, [R(None, cut)], sev, d, r)
            for dep, *_ in deps:
                if rng.random() < 0.5:
                    run = {}
                    for e, p in rng.sample(pk, rng.randint(2, 5)):
                        run[(e, p)] = rng.choice(vers_of[(e, p)][:-1])
                    r = scan(dep, d, [(e, p, v) for (e, p), v in run.items()])
                    st.scan(dep, run, d, r)
            if rng.random() < 0.3:
                e, p = rng.choice(pk)
                v = rng.choice(vers_of[(e, p)])
                r = A.post("/yanks", {"ecosystem": e, "package": p, "version": v, "day": d}, FEED)
                st.yank(e, p, v, d, r)
            slots = rng.choice([0, 1, 2, 3, 4, 6, 10])
            pol = starting_policy3(st, d, slots)
            r = plan(d, slots)
            ok = st.plan(d, r)
            if ok is not True:
                check("T10", "fuzz plan status", False, ok)
                bad += 1
                continue
            probs = oracle_plan3(r.json["plan"], d, slots, st)
            if probs:
                bad += 1
                check("T9/T10", f"fuzz round {rnd} day {d} slots {slots}", False,
                      f"{probs[:3]} plan={r.json['plan']['upgrades']}")
            # policy sanity: examiner policy obeys the oracle too
            pp = {"day": d, "slots": slots, "upgrades": [
                {"deployment_id": x, "ecosystem": e, "package": p, "version": v}
                for x, e, p, v in pol]}
            if ARGS.policy:
                got_set = {(u["deployment_id"], u["ecosystem"], u["package"],
                            st.released_as(u["ecosystem"], u["package"], u["version"]))
                           for u in r.json["plan"]["upgrades"]}
                if got_set != set(pol):
                    policy_diff += 1
                    print(f"POLICYDIFF round {rnd} day {d} slots {slots}: service-only "
                          f"{sorted(got_set - set(pol))} examiner-only {sorted(set(pol) - got_set)}")
            pprobs = oracle_plan3(pp, d, slots, st)
            if pprobs:
                policy_diff += 1
                print("NOTE examiner T20 policy violates oracle:", pprobs[:2])
            # check as_of on this fuzz world each day
            for q in sorted({0, d // 2, d}):
                got = exposures(f"&as_of={q}")
                want = st.exposure_list_at(q)
                if got != want:
                    bad += 1
                    check("T13/T14", f"fuzz as_of={q} at day {d}", False,
                          f"got {got if isinstance(got, tuple) else [g for g in got if g not in want][:2]}"
                          f" want-missing {[w for w in want if isinstance(got, tuple) or w not in got][:2]}")
                rs = A.get(f"/summary?as_of={q}")
                if rs.json != st.summary_at(q):
                    bad += 1
                    check("T15", f"fuzz summary as_of={q} at day {d}", False,
                          f"{rs!r} want {st.summary_at(q)}")
                dep = rng.choice(deps)[0]
                rd = A.get(f"/deployments/{dep}?as_of={q}")
                try:
                    wantd = st.deployment_at(dep, q)
                except KeyError:
                    wantd = None
                if wantd is not None and (rd.status != 200 or rd.json.get("deployment") != wantd):
                    bad += 1
                    check("T17", f"fuzz deployment {dep} as_of={q} at day {d}", False,
                          f"{rd!r} want {wantd}")
            cur = exposures()
            if cur != st.exposure_list():
                bad += 1
                check("T8", f"fuzz current exposures/via day {d}", False,
                      [g for g in cur if g not in st.exposure_list()][:2] if not isinstance(cur, tuple) else cur)
    check("T9/T10/T13", f"fuzz: {rounds} rounds x 6 days of plans + as_of reads agree with oracle",
          bad == 0, f"{bad} mismatches")
    if policy_diff:
        print(f"NOTE examiner policy oracle mismatches: {policy_diff}")


# ============================================================ T12-T17 as_of
def sec_asof():
    must_reset()
    W = "wren"
    must(rel(W, "libz", "1.0.0"))
    must(rel(W, "libz", "1.1.0"))
    must(rel(W, "api", "1.0.0", 0, [req("libz")]))
    must(rel(W, "api", "2.0.0", 0, []))
    r = A.get("/summary?as_of=0")
    check("T15", "as_of=0 on day 0: summary day 0, nothing open",
          r.status == 200 and r.json == {"day": 0, "open_exposures": 0, "overdue": 0,
                                          "exploited_open": 0, "risk": 0}, r)
    r = A.get("/deployments/dp1?as_of=0")
    check("T17", "deployment as_of before any scan: last_scan_day null, packages []",
          r.status == 200 and r.json["deployment"]["last_scan_day"] is None
          and r.json["deployment"]["packages"] == [], r)
    must(adv("A1", W, "libz", [R(None, "1.1.0")], 95, day=1))          # fix_by 1+7=8 if opened d1
    must(scan("dp1", 1, [(W, "api", "1.0.0"), (W, "libz", "1.0.0")]))  # dp1 crit 3
    must(scan("dp2", 2, [(W, "libz", "1.0.0")]))                       # dp2 crit 5
    must(A.post("/advisories/A1/exploited", {"day": 4}, FEED))
    must(A.post("/deployments/dp1/changes", {"day": 5, "criticality": 1, "windows": [2, 5]}, OPS))
    must(scan("dp1", 6, [(W, "api", "2.0.0"), (W, "libz", "1.0.0")]))   # via changes to [libz]
    must(scan("dp2", 7, [(W, "libz", "1.1.0")]))                       # closes
    must(scan("dp2", 7, [(W, "libz", "1.0.0")]))                       # reopens same day
    must(scan("dp2", 9, [(W, "libz", "1.1.0")]))                       # closes
    must(scan("dp2", 10, [(W, "libz", "1.0.0")]))                      # reopens: opened 10
    must(A.post("/deployments/dp3/changes", {"day": 12, "criticality": 4}, OPS))
    # every day 0..12
    want = {
        0: [], 1: [("dp1", "1.0.0", ["api"], 1, 8, False, False)],
        2: [("dp1", "1.0.0", ["api"], 1, 8, False, False), ("dp2", "1.0.0", ["libz"], 2, 9, False, False)],
        3: [("dp1", "1.0.0", ["api"], 1, 8, False, False), ("dp2", "1.0.0", ["libz"], 2, 9, False, False)],
        4: [("dp1", "1.0.0", ["api"], 1, 8, True, False), ("dp2", "1.0.0", ["libz"], 2, 9, True, False)],
        6: [("dp1", "1.0.0", ["libz"], 1, 8, True, False), ("dp2", "1.0.0", ["libz"], 2, 9, True, False)],
        7: [("dp1", "1.0.0", ["libz"], 1, 8, True, False), ("dp2", "1.0.0", ["libz"], 7, 14, True, False)],
        8: [("dp1", "1.0.0", ["libz"], 1, 8, True, False), ("dp2", "1.0.0", ["libz"], 7, 14, True, False)],
        9: [("dp1", "1.0.0", ["libz"], 1, 8, True, True)],
        10: [("dp1", "1.0.0", ["libz"], 1, 8, True, True), ("dp2", "1.0.0", ["libz"], 10, 17, True, False)],
        12: [("dp1", "1.0.0", ["libz"], 1, 8, True, True), ("dp2", "1.0.0", ["libz"], 10, 17, True, False)],
    }
    crit = {"dp1": lambda d: 3 if d < 5 else 1, "dp2": lambda d: 5}
    for d, rows in want.items():
        ex = exposures(f"&as_of={d}")
        got = None if isinstance(ex, tuple) else [
            (e["deployment_id"], e["version"], e.get("via"), e["opened_day"], e["fix_by"],
             e["exploited"], e["overdue"]) for e in ex]
        check("T14", f"exposures as_of={d}", got == rows, f"got {ex} want {rows}")
        risk = sum(crit[x[0]](d) * 95 * (10 if x[5] else 1) * (5 if x[6] else 1) for x in rows)
        s = A.get(f"/summary?as_of={d}")
        exp = {"day": d, "open_exposures": len(rows), "overdue": sum(x[6] for x in rows),
               "exploited_open": sum(x[5] for x in rows), "risk": risk}
        check("T15", f"summary as_of={d}", s.status == 200 and s.json == exp, f"{s!r} want {exp}")
    # deployment history
    dw = {0: (3, [0], [], None), 1: (3, [0], [("api", "1.0.0"), ("libz", "1.0.0")], 1),
          4: (3, [0], [("api", "1.0.0"), ("libz", "1.0.0")], 1),
          5: (1, [2, 5], [("api", "1.0.0"), ("libz", "1.0.0")], 1),
          6: (1, [2, 5], [("api", "2.0.0"), ("libz", "1.0.0")], 6),
          12: (1, [2, 5], [("api", "2.0.0"), ("libz", "1.0.0")], 6)}
    for d, (c, w, pk, ls) in dw.items():
        r = A.get(f"/deployments/dp1?as_of={d}")
        exp = {"deployment_id": "dp1", "team_id": "ta", "criticality": c, "windows": w,
               "packages": [{"ecosystem": W, "package": p, "version": v} for p, v in pk],
               "last_scan_day": ls}
        check("T17", f"dp1 as_of={d}", r.status == 200 and r.json.get("deployment") == exp,
              f"{r!r} want {exp}")
    r = A.get("/deployments/dp2?as_of=7")
    check("T17", "dp2 as_of=7: last of two same-day scans",
          r.status == 200 and r.json["deployment"]["packages"][0]["version"] == "1.0.0"
          and r.json["deployment"]["last_scan_day"] == 7, r)
    r = A.get("/deployments/dp3?as_of=11")
    check("T17", "dp3 as_of=11 criticality before day-12 change",
          r.status == 200 and r.json["deployment"]["criticality"] == 1, r)
    r = A.get("/deployments/dp3?as_of=12")
    check("T17", "dp3 as_of=12 criticality after change",
          r.status == 200 and r.json["deployment"]["criticality"] == 4, r)
    r = A.get("/deployments/dp3")
    check("T17", "dp3 without as_of unchanged behaviour", r.status == 200 and
          r.json["deployment"]["criticality"] == 4 and r.json["deployment"]["last_scan_day"] is None, r)
    # validation (T12)
    for q in ("-1", "13", "abc", "1.0", "", "1e1", "99999999999999999999", "true", "null", "%201", "+1", "0x1"):
        expect("T12", f"/exposures as_of={q!r} -> 422", A.get(f"/exposures?as_of={q}"), 422,
               "validation_failed")
        expect("T12", f"/summary as_of={q!r} -> 422", A.get(f"/summary?as_of={q}"), 422,
               "validation_failed")
        expect("T17", f"/deployments as_of={q!r} -> 422", A.get(f"/deployments/dp1?as_of={q}"),
               422, "validation_failed")
    expect("T12", "as_of=12 (highest) accepted", A.get("/exposures?as_of=12"), 200)
    expect("T12", "summary unauthenticated with bad as_of -> 401",
           A.get("/summary?as_of=x", token=None), 401, "unauthenticated")
    expect("T12", "summary as team with as_of -> 403 (caller before query)",
           A.get("/summary?as_of=1", token=team_tok("ta")), 403, "forbidden")
    expect("T17", "other team's deployment with bad as_of -> 404 (path before query)",
           A.get("/deployments/dp2?as_of=x", token=team_tok("ta")), 404, "not_found")
    expect("T17", "unknown deployment with bad as_of -> 404",
           A.get("/deployments/nope?as_of=x"), 404, "not_found")
    expect("T16", "bad limit and bad as_of -> 422", A.get("/exposures?limit=0&as_of=x"),
           422, "validation_failed")
    # T16: filters with as_of
    ex = exposures("&as_of=8&deployment_id=dp2")
    check("T16", "as_of + deployment_id filter",
          not isinstance(ex, tuple) and [e["deployment_id"] for e in ex] == ["dp2"]
          and ex[0]["opened_day"] == 7, ex)
    ex = exposures("&as_of=8", token=team_tok("tb"))
    check("T16", "as_of as team tb sees only dp2",
          not isinstance(ex, tuple) and [e["deployment_id"] for e in ex] == ["dp2"], ex)
    ex = exposures("&as_of=8&ecosystem=plain")
    check("T16", "as_of + ecosystem filter", ex == [], ex)
    r = A.get("/exposures?as_of=8&limit=1")
    check("T16", "as_of + limit=1: one row, has_more",
          r.status == 200 and len(r.json["exposures"]) == 1 and r.json["has_more"] is True
          and r.json["exposures"][0]["deployment_id"] == "dp1", r)
    r = A.get("/exposures?as_of=8&limit=1&after=dp1/A1")
    check("T16", "as_of + after: continues with dp2",
          r.status == 200 and [e["deployment_id"] for e in r.json["exposures"]] == ["dp2"]
          and r.json["has_more"] is False, r)
    expect("T16", "as_of + deployment_id of another team -> 404",
           A.get("/exposures?as_of=8&deployment_id=dp2", token=team_tok("ta")), 404, "not_found")
    expect("T16", "as_of + bad ecosystem -> 422", A.get("/exposures?as_of=8&ecosystem=x"),
           422, "validation_failed")
    # T13: refused requests leave history alone; stale refused
    expect("T13", "stale scan on day 3 refused", scan("dp3", 3, [(W, "libz", "1.0.0")]), 409,
           "stale_time")
    ex = exposures("&as_of=3")
    check("T13", "as_of=3 unchanged after refused stale request",
          not isinstance(ex, tuple) and len(ex) == 2, ex)
    # a plan on day 12 doesn't change history; current equals as_of=highest
    expect("T13", "plan on day 12 accepted", plan(12, 3), 201)
    check("T13", "as_of=highest equals current list", exposures("&as_of=12") == exposures(), "")
    s1, s2 = A.get("/summary?as_of=12"), A.get("/summary")
    check("T15", "summary as_of=highest equals current summary", s1.json == s2.json, (s1, s2))
    # reset clears history
    must_reset()
    expect("T12", "after reset highest day is 0: as_of=1 -> 422", A.get("/summary?as_of=1"),
           422, "validation_failed")


# ============================================================ T22 restart / export-import
def history_fingerprint(days):
    out = []
    for d in days:
        out.append(A.get(f"/exposures?as_of={d}&limit=500").text)
        out.append(A.get(f"/summary?as_of={d}").text)
        out.append(A.get(f"/deployments/dp1?as_of={d}").text)
    return out


def build_history():
    must_reset()
    W = "wren"
    must(rel(W, "libz", "1.0.0"))
    must(rel(W, "libz", "1.1.0"))
    must(rel(W, "api", "1.0.0", 0, [req("libz", None, "1.1.0")]))
    must(rel(W, "api", "2.0.0", 0, [req("libz", "1.1.0", None)]))
    must(adv("A1", W, "libz", [R(None, "1.1.0")], 75, day=1))
    must(scan("dp1", 2, [(W, "api", "1.0.0"), (W, "libz", "1.0.0")]))
    must(A.post("/deployments/dp1/changes", {"day": 3, "criticality": 5}, OPS))
    must(scan("dp1", 4, [(W, "libz", "1.0.0")]))
    must(plan(5, 2))


def sec_restart():
    if not ARGS.restart_cmd:
        print("SKIP restart (no --restart-cmd)")
        return
    build_history()
    k = lib.key()
    b = {"ecosystem": "wren", "package": "z", "version": "1.0.0", "day": 5,
         "requires": [req("libz", "1.0.0", None)]}
    r1 = A.post("/releases", b, FEED, idem=k)
    before = history_fingerprint(range(0, 6))
    t0 = time.monotonic()
    lib.RESTARTS.append([t0, None])
    subprocess.run(ARGS.restart_cmd, shell=True, check=False)
    for _ in range(600):
        if A.get("/health", token=None).status == 200:
            break
        time.sleep(0.1)
    lib.RESTARTS[-1][1] = time.monotonic()
    after = history_fingerprint(range(0, 6))
    check("T22", "as_of reads identical after kill -9 restart", before == after,
          [(i, a[:200], b_[:200]) for i, (a, b_) in enumerate(zip(before, after)) if a != b_][:2])
    r2 = A.post("/releases", b, FEED, idem=k)
    check("T22", "release-with-requires retry identical after restart",
          r1.status == r2.status and r1.json == r2.json, (r1, r2))
    r = A.post("/releases", dict(b, version="1.0.1", day=6), FEED)
    check("T22", "release record keeps requires after restart",
          r.status == 201 and r.json["release"]["requires"] == [req("libz", "1.0.0", None)], r)


def sec_transfer():
    build_history()
    k = lib.key()
    b = {"ecosystem": "wren", "package": "z", "version": "1.0.0", "day": 5,
         "requires": [req("libz", "1.0.0", None)]}
    r1 = A.post("/releases", b, FEED, idem=k)
    before = history_fingerprint(range(0, 6))
    vb = vias()
    doc = A.call("GET", "/_test/export")
    check("T22", "export 200", doc.status == 200, doc)
    must_reset()
    r = A.call("POST", "/_test/import", raw=doc.text)
    expect("T22", "stage-3 export re-imported -> 204", r, 204)
    after = history_fingerprint(range(0, 6))
    check("T22", "as_of reads identical after export/import", before == after,
          [(i, a[:200], b_[:200]) for i, (a, b_) in enumerate(zip(before, after)) if a != b_][:2])
    check("T22", "via identical after export/import", vias() == vb, "")
    r2 = A.post("/releases", b, FEED, idem=k)
    check("T22", "retry identical after import", r1.json == r2.json and r1.status == r2.status,
          (r1, r2))
    # requires drive the planner after import: dp1 runs libz 1.0.0 only, A1 open;
    # api requires remain for a fresh deployment
    must(scan("dp3", 6, [("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")]))
    r = plan(6, 1)
    check("T22", "imported requires still constrain plans (api 1.0.0 needs libz<1.1.0; 1 slot: "
          "dp3 untouched, dp1 may close)",
          r.status == 201 and not any(u["deployment_id"] == "dp3" for u in r.json["plan"]["upgrades"]), r)
    # a tampered document is refused
    bad = A.call("POST", "/_test/import", raw='{"nope": 1}')
    expect("T22", "foreign document -> 422", bad, 422, "validation_failed")


# ============================================================ latency at full volume
def sec_volume():
    """Full data volume (§2): 20 teams, 300 deployments, 100 packages, 3,000 releases (with
    requires), 600 advisories, 30 packages per deployment, history over 180 days; then 50
    concurrent as_of reads, scans and plans. Every reply must take < half its limit."""
    rng = random.Random(ARGS.seed + 7)
    teams = [f"t{i}" for i in range(20)]
    deps = [(f"v{i:03d}", teams[i % 20], rng.randint(1, 5), sorted(rng.sample(range(7), 2)))
            for i in range(300)]
    must_reset(fleet(deps, teams=teams))
    pk = [("wren", f"q{i:02d}") for i in range(100)]
    lib.CURRENT[0] = "volume-setup"
    rel_bodies = []
    for i, (e, p) in enumerate(pk):
        for k in range(30):
            reqs = []
            if i >= 10:
                for j in rng.sample(range(i), min(3, i))[:rng.randint(0, 3)]:
                    reqs.append(req(pk[j][1], None if rng.random() < .5 else "1.0.0",
                                    None if rng.random() < .5 else f"{rng.randint(10, 30)}.0.0"))
            rel_bodies.append({"ecosystem": e, "package": p, "version": f"{k + 1}.0.0", "day": 0,
                               "requires": reqs})
    with ThreadPoolExecutor(32) as ex:
        bad = [r for r in ex.map(lambda b: A.post("/releases", b, FEED), rel_bodies) if r.status != 201]
    check("T1", "3,000 releases with requires accepted", not bad, bad[:2])
    advb = []
    for a in range(600):
        e, p = rng.choice(pk)
        advb.append({"advisory_id": f"VA{a:03d}", "ecosystem": e, "package": p,
                     "ranges": [R(None, f"{rng.randint(2, 29)}.0.0")],
                     "severity": rng.randint(0, 100), "likelihood": 100, "day": 0})
    with ThreadPoolExecutor(32) as ex:
        bad = [r for r in ex.map(lambda b: A.post("/advisories", b, FEED), advb) if r.status != 201]
    check("T1", "600 advisories accepted", not bad, bad[:2])
    # 180 days: scans spread over days; plans on some days
    day = 0
    for day in range(0, 180):
        batch = rng.sample(deps, 12 if day else 300)
        bodies = []
        for d, *_ in batch:
            run = rng.sample(pk, 30)
            bodies.append((d, {"day": day, "packages": [
                {"ecosystem": e, "package": p, "version": f"{rng.randint(1, 30)}.0.0"}
                for e, p in run]}))
        with ThreadPoolExecutor(12) as ex:
            res = list(ex.map(lambda x: A.post(f"/deployments/{x[0]}/scans", x[1], SCANNER), bodies))
        if any(r.status != 200 for r in res):
            check("T22", f"volume scans day {day}", False, [r for r in res if r.status != 200][:1])
            return
        if day % 9 == 0:
            r = plan(day, 40)
            if r.status != 201:
                check("T10", f"volume plan day {day}", False, r)
    lib.CURRENT[0] = "volume-load"
    # 50 in flight: as_of reads across the history, current reads, scans and a plan
    jobs = []
    for i in range(400):
        q = rng.randint(0, 179)
        kind = i % 8
        if kind == 0:
            jobs.append(("GET", f"/exposures?as_of={q}&limit=500", None, OPS))
        elif kind == 1:
            jobs.append(("GET", f"/summary?as_of={q}", None, OPS))
        elif kind == 2:
            jobs.append(("GET", f"/deployments/{rng.choice(deps)[0]}?as_of={q}", None, OPS))
        elif kind == 3:
            d = rng.choice(deps)
            jobs.append(("GET", f"/exposures?as_of={q}&limit=500&deployment_id={d[0]}", None,
                         team_tok(d[1])))
        elif kind == 4:
            jobs.append(("GET", "/summary", None, OPS))
        elif kind == 5:
            jobs.append(("GET", f"/exposures?as_of={q}&limit=500&after=v150/VA300", None, OPS))
        elif kind == 6:
            d = rng.choice(deps)[0]
            jobs.append(("POST", f"/deployments/{d}/scans", {"day": 179, "packages": [
                {"ecosystem": e, "package": p, "version": f"{rng.randint(1, 30)}.0.0"}
                for e, p in rng.sample(pk, 30)]}, SCANNER))
        else:
            jobs.append(("GET", "/exposures?limit=500", None, OPS))
    jobs.insert(200, ("POST", "/plans", {"day": 179, "slots": 1000}, OPS))
    t0 = time.monotonic()
    with ThreadPoolExecutor(50) as ex:
        res = list(ex.map(lambda j: A.call(j[0], j[1], body=j[2], token=j[3]), jobs))
    wall = time.monotonic() - t0
    errs = [r for r in res if r.status not in (200, 201)]
    check("T13", f"volume: {len(jobs)} mixed requests at 50 in flight all succeeded "
          f"(wall {wall:.1f}s)", not errs, errs[:2])
    slow = sorted(res, key=lambda r: -r.dt)[:5]
    print("volume slowest:", [(round(r.dt, 3), r.method, r.path[:60], r.status) for r in slow])
    check("T23", "volume: slowest reply under half of 1 s",
          slow[0].dt < 0.5, [(round(r.dt, 3), r.method, r.path) for r in slow])
    # export/import time at full volume
    doc = A.call("GET", "/_test/export", limit=1.0)
    check("T22", f"export at full volume ({doc.dt:.2f}s, {len(doc.text) // 1024} KiB)",
          doc.status == 200, doc)
    r = A.call("POST", "/_test/import", raw=doc.text)
    check("T22", f"import at full volume ({r.dt:.2f}s)", r.status == 204, r)


SECTIONS = [("requires", sec_requires), ("via", sec_via), ("plans", sec_plans),
            ("asof", sec_asof), ("fuzz", sec_fuzz), ("transfer", sec_transfer),
            ("restart", sec_restart), ("volume", sec_volume)]


def main():
    global A, ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("--only")
    ap.add_argument("--skip", default="")
    ap.add_argument("--restart-cmd")
    ap.add_argument("--seed", type=int, default=3303)
    ap.add_argument("--rounds", type=int, default=12)
    ap.add_argument("--policy", action="store_true",
                    help="T20: compare each fuzz plan with the examiner starting policy")
    ARGS = ap.parse_args()
    A = Api(ARGS.base)
    only = set(ARGS.only.split(",")) if ARGS.only else None
    skip = set(ARGS.skip.split(",")) if ARGS.skip else set()
    for name, fn in SECTIONS:
        if (only and name not in only) or name in skip:
            continue
        print(f"\n--- section {name}", flush=True)
        lib.CURRENT[0] = name
        try:
            fn()
        except Exception:  # noqa: BLE001
            check("CRASH", f"section {name} crashed", False, traceback.format_exc()[-1500:])
    sys.exit(lib.summary_line())


if __name__ == "__main__":
    main()

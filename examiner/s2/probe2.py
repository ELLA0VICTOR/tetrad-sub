#!/usr/bin/env python3
"""Examiner black-box checks for exposure stage 2 (N1-N24 API side), written from
challenges/exposure/spec/stage-2.md before reading the implementation.

Usage: python3 probe2.py BASE_URL [--only a,b] [--skip a] [--restart-cmd CMD] [--seed N]
Every check prints PASS|FAIL <N-line> <what>. Exit 0 only when all pass and no reply took
more than half its limit (examiner bar).
"""
from __future__ import annotations

import argparse
import os
import random
import subprocess
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))   # examiner/lib.py
sys.path.insert(0, HERE)

import lib  # noqa: E402
from lib import FEED, OPS, SCANNER, Api, check, expect, fleet, team_tok, key, same  # noqa: E402
import vers as V  # noqa: E402
from model2 import Model, oracle_plan, fix_by  # noqa: E402

A: Api = None
ARGS = None
R = lambda i, f: {"introduced": i, "fixed": f}  # noqa: E731


def rel(eco, pkg, ver, day=0, **kw):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return A.post("/releases", b, FEED, **kw)


def adv(aid, eco, pkg, ranges, sev=50, lik=100, day=0, **kw):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev,
         "likelihood": lik, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return A.post("/advisories", b, FEED, **kw)


def scan(dep, day, pk, **kw):
    """pk: list of (eco|None, pkg, version)."""
    ents = []
    for e, p, v in pk:
        x = {"package": p, "version": v}
        if e is not None:
            x["ecosystem"] = e
        ents.append(x)
    return A.post(f"/deployments/{dep}/scans", {"day": day, "packages": ents}, SCANNER, **kw)


def yank(eco, pkg, ver, day, token=FEED, **kw):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return A.post("/yanks", b, token, **kw)


def freeze(dep, f, u, day, token=OPS, **kw):
    return A.post("/freezes", {"deployment_id": dep, "from": f, "until": u, "day": day},
                  token, **kw)


def plan(day, slots):
    return A.post("/plans", {"day": day, "slots": slots}, OPS)


def must_reset(body=None):
    r = A.reset(body or fleet())
    if r.status != 204:
        raise RuntimeError(f"reset refused: {r!r}")


def exposures(extra=""):
    ex, err = lib.all_exposures(A, extra=extra)
    return ex if err is None else ("ERR", err)


def respell(eco, v, rng):
    """Another text for the same version (or v itself when the ecosystem has none)."""
    cands = []
    if eco == "wren":
        base = v.split("+")[0]
        cands.append(base + "+r" + str(rng.randint(0, 99)))
        if "+" in v:
            cands.append(base)
    elif eco == "heron":
        import re
        m = re.match(r"^(?:(\d+)!)?([\d.]+?)((?:a|b|rc|\.post|\.dev)\d+)?$", v)
        if m:
            ep, relp, suf = m.group(1), m.group(2), m.group(3) or ""
            if relp.count(".") < 4:
                cands.append((f"{ep}!" if ep else "") + relp + ".0" + suf)
            if ep is None:
                cands.append("0!" + v)
    elif eco == "crane":
        if ":" not in v:
            cands.append("0:" + v)
        if "-" not in v:
            cands.append(v + "-0")
        import re
        m = re.search(r"\d+", v.split(":")[-1])
        if m and len(m.group()) < 9:
            body = v.split(":")[-1]
            pre = v[:len(v) - len(body)]
            cands.append(pre + body[:m.start()] + "0" + body[m.start():])
    cands = [c for c in cands if V.valid(eco, c) and V.same(eco, c, v) and c != v]
    return rng.choice(cands) if cands else v


# ============================================================ N1-N5 ecosystems
def s_eco():
    must_reset(fleet([("e1", "ta", 3, [0]), ("e2", "tb", 2, [0]), ("e3", "ta", 1, [0])]))
    r = rel("wren", "libz", "1.0.0")
    check("N3", "release echoes ecosystem", r.status == 201 and r.json == {"release": {
        "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}}, r)
    r = rel(None, "libz", "1.0.0")
    check("N2", "release without ecosystem is plain (201, not already_released)",
          r.status == 201 and r.json == {"release": {"ecosystem": "plain", "package": "libz",
                                                     "version": "1.0.0", "day": 0}}, r)
    expect("N2", "explicit plain repeat of the plain release is 409 already_released",
           rel("plain", "libz", "1.0.0"), 409, "already_released")
    expect("N1", "same name in crane is another package (201)", rel("crane", "libz", "1.0.0"),
           201)
    for bad in ("pip", "", "Plain", "WREN", 3, None, ["plain"], {"x": 1}):
        expect("N2", f"release ecosystem {bad!r} is 422", rel(bad, "libz", "9.9.9") if bad is not None
               else A.post("/releases", {"ecosystem": None, "package": "libz", "version": "9.9.9",
                                         "day": 0}, FEED), 422, "validation_failed")
        expect("N2", f"advisory ecosystem {bad!r} is 422",
               A.post("/advisories", {"advisory_id": "BAD", "ecosystem": bad, "package": "libz",
                                      "ranges": [R(None, "1.0.0")], "severity": 1,
                                      "likelihood": 1, "day": 0}, FEED), 422, "validation_failed")
        expect("N2", f"scan entry ecosystem {bad!r} is 422",
               A.post("/deployments/e1/scans", {"day": 0, "packages": [
                   {"ecosystem": bad, "package": "libz", "version": "1.0.0"}]}, SCANNER),
               422, "validation_failed")
    rel("wren", "libz", "1.1.0")
    rel("crane", "libz", "1.1")
    r = adv("W1", "wren", "libz", [R(None, "1.1.0")], sev=75)
    a = r.json.get("advisory", {}) if isinstance(r.json, dict) else {}
    check("N3", "advisory echoes ecosystem", r.status == 201 and a.get("ecosystem") == "wren", r)
    g = A.get("/advisories/W1")
    check("N3", "GET advisory carries ecosystem",
          g.status == 200 and g.json["advisory"].get("ecosystem") == "wren", g)
    r = adv("P1", None, "libz", [R(None, "2.0.0")], sev=40)
    check("N2", "advisory without ecosystem is plain",
          r.status == 201 and r.json["advisory"].get("ecosystem") == "plain", r)
    # unknown_release across ecosystems
    expect("N1", "scan of a version released only in wren, as crane, is 409 unknown_release",
           scan("e1", 0, [("crane", "libz", "1.1.0-0")]), 409, "unknown_release")
    expect("N1", "heron libz never released: scan 409 unknown_release",
           scan("e1", 0, [("heron", "libz", "1.0")]), 409, "unknown_release")
    # one deployment runs both; listed twice in one ecosystem is 422
    expect("N1", "plain libz listed twice (once implicit) is 422",
           scan("e1", 0, [(None, "libz", "1.0.0"), ("plain", "libz", "1.0.0")]), 422,
           "validation_failed")
    expect("N1", "wren libz listed twice (two spellings) is 422",
           scan("e1", 0, [("wren", "libz", "1.0.0"), ("wren", "libz", "1.1.0")]), 422,
           "validation_failed")
    r = scan("e1", 0, [("wren", "libz", "1.0.0"), (None, "libz", "1.0.0"),
                       ("crane", "libz", "1.0.0-0")])
    want = [{"ecosystem": "crane", "package": "libz", "version": "1.0.0-0"},
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]
    check("N1/N4", "deployment runs libz in three ecosystems, ordered crane<plain<wren",
          r.status == 200 and r.json["deployment"]["packages"] == want, r)
    ex = exposures()
    check("N1", "wren advisory exposes only the wren package; plain advisory the plain one",
          [(e["advisory_id"], e.get("ecosystem"), e["version"]) for e in ex]
          == [("P1", "plain", "1.0.0"), ("W1", "wren", "1.0.0")], ex)
    check("N3", "exposure carries ecosystem beside package",
          all(e.get("ecosystem") in V.ECOS and e.get("package") == "libz" for e in ex), ex)
    # N4: ecosystem first, then name, as strings
    for e_, p_, v_ in (("wren", "aaa", "0.0.1"), ("heron", "zzz", "1"), ("plain", "mmm", "1.0.0"),
                       ("crane", "zz-top", "1"), ("crane", "a0", "1")):
        rel(e_, p_, v_)
    r = scan("e2", 0, [("wren", "aaa", "0.0.1"), ("heron", "zzz", "1"), (None, "mmm", "1.0.0"),
                       ("crane", "zz-top", "1"), ("crane", "a0", "1")])
    got = [(p["ecosystem"], p["package"]) for p in r.json["deployment"]["packages"]] \
        if r.status == 200 else r
    check("N4", "packages ordered by ecosystem name then package name", got == [
        ("crane", "a0"), ("crane", "zz-top"), ("heron", "zzz"), ("plain", "mmm"),
        ("wren", "aaa")], got)
    g = A.get("/deployments/e2", token=team_tok("tb"))
    check("N4", "GET deployment keeps that order", g.status == 200 and
          g.json["deployment"]["packages"] == r.json["deployment"]["packages"], g)
    # N5 filter
    adv("C1", "crane", "libz", [R(None, "1.1")], sev=90)
    adv("H1", "heron", "zzz", [R(None, "2")], sev=30)
    for eco in V.ECOS:
        ex = exposures(f"&ecosystem={eco}")
        allx = exposures()
        want = [e for e in allx if e.get("ecosystem") == eco]
        check("N5", f"GET /exposures?ecosystem={eco} returns only {eco}, in order",
              ex == want and (eco == "wren" or eco == "plain" or len(want) >= 1), (ex, want))
    for bad in ("pip", "Plain", "", "plain,wren"):
        expect("N5", f"ecosystem={bad!r} is 422",
               A.get(f"/exposures?ecosystem={bad}"), 422, "validation_failed")
    ex = exposures("&ecosystem=crane&deployment_id=e1")
    check("N5", "ecosystem combines with deployment_id",
          [(e["deployment_id"], e["advisory_id"]) for e in ex] == [("e1", "C1")], ex)
    r = A.get("/exposures?ecosystem=heron&deployment_id=e1", token=team_tok("tb"))
    expect("N5", "team + other team's deployment with ecosystem filter is still 404", r, 404,
           "not_found")
    r = A.get("/exposures?ecosystem=plain&limit=1")
    check("N5", "ecosystem with limit/has_more", r.status == 200 and len(r.json["exposures"]) == 1
          and r.json["has_more"] is False, r)


# ============================================================ N6-N16 versions
def s_versions():
    deps = [(f"v{i:02d}", "ta", 1, [0]) for i in range(40)]
    must_reset(fleet(deps))
    rng = random.Random(ARGS.seed)
    pk = 0
    for eco in V.ECOS:
        for t in V.VALID[eco]:
            pk += 1
            expect("N10-16", f"{eco} valid {t!r} released (201)", rel(eco, f"val{pk}", t), 201)
        for t in V.INVALID[eco]:
            expect("N6/N10-16", f"{eco} invalid {t!r} is 422", rel(eco, "inv", t), 422,
                   "validation_failed")
        # cross-ecosystem validity
    expect("N6", "heron text '1!0.3' in plain is 422", rel(None, "x", "1!0.3"), 422)
    expect("N6", "crane text '1.2' in wren is 422", rel("wren", "x", "1.2"), 422)
    expect("N6", "wren text '1.0.0-rc.1' in heron is 422", rel("heron", "x", "1.0.0-rc.1"), 422)
    expect("N6", "heron '2.0rc1' in crane is valid crane (201)", rel("crane", "x", "2.0rc1"), 201)
    # length 64 / 65
    v64 = "1.0.0+" + "a" * 58
    v65 = "1.0.0+" + "a" * 59
    expect("N6", "wren version of exactly 64 chars accepted", rel("wren", "len", v64), 201)
    expect("N6", "wren version of 65 chars is 422", rel("wren", "len2", v65), 422)
    c65 = "1" + "." * 64
    expect("N6", "crane version of 65 chars is 422", rel("crane", "len3", c65), 422)
    expect("N6", "crane version of 64 chars accepted", rel("crane", "len3", c65[:64]), 201)
    expect("N6", "non-string version is 422", A.post("/releases", {
        "ecosystem": "heron", "package": "x", "version": 2, "day": 0}, FEED), 422)
    # same version written differently -> already_released; scans/records keep the text
    for eco in V.ECOS:
        for a, b in V.SAME[eco]:
            pk += 1
            p = f"same{pk}"
            r1 = rel(eco, p, a)
            r2 = rel(eco, p, b)
            check("N7", f"{eco} {a!r} then {b!r}: 201 then 409 already_released",
                  r1.status == 201 and r2.status == 409 and r2.code == "already_released",
                  (r1, r2))
    # range validation in advisory ecosystem
    expect("N6", "heron range bound '1!0' ok in heron advisory",
           adv("RH1", "heron", "rr", [R("2.0", "1!0")]), 201)
    expect("N6", "heron bound in plain advisory is 422",
           adv("RP1", None, "rr", [R(None, "1!0")]), 422)
    expect("N7", "heron introduced == fixed as same version (2.0 / 2.0.0) is 422",
           adv("RH2", "heron", "rr", [R("2.0", "2.0.0")]), 422)
    expect("N7", "heron introduced newer than fixed (1!0 / 9.0) is 422",
           adv("RH3", "heron", "rr", [R("1!0", "9.0")]), 422)
    expect("N7", "wren introduced 1.0.0 fixed 1.0.0-rc.1 (fixed older) is 422",
           adv("RW1", "wren", "rr", [R("1.0.0", "1.0.0-rc.1")]), 422)
    expect("N7", "crane 1.0~rc1 / 1.0 ok", adv("RC1", "crane", "rr", [R("1.0~rc1", "1.0")]), 201)
    expect("N7", "crane 1.0 / 1.0-0 same version is 422",
           adv("RC2", "crane", "rr", [R("1.0", "1.0-0")]), 422)
    expect("N6", "range bound longer than 64 is 422",
           adv("RW2", "wren", "rr", [R(None, v65)]), 422)
    r = adv("RW3", "wren", "rr", [R("1.0.0+zz", "2.0.0-rc.1+b")])
    check("N8", "ranges kept as published", r.status == 201 and
          r.json["advisory"]["ranges"] == [R("1.0.0+zz", "2.0.0-rc.1+b")], r)
    # scan keeps its own text; exposure version is the scan's text; unknown_release honours same
    rel("heron", "libh", "2.0")
    rel("heron", "libh", "3.0")
    adv("H1", "heron", "libh", [R("2", "3.0.0")], sev=95)
    r = scan("v00", 0, [("heron", "libh", "2.0.0")])
    check("N8", "scan of 2.0.0 for released 2.0 accepted; deployment keeps '2.0.0'",
          r.status == 200 and r.json["deployment"]["packages"][0]["version"] == "2.0.0", r)
    ex = exposures("&deployment_id=v00")
    check("N8", "exposure version is the scan's text '2.0.0'",
          [e["version"] for e in ex] == ["2.0.0"], ex)
    r = scan("v00", 0, [("heron", "libh", "0!2.0.0.0")])
    ex2 = exposures("&deployment_id=v00")
    check("N8/N7", "rescan with another spelling: same exposure (opened_day kept), new text",
          r.status == 200 and [e["version"] for e in ex2] == ["0!2.0.0.0"] and
          ex2[0]["opened_day"] == ex[0]["opened_day"], (r, ex2))
    expect("N7", "scan of 2.0.1 (not released) is 409 unknown_release",
           scan("v00", 0, [("heron", "libh", "2.0.1")]), 409, "unknown_release")
    # order battery via exposure membership
    pairs = []
    for eco in V.ECOS:
        pairs += [(eco, a, b, "lt") for a, b in V.ORDER[eco]]
        pairs += [(eco, a, b, "eq") for a, b in V.SAME[eco]]
        pool = sorted({V.gen(eco, rng) for _ in range(400)}, key=V.sort_key(eco))
        for _ in range(ARGS.order_pairs):
            a, b = rng.sample(pool, 2)
            c = V.cmp(eco, a, b)
            if c == 0:
                pairs.append((eco, a, b, "eq"))
            else:
                pairs.append((eco, *(sorted([a, b], key=V.sort_key(eco))), "lt"))
    probs = []
    day = 1
    chunk = 25
    for ci in range(0, len(pairs), chunk):
        part = pairs[ci:ci + chunk]
        dlo, dhi = deps[1 + 2 * (ci // chunk) % 38][0], deps[2 + 2 * (ci // chunk) % 38][0]
        lo_pk, hi_pk, expect_lo, expect_hi = [], [], set(), set()
        for j, (eco, a, b, kind) in enumerate(part):
            p = f"o{ci + j}"
            ra = rel(eco, p, a, day)
            rb = rel(eco, p, b, day)
            if kind == "eq":
                if not (ra.status == 201 and rb.status == 409 and rb.code == "already_released"):
                    probs.append(("N7", f"{eco} {a!r}=={b!r}: second release not 409", (ra, rb)))
                aid = f"OQ{ci + j}"
                r = adv(aid, eco, p, [R(a, None)], day=day)   # b is same as a: inside
                aid2 = f"OR{ci + j}"
                r2 = adv(aid2, eco, p, [R(None, a)], day=day)  # b same as a: not inside
                if r.status != 201 or r2.status != 201:
                    probs.append(("N7", f"advisory refused {eco} {a!r}", (r, r2)))
                lo_pk.append((eco, p, b))
                expect_lo.add(aid)
                hi_pk.append((eco, p, a))
                expect_hi.add(aid)
            else:
                if ra.status != 201 or rb.status != 201:
                    probs.append(("N7", f"{eco} {a!r}<{b!r} releases refused", (ra, rb)))
                aid = f"OL{ci + j}"
                r = adv(aid, eco, p, [R(None, b)], day=day)
                if r.status != 201:
                    probs.append(("N7", f"advisory fixed {b!r} refused", r))
                aid2 = f"OI{ci + j}"
                r2 = adv(aid2, eco, p, [R(b, None)], day=day)
                if r2.status != 201:
                    probs.append(("N7", f"advisory introduced {b!r} refused", r2))
                lo_pk.append((eco, p, a))
                expect_lo.add(aid)       # a < b: inside [None, b)
                hi_pk.append((eco, p, b))
                expect_hi.add(aid2)      # b: inside [b, None)
                if kind == "lt" and rng.random() < .5:
                    # introduced a, fixed b must be accepted (a older than b)
                    r3 = adv(f"OB{ci + j}", eco, p, [R(a, b)], day=day)
                    r4 = adv(f"OX{ci + j}", eco, p, [R(b, a)], day=day)
                    if r3.status != 201 or r4.status != 422:
                        probs.append(("N7", f"{eco} range {a!r}<{b!r}: want 201 and reversed 422",
                                      (r3, r4)))
                    else:
                        expect_lo.add(f"OB{ci + j}")
        r1 = scan(dlo, day, lo_pk)
        r2 = scan(dhi, day, hi_pk)
        if r1.status != 200 or r2.status != 200:
            probs.append(("N7", "battery scan refused", (r1, r2)))
            continue
        for dep, want in ((dlo, expect_lo), (dhi, expect_hi)):
            got = {e["advisory_id"] for e in exposures(f"&deployment_id={dep}")
                   if not isinstance(e, str)}
            if got != want:
                miss, extra = sorted(want - got), sorted(got - want)
                info = []
                for aid in miss[:4] + extra[:4]:
                    idx = int("".join(ch for ch in aid if ch.isdigit()))
                    info.append((aid, "missing" if aid in miss else "extra", pairs[idx]))
                probs.append(("N12/N14/N16", f"order battery {dep}", info))
        day += 1
    for rid, what, det in probs[:12]:
        check(rid, what, False, det)
    check("N7/N10-16", f"order battery: {len(pairs)} pairs over 4 ecosystems agree with spec order",
          not probs, f"{len(probs)} problems")


# ============================================================ N19/N20 yanks
def s_yanks():
    must_reset(fleet([("y1", "ta", 3, [0, 1, 2, 3, 4, 5, 6]), ("y2", "tb", 2, [0, 1, 2, 3, 4, 5, 6])]))
    for v in ("1.0", "2.0", "2.1", "3.0"):
        rel("heron", "libz", v)
    rel(None, "libz", "2.0.0")
    for t, nm in ((SCANNER, "scanner"), (OPS, "ops"), (team_tok("ta"), "team")):
        expect("N19", f"{nm} may not yank (403)", yank("heron", "libz", "2.0", 1, token=t), 403,
               "forbidden")
    expect("N19", "no token 401", A.call("POST", "/yanks", body={
        "ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}), 401)
    expect("N19", "missing Idempotency-Key 422", yank("heron", "libz", "2.0", 1, idem=None), 422,
           "validation_failed")
    expect("N19", "invalid heron text 422", yank("heron", "libz", "2.0-1", 1), 422)
    expect("N19", "bad ecosystem 422", yank("pip", "libz", "2.0", 1), 422)
    expect("N19", "extra field 422", A.post("/yanks", {"ecosystem": "heron", "package": "libz",
                                                       "version": "2.0", "day": 1, "x": 1}, FEED), 422)
    expect("N19", "missing day 422", A.post("/yanks", {"ecosystem": "heron", "package": "libz",
                                                       "version": "2.0"}, FEED), 422)
    expect("N19", "unreleased 2.0.1 is 409 unknown_release", yank("heron", "libz", "2.0.1", 1),
           409, "unknown_release")
    expect("N19", "unknown package 409 unknown_release", yank("heron", "nope", "1.0", 1), 409,
           "unknown_release")
    expect("N19/N1", "crane libz 2.0 (only heron/plain released) is 409 unknown_release",
           yank("crane", "libz", "2.0", 1), 409, "unknown_release")
    k = key()
    r = yank("heron", "libz", "2.0.0", 2, idem=k)
    check("N19", "yank written 2.0.0 answers the release as released (2.0), 200", r.status == 200
          and r.json == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0",
                                  "day": 2}}, r)
    r2 = yank("heron", "libz", "2.0.0", 2, idem=k)
    check("N19/N24", "retry with same key returns the first answer", (r2.status, r2.json) ==
          (r.status, r.json), r2)
    expect("N19/N24", "same key, other body is 409 idempotency_key_reuse",
           yank("heron", "libz", "3.0", 2, idem=k), 409, "idempotency_key_reuse")
    expect("N19", "yank again (other spelling 0!2) is 409 already_yanked",
           yank("heron", "libz", "0!2", 2), 409, "already_yanked")
    expect("N19", "stale day 409 stale_time", yank("heron", "libz", "3.0", 1), 409, "stale_time")
    r = yank(None, "libz", "2.0.0", 2)
    check("N19", "yank without ecosystem is plain; plain answer carries ecosystem",
          r.status == 200 and r.json["yank"] == {"ecosystem": "plain", "package": "libz",
                                                 "version": "2.0.0", "day": 2}, r)
    expect("N20", "scan may report a yanked release (200)",
           scan("y1", 2, [("heron", "libz", "1.0")]), 200)
    expect("N20", "scan of yanked release itself is 200",
           scan("y2", 2, [("heron", "libz", "2.0.0")]), 200)
    adv("Y1", "heron", "libz", [R(None, "2.0")], sev=80, day=2)   # y1 exposed; 2.0 closes but yanked
    adv("Y2", "heron", "libz", [R("2.0", "2.1")], sev=80, day=2)   # y2 (on 2.0.0) exposed
    r = plan(3, 1000)
    ups = r.json["plan"]["upgrades"] if r.status == 201 else r
    st_ok = isinstance(ups, list) and all(not V.same("heron", u["version"], "2.0") for u in ups)
    check("N20", "plan never upgrades to the yanked 2.0", st_ok, ups)
    check("N20/N18", "plan upgrades y1 and y2 heron libz to a non-yanked closing release",
          isinstance(ups, list) and sorted((u["deployment_id"], u["ecosystem"]) for u in ups) ==
          [("y1", "heron"), ("y2", "heron")] and
          all(u["version"] in ("2.1", "3.0") for u in ups), ups)
    # yank the rest: nothing closes -> empty plan
    yank("heron", "libz", "2.1", 4)
    yank("heron", "libz", "3.0", 4)
    r = plan(4, 1000)
    check("N20", "every newer release yanked: plan is empty", r.status == 201 and
          r.json["plan"]["upgrades"] == [], r)
    rel("heron", "libz", "3.0.1", 5)
    r = plan(5, 1000)
    check("N20", "new non-yanked release becomes the upgrade", r.status == 201 and
          sorted(u["version"] for u in r.json["plan"]["upgrades"]) == ["3.0.1", "3.0.1"], r)


# ============================================================ N21/N22 freezes
def s_freezes():
    must_reset(fleet([("z1", "ta", 3, [0, 1, 2, 3, 4, 5, 6]), ("z2", "tb", 2, [0, 1, 2, 3, 4, 5, 6]),
                      ("z3", "ta", 2, [0, 1, 2, 3, 4, 5, 6])]))
    for v in ("1.0-1", "1.0-2"):
        rel("crane", "libq", v)
    for d in ("z1", "z2", "z3"):
        scan(d, 0, [("crane", "libq", "1.0-1")])
    adv("F1", "crane", "libq", [R(None, "1.0-2")], sev=60)
    for t, nm in ((FEED, "feed"), (SCANNER, "scanner")):
        expect("N21", f"{nm} may not freeze (403)", freeze("z1", 1, 2, 0, token=t), 403,
               "forbidden")
    expect("N21", "no token 401", A.call("POST", "/freezes", body={
        "deployment_id": "z1", "from": 1, "until": 2, "day": 0}), 401)
    expect("N21", "team freezing other team's deployment is 404",
           freeze("z2", 1, 2, 0, token=team_tok("ta")), 404, "not_found")
    expect("N21", "unknown deployment is 404 (ops)", freeze("nope", 1, 2, 0), 404, "not_found")
    expect("N21", "unknown deployment is 404 (team)", freeze("nope", 1, 2, 0,
                                                              token=team_tok("ta")), 404)
    expect("N21", "from < day is 422", freeze("z1", 0, 2, 1), 422, "validation_failed")
    expect("N21", "until < from is 422", freeze("z1", 3, 2, 1), 422, "validation_failed")
    expect("N21", "negative from 422", freeze("z1", -1, 2, 0), 422)
    expect("N21", "float until 422", freeze("z1", 1, 2.5, 0), 422)
    expect("N21", "missing until 422", A.post("/freezes", {"deployment_id": "z1", "from": 1,
                                                           "day": 0}, OPS), 422)
    expect("N21", "extra field 422", A.post("/freezes", {"deployment_id": "z1", "from": 1,
                                                         "until": 1, "day": 0, "x": 0}, OPS), 422)
    expect("N21", "missing Idempotency-Key 422", freeze("z1", 1, 2, 0, idem=None), 422)
    k = key()
    r = freeze("z1", 1, 2, 1, token=team_tok("ta"), idem=k)
    check("N21", "team freezes own deployment: 201 with the freeze", r.status == 201 and
          same(r.json, {"freeze": {"deployment_id": "z1", "from": 1, "until": 2, "day": 1}}), r)
    r2 = freeze("z1", 1, 2, 1, token=team_tok("ta"), idem=k)
    check("N21/N24", "retry returns the first answer", (r2.status, r2.json) == (r.status, r.json),
          r2)
    expect("N21/N24", "same key other body is 409 idempotency_key_reuse",
           freeze("z1", 1, 3, 1, token=team_tok("ta"), idem=k), 409, "idempotency_key_reuse")
    r = freeze("z2", 1, 1, 1)
    check("N21", "ops freezes any deployment; from == until == day allowed", r.status == 201, r)
    expect("N21", "stale day 409 stale_time", freeze("z3", 5, 6, 0), 409, "stale_time")
    r = plan(1, 1000)
    ups = r.json["plan"]["upgrades"] if r.status == 201 else r
    check("N22", "day 1: z1 and z2 frozen, only z3 upgraded",
          isinstance(ups, list) and [u["deployment_id"] for u in ups] == ["z3"], ups)
    r = plan(2, 1000)
    ups = r.json["plan"]["upgrades"] if r.status == 201 else r
    check("N22", "day 2: z1 still frozen (until 2 inclusive), z2 free",
          isinstance(ups, list) and sorted(u["deployment_id"] for u in ups) == ["z2", "z3"], ups)
    r = plan(3, 1000)
    ups = r.json["plan"]["upgrades"] if r.status == 201 else r
    check("N22", "day 3: nobody frozen",
          isinstance(ups, list) and sorted(u["deployment_id"] for u in ups) == ["z1", "z2", "z3"],
          ups)
    # overlapping freezes, gap between
    freeze("z3", 5, 5, 3)
    freeze("z3", 7, 8, 3)
    freeze("z3", 8, 9, 3)
    for d, want in ((4, True), (5, False), (6, True), (7, False), (9, False), (10, True)):
        r = plan(d, 1000)
        ups = r.json["plan"]["upgrades"] if r.status == 201 else r
        got = isinstance(ups, list) and "z3" in [u["deployment_id"] for u in ups]
        check("N22", f"day {d}: z3 {'free' if want else 'frozen'} (freezes 5-5, 7-8, 8-9)",
              got == want, ups)
    # freeze does not hide exposures
    ex = exposures()
    check("N22", "a freeze changes no exposure", len(ex) == 3, ex)


# ============================================================ N17/N18 slots
def s_slots():
    deps = [(f"s{i}", "ta", 1 + i % 5, [0, 1, 2, 3, 4, 5, 6]) for i in range(6)]
    must_reset(fleet(deps))
    rel("heron", "libz", "1.0")
    rel("heron", "libz", "2.0")
    rel("heron", "libz", "2.1")
    rel("crane", "libz", "1.0")
    rel("crane", "libz", "2.0")
    rel(None, "libp", "1.0.0")
    rel(None, "libp", "1.0.1")
    for d in ("s0", "s1", "s2"):
        scan(d, 0, [("heron", "libz", "1.0"), (None, "libp", "1.0.0")])
    scan("s3", 0, [("heron", "libz", "2.0"), ("crane", "libz", "1.0")])
    adv("S1", "heron", "libz", [R(None, "2.0")], sev=50)
    adv("S2", "heron", "libz", [R("2.0", "2.1")], sev=50)
    adv("S3", "crane", "libz", [R(None, "2.0")], sev=50)
    adv("S4", None, "libp", [R(None, "1.0.1")], sev=50)
    st = Model(deps)
    st.releases = {("heron", "libz"): ["1.0", "2.0", "2.1"], ("crane", "libz"): ["1.0", "2.0"],
                   ("plain", "libp"): ["1.0.0", "1.0.1"]}
    for d in ("s0", "s1", "s2"):
        st.deps[d]["running"] = {("heron", "libz"): "1.0", ("plain", "libp"): "1.0.0"}
    st.deps["s3"]["running"] = {("heron", "libz"): "2.0", ("crane", "libz"): "1.0"}
    st.advs = {"S1": {"eco": "heron", "package": "libz", "ranges": [R(None, "2.0")],
                      "severity": 50, "exploited": None},
               "S2": {"eco": "heron", "package": "libz", "ranges": [R("2.0", "2.1")],
                      "severity": 50, "exploited": None},
               "S3": {"eco": "crane", "package": "libz", "ranges": [R(None, "2.0")],
                      "severity": 50, "exploited": None},
               "S4": {"eco": "plain", "package": "libp", "ranges": [R(None, "1.0.1")],
                      "severity": 50, "exploited": None}}
    st._recompute(0)
    for d, slots in ((0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 0)):
        r = plan(d, slots)
        if r.status != 201:
            check("N17", f"plan day {d} slots {slots}", False, r)
            continue
        probs = oracle_plan(r.json["plan"], d, slots, st)
        check("N17/N18", f"plan slots={slots}: rules 3/4 counted in slots", not probs,
              (probs, r.json["plan"]["upgrades"]))
    # spec example shape: 5 upgrades to one crane version share a slot, plain each its own.
    # max possible use = 1 (crane) + 2 (plain) = 3 < 4 slots, so rule 4 forces all of them.
    must_reset(fleet(deps))
    rel("crane", "libq", "1.0-1")
    rel("crane", "libq", "1.0-2")
    rel(None, "libp", "1.0.0")
    rel(None, "libp", "1.0.1")
    for d in ("s0", "s1", "s2", "s3", "s4"):
        scan(d, 0, [("crane", "libq", "1.0-1")] + ([(None, "libp", "1.0.0")] if d in ("s0", "s1")
                                                     else []))
    adv("Q", "crane", "libq", [R(None, "1.0-2")])
    adv("P", None, "libp", [R(None, "1.0.1")])
    r = plan(0, 4)
    ups = r.json["plan"]["upgrades"] if r.status == 201 else r
    ok = isinstance(ups, list) and sorted((u["deployment_id"], u["ecosystem"]) for u in ups) == \
        sorted([(d, "crane") for d in ("s0", "s1", "s2", "s3", "s4")] + [("s0", "plain"),
                                                                       ("s1", "plain")])
    check("N17/N18", "slots=4: five crane upgrades to 1.0-2 (1 slot) + two plain (2) all planned",
          ok, ups)
    r = plan(1, 2)
    ups = r.json["plan"]["upgrades"] if r.status == 201 else r
    vers_ = {u["version"] for u in ups if u["ecosystem"] == "crane"} if isinstance(ups, list) else None
    plain_n = sum(u["ecosystem"] == "plain" for u in ups) if isinstance(ups, list) else 99
    check("N17", "slots=2: plain upgrades + crane-version groups take <= 2 slots",
          isinstance(ups, list) and plain_n + len(vers_) <= 2 and
          (plain_n + len(vers_) == 2), ups)
    r = plan(2, 1)
    ups = r.json["plan"]["upgrades"] if r.status == 201 else r
    ok = isinstance(ups, list) and len(ups) >= 1 and (
        all(u["ecosystem"] == "crane" for u in ups) or len(ups) == 1)
    check("N17", "slots=1: either crane upgrades sharing the one slot, or a single plain", ok, ups)


# ============================================================ N24 durability
def s_durable():
    if not ARGS.restart_cmd:
        print("SKIP durable (no --restart-cmd)")
        return
    must_reset(fleet([("k1", "ta", 3, [0, 1, 2, 3, 4, 5, 6]), ("k2", "tb", 3, [0, 1, 2, 3, 4, 5, 6])]))
    rel("wren", "libz", "1.0.0")
    rel("wren", "libz", "1.1.0")
    rel("wren", "libz", "1.2.0")
    scan("k1", 0, [("wren", "libz", "1.0.0")])
    scan("k2", 0, [("wren", "libz", "1.0.0")])
    adv("K1", "wren", "libz", [R(None, "1.1.0")])
    ky, kf = key(), key()
    ry = yank("wren", "libz", "1.1.0+b", 1, idem=ky)
    rf = freeze("k2", 2, 4, 1, idem=kf)
    t0 = time.monotonic()
    lib.RESTARTS.append([t0, None])
    subprocess.run(ARGS.restart_cmd, shell=True, check=False)
    for _ in range(600):
        if A.call("GET", "/health", timeout=2).status == 200:
            break
        time.sleep(0.1)
    lib.RESTARTS[-1][1] = time.monotonic()
    r = yank("wren", "libz", "1.1.0+b", 1, idem=ky)
    check("N24", "yank retry recognised after kill -9", (r.status, r.json) == (ry.status, ry.json),
          (ry, r))
    r = freeze("k2", 2, 4, 1, idem=kf)
    check("N24", "freeze retry recognised after kill -9", (r.status, r.json) == (rf.status, rf.json),
          (rf, r))
    expect("N24", "yank survives restart: yanking again 409 already_yanked",
           yank("wren", "libz", "1.1.0", 1), 409, "already_yanked")
    r = plan(2, 10)
    ups = r.json["plan"]["upgrades"] if r.status == 201 else r
    check("N24", "after restart: k2 frozen, k1 goes to 1.2.0 (1.1.0 yanked)",
          isinstance(ups, list) and [(u["deployment_id"], u["version"]) for u in ups] ==
          [("k1", "1.2.0")], ups)


def s_export():
    must_reset(fleet([("x1", "ta", 3, [0, 1, 2, 3, 4, 5, 6]), ("x2", "tb", 3, [0, 1, 2, 3, 4, 5, 6])]))
    rel("heron", "libz", "1.0")
    rel("heron", "libz", "1.1")
    rel("heron", "libz", "1.2")
    scan("x1", 0, [("heron", "libz", "1.0.0")])
    scan("x2", 0, [("heron", "libz", "1.0")])
    adv("X1", "heron", "libz", [R(None, "1.1")])
    ky, kf = key(), key()
    ry = yank("heron", "libz", "1.1.0", 1, idem=ky)
    rf = freeze("x2", 2, 3, 1, idem=kf)
    ex = A.call("GET", "/_test/export")
    check("N24", "export 200", ex.status == 200, ex)
    must_reset(fleet([("other", "ta", 1, [0])]))
    r = A.call("POST", "/_test/import", raw=ex.text)
    check("N24", "import of own stage-2 export 204", r.status == 204, r)
    r = yank("heron", "libz", "1.1.0", 1, idem=ky)
    check("N24", "yank retry recognised after import", (r.status, r.json) == (ry.status, ry.json), r)
    r = freeze("x2", 2, 3, 1, idem=kf)
    check("N24", "freeze retry recognised after import", (r.status, r.json) == (rf.status, rf.json), r)
    r = plan(2, 10)
    ups = r.json["plan"]["upgrades"] if r.status == 201 else r
    check("N24", "after import: x2 frozen, yanked 1.1 not used, x1 -> 1.2",
          isinstance(ups, list) and [(u["deployment_id"], u["ecosystem"], u["version"])
                                     for u in ups] == [("x1", "heron", "1.2")], ups)
    exs = exposures()
    check("N24/N8", "after import exposures keep ecosystem and scan text",
          [(e["deployment_id"], e.get("ecosystem"), e["version"]) for e in exs] ==
          [("x1", "heron", "1.0.0"), ("x2", "heron", "1.0")], exs)


# ============================================================ model fuzz
PKGS = [("plain", "pa"), ("wren", "pa"), ("heron", "pb"), ("crane", "pb"), ("crane", "pc"),
        ("wren", "pd")]


def s_fuzz():
    rng = random.Random(ARGS.seed + 7)
    for rnd in range(ARGS.fuzz_rounds):
        nd = rng.randint(3, 7)
        deps = [(f"f{i}", rng.choice(["ta", "tb"]), rng.randint(1, 5),
                 sorted(rng.sample(range(7), rng.randint(2, 5)))) for i in range(nd)]
        must_reset(fleet(deps))
        st = Model(deps)
        pools = {(e, p): sorted({V.gen(e, rng) for _ in range(12)}, key=V.sort_key(e))
                 for e, p in PKGS}
        day, nadv, bad = 0, 0, []
        for step in range(ARGS.fuzz_steps):
            day += rng.choice([0, 0, 1, 1, 2])
            kind = rng.choices(["rel", "adv", "expl", "scan", "chg", "plan", "yank", "freeze"],
                               [5, 3, 1, 5, 1, 3, 1, 1])[0]
            if kind == "rel":
                e, p = rng.choice(PKGS)
                v = rng.choice(pools[(e, p)])
                if rng.random() < .3:
                    v = respell(e, v, rng)
                r = rel(e if e != "plain" or rng.random() < .5 else None, p, v, day)
                ok = st.release(e, p, v, day, r)
            elif kind == "adv":
                e, p = rng.choice(PKGS)
                pool = pools[(e, p)]
                ranges = []
                for _ in range(rng.randint(1, 2)):
                    i, j = sorted(rng.sample(range(len(pool)), 2))
                    lo = pool[i] if rng.random() < .6 else None
                    hi = pool[j] if rng.random() < .85 else None
                    if lo and hi and V.cmp(e, lo, hi) >= 0:
                        lo = None
                    ranges.append(R(lo, hi))
                nadv += 1
                aid = f"X{nadv:03d}"
                sev = rng.randint(0, 100)
                r = adv(aid, e, p, ranges, sev, rng.randint(0, 1000), day)
                ok = st.advisory(aid, e, p, ranges, sev, day, r)
            elif kind == "expl":
                if not st.advs:
                    continue
                aid = rng.choice(sorted(st.advs))
                r = A.post(f"/advisories/{aid}/exploited", {"day": day}, FEED)
                ok = st.exploit(aid, day, r)
            elif kind == "scan":
                dep = rng.choice(deps)[0]
                pk = {}
                for (e, p) in PKGS:
                    cands = st.releases.get((e, p), [])
                    if cands and rng.random() < .6:
                        v = rng.choice(cands)
                        pk[(e, p)] = respell(e, v, rng) if rng.random() < .4 else v
                r = scan(dep, day, [(e, p, v) for (e, p), v in pk.items()])
                ok = st.scan(dep, pk, day, r)
            elif kind == "chg":
                dep = rng.choice(deps)[0]
                b = {"day": day, "windows": sorted(rng.sample(range(7), rng.randint(1, 4)))}
                r = A.post(f"/deployments/{dep}/changes", b, OPS)
                ok = st.change(dep, b, r)
            elif kind == "yank":
                e, p = rng.choice(PKGS)
                cands = st.releases.get((e, p), [])
                v = respell(e, rng.choice(cands), rng) if cands and rng.random() < .85 \
                    else rng.choice(pools[(e, p)])
                r = yank(e, p, v, day)
                ok = st.yank(e, p, v, day, r)
            elif kind == "freeze":
                dep = rng.choice(deps)[0]
                f = day + rng.randint(0, 3)
                u = f + rng.randint(0, 3)
                r = freeze(dep, f, u, day)
                ok = st.freeze(dep, f, u, day, r)
            else:
                slots = rng.choice([0, 1, 1, 2, 3, 5, 50])
                r = plan(day, slots)
                ok = st.plan(day, r)
                if ok is True and r.status == 201 and ARGS.ref_policy:
                    from model2 import starting_policy
                    want = starting_policy(st, day, slots)
                    got = {(u["deployment_id"], u["ecosystem"], u["package"], u["version"])
                           for u in r.json["plan"]["upgrades"]}
                    if got != want:
                        bad.append(("N33", f"round {rnd} step {step} plan day {day} slots {slots}"
                                    " differs from examiner starting policy",
                                    {"extra": sorted(got - want)[:4],
                                     "missing": sorted(want - got)[:4]}))
                if ok is True and r.status == 201:
                    probs = oracle_plan(r.json["plan"], day, slots, st)
                    if probs:
                        bad.append(("N17-22", f"round {rnd} step {step} plan day {day} slots "
                                    f"{slots}", probs))
            if ok is not True:
                bad.append(("N7/N19-21", f"round {rnd} step {step} {kind}", ok))
            ex, err = lib.all_exposures(A, limit=rng.choice([3, 100, 500]))
            want = st.exposure_list()
            if err is not None or lib.named(ex, want) != want:
                bad.append(("N1-8", f"round {rnd} step {step} after {kind} day {day} exposures "
                            "differ", {"err": repr(err), "got": ex[:3], "want": want[:3],
                                       "extra": [e for e in ex if e not in want][:3],
                                       "missing": [e for e in want if e not in ex][:3]}))
                break
            if rng.random() < .3:
                eco = rng.choice(V.ECOS)
                ex2, err = lib.all_exposures(A, extra=f"&ecosystem={eco}")
                w2 = st.exposure_list(eco)
                if err is not None or lib.named(ex2, w2) != w2:
                    bad.append(("N5", f"round {rnd} step {step} ecosystem={eco} filter differs",
                                (ex2[:3], w2[:3])))
            s = A.get("/summary")
            if not same(s.json, st.summary()):
                bad.append(("E56", f"round {rnd} step {step} summary", (s.json, st.summary())))
                break
        for rid, where, what in bad[:6]:
            check(rid, f"fuzz {where}", False, what)
        check("N1-22", f"fuzz round {rnd} (seed {ARGS.seed}) matched model", not bad,
              f"{len(bad)} problems")


# ============================================================ volume + concurrency
def s_volume():
    """Full data volume, every ecosystem: 20 teams, 300 deployments, 100 packages, 3000
    releases, 600 advisories, 30 packages per deployment; plans each day for N days with the
    oracle on some; 50-way parallel reads/writes; latency against half the limit."""
    rng = random.Random(ARGS.seed + 99)
    teams = [f"t{i:02d}" for i in range(20)]
    deps = [(f"d{i:03d}", teams[i % 20], 1 + i % 5, sorted(rng.sample(range(7), rng.randint(1, 3))))
            for i in range(300)]
    must_reset(fleet(deps, teams=teams))
    st = Model(deps)
    pk = [(V.ECOS[i % 4], f"pkg{i:03d}") for i in range(100)]
    pools = {}
    for e, p in pk:
        s = set()
        while len(s) < 30:
            s.add(V.gen(e, rng))
        vs = sorted(s, key=V.sort_key(e))
        # dedupe same-version spellings
        out = []
        for v in vs:
            if not out or V.cmp(e, out[-1], v) != 0:
                out.append(v)
        pools[(e, p)] = out[:30]
    jobs = [(e, p, v) for (e, p) in pk for v in pools[(e, p)]]

    def do_rel(j):
        e, p, v = j
        return j, rel(e, p, v, 0)
    with ThreadPoolExecutor(50) as ex:
        for (e, p, v), r in ex.map(do_rel, jobs):
            if r.status == 201:
                st.releases.setdefault((e, p), []).append(v)
    n_rel = sum(len(x) for x in st.releases.values())
    check("N6", f"full volume: {n_rel} releases accepted in 50-way parallel", n_rel == len(jobs),
          n_rel)
    advj = []
    for i in range(600):
        e, p = pk[rng.randrange(100)]
        pool = pools[(e, p)]
        a, b = sorted(rng.sample(range(len(pool)), 2))
        ranges = [R(pool[a] if rng.random() < .5 else None, pool[b])]
        advj.append((f"A{i:03d}", e, p, ranges, rng.randint(0, 100)))

    def do_adv(j):
        return j, adv(j[0], j[1], j[2], j[3], j[4], 100, 0)
    with ThreadPoolExecutor(50) as ex:
        for (aid, e, p, ranges, sev), r in ex.map(do_adv, advj):
            if r.status == 201:
                st.advs[aid] = {"eco": e, "package": p, "ranges": ranges, "severity": sev,
                                "exploited": None}
    check("N1", "600 advisories accepted", len(st.advs) == 600, len(st.advs))

    def do_scan(d):
        sel = rng.sample(pk, 30)
        ents = {(e, p): respell(e, rng.choice(pools[(e, p)][:20]), rng) for e, p in sel}
        return d, ents, scan(d, 0, [(e, p, v) for (e, p), v in ents.items()])
    with ThreadPoolExecutor(50) as ex:
        for d, ents, r in ex.map(do_scan, [x[0] for x in deps]):
            if r.status == 200:
                st.deps[d]["running"] = ents
    st._recompute(0)
    ex, err = lib.all_exposures(A)
    want = st.exposure_list()
    check("N1-8", f"full volume exposures match model ({len(want)})",
          err is None and lib.named(ex, want) == want, (err, len(ex), len(want)))
    worst = 0.0
    for day in range(ARGS.volume_days):
        if day:
            # yanks and freezes along the way
            for _ in range(3):
                e, p = rng.choice(pk)
                v = rng.choice(st.releases[(e, p)])
                r = yank(e, p, v, day)
                st.yank(e, p, v, day, r)
            dd = rng.choice(deps)[0]
            u_ = day + rng.randint(0, 4)
            st.freeze(dd, day, u_, day, freeze(dd, day, u_, day))
        slots = rng.choice([5, 20, 100, 1000])
        r = plan(day, slots)
        worst = max(worst, r.dt)
        st.plan(day, r)
        if r.status == 201 and day < ARGS.volume_oracle_days:
            probs = oracle_plan(r.json["plan"], day, slots, st)
            check("N17-22", f"full volume plan day {day} slots {slots} ({r.dt:.3f}s) oracle",
                  not probs, probs[:5])
        # apply the plan as the teams would: rescan upgraded deployments
        if r.status == 201:
            by = {}
            for u in r.json["plan"]["upgrades"]:
                by.setdefault(u["deployment_id"], []).append(u)

            def do_up(item):
                d, us = item
                ents = dict(st.deps[d]["running"])
                for u in us:
                    ents[(u["ecosystem"], u["package"])] = u["version"]
                return d, ents, scan(d, day, [(e, p, v) for (e, p), v in ents.items()])
            with ThreadPoolExecutor(50) as ex:
                for d, ents, rr in ex.map(do_up, list(by.items())):
                    st.scan(d, ents, day, rr)
    check("PERF", f"worst plan time at full volume {worst:.3f}s <= 0.5s (half of 1 s limit)",
          worst <= 0.5, worst)
    # 50-way mixed read load
    paths = ["/summary", "/exposures?limit=500", "/exposures?ecosystem=crane&limit=500",
             "/deployments/d007", "/exposures?ecosystem=wren&deployment_id=d010",
             "/advisories/A001", "/dashboard"]

    def hit(i):
        p = paths[i % len(paths)]
        return A.get(p, token=None if p == "/dashboard" else OPS)
    with ThreadPoolExecutor(50) as ex:
        rs = list(ex.map(hit, range(1000)))
    bad = [r for r in rs if r.status != 200]
    slow = max(rs, key=lambda r: r.dt)
    check("PERF", f"1000 reads at 50 in flight all 200; slowest {slow.dt:.3f}s {slow.path}",
          not bad and slow.dt <= 0.5, (bad[:3], slow))


SECTIONS = ["eco", "versions", "yanks", "freezes", "slots", "export", "durable", "fuzz",
            "volume"]


def main():
    global A, ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("--only", default="")
    ap.add_argument("--skip", default="")
    ap.add_argument("--restart-cmd", default="")
    ap.add_argument("--seed", type=int, default=int(time.time()) % 100000)
    ap.add_argument("--fuzz-rounds", type=int, default=6)
    ap.add_argument("--ref-policy", action="store_true",
                    help="also require each fuzz plan to equal the examiner's starting policy")
    ap.add_argument("--fuzz-steps", type=int, default=70)
    ap.add_argument("--order-pairs", type=int, default=60)
    ap.add_argument("--volume-days", type=int, default=20)
    ap.add_argument("--volume-oracle-days", type=int, default=6)
    ARGS = ap.parse_args()
    A = Api(ARGS.base)
    print(f"seed {ARGS.seed}")
    only = [s for s in ARGS.only.split(",") if s]
    skip = [s for s in ARGS.skip.split(",") if s]
    for name in SECTIONS:
        if (only and name not in only) or name in skip:
            continue
        lib.CURRENT[0] = name
        print(f"\n--- section {name}", flush=True)
        try:
            globals()[f"s_{name}"]()
        except Exception:  # noqa: BLE001
            check("CRASH", f"section {name} raised", False, traceback.format_exc()[-1500:])
    raise SystemExit(lib.summary_line())


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Examiner black-box checks for exposure stage 1, one section per group of E-lines.

Usage: python3 probe.py BASE_URL [--only s1,s2] [--skip s1] [--restart-cmd 'CMD'] [--seed N]
  --restart-cmd  shell command that kills the service with no chance to shut down
                 (e.g. `docker kill` + `docker start`) and returns once it may be probed;
                 enables the restart sections (E12, E62).
Exit 0 only when every check passes and no response took longer than the spec's limit.
"""
from __future__ import annotations

import argparse
import copy
import random
import subprocess
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

from lib import (FEED, OPS, SCANNER, Api, check, expect, fleet, team_tok, key, all_exposures,
                 in_any, fix_by, summary_line, error_shape_ok, same, named)
import lib
import model as M

A = None  # Api
ARGS = None


def rel(pkg, ver, day=0, **kw):
    return A.post("/releases", {"package": pkg, "version": ver, "day": day}, FEED, **kw)


def adv(aid, pkg, ranges, sev=50, lik=100, day=0, **kw):
    return A.post("/advisories", {"advisory_id": aid, "package": pkg, "ranges": ranges,
                                  "severity": sev, "likelihood": lik, "day": day}, FEED, **kw)


def scan(dep, day, pk: dict, **kw):
    return A.post(f"/deployments/{dep}/scans",
                  {"day": day, "packages": [{"package": p, "version": v}
                                            for p, v in pk.items()]}, SCANNER, **kw)


def day_now():
    r = A.get("/summary")
    return r.json.get("day") if r.status == 200 and isinstance(r.json, dict) else r


def must_reset(body=None):
    r = A.reset(body or fleet())
    if r.status != 204:
        raise RuntimeError(f"reset refused: {r!r}")


R = lambda i, f: {"introduced": i, "fixed": f}  # noqa: E731


# ======================================================================= sections
def s_health():
    r = A.call("GET", "/health")
    expect("E21", "GET /health is 200 without a token", r, 200)


def s_reset():
    must_reset()
    rel("libx", "1.0.0", 5)
    good = fleet()
    bads = {
        "not json": "{nope", "json array": "[]",
        "missing feed_token": {k: v for k, v in good.items() if k != "feed_token"},
        "unknown top field": {**good, "zz": 1},
        "unknown team field": {**good, "teams": [{**good["teams"][0], "zz": 1}, good["teams"][1]]},
        "unknown deployment field": {**good, "deployments": [{**good["deployments"][0], "zz": 1}]
                                     + good["deployments"][1:]},
        "dup team_id": {**good, "teams": good["teams"] + [{"team_id": "ta", "token": "q1"}]},
        "dup deployment_id": {**good, "deployments": good["deployments"] + [good["deployments"][0]]},
        "dup token team/feed": {**good, "feed_token": team_tok("ta")},
        "dup token ops/scanner": {**good, "ops_token": SCANNER},
        "empty token": {**good, "ops_token": ""},
        "empty team_id": {**good, "teams": [{"team_id": "", "token": "q2"}]},
        "deployment unknown team": {**good, "deployments": [
            {"deployment_id": "z", "team_id": "nope", "criticality": 1, "windows": [0]}]},
        "criticality 0": {**good, "deployments": [{**good["deployments"][0], "criticality": 0}]},
        "criticality 6": {**good, "deployments": [{**good["deployments"][0], "criticality": 6}]},
        "criticality true": {**good, "deployments": [{**good["deployments"][0], "criticality": True}]},
        "criticality '3'": {**good, "deployments": [{**good["deployments"][0], "criticality": "3"}]},
        "windows []": {**good, "deployments": [{**good["deployments"][0], "windows": []}]},
        "windows [7]": {**good, "deployments": [{**good["deployments"][0], "windows": [7]}]},
        "windows [-1]": {**good, "deployments": [{**good["deployments"][0], "windows": [-1]}]},
        "windows dup": {**good, "deployments": [{**good["deployments"][0], "windows": [1, 1]}]},
        "deployment id bad chars": {**good, "deployments": [{**good["deployments"][0],
                                                            "deployment_id": "d 1"}]},
        "teams not list": {**good, "teams": {"ta": "x"}},
    }
    for name, body in bads.items():
        r = A.call("POST", "/_test/reset", raw=body) if isinstance(body, str) else A.reset(body)
        expect("E26", f"invalid reset ({name}) is 422", r, 422, "validation_failed")
    check("E26", "invalid resets changed nothing: day still 5", day_now() == 5, day_now())
    expect("E26", "invalid resets changed nothing: release still there",
           rel("libx", "1.0.0", 5), 409, "already_released")
    expect("E26", "valid reset is 204", A.reset(fleet()), 204)
    check("E27", "after reset day is 0", day_now() == 0, day_now())
    expect("E27", "after reset no releases", rel("libx", "1.0.0", 0), 201)
    expect("E27", "after reset no advisories", A.get("/advisories/ANY"), 404, "not_found")
    d = A.get("/deployments/dp1")
    check("E27", "after reset no scans (last_scan_day null, no packages)",
          d.status == 200 and d.json["deployment"]["last_scan_day"] is None
          and d.json["deployment"]["packages"] == [], d)
    # after reset, a plan for day 0 is allowed (no plans survive)
    must_reset()
    expect("E27", "plan day 0 after reset", A.post("/plans", {"day": 0, "slots": 0}, OPS), 201)
    must_reset()
    expect("E27", "plan day 0 again after another reset (plans cleared)",
           A.post("/plans", {"day": 0, "slots": 0}, OPS), 201)
    s = A.get("/summary")
    check("E27", "summary after reset all zero",
          s.status == 200 and {k: s.json.get(k) for k in
                               ("day", "open_exposures", "overdue", "exploited_open", "risk")}
          == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}, s)


def s_auth():
    must_reset()
    ta, tb = team_tok("ta"), team_tok("tb")
    rel("libx", "1.0.0")
    adv("AU1", "libx", [R(None, None)])
    eps = [("POST", "/releases", {"package": "libx", "version": "2.0.0", "day": 0}),
           ("POST", "/advisories", {"advisory_id": "AU2", "package": "libx",
                                    "ranges": [R(None, None)], "severity": 1, "likelihood": 1,
                                    "day": 0}),
           ("POST", "/advisories/AU1/exploited", {"day": 0}),
           ("POST", "/deployments/dp1/scans", {"day": 0, "packages": []}),
           ("POST", "/deployments/dp1/changes", {"day": 0, "criticality": 2}),
           ("POST", "/tokens", {"role": "feed", "token": "zz-new", "day": 0}),
           ("POST", "/plans", {"day": 0, "slots": 0}),
           ("GET", "/deployments/dp1", None), ("GET", "/exposures", None),
           ("GET", "/advisories/AU1", None), ("GET", "/summary", None)]
    for m, p, b in eps:
        expect("E28", f"{m} {p} without Authorization is 401",
               A.call(m, p, body=b), 401, "unauthenticated")
        expect("E28", f"{m} {p} unknown bearer is 401",
               A.call(m, p, body=b, token="nobody"), 401, "unauthenticated")
        expect("E28", f"{m} {p} non-Bearer scheme is 401",
               A.call(m, p, body=b, headers={"Authorization": f"Basic {OPS}"}), 401,
               "unauthenticated")
    allowed = {
        "/releases": {FEED}, "/advisories": {FEED}, "/advisories/AU1/exploited": {FEED},
        "/deployments/dp1/scans": {SCANNER}, "/deployments/dp1/changes": {OPS},
        "/tokens": {OPS}, "/plans": {OPS},
        "/deployments/dp1": {OPS, ta}, "/exposures": {OPS, ta, tb},
        "/advisories/AU1": {OPS}, "/summary": {OPS},
    }
    for m, p, b in eps:
        for who in (FEED, SCANNER, OPS, ta):
            if who in allowed[p]:
                continue
            expect("E29", f"{m} {p} as {who} is 403", A.call(m, p, body=b, token=who),
                   403, "forbidden")
    expect("E30", "team tb GET other team's deployment is 404",
           A.get("/deployments/dp1", token=tb), 404, "not_found")
    expect("E30", "team ta GET own deployment is 200", A.get("/deployments/dp1", token=ta), 200)
    expect("E51", "team tb /exposures?deployment_id=dp1 (other team) is 404",
           A.get("/exposures?deployment_id=dp1", token=tb), 404, "not_found")
    expect("E24", "ops GET unknown deployment is 404", A.get("/deployments/nope"), 404, "not_found")
    expect("E24", "team GET unknown deployment is 404",
           A.get("/deployments/nope", token=ta), 404, "not_found")


def s_order():
    must_reset()
    rel("libx", "1.0.0", 10)
    bad = {"package": "BAD", "version": "1.0.0", "day": 3}
    expect("E25", "unknown token beats forbidden+bad body", A.post("/releases", bad, "nobody"),
           401, "unauthenticated")
    expect("E25", "forbidden beats unknown path id + bad body",
           A.post("/deployments/nope/scans", {"zz": 1}, team_tok("ta")), 403, "forbidden")
    expect("E25", "forbidden beats unknown path (ops on exploited)",
           A.post("/advisories/nope/exploited", {"zz": 1}, OPS), 403, "forbidden")
    expect("E25", "unknown path id beats bad body",
           A.post("/deployments/nope/scans", {"zz": 1}, SCANNER), 404, "not_found")
    expect("E25", "unknown path id beats missing Idempotency-Key",
           A.post("/deployments/nope/scans", {"day": 10, "packages": []}, SCANNER, idem=None),
           404, "not_found")
    expect("E25", "unknown path id beats stale day",
           A.post("/advisories/nope/exploited", {"day": 1}, FEED), 404, "not_found")
    expect("E25", "bad body beats stale_time", A.post("/releases", bad, FEED), 422,
           "validation_failed")
    expect("E25", "missing key beats stale_time",
           A.post("/releases", {"package": "libx", "version": "3.0.0", "day": 1}, FEED,
                  idem=None), 422, "validation_failed")
    k = key()
    expect("E25", "setup", rel("libx", "2.0.0", 10, idem=k), 201)
    expect("E25", "key reuse (different body) beats stale_time",
           rel("libx", "2.0.1", 1, idem=k), 409, "idempotency_key_reuse")
    expect("E25", "stale_time beats state conflict (already_released)",
           rel("libx", "1.0.0", 9), 409, "stale_time")
    adv("OR1", "libx", [R(None, None)], day=10)
    A.post("/advisories/OR1/exploited", {"day": 10}, FEED)
    expect("E25", "stale_time beats already_exploited",
           A.post("/advisories/OR1/exploited", {"day": 2}, FEED), 409, "stale_time")
    expect("E25", "stale_time beats already_exists",
           adv("OR1", "libx", [R(None, None)], day=2), 409, "stale_time")
    expect("E25", "stale_time beats unknown_release",
           scan("dp1", 2, {"libx": "9.9.9"}), 409, "stale_time")
    expect("E25", "stale_time before unknown team (team_id is body, not path)", A.post("/tokens", {"team_id": "nope", "token": "q9", "day": 1},
                                          OPS), 409, "stale_time")


def s_days():
    must_reset()
    for name, d in {"-1": -1, "1.5": 1.5, "'1'": "1", "true": True, "null": None}.items():
        expect("E13", f"day {name} is 422", rel("libx", "1.0.0", d), 422, "validation_failed")
    expect("E13", "missing day is 422",
           A.post("/releases", {"package": "libx", "version": "1.0.0"}, FEED), 422,
           "validation_failed")
    expect("E13", "day 1.0 (float) is 422", A.post("/releases", None, FEED,
           raw='{"package":"libx","version":"1.0.0","day":1.0}'), 422, "validation_failed")
    rel("libx", "1.0.0", 0)
    # refused requests do not raise the day
    rel("libx", "bad", 50)
    rel("libx", "1.0.0", 50)
    A.post("/advisories/nope/exploited", {"day": 50}, FEED)
    A.post("/deployments/dp1/scans", {"day": 50, "packages": [{"package": "libx",
                                                                "version": "7.7.7"}]}, SCANNER)
    A.post("/releases", {"package": "libx", "version": "1.0.1", "day": 50}, FEED, idem=None)
    A.post("/releases", {"package": "libx", "version": "1.0.1", "day": 50}, SCANNER)
    check("E15", "422/409/404/403 at day 50 left highest day at 0", day_now() == 0, day_now())
    expect("E15", "day 10 accepted after refusals at 50", rel("libx", "1.1.0", 10), 201)
    expect("E14", "same day (10) is accepted", rel("libx", "1.2.0", 10), 201)
    expect("E14", "day 9 < 10 is stale_time", rel("libx", "1.3.0", 9), 409, "stale_time")
    expect("E14", "stale request changed nothing", rel("libx", "1.3.0", 10), 201)
    check("E15", "summary day is 10", day_now() == 10, day_now())
    expect("E14", "stale scan", scan("dp1", 3, {}), 409, "stale_time")
    expect("E14", "stale change", A.post("/deployments/dp1/changes", {"day": 3, "criticality": 2},
                                         OPS), 409, "stale_time")
    expect("E14", "stale plan", A.post("/plans", {"day": 3, "slots": 1}, OPS), 409, "stale_time")
    expect("E14", "stale token", A.post("/tokens", {"role": "feed", "token": "q3", "day": 3}, OPS),
           409, "stale_time")
    expect("E14", "stale token changed nothing (old feed works)", rel("libx", "1.4.0", 10), 201)
    d = A.get("/deployments/dp1").json["deployment"]
    check("E14", "stale change changed nothing", d["criticality"] == 3, d)
    expect("E14", "plan day 10 still possible after stale plan attempt",
           A.post("/plans", {"day": 10, "slots": 0}, OPS), 201)


def s_versions():
    must_reset()
    bads = ["01.0.0", "1.0", "1.0.0.0", "1.0.0-rc1", " 1.0.0", "1.0.0 ", "1234567890.0.0",
            "-1.0.0", "1.0.0\n", "1..0", "a.b.c", "", "1.00.0", "+1.0.0", "1.0.0.", "１.0.0"]
    for v in bads:
        expect("E17", f"release version {v!r} is 422", rel("libx", v), 422, "validation_failed")
    expect("E17", "release version 100 (number) is 422",
           A.post("/releases", {"package": "libx", "version": 100, "day": 0}, FEED), 422)
    for v in ("0.0.0", "999999999.999999999.999999999", "1.9.0", "1.10.0", "10.0.0"):
        expect("E17", f"release version {v} accepted", rel("libx", v), 201)
    expect("E19", "advisory introduced 1.9.0 fixed 1.10.0 (numeric order) accepted",
           adv("V1", "libx", [R("1.9.0", "1.10.0")]), 201)
    expect("E19", "introduced newer than fixed is 422",
           adv("V2", "libx", [R("1.10.0", "1.9.0")]), 422, "validation_failed")
    expect("E19", "introduced == fixed is 422",
           adv("V3", "libx", [R("1.9.0", "1.9.0")]), 422, "validation_failed")
    expect("E17", "bad version in a range is 422",
           adv("V4", "libx", [R("1.9", None)]), 422, "validation_failed")
    expect("E19", "range null/null accepted", adv("V5", "libx", [R(None, None)]), 201)
    expect("E19", "range missing 'fixed' key is 422",
           adv("V6", "libx", [{"introduced": "1.0.0"}]), 422, "validation_failed")
    expect("E23", "range with extra field is 422",
           adv("V7", "libx", [{"introduced": None, "fixed": None, "zz": 1}]), 422,
           "validation_failed")
    scan("dp1", 0, {"libx": "1.10.0"})
    ex, _ = all_exposures(A)
    ids = sorted(e["advisory_id"] for e in ex if e["deployment_id"] == "dp1")
    check("E18", "1.10.0 is not inside [1.9.0,1.10.0) (fixed exclusive, numeric)", ids == ["V5"], ex)
    scan("dp1", 0, {"libx": "1.9.0"})
    ex, _ = all_exposures(A)
    ids = sorted(e["advisory_id"] for e in ex if e["deployment_id"] == "dp1")
    check("E19", "1.9.0 is inside [1.9.0,1.10.0) (introduced inclusive)", ids == ["V1", "V5"], ex)
    scan("dp1", 0, {"libx": "10.0.0"})
    ex, _ = all_exposures(A)
    ids = sorted(e["advisory_id"] for e in ex if e["deployment_id"] == "dp1")
    check("E18", "10.0.0 not inside [1.9.0,1.10.0)", ids == ["V5"], ex)


def s_names():
    must_reset()
    for p in ("Libx", "-lib", "lib_x", "lib.x", "", "a" * 65, "lib x", "é"):
        expect("E20", f"package {p!r} is 422", rel(p, "1.0.0"), 422, "validation_failed")
    for p in ("a" * 64, "0lib", "l-i-b-", "9"):
        expect("E20", f"package {p!r} accepted", rel(p, "1.0.0"), 201)
    for a in ("a" * 65, "a b", "", "a/b", "é"):
        expect("E20", f"advisory_id {a!r} is 422", adv(a, "libx", [R(None, None)]), 422,
               "validation_failed")
    expect("E20", "advisory_id of 64 allowed chars accepted",
           adv("A:b.c_d-" + "x" * 56, "libx", [R(None, None)]), 201)
    expect("E20", "reset with deployment id 'D.1:x_y-Z' accepted",
           A.reset(fleet([("D.1:x_y-Z", "ta", 1, [0])])), 204)
    expect("E20", "reset with 65-char deployment id is 422",
           A.reset(fleet([("d" * 65, "ta", 1, [0])])), 422, "validation_failed")


def s_tokens():
    must_reset()
    ta, tb = team_tok("ta"), team_tok("tb")
    bads = {
        "role+team_id": {"role": "feed", "team_id": "ta", "token": "n1", "day": 0},
        "neither": {"token": "n1", "day": 0},
        "role ops": {"role": "ops", "token": "n1", "day": 0},
        "role team": {"role": "team", "token": "n1", "day": 0},
        "role 1": {"role": 1, "token": "n1", "day": 0},
        "empty token": {"role": "feed", "token": "", "day": 0},
        "token number": {"role": "feed", "token": 5, "day": 0},
        "missing token": {"role": "feed", "day": 0},
        "extra field": {"role": "feed", "token": "n1", "day": 0, "zz": 1},
        "feed key": {"feed": True, "token": "n1", "day": 0},
    }
    for name, b in bads.items():
        expect("E31", f"POST /tokens {name} is 422", A.post("/tokens", b, OPS), 422,
               "validation_failed")
    expect("E31", "422 token requests changed nothing (old feed works)", rel("lib", "1.0.0"), 201)
    expect("E32", "unknown team is 404",
           A.post("/tokens", {"team_id": "nope", "token": "n1", "day": 0}, OPS), 404, "not_found")
    for tok, who in ((OPS, "ops"), (tb, "team tb"), (FEED, "feed's own"), (SCANNER, "scanner")):
        expect("E32", f"token held by {who} is token_taken",
               A.post("/tokens", {"role": "feed", "token": tok, "day": 0}, OPS), 409, "token_taken")
    r = A.post("/tokens", {"team_id": "ta", "token": "ta-new-secret", "day": 1}, OPS)
    expect("E31", "team token rotation 200", r, 200)
    check("E33", "answer is {token:{team_id,day}} and omits the token",
          r.status == 200 and r.json.get("token", {}).get("team_id") == "ta"
          and r.json["token"].get("day") == 1 and "ta-new-secret" not in r.text, r)
    expect("E33", "old team token now 401", A.get("/deployments/dp1", token=ta), 401,
           "unauthenticated")
    expect("E33", "new team token acts as ta", A.get("/deployments/dp1", token="ta-new-secret"),
           200)
    expect("E33", "new team token still 404 on other team",
           A.get("/deployments/dp2", token="ta-new-secret"), 404, "not_found")
    expect("E32", "a token held earlier (old ta) is token_taken",
           A.post("/tokens", {"role": "scanner", "token": ta, "day": 1}, OPS), 409, "token_taken")
    r = A.post("/tokens", {"role": "feed", "token": "feed-new-secret", "day": 1}, OPS)
    expect("E31", "feed rotation 200", r, 200)
    check("E33", "feed answer omits token", "feed-new-secret" not in r.text, r)
    expect("E33", "old feed token 401", rel("lib", "2.0.0", 1), 401, "unauthenticated")
    expect("E33", "new feed token publishes",
           A.post("/releases", {"package": "lib", "version": "2.0.0", "day": 1},
                  "feed-new-secret"), 201)
    expect("E32", "old feed token cannot be given back to feed",
           A.post("/tokens", {"role": "feed", "token": FEED, "day": 1}, OPS), 409, "token_taken")
    r = A.post("/tokens", {"role": "scanner", "token": "scan-new", "day": 1}, OPS)
    expect("E31", "scanner rotation 200", r, 200)
    expect("E33", "new scanner scans",
           A.post("/deployments/dp1/scans", {"day": 1, "packages": []}, "scan-new"), 200)
    expect("E33", "old scanner 401", scan("dp1", 1, {}), 401, "unauthenticated")


def s_releases_advisories():
    must_reset()
    r = rel("libz", "1.2.0", 0)
    check("E34", "201 release body", r.status == 201 and same(r.json, {
        "release": {"package": "libz", "version": "1.2.0", "day": 0}}), r)
    expect("E35", "duplicate release 409", rel("libz", "1.2.0", 0), 409, "already_released")
    expect("E34", "same version other package ok", rel("liby", "1.2.0", 0), 201)
    expect("E23", "release extra field 422", A.post("/releases", {"package": "libz",
           "version": "3.0.0", "day": 0, "zz": None}, FEED), 422, "validation_failed")
    r = adv("AD1", "libnotyet", [R("1.0.0", "1.2.0")], 75, 120, 3)
    want = {"advisory": {"advisory_id": "AD1", "package": "libnotyet",
                         "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
                         "likelihood": 120, "published_day": 3, "exploited_day": None}}
    check("E37", "201 advisory body exact (unreleased package allowed)",
          r.status == 201 and same(r.json, want), r)
    expect("E37", "duplicate advisory id 409", adv("AD1", "libz", [R(None, None)], day=3), 409,
           "already_exists")
    for name, kw in {"ranges 0": {"ranges": []}, "ranges 11": {"ranges": [R(None, None)] * 11},
                     "sev -1": {"sev": -1}, "sev 101": {"sev": 101}, "sev 50.5": {"sev": 50.5},
                     "sev true": {"sev": True}, "lik -1": {"lik": -1}, "lik 1001": {"lik": 1001},
                     "ranges not list": {"ranges": R(None, None)}}.items():
        a = dict(aid="ADX", pkg="libz", ranges=[R(None, None)], day=3)
        a.update(kw)
        expect("E36", f"advisory {name} is 422", adv(**a), 422, "validation_failed")
    for name, kw in {"ranges 10": {"ranges": [R(None, None)] * 10}, "sev 0": {"sev": 0},
                     "sev 100": {"sev": 100}, "lik 0": {"lik": 0}, "lik 1000": {"lik": 1000}}.items():
        a = dict(aid="ADok" + name.replace(" ", ""), pkg="libz", ranges=[R(None, None)], day=3)
        a.update(kw)
        expect("E36", f"advisory {name} accepted", adv(**a), 201)
    expect("E23", "advisory extra field 422", A.post("/advisories", {
        "advisory_id": "ADY", "package": "libz", "ranges": [R(None, None)], "severity": 1,
        "likelihood": 1, "day": 3, "published_day": 3}, FEED), 422, "validation_failed")
    r = A.post("/advisories/AD1/exploited", {"day": 9}, FEED)
    check("E38", "exploited 200 with exploited_day 9 and rest unchanged",
          r.status == 200 and same(r.json["advisory"], {**want["advisory"], "exploited_day": 9}), r)
    expect("E38", "exploited again 409", A.post("/advisories/AD1/exploited", {"day": 9}, FEED),
           409, "already_exploited")
    expect("E51", "exploited unknown id 404",
           A.post("/advisories/NOPE/exploited", {"day": 9}, FEED), 404, "not_found")
    expect("E23", "exploited extra field 422",
           A.post("/advisories/ADoksev0/exploited", {"day": 9, "zz": 1}, FEED), 422)
    r = A.get("/advisories/AD1")
    check("E39", "GET advisory (ops)", r.status == 200 and same(r.json, {
        "advisory": {**want["advisory"], "exploited_day": 9}}), r)
    expect("E39", "GET unknown advisory 404", A.get("/advisories/NOPE"), 404, "not_found")


def s_deployments():
    must_reset()
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        rel("libb", v)
    rel("liba", "1.0.0")
    d = A.get("/deployments/dp2").json
    check("E42", "GET deployment before scan", same(d, {"deployment": {
        "deployment_id": "dp2", "team_id": "tb", "criticality": 5, "windows": [0, 3],
        "packages": [], "last_scan_day": None}}), d)
    r = scan("dp2", 4, {"libb": "1.0.0", "liba": "1.0.0"})
    want = {"deployment": {"deployment_id": "dp2", "team_id": "tb", "criticality": 5,
                           "windows": [0, 3], "packages": [{"package": "liba", "version": "1.0.0"},
                                                           {"package": "libb", "version": "1.0.0"}],
                           "last_scan_day": 4}}
    check("E42", "scan 200 returns deployment, packages in package order", r.status == 200
          and same(r.json, want), r)
    check("E42", "GET deployment after scan", same(A.get("/deployments/dp2", token=team_tok("tb")).json,
          want), A.get("/deployments/dp2").json)
    expect("E41", "package listed twice 422",
           A.post("/deployments/dp2/scans", {"day": 5, "packages": [
               {"package": "libb", "version": "1.0.0"}, {"package": "libb", "version": "1.1.0"}]},
               SCANNER), 422, "validation_failed")
    expect("E41", "unreleased version 409", scan("dp2", 5, {"libb": "1.5.0"}), 409,
           "unknown_release")
    expect("E41", "unreleased package 409", scan("dp2", 5, {"nope": "1.0.0"}), 409,
           "unknown_release")
    expect("E23", "scan package entry with extra field 422",
           A.post("/deployments/dp2/scans", {"day": 5, "packages": [
               {"package": "libb", "version": "1.0.0", "zz": 1}]}, SCANNER), 422)
    expect("E22", "scan packages missing 422", A.post("/deployments/dp2/scans", {"day": 5},
                                                       SCANNER), 422)
    check("E40", "refused scans changed nothing", same(A.get("/deployments/dp2").json, want),
          A.get("/deployments/dp2").json)
    r = scan("dp2", 6, {"libb": "2.0.0"})
    check("E40", "scan replaces everything", r.status == 200 and
          r.json["deployment"]["packages"] == [{"package": "libb", "version": "2.0.0"}], r)
    r = scan("dp2", 7, {})
    check("E40", "empty scan = runs nothing", r.status == 200 and
          r.json["deployment"]["packages"] == [] and r.json["deployment"]["last_scan_day"] == 7, r)
    # changes
    for name, b in {"no fields": {"day": 8}, "crit 0": {"day": 8, "criticality": 0},
                    "crit 6": {"day": 8, "criticality": 6}, "windows []": {"day": 8, "windows": []},
                    "windows [7]": {"day": 8, "windows": [7]},
                    "windows dup": {"day": 8, "windows": [2, 2]},
                    "extra": {"day": 8, "criticality": 2, "zz": 1},
                    "crit null": {"day": 8, "criticality": None},
                    "team_id": {"day": 8, "team_id": "ta"}}.items():
        expect("E43", f"change {name} is 422",
               A.post("/deployments/dp2/changes", b, OPS), 422, "validation_failed")
    expect("E24", "change unknown deployment 404",
           A.post("/deployments/nope/changes", {"day": 8, "criticality": 2}, OPS), 404, "not_found")
    r = A.post("/deployments/dp2/changes", {"day": 8, "windows": [1, 4]}, OPS)
    check("E43", "change windows only keeps criticality", r.status == 200 and
          r.json["deployment"]["criticality"] == 5 and
          sorted(r.json["deployment"]["windows"]) == [1, 4], r)
    r = A.post("/deployments/dp2/changes", {"day": 8, "criticality": 2}, OPS)
    check("E43", "change criticality only keeps windows", r.status == 200 and
          r.json["deployment"]["criticality"] == 2 and
          sorted(r.json["deployment"]["windows"]) == [1, 4], r)


def s_exposures():
    must_reset(fleet([("d1", "ta", 2, [0]), ("d10", "ta", 3, [0]), ("d2", "tb", 4, [0]),
                      ("D9", "tb", 1, [0])]))
    for v in ("1.0.0", "1.0.5", "1.2.0", "2.0.0", "2.5.0", "3.0.0"):
        rel("libz", v)
    scan("d1", 0, {"libz": "1.0.0"})
    # publication opens an exposure
    adv("B1", "libz", [R("1.0.0", "1.2.0"), R("2.0.0", "3.0.0")], sev=90, day=3)
    ex, _ = all_exposures(A)
    check("E45", "publication opens exposure (opened_day 3, fix_by 10)", named(ex, W := [
        {"deployment_id": "d1", "advisory_id": "B1", "package": "libz", "version": "1.0.0",
         "opened_day": 3, "fix_by": 10, "exploited": False, "overdue": False}]) == W, ex)
    # version changes inside range: same exposure, version follows
    scan("d1", 4, {"libz": "1.0.5"})
    ex, _ = all_exposures(A)
    check("E46", "still open, version is running version, opened/fix_by unchanged",
          len(ex) == 1 and ex[0]["version"] == "1.0.5" and ex[0]["opened_day"] == 3
          and ex[0]["fix_by"] == 10, ex)
    scan("d1", 5, {"libz": "2.5.0"})  # second range of same advisory: still exposed
    ex, _ = all_exposures(A)
    check("E6", "moving to another range keeps the same exposure (fix_by 10)",
          len(ex) == 1 and ex[0]["fix_by"] == 10 and ex[0]["version"] == "2.5.0", ex)
    A.post("/deployments/d1/changes", {"day": 5, "criticality": 5}, OPS)
    ex, _ = all_exposures(A)
    check("E44", "change does not move fix_by", len(ex) == 1 and ex[0]["fix_by"] == 10, ex)
    scan("d1", 8, {"libz": "1.0.0"})  # continuous hold
    ex, _ = all_exposures(A)
    check("E48", "day 8 <= fix_by 10: not overdue", len(ex) == 1 and not ex[0]["overdue"], ex)
    rel("other", "1.0.0", 10)
    ex, _ = all_exposures(A)
    check("E48", "day 10 == fix_by: not overdue", len(ex) == 1 and not ex[0]["overdue"], ex)
    rel("other", "1.0.1", 11)
    ex, _ = all_exposures(A)
    check("E48", "day 11 > fix_by: overdue", len(ex) == 1 and ex[0]["overdue"] is True, ex)
    A.post("/advisories/B1/exploited", {"day": 11}, FEED)
    ex, _ = all_exposures(A)
    check("E48", "exploited true after flag", len(ex) == 1 and ex[0]["exploited"] is True, ex)
    scan("d1", 12, {"libz": "1.2.0"})
    ex, _ = all_exposures(A)
    check("E45", "closes when outside ranges", ex == [], ex)
    scan("d1", 13, {"libz": "1.0.0"})
    ex, _ = all_exposures(A)
    check("E45", "re-hold is a new exposure (opened 13, fix_by 20)", len(ex) == 1 and
          ex[0]["opened_day"] == 13 and ex[0]["fix_by"] == 20 and ex[0]["overdue"] is False, ex)
    scan("d1", 14, {})
    ex, _ = all_exposures(A)
    check("E40", "package removed closes exposure", ex == [], ex)
    # fix_by bands
    for i, (sev, add) in enumerate([(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90),
                                    (39, 180), (0, 180)]):
        adv(f"S{i}", "libsev", [R(None, None)], sev=sev, day=15)
    rel("libsev", "1.0.0", 15)
    scan("d2", 16, {"libsev": "1.0.0"})
    ex, _ = all_exposures(A, extra="&deployment_id=d2")
    got = {e["advisory_id"]: e["fix_by"] for e in ex}
    want = {f"S{i}": 16 + add for i, (sev, add) in enumerate(
        [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180)])}
    check("E47", "fix_by bands 7/30/90/180 at boundaries", got == want, (got, want))
    # ordering + pagination
    for d in ("d1", "d10", "d2", "D9"):
        scan(d, 17, {"libsev": "1.0.0", "libz": "1.0.0"})
    adv("B10", "libz", [R(None, None)], day=17)
    adv("B2", "libz", [R(None, None)], day=17)
    full, err = all_exposures(A, limit=500)
    keys = [(e["deployment_id"], e["advisory_id"]) for e in full]
    check("E49", "ordered by deployment_id then advisory_id as strings",
          keys == sorted(keys) and len(keys) == 4 * 11 and err is None, (keys[:15], err))
    r = A.get("/exposures")
    check("E50", "default limit 100 (44 fit, has_more false)", r.status == 200 and
          len(r.json["exposures"]) == 44 and r.json["has_more"] is False, r)
    paged, err = all_exposures(A, limit=7)
    check("E50", "pagination limit=7 reproduces the full list", paged == full and err is None,
          (len(paged), err))
    r = A.get("/exposures?limit=44")
    check("E50", "limit == count: has_more false", r.status == 200 and r.json["has_more"] is False
          and len(r.json["exposures"]) == 44, r)
    r = A.get("/exposures?limit=43")
    check("E50", "limit < count: has_more true", r.status == 200 and r.json["has_more"] is True
          and len(r.json["exposures"]) == 43, r)
    r = A.get("/exposures?after=d10/S5&limit=500")
    want_after = [e for e in full if (e["deployment_id"], e["advisory_id"]) > ("d10", "S5")]
    check("E50", "after= continues strictly after the given pair",
          r.status == 200 and r.json["exposures"] == want_after, r)
    r = A.get("/exposures?after=d10/ZZZ&limit=500")   # non-existent pair
    want_after = [e for e in full if (e["deployment_id"], e["advisory_id"]) > ("d10", "ZZZ")]
    check("E50", "after= a pair that does not exist still positions by order",
          r.status == 200 and r.json["exposures"] == want_after, r)
    r = A.get("/exposures?deployment_id=d10&limit=500")
    check("E50", "deployment_id filter", r.status == 200 and r.json["exposures"] ==
          [e for e in full if e["deployment_id"] == "d10"], r)
    r = A.get("/exposures?deployment_id=d2&limit=500", token=team_tok("tb"))
    check("E49", "team sees own deployment's exposures", r.status == 200 and
          r.json["exposures"] == [e for e in full if e["deployment_id"] == "d2"], r)
    mine, _ = all_exposures(A, token=team_tok("ta"))
    check("E49", "team ta sees only its deployments", mine ==
          [e for e in full if e["deployment_id"] in ("d1", "d10")], len(mine))
    for q in ("limit=0", "limit=501", "limit=abc", "limit=-1", "limit=1.5", "after=nope",
              "after=a/b/c", "after=/x", "after=x/", "after=a%20b/c"):
        expect("E51", f"/exposures?{q} is 422", A.get(f"/exposures?{q}"), 422, "validation_failed")
    expect("E50", "limit=500 ok", A.get("/exposures?limit=500"), 200)
    expect("E50", "limit=1 ok", A.get("/exposures?limit=1"), 200)
    expect("E51", "unknown deployment_id filter 404", A.get("/exposures?deployment_id=zz"), 404,
           "not_found")


def s_summary():
    must_reset(fleet([("w1", "ta", 2, [0]), ("w2", "tb", 4, [1])]))
    rel("libq", "1.0.0")
    scan("w1", 0, {"libq": "1.0.0"})
    scan("w2", 0, {"libq": "1.0.0"})
    adv("Q1", "libq", [R(None, None)], sev=95, day=1)   # fix_by 8
    adv("Q2", "libq", [R(None, None)], sev=50, day=1)   # fix_by 91
    s = A.get("/summary").json
    check("E56", "summary day1", same(s, {"day": 1, "open_exposures": 4, "overdue": 0,
                                       "exploited_open": 0, "risk": (2 + 4) * (95 + 50)}), s)
    A.post("/advisories/Q1/exploited", {"day": 5}, FEED)
    A.post("/deployments/w2/changes", {"day": 6, "criticality": 1}, OPS)
    s = A.get("/summary").json
    check("E55", "summary uses criticality as of the change and exploited x10",
          same(s, {"day": 6, "open_exposures": 4, "overdue": 0, "exploited_open": 2,
                "risk": (2 + 1) * (95 * 10 + 50)}), s)
    rel("libq", "9.0.0", 9)
    s = A.get("/summary").json
    check("E55", "overdue x5 when day > fix_by", same(s, {
        "day": 9, "open_exposures": 4, "overdue": 2, "exploited_open": 2,
        "risk": (2 + 1) * (95 * 10 * 5 + 50)}), s)


def oracle_plan(plan, day, slots, st):
    """Check a plan against §1 rules 3 and 4 given model state `st` (M.Model)."""
    probs = []
    ups = plan.get("upgrades", [])
    if plan.get("day") != day or plan.get("slots") != slots:
        probs.append(f"plan echoes day/slots wrong: {plan.get('day')}/{plan.get('slots')}")
    if len(ups) > slots:
        probs.append(f"{len(ups)} upgrades > slots {slots}")
    seen = set()
    for u in ups:
        dep, pkg, ver = u.get("deployment_id"), u.get("package"), u.get("version")
        d = st.deps.get(dep)
        if d is None:
            probs.append(f"unknown deployment {u}")
            continue
        if day % 7 not in d["windows"]:
            probs.append(f"deployment not in window on day {day}: {u}")
        if pkg not in d["running"]:
            probs.append(f"package not run: {u}")
        elif (pkg, ver) not in st.releases:
            probs.append(f"unreleased version: {u}")
        elif lib.vt(ver) <= lib.vt(d["running"][pkg]):
            probs.append(f"not newer than {d['running'][pkg]}: {u}")
        if (dep, pkg) in seen:
            probs.append(f"two upgrades for one deployment/package: {u}")
        seen.add((dep, pkg))
    if len(ups) < slots:
        for (dep, aid), e in st.open.items():
            d = st.deps[dep]
            pkg = st.advs[aid]["package"]
            if day % 7 not in d["windows"] or (dep, pkg) in seen:
                continue
            cur = d["running"][pkg]
            for (p, v) in st.releases:
                if p == pkg and lib.vt(v) > lib.vt(cur) and not in_any(v, st.advs[aid]["ranges"]):
                    probs.append(f"rule 4: {len(ups)}<{slots} but {dep} {pkg}->{v} would close {aid}")
                    break
            if len(probs) > 5:
                break
    return probs


def s_plans_basic():
    must_reset(fleet([("p1", "ta", 3, [0]), ("p2", "ta", 2, [3]), ("p3", "tb", 1, [1])]))
    for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
        rel("libp", v)
    scan("p1", 0, {"libp": "1.0.0"})
    scan("p2", 0, {"libp": "1.0.0"})
    adv("P1", "libp", [R("1.0.0", "1.2.0")], sev=80)
    for name, s in {"-1": -1, "1001": 1001, "1.5": 1.5, "'1'": "1", "true": True}.items():
        expect("E52", f"slots {name} is 422", A.post("/plans", {"day": 0, "slots": s}, OPS), 422,
               "validation_failed")
    expect("E52", "missing slots 422", A.post("/plans", {"day": 0}, OPS), 422)
    expect("E23", "plan extra field 422", A.post("/plans", {"day": 0, "slots": 1, "zz": 0}, OPS),
           422)
    before = (A.get("/deployments/p1").json, all_exposures(A)[0])
    r = A.post("/plans", {"day": 0, "slots": 1000}, OPS)
    check("E52", "plan 201 body shape", r.status == 201 and r.json["plan"]["day"] == 0 and
          r.json["plan"]["slots"] == 1000 and isinstance(r.json["plan"]["upgrades"], list), r)
    ups = r.json["plan"]["upgrades"] if r.status == 201 else []
    check("E3", "day 0: only p1 (window 0) is upgraded, to a version that closes",
          [(u["deployment_id"], u["package"]) for u in ups] == [("p1", "libp")]
          and ups[0]["version"] in ("1.2.0", "2.0.0"), ups)
    after = (A.get("/deployments/p1").json, all_exposures(A)[0])
    check("E54", "a plan changes nothing a deployment runs, exposures unchanged", before == after,
          (before, after))
    expect("E53", "second plan for same day 409",
           A.post("/plans", {"day": 0, "slots": 1}, OPS), 409, "already_planned")
    r = A.post("/plans", {"day": 3, "slots": 0}, OPS)
    check("E52", "slots 0 gives empty plan", r.status == 201 and r.json["plan"]["upgrades"] == [], r)
    r = A.post("/plans", {"day": 10, "slots": 5}, OPS)   # 10 mod 7 = 3 -> p2
    ups = r.json["plan"]["upgrades"] if r.status == 201 else r
    check("E16", "day 10 (mod 7 = 3) upgrades p2 only", isinstance(ups, list) and
          [(u["deployment_id"]) for u in ups] == ["p2"], ups)
    A.post("/deployments/p3/changes", {"day": 11, "windows": [4]}, OPS)  # 11 mod 7 = 4
    scan("p3", 11, {"libp": "1.1.0"})
    r = A.post("/plans", {"day": 11, "slots": 5}, OPS)
    ups = r.json["plan"]["upgrades"] if r.status == 201 else r
    check("E43", "plan after a change uses the new windows", isinstance(ups, list) and
          [(u["deployment_id"]) for u in ups] == ["p3"], ups)


def s_model_fuzz():
    """Random event sequences against a reference model: exposures, summary, plan rules."""
    rng = random.Random(ARGS.seed)
    for rnd in range(ARGS.fuzz_rounds):
        nd = rng.randint(2, 6)
        deps = [(f"f{i}", rng.choice(["ta", "tb"]), rng.randint(1, 5),
                 sorted(rng.sample(range(7), rng.randint(1, 3)))) for i in range(nd)]
        must_reset(fleet(deps))
        st = M.Model(deps)
        pkgs = ["pa", "pb", "pc"]
        vers = ["0.9.0", "1.0.0", "1.2.0", "1.10.0", "2.0.0", "2.0.1", "3.0.0"]
        day, nadv, bad = 0, 0, []
        for step in range(ARGS.fuzz_steps):
            day += rng.choice([0, 0, 1, 1, 2])
            kind = rng.choices(["rel", "adv", "expl", "scan", "chg", "plan"], [4, 3, 1, 5, 1, 2])[0]
            if kind == "rel":
                p, v = rng.choice(pkgs), rng.choice(vers)
                r = rel(p, v, day)
                ok = st.release(p, v, day, r)
            elif kind == "adv":
                p = rng.choice(pkgs)
                ranges = []
                for _ in range(rng.randint(1, 2)):
                    a, b = sorted(rng.sample(vers + [None, None], 2), key=lambda x: lib.vt(x) if x else (-1,))
                    lo = a if rng.random() < .7 else None
                    hi = b if rng.random() < .8 else None
                    if lo and hi and lib.vt(lo) >= lib.vt(hi):
                        lo = None
                    ranges.append(R(lo, hi))
                nadv += 1
                aid = f"X{nadv:03d}" if rng.random() < .5 else f"x{rng.randint(1, 999)}"
                sev = rng.randint(0, 100)
                r = adv(aid, p, ranges, sev, rng.randint(0, 1000), day)
                ok = st.advisory(aid, p, ranges, sev, day, r)
            elif kind == "expl":
                if not st.advs:
                    continue
                aid = rng.choice(sorted(st.advs))
                r = A.post(f"/advisories/{aid}/exploited", {"day": day}, FEED)
                ok = st.exploit(aid, day, r)
            elif kind == "scan":
                dep = rng.choice(deps)[0]
                rel_now = sorted(st.releases)
                pk = {}
                for p in pkgs:
                    cands = [v for (q, v) in rel_now if q == p]
                    if cands and rng.random() < .7:
                        pk[p] = rng.choice(cands)
                r = scan(dep, day, pk)
                ok = st.scan(dep, pk, day, r)
            elif kind == "chg":
                dep = rng.choice(deps)[0]
                b = {"day": day}
                if rng.random() < .6:
                    b["criticality"] = rng.randint(1, 5)
                if rng.random() < .6 or len(b) == 1:
                    b["windows"] = sorted(rng.sample(range(7), rng.randint(1, 3)))
                r = A.post(f"/deployments/{dep}/changes", b, OPS)
                ok = st.change(dep, b, r)
            else:
                slots = rng.choice([0, 1, 1, 2, 3, 5, 50])
                r = A.post("/plans", {"day": day, "slots": slots}, OPS)
                ok = st.plan(day, r)
                if ok is True and r.status == 201:
                    probs = oracle_plan(r.json["plan"], day, slots, st)
                    if probs:
                        bad.append(("E5" if any(p.startswith("rule 4") for p in probs) else "E3",
                                    f"round {rnd} step {step} plan day {day} slots {slots}", probs))
            if ok is not True:
                bad.append(("E1", f"round {rnd} step {step} {kind}", ok))
            # compare state
            ex, err = all_exposures(A, limit=rng.choice([3, 100, 500]))
            want = st.exposure_list()
            if err is not None or named(ex, want) != want:
                bad.append(("E2", f"round {rnd} step {step} after {kind} day {day} exposures differ",
                            {"err": repr(err), "got": ex[:4], "want": want[:4],
                             "diff": [e for e in ex if e not in want][:3] +
                             ["MISSING"] + [e for e in want if e not in ex][:3]}))
                break
            s = A.get("/summary")
            if not same(s.json, st.summary()):
                bad.append(("E56", f"round {rnd} step {step} summary", (s.json, st.summary())))
                break
        for rid, where, what in bad[:6]:
            check(rid, f"model fuzz {where}", False, what)
        check("E2", f"model fuzz round {rnd} (seed {ARGS.seed}) matched model", not bad,
              f"{len(bad)} problems")


SECTIONS = ["health", "reset", "auth", "order", "days", "versions", "names", "tokens",
            "releases_advisories", "deployments", "exposures", "summary", "plans_basic",
            "idem", "export", "concurrency", "model_fuzz", "volume", "restart"]


def main():
    global A, ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("--only", default="")
    ap.add_argument("--skip", default="")
    ap.add_argument("--restart-cmd", default="")
    ap.add_argument("--seed", type=int, default=int(time.time()) % 100000)
    ap.add_argument("--fuzz-rounds", type=int, default=6)
    ap.add_argument("--fuzz-steps", type=int, default=60)
    ap.add_argument("--volume-days", type=int, default=30)
    ap.add_argument("--volume-oracle-days", type=int, default=8)
    ARGS = ap.parse_args()
    A = Api(ARGS.base)
    import sections_more as more
    more.bind(A, ARGS, oracle_plan)
    print(f"seed {ARGS.seed}")
    only = [s for s in ARGS.only.split(",") if s]
    skip = [s for s in ARGS.skip.split(",") if s]
    for name in SECTIONS:
        if (only and name not in only) or name in skip:
            continue
        fn = globals().get(f"s_{name}") or getattr(more, f"s_{name}")
        lib.CURRENT[0] = name
        print(f"\n--- section {name}", flush=True)
        try:
            fn()
        except Exception:  # noqa: BLE001
            check("CRASH", f"section {name} raised", False, traceback.format_exc()[-1500:])
    raise SystemExit(summary_line())


if __name__ == "__main__":
    main()

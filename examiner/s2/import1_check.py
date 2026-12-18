#!/usr/bin/env python3
"""N23: the stage-2 service imports a document exported by the real stage-1 service.

Usage: python3 import1_check.py STAGE1_URL STAGE2_URL
Builds a quarter on stage 1 (plain versions only), keeps several completed responses and their
keys (successes and refusals), exports, imports into stage 2, then checks: every package is
plain, exposures/summary/deployments carry over, highest day continues (stale_time), plans per
day stay planned, every completed response is repeated exactly as stage 1 sent it, and the
quarter continues (new scans/plans/yanks/freezes on the imported state).
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import lib  # noqa: E402
from lib import FEED, OPS, SCANNER, Api, check, expect, fleet, team_tok, key  # noqa: E402

R = lambda i, f: {"introduced": i, "fixed": f}  # noqa: E731


def main():
    s1, s2 = Api(sys.argv[1]), Api(sys.argv[2])
    deps = [("d1", "ta", 3, [0, 3]), ("d2", "tb", 5, [0, 1, 2, 3, 4, 5, 6]),
            ("d3", "ta", 1, [2])]
    assert s1.reset(fleet(deps)).status == 204
    kept = []   # (method, path, body, token, key, status, raw text)

    def do(path, body, token):
        k = key()
        r = s1.post(path, body, token, idem=k)
        kept.append((path, body, token, k, r.status, r.text))
        return r
    for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
        do("/releases", {"package": "libz", "version": v, "day": 0}, FEED)
    do("/releases", {"package": "libq", "version": "0.9.0", "day": 0}, FEED)
    do("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED)      # 409 kept
    do("/deployments/d1/scans", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"},
                                                        {"package": "libq", "version": "0.9.0"}]},
       SCANNER)
    do("/deployments/d2/scans", {"day": 1, "packages": [{"package": "libz", "version": "1.1.0"}]},
       SCANNER)
    do("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [R("1.0.0", "1.2.0")],
                       "severity": 95, "likelihood": 300, "day": 2}, FEED)
    do("/advisories", {"advisory_id": "A2", "package": "libq", "ranges": [R(None, None)],
                       "severity": 40, "likelihood": 10, "day": 2}, FEED)
    do("/advisories/A1/exploited", {"day": 3}, FEED)
    do("/deployments/d3/changes", {"day": 3, "criticality": 4}, OPS)
    do("/plans", {"day": 3, "slots": 2}, OPS)
    do("/tokens", {"team_id": "ta", "token": "ex-team-ta-2", "day": 4}, OPS)
    do("/plans", {"day": 3, "slots": 1}, OPS)                                       # 409 kept
    do("/deployments/d1/scans", {"day": 2, "packages": []}, SCANNER)               # stale kept
    statuses = [k[4] for k in kept]
    check("N23", f"stage-1 quarter built (statuses {statuses})", statuses.count(409) == 3, statuses)
    s1_state = {
        "exposures": s1.get("/exposures?limit=500").json,
        "summary": s1.get("/summary").json,
        "d1": s1.get("/deployments/d1").json, "d2": s1.get("/deployments/d2").json,
        "A1": s1.get("/advisories/A1").json,
    }
    ex = s1.call("GET", "/_test/export")
    check("N23", "stage-1 export 200", ex.status == 200, ex)
    # stage 2 starts with other state; the import replaces it
    assert s2.reset(fleet([("zz", "ta", 1, [0])])).status == 204
    r = s2.call("POST", "/_test/import", raw=ex.text)
    check("N23", "stage-2 import of the stage-1 export is 204", r.status == 204, r)
    if r.status != 204:
        raise SystemExit(lib.summary_line())
    e2 = s2.get("/exposures?limit=500").json
    plainify = lambda x: [dict(e, ecosystem="plain") for e in x]  # noqa: E731
    check("N23", "exposures carry over, each now ecosystem plain",
          lib.named(e2["exposures"], plainify(s1_state["exposures"]["exposures"]))
          == plainify(s1_state["exposures"]["exposures"]), (e2, s1_state["exposures"]))
    check("N23", "summary carries over", s2.get("/summary").json == s1_state["summary"],
          (s2.get("/summary").json, s1_state["summary"]))
    d1 = s2.get("/deployments/d1").json
    check("N23", "deployment packages now carry ecosystem plain", d1["deployment"]["packages"] == [
        dict(p, ecosystem="plain") for p in s1_state["d1"]["deployment"]["packages"]] or
          lib.named(d1["deployment"]["packages"],
                    [dict(p, ecosystem="plain") for p in s1_state["d1"]["deployment"]["packages"]])
          == [dict(p, ecosystem="plain") for p in s1_state["d1"]["deployment"]["packages"]], d1)
    a1 = s2.get("/advisories/A1").json
    check("N23", "advisory carries ecosystem plain, exploited_day kept",
          a1["advisory"].get("ecosystem") == "plain" and a1["advisory"]["exploited_day"] == 3, a1)
    # every completed response repeated exactly
    bad = []
    for path, body, token, k, st, text in kept:
        tok = "ex-team-ta-2" if token == team_tok("ta") else token
        r = s2.post(path, body, tok, idem=k)
        if r.status != st or json.loads(r.text) != json.loads(text):
            bad.append((path, st, text[:200], r.status, r.text[:200]))
    check("N23", f"all {len(kept)} stage-1 responses repeated exactly (status and body)", not bad,
          bad[:4])
    expect("N23", "same key other body still 409 idempotency_key_reuse",
           s2.post(kept[0][0], {"package": "libz", "version": "9.9.9", "day": 9}, FEED,
                   idem=kept[0][3]), 409, "idempotency_key_reuse")
    # quarter continues
    expect("N23", "highest day continues: day 3 release is 409 stale_time",
           s2.post("/releases", {"package": "libz", "version": "3.0.0", "day": 3}, FEED), 409,
           "stale_time")
    expect("N23", "plan for day 3 is still 409 already_planned",
           s2.post("/plans", {"day": 3, "slots": 1}, OPS), 409)
    expect("N23", "old team token unknown (401), new one works",
           s2.get("/deployments/d1", token=team_tok("ta")), 401)
    expect("N23", "new team token from stage-1 works", s2.get("/deployments/d1",
                                                               token="ex-team-ta-2"), 200)
    expect("N23", "plain 1.0.0 still released: re-release 409 already_released",
           s2.post("/releases", {"ecosystem": "plain", "package": "libz", "version": "1.0.0",
                                 "day": 5}, FEED), 409, "already_released")
    expect("N23", "wren libz is a new package (201)",
           s2.post("/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0",
                                 "day": 5}, FEED), 201)
    r = s2.post("/yanks", {"package": "libz", "version": "1.2.0", "day": 5}, FEED)
    check("N23", "yank an imported plain release 200", r.status == 200 and
          r.json["yank"]["ecosystem"] == "plain", r)
    r = s2.post("/freezes", {"deployment_id": "d1", "from": 7, "until": 7, "day": 5},
                "ex-team-ta-2")
    check("N23", "freeze an imported deployment with the stage-1 rotated token 201",
          r.status == 201, r)
    r = s2.post("/plans", {"day": 7, "slots": 5}, OPS)
    ups = r.json["plan"]["upgrades"] if r.status == 201 else r
    check("N23", "plan day 7: d1 frozen; d2 (A1, exploited) upgraded past yanked 1.2.0 to 2.0.0",
          isinstance(ups, list) and [(u["deployment_id"], u["ecosystem"], u["package"],
                                      u["version"]) for u in ups] ==
          [("d2", "plain", "libz", "2.0.0")], ups)
    r = s2.post("/deployments/d2/scans", {"day": 7, "packages": [
        {"package": "libz", "version": "2.0.0"}]}, SCANNER)
    ex2 = s2.get("/exposures?deployment_id=d2").json
    check("N23", "scan on imported state closes the exposure", r.status == 200 and
          ex2["exposures"] == [], (r, ex2))
    # stage-2 export of the imported state round-trips
    ex3 = s2.call("GET", "/_test/export")
    assert s2.reset(fleet()).status == 204
    r = s2.call("POST", "/_test/import", raw=ex3.text)
    check("N23/N24", "stage-2 export of imported state re-imports (204)", r.status == 204, r)
    bad = []
    for path, body, token, k, st, text in kept:
        tok = "ex-team-ta-2" if token == team_tok("ta") else token
        rr = s2.post(path, body, tok, idem=k)
        if rr.status != st or json.loads(rr.text) != json.loads(text):
            bad.append((path, st, text[:160], rr.status, rr.text[:160]))
    check("N23", "stage-1 responses still repeated exactly after a stage-2 round trip", not bad,
          bad[:3])
    garbage = json.loads(ex.text)
    if isinstance(garbage, dict):
        garbage["__examiner_tamper__"] = 1
        r = s2.call("POST", "/_test/import", raw=json.dumps(garbage))
        check("E64", "tampered document (extra top-level field) is 422 or a faithful import",
              r.status in (204, 422), r)
    r = s2.call("POST", "/_test/import", raw='{"teams": []}')
    expect("E64", "a document the service did not produce is 422", r, 422, "validation_failed")
    raise SystemExit(lib.summary_line())


if __name__ == "__main__":
    main()

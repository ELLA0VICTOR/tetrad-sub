#!/usr/bin/env python3
"""T18/T19: the stage-3 service imports a document exported by the real stage-1 or stage-2
service (built from the same clone).

Usage: python3 import_prev_check.py SRC_URL SRC_STAGE(1|2) STAGE3_URL
Builds a small quarter on the source (with ecosystems, a yank and a freeze on stage 2),
keeps completed responses (successes and refusals), exports, imports into stage 3, then
checks: every completed response repeated byte-for-byte, releases require nothing (via is
the package itself; plans unconstrained), ecosystems kept, exposures/summary/deployments
carried, the as_of floor (< highest day -> 422 on all three reads; = highest -> current),
and the quarter continues.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import lib  # noqa: E402
from lib import FEED, OPS, SCANNER, Api, check, expect, fleet, key  # noqa: E402

R = lambda i, f: {"introduced": i, "fixed": f}  # noqa: E731


def main():
    src, stage, dst = Api(sys.argv[1]), int(sys.argv[2]), Api(sys.argv[3])
    T = f"T18(s{stage})"
    deps = [("d1", "ta", 3, [0, 3]), ("d2", "tb", 5, [0, 1, 2, 3, 4, 5, 6]),
            ("d3", "ta", 1, [2])]
    assert src.reset(fleet(deps)).status == 204
    kept = []

    def do(path, body, token):
        k = key()
        r = src.post(path, body, token, idem=k)
        kept.append((path, body, token, k, r.status, r.text))
        return r

    E = (lambda b, e: dict(b, ecosystem=e)) if stage == 2 else (lambda b, e: b)
    for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
        do("/releases", E({"package": "libz", "version": v, "day": 0}, "wren"), FEED)
    do("/releases", {"package": "app", "version": "1.0.0", "day": 0}, FEED)
    do("/releases", {"package": "app", "version": "1.1.0", "day": 0}, FEED)
    do("/releases", E({"package": "libz", "version": "1.0.0", "day": 0}, "wren"), FEED)  # 409
    do("/deployments/d1/scans", {"day": 1, "packages": [
        E({"package": "libz", "version": "1.0.0"}, "wren"),
        {"package": "app", "version": "1.0.0"}]}, SCANNER)
    do("/deployments/d2/scans", {"day": 1, "packages": [
        E({"package": "libz", "version": "1.1.0"}, "wren")]}, SCANNER)
    do("/advisories", E({"advisory_id": "A1", "package": "libz", "ranges": [R("1.0.0", "1.2.0")],
                         "severity": 95, "likelihood": 300, "day": 2}, "wren"), FEED)
    do("/advisories", {"advisory_id": "A2", "package": "app", "ranges": [R(None, "1.1.0")],
                       "severity": 40, "likelihood": 10, "day": 2}, FEED)
    do("/advisories/A1/exploited", {"day": 3}, FEED)
    do("/deployments/d3/changes", {"day": 3, "criticality": 4}, OPS)
    if stage == 2:
        do("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.2.0", "day": 3}, FEED)
        do("/freezes", {"deployment_id": "d3", "from": 3, "until": 9, "day": 3}, OPS)
    do("/plans", {"day": 3, "slots": 2}, OPS)
    do("/plans", {"day": 3, "slots": 1}, OPS)                       # 409 already_planned
    do("/deployments/d1/scans", {"day": 2, "packages": []}, SCANNER)  # 409 stale_time
    do("/tokens", {"team_id": "ta", "token": "ex-team-ta-2", "day": 4}, OPS)
    statuses = [k[4] for k in kept]
    check(T, f"source quarter built (statuses {statuses})", statuses.count(409) == 3, statuses)
    s_state = {"exposures": src.get("/exposures?limit=500").json,
               "summary": src.get("/summary").json,
               "d1": src.get("/deployments/d1").json, "d3": src.get("/deployments/d3").json}
    doc = src.call("GET", "/_test/export")
    check(T, "source export 200", doc.status == 200, doc)
    assert dst.reset(fleet()).status == 204
    r = dst.call("POST", "/_test/import", raw=doc.text)
    expect(T, f"stage-{stage} export imported into stage 3 -> 204", r, 204)

    # carried state
    ex = dst.get("/exposures?limit=500").json
    want_rows = [dict(e, via=[e["package"]]) for e in s_state["exposures"]["exposures"]]
    for row in want_rows:
        row.setdefault("ecosystem", "plain")
    got_rows = ex["exposures"] if isinstance(ex, dict) else ex
    check(T, "exposures carried; ecosystem kept; via = the package itself (requires nothing)",
          got_rows == want_rows, f"got {got_rows} want {want_rows}")
    check(T, "summary carried", dst.get("/summary").json == s_state["summary"],
          (dst.get("/summary").json, s_state["summary"]))
    for d in ("d1", "d3"):
        g = dst.get(f"/deployments/{d}").json
        w = s_state[d]
        if stage == 1:
            for p in w["deployment"]["packages"]:
                p.setdefault("ecosystem", "plain")
            w["deployment"]["packages"].sort(key=lambda p: (p["ecosystem"], p["package"]))
        check(T, f"deployment {d} carried", g == w, (g, w))
    # completed responses repeated exactly
    same = 0
    for path, body, token, k, status, text in kept:
        r = dst.post(path, body, token, idem=k)
        if r.status == status and r.text == text:
            same += 1
        else:
            check(T, f"retry of {path} repeated exactly", False,
                  f"src {status} {text[:200]} / dst {r.status} {r.text[:200]}")
    check(T, f"{same}/{len(kept)} completed responses repeated byte-for-byte",
          same == len(kept), "")
    # as_of floor
    hi = dst.get("/summary").json["day"]
    check(T, f"highest day carried ({hi})", hi == 4, hi)
    for q in range(0, hi):
        expect("T19", f"after s{stage} import: /exposures as_of={q} < {hi} -> 422",
               dst.get(f"/exposures?as_of={q}"), 422, "validation_failed")
        expect("T19", f"after s{stage} import: /summary as_of={q} -> 422",
               dst.get(f"/summary?as_of={q}"), 422, "validation_failed")
        expect("T19", f"after s{stage} import: /deployments as_of={q} -> 422",
               dst.get(f"/deployments/d1?as_of={q}"), 422, "validation_failed")
    r = dst.get(f"/exposures?as_of={hi}&limit=500")
    check("T19", f"as_of={hi} (floor) accepted and equals current",
          r.status == 200 and r.json["exposures"] == got_rows, r)
    r = dst.get(f"/summary?as_of={hi}")
    check("T19", "summary as_of floor equals current", r.json == s_state["summary"], r)
    r = dst.get(f"/deployments/d1?as_of={hi}")
    check("T19", "deployment as_of floor equals current",
          r.status == 200 and r.json == dst.get("/deployments/d1").json, r)
    expect("T19", "as_of above highest -> 422", dst.get(f"/summary?as_of={hi + 1}"), 422,
           "validation_failed")
    # quarter continues
    expect(T, "stale day refused after import", dst.post("/deployments/d1/scans",
           {"day": 3, "packages": []}, SCANNER), 409, "stale_time")
    expect(T, "plan for day 3 (below highest 4) -> 409 stale_time",
           dst.post("/plans", {"day": 3, "slots": 1}, OPS), 409, "stale_time")
    expect(T, "old team token replaced", dst.get("/deployments/d1", token="ex-team-ta"), 401,
           "unauthenticated")
    expect(T, "new team token works", dst.get("/deployments/d1", token="ex-team-ta-2"), 200)
    # imported releases require nothing: a new release requiring libz; then app 1.1.0 plan
    r = dst.post("/releases", E({"package": "libz", "version": "1.0.0", "day": 5}, "wren"), FEED)
    expect(T, "imported release still released (409)", r, 409, "already_released")
    r = dst.post("/plans", {"day": 7, "slots": 5}, OPS)    # d1 window 0 (7%7), d2 all
    ok = r.status == 201
    ups = {(u["deployment_id"], u["package"]) for u in r.json["plan"]["upgrades"]} if ok else None
    want_ups = {("d1", "libz"), ("d1", "app"), ("d2", "libz")}
    check(T, "plan after import closes d1's exposures without requirement constraints",
          ok and want_ups <= ups, (r, want_ups))
    r = dst.post("/deployments/d1/scans", {"day": 8, "packages": [
        E({"package": "libz", "version": "2.0.0"}, "wren")]}, SCANNER)
    expect(T, "scan continues the quarter", r, 200)
    r = dst.get("/exposures?as_of=7&limit=500")
    check("T19", "as_of between import floor and new day works", r.status == 200, r)
    expect("T19", "as_of below floor still 422 after more days", dst.get("/summary?as_of=3"),
           422, "validation_failed")
    sys.exit(1 if any(not x[2] for x in lib.RESULTS) else 0)


if __name__ == "__main__":
    main()

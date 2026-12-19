#!/usr/bin/env python3
"""R29-R31 (stage-3 export) and R33 (stage-1/2 exports, carried): the stage-4 service imports
a document exported by the real earlier service built from the same clone.

Usage: python3 import_prev4.py SRC_URL SRC_STAGE(1|2|3) STAGE4_URL

Expected (spec): reads carried (new fields: accepted_until null on exposures, amended_day and
withdrawn_day null on advisories); completed responses repeated byte-for-byte; the quarter
continues. Stage-3 source: as_of reads of earlier days equal the source's; a scan dated before
the highest recorded day D is 409 stale_time (even within 14); known < D is 422, known >= D
works. Stage-1/2 source: as_of < D is 422 (stage-3 rule).
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import lib  # noqa: E402
from lib import FEED, OPS, SCANNER, Api, check, expect, fleet, key  # noqa: E402

R = lambda i, f: {"introduced": i, "fixed": f}  # noqa: E731


def strip_rows(j):
    """Exposure rows without accepted_until; returns (rows, all_null_flag)."""
    if not isinstance(j, dict) or "exposures" not in j:
        return j, False
    out, ok = [], True
    for e in j["exposures"]:
        e = dict(e)
        if e.pop("accepted_until", "(missing)") is not None:
            ok = False
        out.append(e)
    return out, ok


def main():
    src, stage, dst = Api(sys.argv[1]), int(sys.argv[2]), Api(sys.argv[3])
    T = "R29" if stage == 3 else f"R33(s{stage}-import)"
    deps = [("d1", "ta", 3, [0, 3]), ("d2", "tb", 5, [0, 1, 2, 3, 4, 5, 6]),
            ("d3", "ta", 1, [2])]
    assert src.reset(fleet(deps)).status == 204
    kept = []

    def do(path, body, token):
        k = key()
        r = src.post(path, body, token, idem=k)
        kept.append((path, body, token, k, r.status, r.text))
        return r

    E = (lambda b, e: dict(b, ecosystem=e)) if stage >= 2 else (lambda b, e: b)
    Q = (lambda b, rq: dict(b, requires=rq)) if stage == 3 else (lambda b, rq: b)
    for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
        do("/releases", E({"package": "libz", "version": v, "day": 0}, "wren"), FEED)
    do("/releases", E(Q({"package": "app", "version": "1.0.0", "day": 0},
                        [{"package": "libz", "range": R(None, "1.2.0")}]), "wren"), FEED)
    do("/releases", E({"package": "app", "version": "1.1.0", "day": 0}, "wren"), FEED)
    do("/releases", E({"package": "libz", "version": "1.0.0", "day": 0}, "wren"), FEED)  # 409
    do("/deployments/d1/scans", {"day": 1, "packages": [
        E({"package": "libz", "version": "1.0.0"}, "wren"),
        E({"package": "app", "version": "1.0.0"}, "wren")]}, SCANNER)
    do("/deployments/d2/scans", {"day": 1, "packages": [
        E({"package": "libz", "version": "1.1.0"}, "wren")]}, SCANNER)
    do("/advisories", E({"advisory_id": "A1", "package": "libz", "ranges": [R("1.0.0", "1.2.0")],
                         "severity": 95, "likelihood": 300, "day": 2}, "wren"), FEED)
    do("/advisories", E({"advisory_id": "A2", "package": "app", "ranges": [R(None, "1.1.0")],
                         "severity": 40, "likelihood": 10, "day": 2}, "wren"), FEED)
    do("/advisories/A1/exploited", {"day": 3}, FEED)
    do("/deployments/d3/changes", {"day": 3, "criticality": 4}, OPS)
    if stage >= 2:
        do("/yanks", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 3}, FEED)
        do("/freezes", {"deployment_id": "d3", "from": 3, "until": 9, "day": 3}, OPS)
    do("/plans", {"day": 3, "slots": 2}, OPS)
    do("/plans", {"day": 3, "slots": 1}, OPS)                       # 409 already_planned
    do("/deployments/d1/scans", {"day": 2, "packages": []}, SCANNER)  # 409 stale_time
    do("/deployments/d2/scans", {"day": 4, "packages": [
        E({"package": "libz", "version": "1.0.0"}, "wren")]}, SCANNER)
    do("/tokens", {"team_id": "ta", "token": "ex-team-ta-2", "day": 5}, OPS)
    do("/deployments/d2/scans", {"day": 6, "packages": [
        E({"package": "libz", "version": "1.2.0"}, "wren")]}, SCANNER)
    statuses = [k[4] for k in kept]
    check(T, f"source quarter built (statuses {statuses})", statuses.count(409) == 3, statuses)
    D = 6
    past = range(0, D + 1) if stage == 3 else [D]
    s_reads = {}
    for d in past:
        s_reads[("ex", d)] = src.get(f"/exposures?limit=500&as_of={d}").json if stage == 3 else None
        s_reads[("sum", d)] = src.get(f"/summary?as_of={d}").json if stage == 3 else None
        for dep in ("d1", "d2", "d3"):
            s_reads[(dep, d)] = src.get(f"/deployments/{dep}?as_of={d}").json if stage == 3 else None
    s_cur = {"ex": src.get("/exposures?limit=500").json, "sum": src.get("/summary").json,
             **{dep: src.get(f"/deployments/{dep}").json for dep in ("d1", "d2", "d3")},
             **{a: src.get(f"/advisories/{a}").json for a in ("A1", "A2")}}
    doc = src.call("GET", "/_test/export")
    check(T, "source export 200", doc.status == 200, doc)
    assert dst.reset(fleet()).status == 204
    r = dst.call("POST", "/_test/import", raw=doc.text)
    expect(T, f"stage-{stage} export imported into stage 4 -> 204", r, 204)
    check("R35", f"stage-{stage} import took {r.dt:.2f}s (< 5 s, half of 10)", r.dt < 5.0, r.dt)

    def norm_src_rows(rows):
        out = []
        for e in rows:
            e = dict(e)
            if stage < 3:
                e["via"] = [e["package"]]
            e.setdefault("ecosystem", "plain")
            out.append(e)
        return out

    def norm_dep(j):
        if stage == 1 and isinstance(j, dict):
            for p in j["deployment"]["packages"]:
                p.setdefault("ecosystem", "plain")
            j["deployment"]["packages"].sort(key=lambda p: (p["ecosystem"], p["package"]))
        return j

    got, nulls = strip_rows(dst.get("/exposures?limit=500").json)
    want = norm_src_rows(s_cur["ex"]["exposures"])
    check(T, "current exposures carried (fields equal)", got == want, f"got {got} want {want}")
    check("R29", "imported exposures carry accepted_until null", nulls, got)
    check(T, "summary carried", dst.get("/summary").json == s_cur["sum"],
          (dst.get("/summary").json, s_cur["sum"]))
    for dep in ("d1", "d2", "d3"):
        g, w = dst.get(f"/deployments/{dep}").json, norm_dep(s_cur[dep])
        check(T, f"deployment {dep} carried", g == w, (g, w))
    for a in ("A1", "A2"):
        g = dst.get(f"/advisories/{a}").json
        w = dict(s_cur[a]["advisory"]) if isinstance(s_cur[a], dict) else None
        if w is not None:
            w.setdefault("ecosystem", "plain")
            w.update(amended_day=None, withdrawn_day=None)
        check("R29/R5", f"advisory {a} carried with amended_day/withdrawn_day null",
              isinstance(g, dict) and g.get("advisory") == w, (g, w))
    if stage == 3:
        for d in past:
            g, nulls = strip_rows(dst.get(f"/exposures?limit=500&as_of={d}").json)
            check("R29", f"as_of={d} exposures equal the stage-3 service's",
                  g == s_reads[("ex", d)]["exposures"] and nulls, (g, s_reads[("ex", d)]))
            check("R29", f"as_of={d} summary equal", dst.get(f"/summary?as_of={d}").json ==
                  s_reads[("sum", d)], (dst.get(f"/summary?as_of={d}").json, s_reads[("sum", d)]))
            for dep in ("d1", "d2", "d3"):
                check("R29", f"deployment {dep} as_of={d} equal",
                      dst.get(f"/deployments/{dep}?as_of={d}").json == s_reads[(dep, d)],
                      (dst.get(f"/deployments/{dep}?as_of={d}").json, s_reads[(dep, d)]))
    # R30 completed responses repeated exactly
    n = 0
    for path, body, token, k, status, text in kept:
        r = dst.post(path, body, token, idem=k)
        if r.status == status and r.text == text:
            n += 1
        else:
            check("R30", f"retry of {path} repeated exactly", False,
                  f"src {status} {text[:200]} / dst {r.status} {r.text[:200]}")
    check("R30", f"{n}/{len(kept)} completed responses repeated byte-for-byte", n == len(kept), "")
    hi = dst.get("/summary").json["day"]
    check(T, f"highest day carried ({hi})", hi == D, hi)
    # R31 floors
    if stage == 3:
        for q in range(0, D):
            expect("R31", f"known={q} < recorded {D} -> 422 (as_of={min(q, 2)})",
                   dst.get(f"/exposures?as_of={min(q, 2)}&known={q}"), 422, "validation_failed")
            expect("R31", f"summary known={q} -> 422",
                   dst.get(f"/summary?as_of={min(q, 2)}&known={q}"), 422, "validation_failed")
        r = dst.get(f"/exposures?as_of=2&known={D}&limit=500")
        g, _ = strip_rows(r.json)
        check("R31", f"known={D} (floor) accepted; as_of=2 equals the source's",
              r.status == 200 and g == s_reads[("ex", 2)]["exposures"], r)
        expect("R31", f"scan dated {D - 1} (1 behind, before recorded day) -> 409 stale_time",
               dst.post("/deployments/d3/scans", {"day": D - 1, "packages": []}, SCANNER),
               409, "stale_time")
    else:
        for q in range(0, D):
            expect("R33", f"after s{stage} import: as_of={q} < {D} -> 422",
                   dst.get(f"/exposures?as_of={q}"), 422, "validation_failed")
    # continues
    expect(T, "old team token replaced", dst.get("/deployments/d1", token="ex-team-ta"), 401,
           "unauthenticated")
    expect(T, "scan dated the recorded day accepted",
           dst.post("/deployments/d3/scans", {"day": D, "packages": [
               E({"package": "libz", "version": "1.0.0"}, "wren")]}, SCANNER), 200)
    r = dst.post("/advisories/A2/amendments", {"day": D + 2, "severity": 95}, FEED)
    check(T, "imported advisory can be amended", r.status == 200 and
          r.json["advisory"]["amended_day"] == D + 2, r)
    r = dst.post("/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": D + 30,
                                  "day": D + 3}, "ex-team-ta-2")
    expect(T, "acceptance on an imported exposure -> 201", r, 201)
    if stage == 3:
        expect("R31", f"after more days, a scan dated {D - 1} is still stale",
               dst.post("/deployments/d3/scans", {"day": D - 1, "packages": []}, SCANNER),
               409, "stale_time")
        expect("R31", f"scan dated {D + 1} (2 behind, after the recorded day) accepted",
               dst.post("/deployments/d3/scans", {"day": D + 1, "packages": []}, SCANNER), 200)
        r = dst.get(f"/exposures?as_of={D}&known={D + 2}")
        expect("R31", "known between recorded day and highest works", r, 200)
    r = dst.post("/plans", {"day": D + 4, "slots": 5}, OPS)
    expect(T, "plan after import", r, 201)
    sys.exit(1 if any(not x[2] for x in lib.RESULTS) else 0)


if __name__ == "__main__":
    main()

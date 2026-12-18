#!/usr/bin/env python3
"""E11/E5 worst case over HTTP: every deployment runs the same 30 packages and all 600
advisories (10 ranges each) hit those packages, so ~180,000 exposures are open. Times
POST /plans (slots 1000) on several days and GET /summary, /exposures, export, import.

Usage: python3 worstplan.py BASE_URL [days]
"""
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from lib import Api, FEED, OPS, SCANNER, fleet

A = Api(sys.argv[1])
DAYS = int(sys.argv[2]) if len(sys.argv) > 2 else 7
teams = [f"wt{i:02d}" for i in range(20)]
deps = [(f"wd{i:03d}", teams[i % 20], 1 + i % 5, [i % 7, (i + 3) % 7]) for i in range(300)]
assert A.reset(fleet(deps, teams)).status == 204
pkgs = [f"wp{i:03d}" for i in range(100)]
vers = [f"{1 + j // 10}.{j % 10}.0" for j in range(30)]
hot = pkgs[:30]
with ThreadPoolExecutor(8) as ex:
    rs = list(ex.map(lambda pv: A.post("/releases", {"package": pv[0], "version": pv[1],
                                                      "day": 0}, FEED),
                     [(p, v) for p in pkgs for v in vers]))
assert all(r.status == 201 for r in rs), {r.status for r in rs}


def adv(i):
    p = hot[i % 30]
    base = i % 3
    ranges = [{"introduced": vers[base + 2 * k], "fixed": vers[base + 2 * k + 1]}
              for k in range(9)] + [{"introduced": None, "fixed": vers[0]}]
    # vers[0] lowest: (None, vers[0]) holds nothing released; the 9 others cover alternate versions
    ranges[-1] = {"introduced": vers[20 + i % 9], "fixed": None} if i % 2 else ranges[-1]
    return A.post("/advisories", {"advisory_id": f"WA{i:04d}", "package": p, "ranges": ranges,
                                  "severity": (i * 37) % 101, "likelihood": (i * 53) % 1001,
                                  "day": 0}, FEED)


with ThreadPoolExecutor(8) as ex:
    rs = list(ex.map(adv, range(600)))
assert all(r.status == 201 for r in rs), {(r.status, r.text[:80]) for r in rs}


def scan(i, day=0, shift=0):
    return A.post(f"/deployments/wd{i:03d}/scans", {"day": day, "packages": [
        {"package": p, "version": vers[(2 + 2 * ((i + j + shift) % 9))]}
        for j, p in enumerate(hot)]}, SCANNER)


with ThreadPoolExecutor(8) as ex:
    rs = list(ex.map(scan, range(300)))
assert all(r.status == 200 for r in rs)
s = A.get("/summary")
print("summary", round(s.dt, 3), s.json)
worst = 0
for day in range(DAYS):
    for k in range(3):
        if day:
            A.post(f"/advisories/WA{(day * 7 + k) % 600:04d}/exploited", {"day": day}, FEED)
    p = A.post("/plans", {"day": day, "slots": 1000}, OPS)
    worst = max(worst, p.dt)
    print(f"day {day} plan {p.status} {p.dt:.3f}s upgrades "
          f"{len(p.json['plan']['upgrades']) if p.status == 201 else p.text[:200]}", flush=True)
    # carry out part of the plan so state moves
    if p.status == 201:
        done = {}
        for u in p.json["plan"]["upgrades"][:200]:
            done.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
        for d, ch in done.items():
            cur = {x["package"]: x["version"] for x in
                   A.get(f"/deployments/{d}").json["deployment"]["packages"]}
            cur.update(ch)
            A.post(f"/deployments/{d}/scans", {"day": day, "packages": [
                {"package": q, "version": v} for q, v in cur.items()]}, SCANNER)
g = A.get("/exposures?limit=500")
s = A.get("/summary")
e = A.get("/_test/export", token=None)
i = A.call("POST", "/_test/import", body=e.json)
print(f"worst plan {worst:.3f}s; exposures page {g.dt:.3f}s; summary {s.dt:.3f}s {s.json}; "
      f"export {e.dt:.3f}s ({len(e.text)} bytes); import {i.status} {i.dt:.3f}s")

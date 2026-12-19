#!/usr/bin/env python3
"""R35/§12 plan bursts at full volume with deployments spread out: 300 deployments, every
window, 30 packages each spread over 100 packages x 30 releases, 600 advisories. Then:
  1. 50 identical POST /plans with one fresh Idempotency-Key, all at once (first plan computed)
  2. the same 50 again (completed replay)
  3. a mixed wave: a new plan (fresh key, next day) beside 49 fleet reads
Checks: one response body for all 50 (byte-identical), plan legal-looking (201), no
Content-Encoding without Accept-Encoding and the body parses as JSON; with
`Accept-Encoding: gzip` the decoded body equals the plain one. Slowest reply must be < 0.5 s.
Usage: python3 planburst.py BASE_URL"""
from __future__ import annotations

import gzip
import http.client
import json
import os
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import lib  # noqa: E402
from lib import FEED, OPS, SCANNER, Api, check, team_tok  # noqa: E402

BASE = sys.argv[1]
# wren: upgrades of one package to one version share a slot, so plans get thousands of
# upgrades across the spread fleet (pass "plain" to cap a plan at 1,000 upgrades)
ECO = sys.argv[2] if len(sys.argv) > 2 else "wren"
A = Api(BASE)
U = urlparse(BASE)


def raw_post(path, body, key, gz=False):
    c = http.client.HTTPConnection(U.hostname, U.port, timeout=30)
    h = {"Authorization": f"Bearer {OPS}", "Content-Type": "application/json",
         "Idempotency-Key": key}
    if gz:
        h["Accept-Encoding"] = "gzip"
    t0 = time.monotonic()
    c.request("POST", path, body=json.dumps(body).encode(), headers=h)
    r = c.getresponse()
    data = r.read()
    dt = time.monotonic() - t0
    enc = r.getheader("Content-Encoding")
    c.close()
    return r.status, enc, data, dt


def main():
    rng = random.Random(9090)
    deps = [(f"s{i:03d}", f"t{i % 20}", 1 + i % 5) for i in range(300)]
    assert A.reset({"teams": [{"team_id": f"t{i}", "token": team_tok(f"t{i}")} for i in range(20)],
                    "deployments": [{"deployment_id": d, "team_id": t, "criticality": c,
                                     "windows": [0, 1, 2, 3, 4, 5, 6]} for d, t, c in deps],
                    "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}).status == 204
    pk = [f"q{i:02d}" for i in range(100)]
    for p in pk:
        for v in range(1, 31):
            A.post("/releases", {"ecosystem": ECO, "package": p, "version": f"{v}.0.0", "day": 0}, FEED)
    for i in range(600):
        lo = rng.randint(1, 15)
        A.post("/advisories", {"advisory_id": f"SA{i:03d}", "ecosystem": ECO, "package": pk[i % 100],
                               "ranges": [{"introduced": None, "fixed": f"{lo + rng.randint(5, 14)}.0.0"}],
                               "severity": rng.randint(0, 100), "likelihood": 10, "day": 0}, FEED)
    bodies = [(d, {"day": 0, "packages": [{"ecosystem": ECO, "package": p, "version": f"{rng.randint(1, 8)}.0.0"}
                                          for p in rng.sample(pk, 30)]}) for d, *_ in deps]
    with ThreadPoolExecutor(10) as ex:
        list(ex.map(lambda x: A.post(f"/deployments/{x[0]}/scans", x[1], SCANNER), bodies))
    s = A.get("/summary").json
    print("fleet:", s)
    key = lib.key()
    body = {"day": 1, "slots": 1000}
    with ThreadPoolExecutor(50) as ex:
        res = list(ex.map(lambda _: raw_post("/plans", body, key), range(50)))
    worst = max(r[3] for r in res)
    texts = {r[2] for r in res}
    ok_json = all(r[0] == 201 and r[1] is None for r in res)
    try:
        n = len(json.loads(res[0][2])["plan"]["upgrades"])
    except Exception:  # noqa: BLE001
        n = None
    print(f"fresh-key burst: worst {worst:.3f}s, {n} upgrades, {len(res[0][2])} bytes")
    check("§12", "50 same-key plan requests: all 201, one identical body",
          ok_json and len(texts) == 1, [(r[0], r[1], len(r[2])) for r in res[:3]])
    check("R35", f"fresh-key same-key burst slowest {worst:.3f}s < 0.5 s", worst < 0.5, worst)
    with ThreadPoolExecutor(50) as ex:
        res2 = list(ex.map(lambda _: raw_post("/plans", body, key), range(50)))
    worst2 = max(r[3] for r in res2)
    check("§12", "replay burst returns the same bytes",
          {r[2] for r in res2} == texts and all(r[0] == 201 for r in res2), "")
    check("R35", f"completed-replay burst slowest {worst2:.3f}s < 0.5 s", worst2 < 0.5, worst2)
    st, enc, data, _ = raw_post("/plans", body, key, gz=True)
    dec = gzip.decompress(data) if enc == "gzip" else data
    check("§12", f"with Accept-Encoding gzip (got {enc}): decoded body equals the plain bytes",
          st == 201 and dec == res[0][2], (st, enc, len(data)))
    check("§4", "without Accept-Encoding: no Content-Encoding, body is JSON",
          res[0][1] is None and json.loads(res[0][2]).get("plan") is not None, res[0][1])
    # mixed wave: new plan next day beside 49 reads
    jobs = [("POST", "/plans", {"day": 2, "slots": 1000})] + \
        [("GET", rng.choice(["/summary", "/exposures?limit=500", "/summary?as_of=1",
                             f"/exposures?as_of=1&limit=500&deployment_id={rng.choice(deps)[0]}"]), None)
         for _ in range(49)]
    with ThreadPoolExecutor(50) as ex:
        res3 = list(ex.map(lambda j: A.call(j[0], j[1], body=j[2], token=OPS), jobs))
    w3 = max(res3, key=lambda r: r.dt)
    check("R35", f"mixed plan+49 reads: slowest {w3.dt:.3f}s ({w3.method} {w3.path}) < 0.5 s",
          w3.dt < 0.5 and all(r.status in (200, 201) for r in res3),
          [(round(r.dt, 3), r.path, r.status) for r in sorted(res3, key=lambda r: -r.dt)[:3]])
    sys.exit(lib.summary_line())


if __name__ == "__main__":
    main()

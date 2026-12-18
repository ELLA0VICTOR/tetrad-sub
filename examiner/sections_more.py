"""Sections: idempotency (§12), export/import (§13), concurrency (§1 'concurrent requests and
retries'), full data volume timing (§2), restart durability (§2, §12)."""
from __future__ import annotations

import random
from types import SimpleNamespace
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import lib
from lib import FEED, OPS, SCANNER, check, expect, fleet, team_tok, key, all_exposures, same

A = None
ARGS = None


def bind(api, args, oracle=None):
    global A, ARGS, oracle_plan
    A, ARGS, oracle_plan = api, args, oracle


def R(i, f):
    return {"introduced": i, "fixed": f}


def rel(pkg, ver, day=0, token=FEED, **kw):
    return A.post("/releases", {"package": pkg, "version": ver, "day": day}, token, **kw)


def must_reset(body=None):
    r = A.reset(body or fleet())
    if r.status != 204:
        raise RuntimeError(f"reset refused: {r!r}")


def day_now():
    r = A.get("/summary")
    return r.json.get("day") if r.status == 200 else r


def same_resp(a, b):
    return a.status == b.status and a.json == b.json


# ------------------------------------------------------------------ §12 idempotency
def s_idem():
    must_reset()
    A.post("/advisories", {"advisory_id": "I0", "package": "lk", "ranges": [R(None, None)],
                           "severity": 50, "likelihood": 5, "day": 0}, FEED)
    posts = [("/releases", FEED, {"package": "lk", "version": "1.0.0", "day": 0}),
             ("/advisories", FEED, {"advisory_id": "I1", "package": "lk", "ranges": [R(None, None)],
                                    "severity": 50, "likelihood": 5, "day": 0}),
             ("/advisories/I1/exploited", FEED, {"day": 0}),
             ("/deployments/dp1/scans", SCANNER, {"day": 0, "packages": []}),
             ("/deployments/dp1/changes", OPS, {"day": 0, "criticality": 4}),
             ("/tokens", OPS, {"role": "scanner", "token": "idem-scan", "day": 0}),
             ("/plans", OPS, {"day": 0, "slots": 0})]
    for path, tok, body in posts:
        path = path.replace("/I1/", "/I0/")
        for name, hdr in (("missing", None), ("empty", ""), ("201 chars", "k" * 201)):
            expect("E58", f"{path} with {name} Idempotency-Key is 422",
                   A.post(path, body, tok, idem=hdr), 422, "validation_failed")
    # nothing above changed anything: each succeeds now
    for path, tok, body in posts:
        expect("E58", f"{path} after key-less attempts succeeds (they changed nothing)",
               A.post(path, body, tok, idem="k" * 200 if path == "/releases" else "auto"),
               201 if path in ("/releases", "/advisories", "/plans") else 200)
    # replay of success
    must_reset()
    k1 = key()
    rr1 = rel("lk", "1.0.0", 0, idem=k1)
    rr2 = rel("lk", "1.0.0", 0, idem=k1)
    check("E60", "release replay returns identical status+body", same_resp(rr1, rr2) and
          rr1.status == 201, (rr1, rr2))
    expect("E60", "only one release exists", rel("lk", "1.0.0", 0), 409, "already_released")
    rel("lk", "2.0.0")
    adv = {"advisory_id": "I2", "package": "lk", "ranges": [R(None, "2.0.0")], "severity": 95,
           "likelihood": 5, "day": 1}
    ka = key()
    r1 = A.post("/advisories", adv, FEED, idem=ka)
    r2 = A.post("/advisories", adv, FEED, idem=ka)
    check("E60", "advisory replay identical", same_resp(r1, r2) and r1.status == 201, (r1, r2))
    # scan replay after a later scan: returns first response and does not revert
    ks = key()
    s1 = A.post("/deployments/dp1/scans", {"day": 2, "packages": [
        {"package": "lk", "version": "1.0.0"}]}, SCANNER, idem=ks)
    A.post("/deployments/dp1/scans", {"day": 3, "packages": [
        {"package": "lk", "version": "2.0.0"}]}, SCANNER)
    s2 = A.post("/deployments/dp1/scans", {"day": 2, "packages": [
        {"package": "lk", "version": "1.0.0"}]}, SCANNER, idem=ks)
    check("E62", "scan replay at stale day returns first response (not stale_time)",
          same_resp(s1, s2) and s1.status == 200, (s1, s2))
    d = A.get("/deployments/dp1").json["deployment"]
    check("E60", "scan replay changed nothing (still runs 2.0.0, last_scan_day 3)",
          d["packages"] == [{"package": "lk", "version": "2.0.0"}] and d["last_scan_day"] == 3, d)
    ex, _ = all_exposures(A)
    check("E60", "scan replay did not reopen an exposure", ex == [], ex)
    check("E15", "replay did not lower/raise day", day_now() == 3, day_now())
    # refusal replay
    ku = key()
    u1 = A.post("/deployments/dp2/scans", {"day": 3, "packages": [
        {"package": "lk", "version": "3.0.0"}]}, SCANNER, idem=ku)
    rel("lk", "3.0.0", 3)
    u2 = A.post("/deployments/dp2/scans", {"day": 3, "packages": [
        {"package": "lk", "version": "3.0.0"}]}, SCANNER, idem=ku)
    check("E60", "refusal (409 unknown_release) replays as the same refusal after release exists",
          u1.status == 409 and u1.code == "unknown_release" and same_resp(u1, u2), (u1, u2))
    d = A.get("/deployments/dp2").json["deployment"]
    check("E60", "refusal replay changed nothing", d["packages"] == [] and
          d["last_scan_day"] is None, d)
    kd = key()
    x1 = rel("lk", "3.0.0", 3, idem=kd)
    x2 = rel("lk", "3.0.0", 3, idem=kd)
    check("E60", "409 already_released replays identically", same_resp(x1, x2) and
          x1.code == "already_released", (x1, x2))
    # reuse
    expect("E61", "same key different body 409", rel("lk", "4.0.0", 3, idem=k1), 409,
           "idempotency_key_reuse")
    expect("E61", "same key different path 409",
           A.post("/advisories/I2/exploited", {"day": 3}, FEED, idem=k1),
           409, "idempotency_key_reuse")
    expect("E61", "reuse refusal changed nothing (I2 not exploited)",
           A.post("/advisories/I2/exploited", {"day": 3}, FEED), 200)
    # scoping
    expect("E59", "scanner may use a key the feed used (scoped to caller)",
           A.post("/deployments/dp1/scans", {"day": 3, "packages": []}, SCANNER, idem=k1), 200)
    expect("E59", "ops may use a key the feed used", A.post("/plans", {"day": 3, "slots": 0}, OPS,
                                                             idem=k1), 201)
    A.post("/tokens", {"role": "feed", "token": "feed-idem-2", "day": 3}, OPS)
    r3 = rel("lk", "1.0.0", 0, token="feed-idem-2", idem=k1)
    check("E59", "feed keeps its keys after a new token (replay of the day-0 release)",
          r3.status == 201 and r3.json == rr1.json, (rr1, r3))
    expect("E59", "new feed token, old key, different body -> reuse",
           rel("lk", "9.0.0", 3, token="feed-idem-2", idem=k1), 409, "idempotency_key_reuse")
    # tokens replay is not token_taken; plan replay
    kt = key()
    t1 = A.post("/tokens", {"team_id": "ta", "token": "ta-idem", "day": 3}, OPS, idem=kt)
    t2 = A.post("/tokens", {"team_id": "ta", "token": "ta-idem", "day": 3}, OPS, idem=kt)
    check("E60", "token request replay returns 200 again (not token_taken)",
          t1.status == 200 and same_resp(t1, t2), (t1, t2))
    kp = key()
    p1 = A.post("/plans", {"day": 4, "slots": 3}, OPS, idem=kp)
    p2 = A.post("/plans", {"day": 4, "slots": 3}, OPS, idem=kp)
    check("E60", "plan replay identical (not already_planned)", p1.status == 201 and
          same_resp(p1, p2), (p1, p2))
    expect("E53", "new key same day already_planned", A.post("/plans", {"day": 4, "slots": 3}, OPS),
           409, "already_planned")
    kc = key()
    c1 = A.post("/deployments/dp3/changes", {"day": 4, "criticality": 5}, OPS, idem=kc)
    A.post("/deployments/dp3/changes", {"day": 5, "criticality": 2}, OPS)
    c2 = A.post("/deployments/dp3/changes", {"day": 4, "criticality": 5}, OPS, idem=kc)
    check("E60", "change replay returns first response", same_resp(c1, c2) and c1.status == 200,
          (c1, c2))
    check("E60", "change replay changed nothing (criticality stays 2)",
          A.get("/deployments/dp3").json["deployment"]["criticality"] == 2,
          A.get("/deployments/dp3").json)
    # stale refusal is stored too? replaying a stale request gives stale again either way
    kz = key()
    z1 = rel("lk", "5.0.0", 1, token="feed-idem-2", idem=kz)
    z2 = rel("lk", "5.0.0", 1, token="feed-idem-2", idem=kz)
    check("E60", "stale refusal replay identical", z1.code == "stale_time" and same_resp(z1, z2),
          (z1, z2))


# ------------------------------------------------------------------ §13 export/import
def snapshot():
    deps = {d: A.get(f"/deployments/{d}").json for d in ("dp1", "dp2", "dp3")}
    ex, _ = all_exposures(A)
    return {"deps": deps, "ex": ex, "sum": A.get("/summary").json,
            "advs": {a: A.get(f"/advisories/{a}").json for a in ("E1", "E2")}}


def s_export():
    must_reset()
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        rel("le", v, 0)
    A.post("/advisories", {"advisory_id": "E1", "package": "le", "ranges": [R(None, "2.0.0")],
                           "severity": 92, "likelihood": 5, "day": 1}, FEED)
    A.post("/advisories", {"advisory_id": "E2", "package": "le", "ranges": [R("1.1.0", None)],
                           "severity": 30, "likelihood": 5, "day": 1}, FEED)
    for d, v in (("dp1", "1.0.0"), ("dp2", "1.1.0"), ("dp3", "1.0.0")):
        A.post(f"/deployments/{d}/scans", {"day": 2, "packages": [
            {"package": "le", "version": v}]}, SCANNER)
    A.post("/advisories/E1/exploited", {"day": 3}, FEED)
    A.post("/deployments/dp2/changes", {"day": 3, "criticality": 1}, OPS)
    A.post("/tokens", {"role": "feed", "token": "feed-exp-1", "day": 3}, OPS)
    kr = key()
    r_before = rel("le", "3.0.0", 3, token="feed-exp-1", idem=kr)
    kp = key()
    p_before = A.post("/plans", {"day": 3, "slots": 2}, OPS, idem=kp)
    snap = snapshot()
    e = A.get("/_test/export", token=None)
    check("E63", "export 200 JSON", e.status == 200 and isinstance(e.json, (dict, list)), e)
    check("E11", f"export under 1 s ({e.dt:.3f}s)", e.dt < 1.0, e.dt)
    doc = e.json
    # plan made on the exporter after export, to compare with the importer's
    p_exp = A.post("/plans", {"day": 7, "slots": 3}, OPS)
    # mutate after export
    A.post("/tokens", {"role": "feed", "token": "feed-exp-2", "day": 8}, OPS)
    rel("le", "4.0.0", 8, token="feed-exp-2")
    A.post("/deployments/dp1/scans", {"day": 8, "packages": []}, SCANNER)
    A.post("/deployments/dp1/changes", {"day": 8, "windows": [6]}, OPS)
    k_after = key()
    A.post("/plans", {"day": 8, "slots": 1}, OPS, idem=k_after)
    i = A.call("POST", "/_test/import", body=doc)
    expect("E63", "import 204", i, 204)
    check("E63", "state after import equals exported state", snapshot() == snap,
          {"now": snapshot(), "then": snap})
    check("E63", "highest day restored (3)", day_now() == 3, day_now())
    expect("E63", "token at export time works again (feed-exp-1)",
           rel("lother", "1.0.0", 3, token="feed-exp-1"), 201)
    expect("E63", "token issued after export is unknown", rel("lother", "1.1.0", 3,
                                                              token="feed-exp-2"), 401)
    expect("E63", "token held before export is still token_taken (original feed)",
           A.post("/tokens", {"role": "scanner", "token": FEED, "day": 3}, OPS), 409, "token_taken")
    r_again = rel("le", "3.0.0", 3, token="feed-exp-1", idem=kr)
    check("E63", "completed responses travel: release replay identical after import",
          same_resp(r_before, r_again), (r_before, r_again))
    p_again = A.post("/plans", {"day": 3, "slots": 2}, OPS, idem=kp)
    check("E63", "plan replay identical after import", same_resp(p_before, p_again),
          (p_before, p_again))
    expect("E63", "plan day 3 already_planned after import (new key)",
           A.post("/plans", {"day": 3, "slots": 2}, OPS), 409, "already_planned")
    p_imp = A.post("/plans", {"day": 7, "slots": 3}, OPS)
    check("E63", "importer plans day 7 exactly as the exporter did", same_resp(p_exp, p_imp),
          (p_exp, p_imp))
    # import is complete replacement: import twice gives same
    expect("E63", "importing the same document again is 204",
           A.call("POST", "/_test/import", body=doc), 204)
    # import after reset (fresh service)
    must_reset(fleet([("zz", "ta", 1, [0])]))
    expect("E63", "import into a reset service 204", A.call("POST", "/_test/import", body=doc),
           204)
    check("E63", "state equals exported state after reset+import", snapshot() == snap, "differs")
    # foreign documents
    before = snapshot()
    foreign = {"empty object": {}, "array": [], "string": "x", "number": 1, "null": None,
               "reset body": fleet()}
    if isinstance(doc, dict):
        foreign["export + extra top-level field"] = {**doc, "zz_examiner": 1}
        k0 = sorted(doc)[0]
        foreign[f"export minus field {k0!r}"] = {k: v for k, v in doc.items() if k != k0}
    for name, body in foreign.items():
        if body is None:
            r = A.call("POST", "/_test/import", raw="null")
        else:
            r = A.call("POST", "/_test/import", body=body)
        expect("E64", f"import of foreign doc ({name}) is 422", r, 422, "validation_failed")
    r = A.call("POST", "/_test/import", raw="{not json")
    expect("E64", "import of non-JSON is 422", r, 422, "validation_failed")
    check("E64", "foreign imports changed nothing", snapshot() == before, "differs")


# ------------------------------------------------------------------ concurrency
def par(n, fn):
    with ThreadPoolExecutor(n) as ex:
        return list(ex.map(fn, range(n)))


def s_concurrency():
    must_reset()
    k = key()
    rs = par(50, lambda i: rel("lc", "1.0.0", 0, idem=k))
    check("E7", "50 concurrent same-key releases: all identical 201",
          all(r.status == 201 and r.json == rs[0].json for r in rs),
          sorted({(r.status, r.code) for r in rs}))
    expect("E7", "...and only one release", rel("lc", "1.0.0"), 409, "already_released")
    rs = par(50, lambda i: rel("lc", "2.0.0", 0))
    st = sorted((r.status, r.code) for r in rs)
    check("E7", "50 concurrent different-key same release: one 201, 49 already_released",
          st.count((201, None)) == 1 and st.count((409, "already_released")) == 49,
          {s: st.count(s) for s in set(st)})
    rs = par(50, lambda i: A.post("/advisories", {"advisory_id": "C1", "package": "lc",
                                                  "ranges": [R(None, "2.0.0")], "severity": 95,
                                                  "likelihood": 1, "day": 0}, FEED))
    st = sorted((r.status, r.code) for r in rs)
    check("E7", "50 concurrent same advisory: one 201", st.count((201, None)) == 1 and
          st.count((409, "already_exists")) == 49, {s: st.count(s) for s in set(st)})
    rs = par(50, lambda i: A.post("/plans", {"day": 0, "slots": 1}, OPS))
    st = sorted((r.status, r.code) for r in rs)
    check("E53", "50 concurrent plans same day: one 201", st.count((201, None)) == 1 and
          st.count((409, "already_planned")) == 49, {s: st.count(s) for s in set(st)})
    # concurrent increasing days: final day == max accepted day; no 2xx with day < earlier max?
    rs = par(50, lambda i: rel("lc", f"3.0.{i}", 1 + i))
    acc = [1 + i for i, r in enumerate(rs) if r.status == 201]
    bad = [(i, r.status, r.code) for i, r in enumerate(rs)
           if not (r.status == 201 or (r.status == 409 and r.code == "stale_time"))]
    check("E7", "concurrent rising days: only 201 or stale_time", not bad, bad[:5])
    check("E15", "concurrent rising days: summary day == max accepted",
          acc and day_now() == max(acc), (acc[-3:] if acc else acc, day_now()))
    for i, r in enumerate(rs):
        if r.status == 409:
            if rel("lc", f"3.0.{i}", 60).status != 201:
                check("E14", f"stale-refused release 3.0.{i} changed nothing", False, "it exists")
                break
    # concurrent token rotation: exactly one of the candidates authenticates
    rs = par(50, lambda i: A.post("/tokens", {"role": "feed", "token": f"cf-{i}", "day": 60}, OPS))
    okc = [i for i, r in enumerate(rs) if r.status == 200]
    works = [i for i in range(50) if rel("lc", f"9.{i}.0", 60, token=f"cf-{i}").status != 401]
    check("E7", "50 concurrent feed rotations: exactly one new token works and it is a 200 one",
          len(works) == 1 and works[0] in okc, (len(okc), works))
    # concurrent scans + summary consistency
    must_reset(fleet([(f"c{i}", "ta", 1 + i % 5, [i % 7]) for i in range(50)]))
    rel("lc", "1.0.0")
    A.post("/advisories", {"advisory_id": "C1", "package": "lc", "ranges": [R(None, None)],
                           "severity": 10, "likelihood": 1, "day": 0}, FEED)
    rs = par(50, lambda i: A.post(f"/deployments/c{i}/scans", {"day": 0, "packages": [
        {"package": "lc", "version": "1.0.0"}]}, SCANNER))
    s = A.get("/summary").json
    check("E7", "50 concurrent scans: all 200 and 50 open exposures, risk exact",
          all(r.status == 200 for r in rs) and s.get("open_exposures") == 50 and
          s.get("risk") == sum((1 + i % 5) * 10 for i in range(50)), s)
    # concurrent mixed reads under writes stay < 1 s (recorded by lib.SLOW)
    par(50, lambda i: A.get("/exposures?limit=500") if i % 2 else A.get("/summary"))


# ------------------------------------------------------------------ full data volume
def s_volume():
    rng = random.Random(ARGS.seed + 7)
    teams = [f"vt{i:02d}" for i in range(20)]
    deps = [(f"vd{i:03d}", teams[i % 20], 1 + i % 5, sorted(rng.sample(range(7), 2)))
            for i in range(300)]
    r = A.reset(fleet(deps, teams))
    expect("E10", "reset with 20 teams / 300 deployments", r, 204)
    pkgs = [f"vp{i:03d}" for i in range(100)]
    vers = [f"{1 + j // 10}.{j % 10}.0" for j in range(30)]
    t0 = time.monotonic()
    rs = []
    with ThreadPoolExecutor(8) as ex:
        rs = list(ex.map(lambda pv: rel(pv[0], pv[1], 0), [(p, v) for p in pkgs for v in vers]))
    check("E10", f"3,000 releases accepted ({time.monotonic() - t0:.1f}s)",
          all(r.status == 201 for r in rs), sorted({r.status for r in rs}))

    advs = {}
    running = {d[0]: {} for d in deps}
    lk = threading.Lock()

    def one_adv(i):
        p = pkgs[i % 100]
        lo, hi = sorted(rng.sample(range(30), 2))
        ranges = [R(vers[lo], vers[hi])] + ([R(None, vers[3])] if i % 7 == 0 else [])
        advs[f"VA{i:04d}"] = {"package": p, "ranges": ranges}
        return A.post("/advisories", {"advisory_id": f"VA{i:04d}", "package": p,
                                      "ranges": ranges,
                                      "severity": rng.randint(0, 100),
                                      "likelihood": rng.randint(0, 1000), "day": 0}, FEED)
    with ThreadPoolExecutor(8) as ex:
        rs = list(ex.map(one_adv, range(600)))
    check("E10", "600 advisories accepted", all(r.status == 201 for r in rs),
          sorted({(r.status, r.code) for r in rs}))

    def one_scan(i, day=0):
        chosen = {p: vers[rng.randint(0, 12)] for p in rng.sample(pkgs, 30)}
        r = A.post(f"/deployments/vd{i:03d}/scans", {"day": day, "packages": [
            {"package": p, "version": v} for p, v in chosen.items()]}, SCANNER)
        if r.status == 200:
            with lk:
                running[f"vd{i:03d}"] = chosen
        return r
    with ThreadPoolExecutor(8) as ex:
        rs = list(ex.map(one_scan, range(300)))
    check("E10", "300 scans x 30 packages accepted", all(r.status == 200 for r in rs),
          sorted({(r.status, r.code) for r in rs}))
    s = A.get("/summary")
    check("E11", f"summary at full volume {s.dt:.3f}s ({s.json})", s.status == 200 and s.dt < 1, s)
    worst = {}
    for day in range(0, ARGS.volume_days):
        # some scans each day (as if upgrades were carried out)
        with ThreadPoolExecutor(8) as ex:
            list(ex.map(lambda i: one_scan(i, day), rng.sample(range(300), 20)))
        slots = rng.choice([1000, 300, 50])
        p = A.post("/plans", {"day": day, "slots": slots}, OPS)
        worst["plan"] = max(worst.get("plan", 0), p.dt)
        if p.status != 201:
            check("E52", f"plan day {day} at volume", False, p)
            break
        if day < ARGS.volume_oracle_days:
            open_now, _ = all_exposures(A, limit=500)
            st = SimpleNamespace(
                deps={d[0]: {"windows": d[3], "running": running[d[0]]} for d in deps},
                releases={(q, v) for q in pkgs for v in vers}, advs=advs,
                open={(e["deployment_id"], e["advisory_id"]): e for e in open_now})
            probs = oracle_plan(p.json["plan"], day, slots, st)
            check("E5" if any(x.startswith("rule 4") for x in probs) else "E3",
                  f"full-volume plan day {day} slots {slots} obeys rules 3/4 "
                  f"({len(p.json['plan']['upgrades'])} upgrades)", not probs, probs[:5])
        g = A.get("/exposures?limit=500")
        worst["exposures"] = max(worst.get("exposures", 0), g.dt)
        s = A.get("/summary")
        worst["summary"] = max(worst.get("summary", 0), s.dt)
    ex_all, err = all_exposures(A, limit=500)
    e = A.get("/_test/export", token=None)
    worst["export"] = e.dt
    i = A.call("POST", "/_test/import", body=e.json)
    worst["import"] = i.dt
    expect("E63", "import at volume 204", i, 204)
    r = A.reset(fleet(deps, teams))
    worst["reset"] = r.dt
    check("E11", f"worst latencies at full volume {({k: round(v, 3) for k, v in worst.items()})}",
          all(v < 1.0 for k, v in worst.items() if k not in ("import", "reset"))
          and worst["import"] < 10 and worst["reset"] < 10, worst)
    check("E11", "no response at or over its limit during the run so far", not lib.SLOW,
          lib.SLOW[:10])


# ------------------------------------------------------------------ restart (kill -9)
def restart():
    t0 = time.monotonic()
    window = [t0, None]
    lib.RESTARTS.append(window)
    p = subprocess.run(ARGS.restart_cmd, shell=True, capture_output=True, text=True)
    for _ in range(240):
        if A.call("GET", "/health", timeout=2).status == 200:
            break
        time.sleep(0.25)
    window[1] = time.monotonic()
    return time.monotonic() - t0, p


def s_restart():
    if not ARGS.restart_cmd:
        check("E12", "restart section skipped: no --restart-cmd", False, "not run")
        return
    must_reset()
    for v in ("1.0.0", "2.0.0"):
        rel("lr", v)
    kr = key()
    a1 = A.post("/advisories", {"advisory_id": "RS1", "package": "lr", "ranges": [R(None, "2.0.0")],
                                "severity": 75, "likelihood": 9, "day": 1}, FEED, idem=kr)
    A.post("/deployments/dp1/scans", {"day": 2, "packages": [
        {"package": "lr", "version": "1.0.0"}]}, SCANNER)
    A.post("/deployments/dp1/changes", {"day": 2, "criticality": 5}, OPS)
    A.post("/tokens", {"role": "feed", "token": "feed-rs", "day": 2}, OPS)
    kp = key()
    p1 = A.post("/plans", {"day": 3, "slots": 2}, OPS, idem=kp)
    kf = key()
    f1 = A.post("/deployments/dp2/scans", {"day": 3, "packages": [
        {"package": "lr", "version": "9.0.0"}]}, SCANNER, idem=kf)
    before = {"dp1": A.get("/deployments/dp1").json, "ex": all_exposures(A)[0],
              "sum": A.get("/summary").json, "adv": A.get("/advisories/RS1").json}
    dt, _ = restart()
    check("E12", f"service healthy after kill ({dt:.1f}s)", dt < 60, dt)
    after = {"dp1": A.get("/deployments/dp1").json, "ex": all_exposures(A)[0],
             "sum": A.get("/summary").json, "adv": A.get("/advisories/RS1").json}
    check("E12", "state identical after kill -9", before == after, (before, after))
    expect("E12", "old feed token still unknown after restart", rel("lr", "3.0.0", 3), 401)
    expect("E12", "new feed token works after restart", rel("lr", "3.0.0", 3, token="feed-rs"),
           201)
    expect("E12", "release still exists after restart", rel("lr", "1.0.0", 3, token="feed-rs"),
           409, "already_released")
    expect("E12", "stale_time after restart (day 3 kept)", rel("lr", "5.0.0", 1, token="feed-rs"),
           409, "stale_time")
    a2 = A.post("/advisories", {"advisory_id": "RS1", "package": "lr", "ranges": [R(None, "2.0.0")],
                                "severity": 75, "likelihood": 9, "day": 1}, "feed-rs", idem=kr)
    check("E62", "advisory replay identical after restart (and across token change)",
          same_resp(a1, a2), (a1, a2))
    p2 = A.post("/plans", {"day": 3, "slots": 2}, OPS, idem=kp)
    check("E62", "plan replay identical after restart", same_resp(p1, p2), (p1, p2))
    f2 = A.post("/deployments/dp2/scans", {"day": 3, "packages": [
        {"package": "lr", "version": "9.0.0"}]}, SCANNER, idem=kf)
    check("E62", "refusal replay identical after restart", same_resp(f1, f2) and f1.status == 409,
          (f1, f2))
    # kill under load: every 2xx received before the kill must still be true after
    stop = threading.Event()
    got = []

    def writer(w):
        n = 0
        while not stop.is_set():
            n += 1
            v = f"{w}.{n}.0"
            r = rel("lload", v, 3, token="feed-rs")
            if r.status == 201:
                got.append(v)
            elif r.status == -1:
                time.sleep(0.05)
    ths = [threading.Thread(target=writer, args=(w + 1,)) for w in range(8)]
    for t in ths:
        t.start()
    time.sleep(2.0)
    restart_thread = threading.Thread(target=restart)
    restart_thread.start()
    time.sleep(0.5)
    stop.set()
    for t in ths:
        t.join()
    restart_thread.join()
    lost = [v for v in got if rel("lload", v, 3, token="feed-rs").code != "already_released"]
    check("E12", f"kill under load: all {len(got)} acknowledged releases survived",
          got and not lost, f"lost {len(lost)}: {lost[:10]}")

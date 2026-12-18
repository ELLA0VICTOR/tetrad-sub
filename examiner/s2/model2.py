"""Examiner reference model for exposure stage 2 (stage 1 + ecosystems, yanks, freezes).

Written from stage-1.md and stage-2.md only. Each event method takes the service response,
checks the status the spec requires, applies the event when accepted and returns True or a
description of the mismatch.
"""
from __future__ import annotations

import vers as V


def fix_by(opened, sev):
    return opened + (7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180)


class Model:
    def __init__(self, deps):
        self.deps = {d: {"team": t, "crit": c, "windows": list(w), "running": {}}
                     for d, t, c, w in deps}
        self.releases = {}   # (eco, pkg) -> [released text]
        self.yanked = set()  # (eco, pkg, released text)
        self.freezes = {}    # dep -> [(from, until)]
        self.advs = {}
        self.open = {}       # (dep, aid) -> {"opened", "fix_by", "version"}
        self.plans = set()
        self.day = 0
        self._req_day = 0

    # ------------------------------------------------------------ helpers
    def released_as(self, eco, pkg, v):
        """The released text that is the same version as v, or None."""
        for r in self.releases.get((eco, pkg), []):
            if V.same(eco, r, v):
                return r
        return None

    def frozen(self, dep, day):
        return any(f <= day <= u for f, u in self.freezes.get(dep, []))

    def _status(self, r, want, code=None):
        if r.status != want or (code and r.code != code):
            return f"want {want} {code or ''}, got {r!r}"
        if want in (200, 201):
            self.day = max(self.day, self._req_day)
        return True

    def _recompute(self, day, only=None):
        for dep, d in self.deps.items():
            if only is not None and dep != only:
                continue
            for aid, a in self.advs.items():
                v = d["running"].get((a["eco"], a["package"]))
                holds = v is not None and V.in_any(a["eco"], v, a["ranges"])
                k = (dep, aid)
                if holds and k not in self.open:
                    self.open[k] = {"opened": day, "fix_by": fix_by(day, a["severity"]),
                                    "version": v}
                elif holds:
                    self.open[k]["version"] = v
                elif k in self.open:
                    del self.open[k]

    # ------------------------------------------------------------ events
    def release(self, eco, p, v, day, r):
        self._req_day = day
        if self.released_as(eco, p, v) is not None:
            return self._status(r, 409, "already_released")
        ok = self._status(r, 201)
        if ok is True:
            self.releases.setdefault((eco, p), []).append(v)
            want = {"release": {"ecosystem": eco, "package": p, "version": v, "day": day}}
            if r.json != want:
                return f"release body {r.json} want {want}"
        return ok

    def yank(self, eco, p, v, day, r):
        self._req_day = day
        rel = self.released_as(eco, p, v)
        if rel is None:
            return self._status(r, 409, "unknown_release")
        if (eco, p, rel) in self.yanked:
            return self._status(r, 409, "already_yanked")
        ok = self._status(r, 200)
        if ok is True:
            self.yanked.add((eco, p, rel))
            want = {"yank": {"ecosystem": eco, "package": p, "version": rel, "day": day}}
            if r.json != want:
                return f"yank body {r.json} want {want}"
        return ok

    def freeze(self, dep, f, u, day, r):
        self._req_day = day
        ok = self._status(r, 201)
        if ok is True:
            self.freezes.setdefault(dep, []).append((f, u))
            want = {"freeze": {"deployment_id": dep, "from": f, "until": u, "day": day}}
            got = r.json.get("freeze") if isinstance(r.json, dict) else None
            if not isinstance(got, dict) or {k: got.get(k) for k in want["freeze"]} != want["freeze"]:
                return f"freeze body {r.json} want {want}"
        return ok

    def advisory(self, aid, eco, p, ranges, sev, day, r):
        self._req_day = day
        if aid in self.advs:
            return self._status(r, 409, "already_exists")
        ok = self._status(r, 201)
        if ok is True:
            self.advs[aid] = {"eco": eco, "package": p, "ranges": ranges, "severity": sev,
                              "exploited": None}
            self._recompute(day)
            a = r.json.get("advisory", {})
            if a.get("ecosystem") != eco or a.get("ranges") != ranges:
                return f"advisory body {r.json}"
        return ok

    def exploit(self, aid, day, r):
        self._req_day = day
        if self.advs[aid]["exploited"] is not None:
            return self._status(r, 409, "already_exploited")
        ok = self._status(r, 200)
        if ok is True:
            self.advs[aid]["exploited"] = day
        return ok

    def scan(self, dep, pk: dict, day, r):
        """pk: {(eco, pkg): version text as written by the scan}"""
        self._req_day = day
        for (eco, p), v in pk.items():
            if self.released_as(eco, p, v) is None:
                return self._status(r, 409, "unknown_release")
        ok = self._status(r, 200)
        if ok is True:
            self.deps[dep]["running"] = dict(pk)
            self._recompute(day, only=dep)   # a scan changes only its own deployment
            got = r.json["deployment"]["packages"]
            want = [{"ecosystem": e, "package": p, "version": v}
                    for (e, p), v in sorted(pk.items())]
            if got != want or r.json["deployment"]["last_scan_day"] != day:
                return f"scan body {r.json} want packages {want}"
        return ok

    def change(self, dep, b, r):
        self._req_day = b["day"]
        ok = self._status(r, 200)
        if ok is True:
            if "criticality" in b:
                self.deps[dep]["crit"] = b["criticality"]
            if "windows" in b:
                self.deps[dep]["windows"] = list(b["windows"])
        return ok

    def plan(self, day, r):
        self._req_day = day
        if day in self.plans:
            return self._status(r, 409, "already_planned")
        ok = self._status(r, 201)
        if ok is True:
            self.plans.add(day)
        return ok

    # ------------------------------------------------------------ views
    def exposure_list(self, eco=None):
        out = []
        for (dep, aid) in sorted(self.open):
            e, a = self.open[(dep, aid)], self.advs[aid]
            if eco and a["eco"] != eco:
                continue
            out.append({"deployment_id": dep, "advisory_id": aid, "ecosystem": a["eco"],
                        "package": a["package"], "version": e["version"],
                        "opened_day": e["opened"], "fix_by": e["fix_by"],
                        "exploited": a["exploited"] is not None,
                        "overdue": self.day > e["fix_by"]})
        return out

    def weight(self, dep, aid, d):
        e, a = self.open[(dep, aid)], self.advs[aid]
        w = self.deps[dep]["crit"] * a["severity"]
        if a["exploited"] is not None and a["exploited"] <= d:
            w *= 10
        if d > e["fix_by"]:
            w *= 5
        return w

    def summary(self):
        d = self.day
        return {"day": d, "open_exposures": len(self.open),
                "overdue": sum(1 for e in self.open.values() if d > e["fix_by"]),
                "exploited_open": sum(1 for (_, a) in self.open
                                      if self.advs[a]["exploited"] is not None),
                "risk": sum(self.weight(dep, a, d) for (dep, a) in self.open)}


def oracle_plan(plan, day, slots, st: Model, released_text_strict=True):
    """Stage-2 rules 3 and 4 (slots), yanks, freezes. Returns a list of problems."""
    probs = []
    ups = plan.get("upgrades", [])
    if plan.get("day") != day or plan.get("slots") != slots:
        probs.append(f"plan echoes day/slots wrong: {plan.get('day')}/{plan.get('slots')}")
    seen, slot_keys, plain_n = set(), set(), 0
    for u in ups:
        dep, eco, pkg, ver = (u.get("deployment_id"), u.get("ecosystem"), u.get("package"),
                              u.get("version"))
        d = st.deps.get(dep)
        if d is None or eco not in V.ECOS:
            probs.append(f"N3 unknown deployment or ecosystem missing {u}")
            continue
        if day % 7 not in d["windows"]:
            probs.append(f"rule3 deployment not in window on day {day}: {u}")
        if st.frozen(dep, day):
            probs.append(f"N22 deployment frozen on day {day}: {u}")
        rel = st.released_as(eco, pkg, ver) if V.valid(eco, ver or "") else None
        if (eco, pkg) not in d["running"]:
            probs.append(f"rule3 package not run: {u}")
        elif rel is None:
            probs.append(f"rule3 unreleased version: {u}")
        elif V.cmp(eco, ver, d["running"][(eco, pkg)]) <= 0:
            probs.append(f"rule3 not newer than {d['running'][(eco, pkg)]}: {u}")
        elif (eco, pkg, rel) in st.yanked:
            probs.append(f"N20 yanked release planned: {u}")
        if rel is not None and released_text_strict and ver != rel:
            probs.append(f"N8 upgrade not written as released ({rel!r}): {u}")
        if (dep, eco, pkg) in seen:
            probs.append(f"rule3 two upgrades for one deployment/package: {u}")
        seen.add((dep, eco, pkg))
        if eco == "plain":
            plain_n += 1
        elif rel is not None:
            slot_keys.add((eco, pkg, rel))
    used = plain_n + len(slot_keys)
    if used > slots:
        probs.append(f"N17 upgrades take {used} slots > {slots}")
    if used < slots:
        for (dep, aid), e in st.open.items():
            d, a = st.deps[dep], st.advs[aid]
            eco, pkg = a["eco"], a["package"]
            if day % 7 not in d["windows"] or st.frozen(dep, day) or (dep, eco, pkg) in seen:
                continue
            cur = d["running"][(eco, pkg)]
            for v in st.releases.get((eco, pkg), []):
                if (eco, pkg, v) in st.yanked:
                    continue
                if V.cmp(eco, v, cur) > 0 and not V.in_any(eco, v, a["ranges"]):
                    probs.append(f"N18 rule 4: {used}<{slots} slots but {dep} {eco} {pkg}->{v} "
                                 f"would close {aid}")
                    break
            if len(probs) > 6:
                break
    return probs


def starting_policy(st: Model, day, slots):
    """Examiner's own reading of the stage-2 'A starting policy' (on top of stage-1 §14).
    Returns the set of (deployment_id, ecosystem, package, version-as-released)."""
    cands = []
    for (dep, aid), e in st.open.items():
        d, a = st.deps[dep], st.advs[aid]
        eco, pkg = a["eco"], a["package"]
        if day % 7 not in d["windows"] or st.frozen(dep, day):
            continue
        cur = d["running"][(eco, pkg)]
        closers = [v for v in st.releases.get((eco, pkg), [])
                   if (eco, pkg, v) not in st.yanked and V.cmp(eco, v, cur) > 0
                   and not V.in_any(eco, v, a["ranges"])]
        if not closers:
            continue
        w = d["crit"] * a["severity"]
        if a["exploited"] is not None and a["exploited"] <= day:
            w *= 10
        if day > e["fix_by"]:
            w *= 5
        cands.append((-w, dep, aid, eco, pkg, sorted(closers, key=V.sort_key(eco))))
    cands.sort(key=lambda c: (c[0], c[1], c[2]))
    plan, have, groups, used = set(), set(), set(), 0
    for _, dep, aid, eco, pkg, closers in cands:
        if (dep, eco, pkg) in have:
            continue
        for v in closers:
            cost = 1 if eco == "plain" else (0 if (eco, pkg, v) in groups else 1)
            if used + cost <= slots:
                plan.add((dep, eco, pkg, v))
                have.add((dep, eco, pkg))
                if eco != "plain":
                    groups.add((eco, pkg, v))
                used += cost
                break
    return plan

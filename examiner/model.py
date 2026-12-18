"""Reference model of exposure stage 1 written from the spec (§1, §3, §8-§11).

Each event method gets the service's response, checks the status the spec requires, applies
the event when it was accepted and returns True or a description of the mismatch.
"""
from __future__ import annotations

from lib import in_any, fix_by


class Model:
    def __init__(self, deps):
        self.deps = {d: {"team": t, "crit": c, "windows": list(w), "running": {}}
                     for d, t, c, w in deps}
        self.releases = set()
        self.advs = {}
        self.open = {}      # (dep, aid) -> {"opened", "fix_by", "version"}
        self.plans = set()
        self.day = 0

    def _status(self, r, want, code=None):
        if r.status != want or (code and r.code != code):
            return f"want {want} {code or ''}, got {r!r}"
        if want in (200, 201):
            self.day = max(self.day, self._req_day)
        return True

    def _recompute(self, day):
        for dep, d in self.deps.items():
            for aid, a in self.advs.items():
                v = d["running"].get(a["package"])
                holds = v is not None and in_any(v, a["ranges"])
                k = (dep, aid)
                if holds and k not in self.open:
                    self.open[k] = {"opened": day, "fix_by": fix_by(day, a["severity"]),
                                    "version": v}
                elif holds:
                    self.open[k]["version"] = v
                elif k in self.open:
                    del self.open[k]

    def release(self, p, v, day, r):
        self._req_day = day
        if (p, v) in self.releases:
            return self._status(r, 409, "already_released")
        ok = self._status(r, 201)
        if ok is True:
            self.releases.add((p, v))
            if r.json != {"release": {"package": p, "version": v, "day": day}}:
                return f"release body {r.json}"
        return ok

    def advisory(self, aid, p, ranges, sev, day, r):
        self._req_day = day
        if aid in self.advs:
            return self._status(r, 409, "already_exists")
        ok = self._status(r, 201)
        if ok is True:
            self.advs[aid] = {"package": p, "ranges": ranges, "severity": sev, "exploited": None}
            self._recompute(day)
        return ok

    def exploit(self, aid, day, r):
        self._req_day = day
        if self.advs[aid]["exploited"] is not None:
            return self._status(r, 409, "already_exploited")
        ok = self._status(r, 200)
        if ok is True:
            self.advs[aid]["exploited"] = day
            if r.json["advisory"].get("exploited_day") != day:
                return f"exploited body {r.json}"
        return ok

    def scan(self, dep, pk, day, r):
        self._req_day = day
        ok = self._status(r, 200)
        if ok is True:
            self.deps[dep]["running"] = dict(pk)
            self._recompute(day)
            got = r.json["deployment"]["packages"]
            want = [{"package": p, "version": v} for p, v in sorted(pk.items())]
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
            dj = r.json["deployment"]
            if dj["criticality"] != self.deps[dep]["crit"] or \
                    sorted(dj["windows"]) != sorted(self.deps[dep]["windows"]):
                return f"change body {r.json}"
        return ok

    def plan(self, day, r):
        self._req_day = day
        if day in self.plans:
            return self._status(r, 409, "already_planned")
        ok = self._status(r, 201)
        if ok is True:
            self.plans.add(day)
        return ok

    def exposure_list(self):
        out = []
        for (dep, aid) in sorted(self.open):
            e, a = self.open[(dep, aid)], self.advs[aid]
            out.append({"deployment_id": dep, "advisory_id": aid, "package": a["package"],
                        "version": e["version"], "opened_day": e["opened"],
                        "fix_by": e["fix_by"], "exploited": a["exploited"] is not None,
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

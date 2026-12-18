"""Examiner reference model for exposure stage 3 (stage 2 + requires, via, as_of history).

Written from stage-3.md (with stage-1.md and stage-2.md). Extends the stage-2 model:
releases carry requirements, exposures carry `via`, every accepted request leaves an
end-of-day snapshot for reads with `as_of`, and the plan oracle checks the new rule 3
sentence and the replaced rule 4 (sets of upgrades of one deployment).
"""
from __future__ import annotations

import copy
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "s2"))

import vers as V  # noqa: E402
from model2 import Model, fix_by  # noqa: E402,F401


class Model3(Model):
    def __init__(self, deps):
        super().__init__(deps)
        self.req = {}            # (eco, pkg, released text) -> [(pkg, range)]
        self.scan_day = {d: None for d in self.deps}
        self.snaps = {}          # day -> snapshot at the end of that day (so far)
        self.floor = 0           # as_of floor after a stage-2/1 import

    # ------------------------------------------------------------ requirements
    def needs(self, eco, pkg, v):
        rel = self.released_as(eco, pkg, v)
        return self.req.get((eco, pkg, rel), []) if rel is not None else []

    def via(self, dep, running=None):
        """{(eco, pkg): sorted top-level names reaching it} for a deployment's running set."""
        running = self.deps[dep]["running"] if running is None else running
        edges = {}
        for (eco, p), v in running.items():
            edges[(eco, p)] = [(eco, q) for q, _ in self.needs(eco, p, v) if (eco, q) in running]
        required = {d for es in edges.values() for d in es}
        out = {k: set() for k in running}
        for top in sorted(set(running) - required):
            seen, stack = set(), [top]
            while stack:
                k = stack.pop()
                if k in seen:
                    continue
                seen.add(k)
                out[k].add(top[1])
                stack.extend(edges[k])
        return {k: sorted(v) for k, v in out.items()}

    def broken(self, dep, ups):
        """First requirement on/of a moved package that fails after `ups` (list of
        (eco, pkg, version)) are carried out together on `dep`, or None."""
        running = dict(self.deps[dep]["running"])
        moved = set()
        for eco, p, v in ups:
            running[(eco, p)] = v
            moved.add((eco, p))
        for (eco, p), v in running.items():
            for q, rng in self.needs(eco, p, v):
                there = running.get((eco, q))
                if ((eco, p) in moved or (eco, q) in moved) and \
                        (there is None or not V.inside(eco, there, rng)):
                    return (eco, p, v, q, rng, there)
        return None

    # ------------------------------------------------------------ events
    def release3(self, eco, p, v, day, requires, r):
        self._req_day = day
        if self.released_as(eco, p, v) is not None:
            return self._status(r, 409, "already_released")
        ok = self._status(r, 201)
        if ok is True:
            self.releases.setdefault((eco, p), []).append(v)
            self.req[(eco, p, v)] = [(x["package"], x["range"]) for x in requires]
            got = r.json.get("release") if isinstance(r.json, dict) else None
            want = {"ecosystem": eco, "package": p, "version": v, "day": day,
                    "requires": requires}
            if not isinstance(got, dict) or {k: got.get(k) for k in want} != want:
                return f"release body {r.json} want {want}"
            # via of existing exposures may change only through what deployments run;
            # a new release changes nothing a deployment runs.
            self.snap()
        return ok

    def scan(self, dep, pk, day, r):
        ok = super().scan(dep, pk, day, r)
        if r.status == 200:
            self.scan_day[dep] = day
            self.snap()
        return ok

    def _after(self, ok, r):
        if r.status in (200, 201):
            self.snap()
        return ok

    def advisory(self, *a, **k):
        return self._after(super().advisory(*a, **k), a[-1] if a else k["r"])

    def exploit(self, *a, **k):
        return self._after(super().exploit(*a, **k), a[-1])

    def change(self, *a, **k):
        return self._after(super().change(*a, **k), a[-1])

    def yank(self, *a, **k):
        return self._after(super().yank(*a, **k), a[-1])

    def freeze(self, *a, **k):
        return self._after(super().freeze(*a, **k), a[-1])

    def plan(self, *a, **k):
        return self._after(super().plan(*a, **k), a[-1])

    # ------------------------------------------------------------ history
    def snap(self):
        """Record the state as it stands for the current highest day (end-of-day view so
        far). Called after every accepted state-changing request."""
        deps = {d: {"crit": x["crit"], "windows": list(x["windows"]),
                    "running": dict(x["running"]), "scan_day": self.scan_day[d]}
                for d, x in self.deps.items()}
        vias = {d: self.via(d) for d in self.deps}
        opens = {}
        for (dep, aid), e in self.open.items():
            a = self.advs[aid]
            opens[(dep, aid)] = dict(e, via=vias[dep].get((a["eco"], a["package"]), []))
        self.snaps[self.day] = {"deps": deps, "open": opens,
                                "advs": {k: dict(v) for k, v in self.advs.items()}}

    def at(self, d):
        ds = [x for x in self.snaps if x <= d]
        return self.snaps[max(ds)] if ds else None

    def exposure_list_at(self, d, eco=None, dep_filter=None, team=None):
        s = self.at(d)
        out = []
        if s is None:
            return out
        for (dep, aid) in sorted(s["open"]):
            e, a = s["open"][(dep, aid)], s["advs"][aid]
            if eco and a["eco"] != eco:
                continue
            if dep_filter and dep != dep_filter:
                continue
            if team and self.deps[dep]["team"] != team:
                continue
            ex = self.advs[aid]["exploited"]
            out.append({"deployment_id": dep, "advisory_id": aid, "ecosystem": a["eco"],
                        "package": a["package"], "version": e["version"],
                        "via": e["via"], "opened_day": e["opened"], "fix_by": e["fix_by"],
                        "exploited": ex is not None and ex <= d,
                        "overdue": d > e["fix_by"]})
        return out

    def summary_at(self, d):
        s = self.at(d)
        rows = self.exposure_list_at(d)
        risk = 0
        for x in rows:
            a = self.advs[x["advisory_id"]]
            w = s["deps"][x["deployment_id"]]["crit"] * a["severity"]
            if x["exploited"]:
                w *= 10
            if x["overdue"]:
                w *= 5
            risk += w
        return {"day": d, "open_exposures": len(rows),
                "overdue": sum(x["overdue"] for x in rows),
                "exploited_open": sum(x["exploited"] for x in rows), "risk": risk}

    def deployment_at(self, dep, d):
        s = self.at(d)
        x = s["deps"][dep] if s else None
        if x is None:   # before any accepted request: the reset values
            raise KeyError("no snapshot")
        return {"deployment_id": dep, "team_id": self.deps[dep]["team"],
                "criticality": x["crit"], "windows": x["windows"],
                "packages": [{"ecosystem": e, "package": p, "version": v}
                             for (e, p), v in sorted(x["running"].items())],
                "last_scan_day": x["scan_day"]}

    def exposure_list(self, eco=None):
        rows = super().exposure_list(eco)
        vias = {}
        for row in rows:
            d = row["deployment_id"]
            if d not in vias:
                vias[d] = self.via(d)
            row["via"] = vias[d].get((row["ecosystem"], row["package"]), [])
        return rows


# ================================================================ plan oracle
def newer_targets(st: Model3, dep, eco, pkg):
    cur = st.deps[dep]["running"].get((eco, pkg))
    if cur is None:
        return []
    return sorted((v for v in st.releases.get((eco, pkg), [])
                   if (eco, pkg, v) not in st.yanked and V.cmp(eco, v, cur) > 0),
                  key=V.sort_key(eco))


def slot_cost(ups):
    """ups: iterable of (dep, eco, pkg, released text)."""
    plain = sum(1 for u in ups if u[1] == "plain")
    return plain + len({(e, p, v) for _, e, p, v in ups if e != "plain"})


def _canon(st, eco, pkg, v):
    return st.released_as(eco, pkg, v) or v


def closing_set(st: Model3, plan_ups, slots, dep, day):
    """Exhaustive search for a set of upgrades of `dep` that rule 3 lets join `plan_ups`
    (list of (dep, eco, pkg, released text)) and that closes an open exposure of `dep`.
    Returns the set or None. Packages already upgraded for dep in the plan are excluded."""
    d = st.deps[dep]
    if day % 7 not in d["windows"] or st.frozen(dep, day):
        return None
    mine = [(e, p, v) for x, e, p, v in plan_ups if x == dep]
    taken = {(e, p) for e, p, _ in mine}
    seen = set()

    def search(chosen):
        fz = frozenset(chosen.items())
        if fz in seen:
            return None
        seen.add(fz)
        extra = [(dep, e, p, v) for (e, p), v in chosen.items()]
        if slot_cost(plan_ups + extra) > slots:
            return None
        prob = st.broken(dep, mine + [(e, p, v) for _, e, p, v in extra])
        if prob is None:
            return extra
        eco, holder, _, q, rng, _ = prob
        opts = [((eco, q), v) for v in newer_targets(st, dep, eco, q)
                if (eco, q) not in chosen and (eco, q) not in taken and V.inside(eco, v, rng)]
        opts += [((eco, holder), v) for v in newer_targets(st, dep, eco, holder)
                 if (eco, holder) not in chosen and (eco, holder) not in taken]
        for k, v in opts:
            f = search({**chosen, k: v})
            if f:
                return f
        return None

    for (x, aid), e in sorted(st.open.items()):
        if x != dep:
            continue
        a = st.advs[aid]
        k = (a["eco"], a["package"])
        if k in taken:
            continue
        for v in newer_targets(st, dep, *k):
            if not V.in_any(a["eco"], v, a["ranges"]):
                f = search({k: v})
                if f:
                    return f, aid
    return None


def oracle_plan3(plan, day, slots, st: Model3):
    """Stage-3 rules 3 (incl. requirements) and 4 (sets); stage-2 slots, yanks, freezes."""
    from model2 import oracle_plan
    probs = [p for p in oracle_plan(plan, day, slots, st) if not p.startswith("N18")]
    ups = []
    for u in plan.get("upgrades", []):
        eco, pkg = u.get("ecosystem"), u.get("package")
        rel = st.released_as(eco, pkg, u.get("version")) if V.valid(eco, u.get("version") or "") else None
        if rel is not None:
            ups.append((u["deployment_id"], eco, pkg, rel))
    for dep in sorted({u[0] for u in ups}):
        prob = st.broken(dep, [(e, p, v) for x, e, p, v in ups if x == dep])
        if prob:
            probs.append(f"T9 rule 3 requirement broken on {dep}: {prob}")
    if not probs and slot_cost(ups) < slots:
        for dep in sorted(st.deps):
            f = closing_set(st, ups, slots, dep, day)
            if f:
                probs.append(f"T10 rule 4: {slot_cost(ups)}<{slots} slots but set {f[0]} on "
                             f"{dep} would close {f[1]}")
                break
    return probs


# ================================================================ T20 starting policy
def starting_policy3(st: Model3, day, slots):
    """Examiner reading of stage-3 'A starting policy'. Returns the list of upgrades
    (dep, eco, pkg, released text). Where several fewest sets exist the choice is the
    first found (spec leaves it open), so compare only the single-upgrade walks strictly."""
    cands = []
    for (dep, aid), e in st.open.items():
        d, a = st.deps[dep], st.advs[aid]
        eco, pkg = a["eco"], a["package"]
        if day % 7 not in d["windows"] or st.frozen(dep, day):
            continue
        closers = [v for v in newer_targets(st, dep, eco, pkg)
                   if not V.in_any(eco, v, a["ranges"])]
        if not closers:
            continue
        w = d["crit"] * a["severity"]
        if a["exploited"] is not None and a["exploited"] <= day:
            w *= 10
        if day > e["fix_by"]:
            w *= 5
        cands.append((-w, dep, aid, eco, pkg, closers, a["ranges"]))
    cands.sort(key=lambda c: (c[0], c[1], c[2]))
    plan = []
    while True:
        added = False
        for _, dep, aid, eco, pkg, closers, _r in cands:
            if any(x == dep and e == eco and p == pkg for x, e, p, _ in plan):
                continue
            mine = [(e, p, v) for x, e, p, v in plan if x == dep]
            for v in closers:
                if slot_cost(plan + [(dep, eco, pkg, v)]) <= slots and \
                        st.broken(dep, mine + [(eco, pkg, v)]) is None:
                    plan.append((dep, eco, pkg, v))
                    added = True
                    break
            if added:
                break
        if added:
            continue
        # no single upgrade: first exposure a set closes; fewest upgrades
        done = False
        for _, dep, aid, eco, pkg, closers, ranges in cands:
            if any(x == dep and e == eco and p == pkg for x, e, p, _ in plan):
                continue
            best = fewest_set(st, plan, slots, dep, eco, pkg, ranges)
            if best:
                plan += best
                done = True
                break
        if not done:
            return plan


def fewest_set(st, plan, slots, dep, eco, pkg, ranges, cap=4):
    """Smallest set (<= cap upgrades) of dep's upgrades closing (eco,pkg) under rule 3."""
    import itertools
    mine = [(e, p, v) for x, e, p, v in plan if x == dep]
    taken = {(e, p) for e, p, _ in mine}
    others = [k for k in sorted(st.deps[dep]["running"]) if k not in taken and k != (eco, pkg)]
    closers = [v for v in newer_targets(st, dep, eco, pkg) if not V.in_any(eco, v, ranges)]
    for size in range(1, cap + 1):
        for combo in itertools.combinations(others, size - 1):
            choices = [[(k, v) for v in newer_targets(st, dep, *k)] for k in combo]
            for v0 in closers:
                for pick in itertools.product(*choices):
                    ups = [(dep, eco, pkg, v0)] + [(dep, k[0], k[1], v) for k, v in pick]
                    if slot_cost(plan + ups) <= slots and \
                            st.broken(dep, mine + [(e, p, v) for _, e, p, v in ups]) is None:
                        return ups
    return None

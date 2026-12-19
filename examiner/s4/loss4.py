#!/usr/bin/env python3
"""R35/R36 + R9-R19 (world_4.audit: reads of the past and known reads): play world_4 quarters with
examiner-chosen seeds and profiles against a running service and print each quarter's loss
(spec §11), the audit result and the slowest requests. Run against a build whose planner is
the R32 starting policy and the candidate build with the same seeds, and compare.

Usage (challenge .venv active):
  python examiner/s4/loss4.py BASE_URL SEED[:profile] [...] [--largest] [--audit-all]
"""
import json
import pathlib
import sys
import time

TEST = pathlib.Path("/home/kolev/df/challenges/exposure/test")
sys.path.insert(0, str(TEST.parents[2]))
sys.path.insert(0, str(TEST))
import world_4 as sim  # noqa: E402


class TimedHttp(sim.Http):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.top = []

    def _timed(self, method, path, **kwargs):
        t0 = time.monotonic()
        try:
            return super()._timed(method, path, **kwargs)
        finally:
            self.top.append((round(time.monotonic() - t0, 3), method, path))
            self.top = sorted(self.top, reverse=True)[:6]


base = sys.argv[1]
largest = "--largest" in sys.argv
audit_all = "--audit-all" in sys.argv
for arg in [a for a in sys.argv[2:] if not a.startswith("--")]:
    seed, _, profile = arg.partition(":")
    seed, profile = int(seed), profile or "standard"
    q = sim.make_quarter(seed, profile=profile, **(sim.largest("shared" if profile == "interrupted" else profile) if largest else {}))
    http = TimedHttp(base)
    t0 = time.monotonic()
    row = {"seed": seed, "profile": profile, "largest": largest}
    try:
        w = sim.World(q, http, 4)
        w.play()
        row["loss"] = w.result.loss
        sim.audit(w, "all" if audit_all else None)
        row["audit"] = "ok"
    except Exception as e:  # noqa: BLE001
        row["broke"] = f"{type(e).__name__}: {e}"[:600]
    row.update(slowest=round(http.slowest, 3), top=http.top, calls=http.calls,
               seconds=round(time.monotonic() - t0, 1))
    http.close()
    print(json.dumps(row), flush=True)

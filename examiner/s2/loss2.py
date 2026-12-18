#!/usr/bin/env python3
"""N34: play stage-2 world quarters with examiner-chosen seeds against a running service and
print each quarter's loss (spec §11). Run against the stage-2 starting-policy build and the candidate build
with the same seeds and compare.

Usage (challenge .venv active): python examiner/s2/loss2.py BASE_URL SEED [SEED...] [--largest]
"""
import json
import pathlib
import sys
import time

TEST = pathlib.Path("/home/kolev/df/challenges/exposure/test")
sys.path.insert(0, str(TEST.parents[2]))
sys.path.insert(0, str(TEST))
import world_2 as sim  # noqa: E402


class TimedHttp(sim.Http):
    """sim.Http that also keeps the slowest requests (method, path, seconds)."""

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
seeds = [int(a) for a in sys.argv[2:] if not a.startswith("--")]
for seed in seeds:
    q = sim.make_quarter(seed, **(sim.largest() if largest else {}))
    http = TimedHttp(base)
    t0 = time.monotonic()
    row = {"seed": seed, "largest": largest}
    try:
        w = sim.World(q, http, 2)
        w.play()
        sim.audit(w)
        row["loss"] = w.result.loss
    except Exception as e:  # noqa: BLE001
        row["broke"] = f"{type(e).__name__}: {e}"[:400]
    row.update(slowest=round(http.slowest, 3), top=http.top, calls=http.calls,
               seconds=round(time.monotonic() - t0, 1))
    http.close()
    print(json.dumps(row), flush=True)

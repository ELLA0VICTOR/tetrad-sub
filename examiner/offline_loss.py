#!/usr/bin/env python3
"""E57 offline: replay stage-1 world quarters (default and largest profile) through objective's
PlannerWorld for the §14 reference and the candidate, on examiner-chosen seeds.
Usage: PYTHONPATH=STAGE1:STAGE1/objective:challenges/exposure/test python offline_loss.py [--largest] SEED...
"""
import sys
from concurrent.futures import ProcessPoolExecutor
from evaluate import PlannerWorld
from planner import make_plan, make_reference_plan
import world_1 as sim

LARGEST = "--largest" in sys.argv
SEEDS = [int(a) for a in sys.argv[1:] if not a.startswith("--")]

def run(seed):
    q = sim.make_quarter(seed, **(sim.largest() if LARGEST else {}))
    return seed, PlannerWorld(q, make_reference_plan).play().loss, PlannerWorld(q, make_plan).play().loss

with ProcessPoolExecutor(4) as ex:
    for s, r, c in ex.map(run, SEEDS):
        print(f"{'largest' if LARGEST else 'default'} seed {s}: ref {r:,} cand {c:,} reduction {100*(r-c)/r:.2f}%", flush=True)

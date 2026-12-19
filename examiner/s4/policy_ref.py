#!/usr/bin/env python3
"""R32 (reference conformance): run the stage-3 probe's plan fuzz with --policy against a
service started with EXPOSURE_PLANNER=reference. No acceptances occur there, so the reference
must equal the stage-3 starting policy (examiner model3.starting_policy3). The stage-4-only
field accepted_until is dropped from exposure rows before comparing.
Usage: python3 policy_ref.py BASE_URL [--rounds N] [--seed S]"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "s3"), os.path.join(HERE, "..", "s2"), os.path.join(HERE, "..")]
import lib, probe3  # noqa: E402
_orig = lib.all_exposures
def stripped(*a, **k):
    rows, err = _orig(*a, **k)
    return [{x: y for x, y in r.items() if x != "accepted_until"} for r in rows], err
lib.all_exposures = stripped
sys.argv = [sys.argv[0], sys.argv[1], "--only", "fuzz", "--policy"] + sys.argv[2:]
probe3.main()

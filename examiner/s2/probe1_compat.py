#!/usr/bin/env python3
"""Run the stage-1 examiner probe (E1-E65) against a stage-2 service. Stage 2 adds
"ecosystem" beside every package (N3), so the stage-1 exact-body comparisons see it: this
wrapper drops `"ecosystem": "plain"` from response JSON before the stage-1 checks compare
(any other ecosystem value is kept, so a non-plain leak still fails). Raw text is unchanged.
Usage: python3 probe1_compat.py BASE_URL [stage-1 probe args]"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import lib

def strip(x):
    if isinstance(x, dict):
        return {k: strip(v) for k, v in x.items() if not (k == "ecosystem" and v == "plain")}
    if isinstance(x, list):
        return [strip(v) for v in x]
    return x

_init = lib.Resp.__init__
def _patched(self, *a, **k):
    _init(self, *a, **k)
    self.json = strip(self.json)
lib.Resp.__init__ = _patched
sys.argv[0] = os.path.join(os.path.dirname(HERE), "probe.py")
import probe
probe.main()

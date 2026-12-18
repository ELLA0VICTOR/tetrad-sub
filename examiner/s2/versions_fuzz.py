#!/usr/bin/env python3
"""Fuzz a delivered stage-2 versions.py (parse(eco, text) -> key|None, keys ordered with <,
== iff same version) against the examiner reference vers.py.
Usage: python3 versions_fuzz.py DIR_WITH_versions.py [seed]"""
import importlib.util, os, random, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import vers as V
spec = importlib.util.spec_from_file_location("dv", os.path.join(sys.argv[1], "versions.py"))
D = importlib.util.module_from_spec(spec); spec.loader.exec_module(D)
rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
bad = []
for eco in V.ECOS:
    xs = [V.gen(eco, rng) for _ in range(4000)] + V.VALID[eco] + V.INVALID[eco]
    xs += ["1.0.0+" + "a" * 58, "1.0.0+" + "a" * 59, "1" + "." * 63, "1" + "." * 64, None, 5, b"1.0.0"]
    chars = "0123456789.-+~!:abrcpostdevZ_é "
    for x in list(xs[:2500]):
        if not isinstance(x, str): continue
        y = list(x); i = rng.randrange(len(y) + 1)
        if rng.random() < .5: y.insert(i, rng.choice(chars))
        elif y: del y[min(i, len(y) - 1)]
        xs.append("".join(y))
    for t in xs:
        try: dk = D.parse(eco, t)
        except Exception as e: dk = ("RAISED", repr(e))
        mine = V.valid(eco, t)
        raised = isinstance(dk, tuple) and dk[:1] == ("RAISED",)
        if raised or (dk is not None) != mine:
            bad.append(("validity", eco, t, dk, mine))
    vs = [t for t in xs if isinstance(t, str) and V.valid(eco, t)]
    for _ in range(60000):
        a, b = rng.choice(vs), rng.choice(vs)
        ka, kb = D.parse(eco, a), D.parse(eco, b)
        if ka is None or kb is None: continue
        d = (ka > kb) - (ka < kb); m = V.cmp(eco, a, b)
        if d != m or ((ka == kb) != (m == 0)):
            bad.append(("order", eco, a, b, d, m))
for b in bad[:25]: print("MISMATCH", b)
print("versions fuzz:", "PASS" if not bad else f"FAIL {len(bad)} mismatches")
sys.exit(1 if bad else 0)

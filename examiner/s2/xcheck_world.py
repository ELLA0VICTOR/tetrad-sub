"""Cross-check examiner vers.py against challenges' world_2.order on random texts."""
import sys, random
sys.path.insert(0, '/home/kolev/df/challenges/exposure/test'); sys.path.insert(0, '/home/kolev/df')
import world_2 as W, vers as V
rng = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1); bad = 0
for eco in V.ECOS:
    xs = [V.gen(eco, rng) for _ in range(3000)] + V.VALID[eco] + V.INVALID[eco]
    chars = "0123456789.-+~!:abrcpostdevZ_"
    muts = []
    for x in xs[:2000]:
        y = list(x); i = rng.randrange(len(y) + 1)
        if rng.random() < .5: y.insert(i, rng.choice(chars))
        elif y: del y[min(i, len(y) - 1)]
        muts.append(''.join(y))
    for t in xs + muts:
        try: W.order(eco, t); wv = True
        except ValueError: wv = False
        if wv != V.valid(eco, t):
            bad += 1
            if bad < 15: print("validity", eco, repr(t), "world", wv, "mine", V.valid(eco, t))
    vs = [t for t in xs + muts if V.valid(eco, t)]
    for _ in range(40000):
        a, b = rng.choice(vs), rng.choice(vs)
        w = (W.order(eco, a) > W.order(eco, b)) - (W.order(eco, a) < W.order(eco, b))
        if w != V.cmp(eco, a, b):
            bad += 1
            if bad < 30: print("order", eco, a, b, "world", w, "mine", V.cmp(eco, a, b))
print("mismatches", bad)

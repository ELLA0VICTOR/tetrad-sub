"""Examiner reference for the four version orders of exposure stage 2.

Written from challenges/exposure/spec/stage-2.md ("Versions") only. `parse(eco, text)`
returns a comparable key or None; `cmp(eco, a, b)` returns -1/0/1 on texts.
"""
from __future__ import annotations

import functools
import random
import re

ECOS = ("plain", "wren", "heron", "crane")
NUM = r"(?:0|[1-9][0-9]{0,8})"

_PLAIN = re.compile(rf"^({NUM})\.({NUM})\.({NUM})$")
_IDENT = r"[0-9A-Za-z-]+"
_WREN = re.compile(rf"^({NUM})\.({NUM})\.({NUM})(?:-({_IDENT}(?:\.{_IDENT})*))?"
                   rf"(?:\+({_IDENT}(?:\.{_IDENT})*))?$")
_HERON = re.compile(rf"^(?:({NUM})!)?({NUM}(?:\.{NUM}){{0,4}})"
                    rf"(?:(a|b|rc)({NUM})|\.(post|dev)({NUM}))?$")
_CRANE = re.compile(rf"^(?:({NUM}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?$")


def _plain(t):
    m = _PLAIN.match(t)
    return tuple(int(x) for x in m.groups()) if m else None


def _wren(t):
    m = _WREN.match(t)
    if not m:
        return None
    core = tuple(int(x) for x in m.groups()[:3])
    pre = m.group(4)
    if pre is None:
        return core + ((1,),)
    ids = []
    for i in pre.split("."):
        if i.isdigit():
            if not re.fullmatch(NUM, i):
                return None
            ids.append((1, int(i), ""))   # numeric is NEWER than alphanumeric (spec rule 3)
        else:
            ids.append((0, 0, i))
    return core + ((0, tuple(ids)),)


_SUF = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _heron(t):
    m = _HERON.match(t)
    if not m:
        return None
    ep = int(m.group(1) or 0)
    rel = [int(x) for x in m.group(2).split(".")]
    rel += [0] * (5 - len(rel))
    kind = m.group(3) or m.group(5)
    n = int(m.group(4) or m.group(6) or 0)
    return (ep, tuple(rel), _SUF[kind], n)


def _runs(s):
    out, i = [], 0
    while i < len(s):
        j = i
        while j < len(s) and not s[j].isdigit():
            j += 1
        k = j
        while k < len(s) and s[k].isdigit():
            k += 1
        out.append((s[i:j], s[j:k]))
        i = k
    return out


def _w(c):
    if c == "~":
        return -1
    if c.isalpha():
        return ord(c)
    if c == ".":
        return 1000
    if c == "+":
        return 1001
    raise ValueError(c)


def _ndcmp(a, b):
    for i in range(max(len(a), len(b))):
        x = _w(a[i]) if i < len(a) else 0
        y = _w(b[i]) if i < len(b) else 0
        if x != y:
            return -1 if x < y else 1
    return 0


def _partcmp(a, b):
    ra, rb = _runs(a), _runs(b)
    for i in range(max(len(ra), len(rb))):
        na, da = ra[i] if i < len(ra) else ("", "")
        nb, db = rb[i] if i < len(rb) else ("", "")
        c = _ndcmp(na, nb)
        if c:
            return c
        x, y = int(da or 0), int(db or 0)
        if x != y:
            return -1 if x < y else 1
    return 0


class _CraneKey:
    __slots__ = ("ep", "up", "rev")

    def __init__(self, ep, up, rev):
        self.ep, self.up, self.rev = ep, up, rev

    def _c(self, o):
        if self.ep != o.ep:
            return -1 if self.ep < o.ep else 1
        return _partcmp(self.up, o.up) or _partcmp(self.rev, o.rev)

    def __lt__(self, o): return self._c(o) < 0
    def __le__(self, o): return self._c(o) <= 0
    def __gt__(self, o): return self._c(o) > 0
    def __ge__(self, o): return self._c(o) >= 0
    def __eq__(self, o): return self._c(o) == 0
    def __hash__(self): raise TypeError("crane keys are not hashable; use canon()")


def _crane(t):
    m = _CRANE.match(t)
    if not m:
        return None
    for part in (m.group(2), m.group(3) or ""):
        if any(len(d) > 9 for d in re.findall(r"[0-9]+", part)):
            return None
    return _CraneKey(int(m.group(1) or 0), m.group(2), m.group(3) or "0")


_P = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=200000)
def _parse_cached(eco, text):
    return _P[eco](text)


def parse(eco, text):
    if eco not in _P or not isinstance(text, str) or len(text) > 64:
        return None
    return _parse_cached(eco, text)


def _parse_uncached(eco, text):
    if eco not in _P or not isinstance(text, str) or len(text) > 64:
        return None
    return _P[eco](text)


def valid(eco, text):
    return parse(eco, text) is not None


def cmp(eco, a, b):
    ka, kb = parse(eco, a), parse(eco, b)
    assert ka is not None and kb is not None, (eco, a, b)
    return -1 if ka < kb else 1 if ka > kb else 0


def same(eco, a, b):
    return cmp(eco, a, b) == 0


def sort_key(eco):
    return functools.cmp_to_key(lambda a, b: cmp(eco, a, b))


def inside(eco, v, rng):
    i, f = rng.get("introduced"), rng.get("fixed")
    return (i is None or cmp(eco, v, i) >= 0) and (f is None or cmp(eco, v, f) < 0)


def in_any(eco, v, ranges):
    return any(inside(eco, v, r) for r in ranges)


# ------------------------------------------------------------------ generators
def gen(eco, rng: random.Random):
    """A random valid version text, biased toward tricky spellings."""
    n = lambda: rng.choice(["0", "1", "2", "9", "10", str(rng.randint(0, 30))])  # noqa: E731
    if eco == "plain":
        return f"{n()}.{n()}.{n()}"
    if eco == "wren":
        s = f"{n()}.{n()}.{n()}"
        if rng.random() < .5:
            ids = [rng.choice(["rc", "alpha", "beta", "1", "2", "10", "a-b", "0", "x1", "-"])
                   for _ in range(rng.randint(1, 3))]
            s += "-" + ".".join(ids)
        if rng.random() < .3:
            s += "+" + ".".join(rng.choice(["exp", "7", "001", "sha-1"])
                                for _ in range(rng.randint(1, 2)))
        return s
    if eco == "heron":
        s = ""
        if rng.random() < .2:
            s = rng.choice(["0", "1", "2"]) + "!"
        s += ".".join(n() for _ in range(rng.randint(1, 5)))
        r = rng.random()
        if r < .15:
            s += rng.choice(["a", "b", "rc"]) + n()
        elif r < .3:
            s += rng.choice([".post", ".dev"]) + n()
        return s
    s = ""
    if rng.random() < .2:
        s = rng.choice(["0", "1", "2"]) + ":"
    s += rng.choice("0123456789")
    for _ in range(rng.randint(0, 4)):
        s += rng.choice(["", "0", "1", "01", "10", ".", "~", "+", "a", "rc", "~rc", "Z", "dfsg"])
    if rng.random() < .5:
        s += "-" + rng.choice(["0", "1", "2", "01", "1~", "a", "1.1", "+b", "~"])
    return s


VALID = {
    "plain": ["0.0.0", "1.2.3", "999999999.0.1", "10.20.30"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "1.0.0-0",
             "1.0.0-a-b.--", "1.0.0+001", "1.0.0-x.0a", "0.0.0-0A"],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1.2.3.4.5",
              "0!0", "1.0a0", "1.0b9", "7"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0", "1.001", "1~", "1-~",
              "1.0-a.b+c~", "123456789", "1a", "0:1"],
}
INVALID = {
    "plain": ["1.2", "1.2.3.4", "01.2.3", "1.2.3-rc", "v1.2.3", "1.2.3 ", "1234567890.0.0",
              "", "1..2", "-1.0.0", "1.2.+3"],
    "wren": ["1.2", "01.0.0", "1.0.0-", "1.0.0-01", "1.0.0-rc..1", "1.0.0+", "1.0.0-rc_1",
             "1.0.0+a+b", "1.0.0-rc.1.", "1.0.0-00", "v1.0.0", "1.0.0-1234567890"],
    "heron": ["1.2.3.4.5.6", "01.0", "1.0c1", "1.0.rc1", "1.0rc", "1.0-post1", "1.0post1",
              "1.0a1.post1", "1.0rc1b2", "!1.0", "01!1.0", "1.0.", "", "1.0RC1", "1.0.dev",
              "1.0.post01"],
    "crane": ["a1", "", "1.0-", "1:", ":1", "1-2-3", "1.0_1", "01:1", "1234567890",
              "1.0-1234567890", "1 0", "-1", "1:a", "1.0-é"],
}

# hand-picked ordered pairs (older, newer) and same pairs
ORDER = {
    "plain": [("1.9.0", "1.10.0"), ("0.0.9", "0.1.0"), ("1.2.3", "2.0.0")],
    "wren": [("2.0.0-rc.1", "2.0.0"), ("1.0.0-alpha", "1.0.0-alpha.1"),
             ("1.0.0-alpha.beta", "1.0.0-alpha.1"), ("1.0.0-alpha.1", "1.0.0-beta"),
             ("1.0.0-beta", "1.0.0-beta.2"), ("1.0.0-beta.2", "1.0.0-beta.11"),
             ("1.0.0-beta.11", "1.0.0-rc.1"), ("1.0.0-rc.1", "1.0.0"),
             ("1.0.0-2", "1.0.0-10"), ("1.0.0-a", "1.0.0-9"), ("1.0.0-rc.x", "1.0.0-rc.0"), ("1.0.0-B", "1.0.0-a"),
             ("1.0.0-Z", "1.0.0-a"), ("1.9.0", "1.10.0-0"), ("1.0.0-a", "1.0.0-a.0")],
    "heron": [("9.0", "1!0.1"), ("1.0.dev0", "1.0a0"), ("1.0a1", "1.0b0"), ("1.0b9", "1.0rc0"),
              ("1.0rc9", "1.0"), ("1.0", "1.0.post0"), ("1.0.post1", "1.0.1.dev0"),
              ("1.0a2", "1.0a10"), ("1.9", "1.10"), ("2.0", "2.0.0.0.1"),
              ("2.0.post3", "2.1"), ("1.0.dev9", "1.0.dev10")],
    "crane": [("1.0~rc1-1", "1.0-1"), ("1.0~rc1", "1.0~rc2"), ("1.0~~", "1.0~"),
              ("1.0~", "1.0"), ("1.0", "1.0a"), ("1.0a", "1.0."), ("1.0.", "1.0+"),
              ("1.0Z", "1.0a"), ("1.9", "1.10"), ("1.0-1", "1.0-1.1"), ("1.0-9", "1.0-10"),
              ("9:1.0", "10:0.1"), ("1.0-~", "1.0"), ("1.2-3", "1.2+a-1"), ("1.0.1", "1.0+"),
              ("1.0", "1.a"), ("1~", "1")],
}
SAME = {
    "plain": [],
    "wren": [("1.0.0", "1.0.0+b1"), ("1.0.0-rc.1+x", "1.0.0-rc.1+y")],
    "heron": [("2.0", "2.0.0"), ("2", "2.0.0.0.0"), ("0!1.0", "1.0"), ("1.0a1", "1.0.0a1"),
              ("1.0.post2", "1.0.0.post2")],
    "crane": [("1.0", "1.0-0"), ("1.01", "1.1"), ("0:1.0", "1.0"), ("1.0-00", "1.0"),
              ("1.0-1", "1.00-01"), ("1.0.0010", "1.0.10")],
}


def self_test():
    for eco in ECOS:
        for v in VALID[eco]:
            assert valid(eco, v), (eco, v)
        for v in INVALID[eco]:
            assert not valid(eco, v), (eco, v)
        for a, b in ORDER[eco]:
            assert cmp(eco, a, b) < 0 and cmp(eco, b, a) > 0, (eco, a, b)
        for a, b in SAME[eco]:
            assert same(eco, a, b), (eco, a, b)
    assert not valid("wren", "1.0.0+" + "a" * 59)  # 65 chars
    assert valid("wren", "1.0.0+" + "a" * 58)       # 64 chars


if __name__ == "__main__":
    self_test()
    print("vers self-test ok")

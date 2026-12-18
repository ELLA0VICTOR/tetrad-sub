"""Examiner black-box helpers for exposure stage 1 (stdlib only).

Written from the specification (challenges/exposure/spec/stage-1.md) before reading any
implementation. Every check prints `PASS|FAIL <E-line> <what>` and failures are collected.
"""
from __future__ import annotations

import http.client
import json
import sys
import threading
import time
import uuid
from urllib.parse import urlparse

LIMIT = 1.0          # spec §2 per-request timeout
LONG_LIMIT = 10.0    # reset and import

FEED, SCANNER, OPS = "ex-feed-tok", "ex-scan-tok", "ex-ops-tok"

RESULTS: list[tuple[str, str, bool, str]] = []
SLOW: list[tuple] = []
CURRENT = [""]
RESTARTS: list[list] = []   # [t_kill_start, t_healthy] windows of deliberate container kills
TOP: list[tuple] = []       # slowest responses (dt, section, method, path, status, t0, t1)
HALF = 0.5                  # examiner mandate: fail any reply over half its limit
_lock = threading.Lock()


def key() -> str:
    return "ex-" + uuid.uuid4().hex


class Resp:
    def __init__(self, status, text, dt, method, path):
        self.status, self.text, self.dt = status, text, dt
        self.method, self.path = method, path
        try:
            self.json = json.loads(text) if text else None
        except ValueError:
            self.json = ("<non-json>", text[:200])

    @property
    def code(self):
        try:
            return self.json["error"]["code"]
        except (TypeError, KeyError, IndexError):
            return None

    def __repr__(self):
        return f"{self.method} {self.path} -> {self.status} {self.text[:300]}"


class Api:
    def __init__(self, base: str):
        u = urlparse(base)
        self.host, self.port = u.hostname, u.port or 80
        self.base = base

    def call(self, method, path, body=None, token=None, idem="auto", raw=None,
             headers=None, timeout=30, limit=None):
        """`idem`: 'auto' adds a fresh Idempotency-Key on POST outside /_test/, None omits
        it, any string is sent as given. `raw` sends bytes/str as the body verbatim."""
        h = dict(headers or {})
        if token is not None:
            h["Authorization"] = f"Bearer {token}"
        if idem == "auto":
            if method == "POST" and not path.startswith("/_test/"):
                h["Idempotency-Key"] = key()
        elif idem is not None:
            h["Idempotency-Key"] = idem
        data = None
        if raw is not None:
            data = raw.encode() if isinstance(raw, str) else raw
            h.setdefault("Content-Type", "application/json")
        elif body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        c = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        t0 = time.monotonic()
        try:
            c.request(method, path, body=data, headers=h)
            r = c.getresponse()
            text = r.read().decode("utf-8", "replace")
            status = r.status
        except Exception as e:  # noqa: BLE001
            status, text = -1, f"<transport error {type(e).__name__}: {e}>"
        finally:
            c.close()
        dt = time.monotonic() - t0
        if limit is None:
            limit = LONG_LIMIT if path in ("/_test/reset", "/_test/import") else LIMIT
        t1 = t0 + dt
        with _lock:
            if dt >= limit * HALF:
                SLOW.append((CURRENT[0], method, path, round(dt, 3), status, t0, t1, limit))
            TOP.append((round(dt, 3), CURRENT[0], method, path, status, t0, t1))
            if len(TOP) > 400:
                TOP.sort(reverse=True)
                del TOP[40:]
        return Resp(status, text, dt, method, path)

    # conveniences
    def get(self, path, token=OPS, **kw):
        return self.call("GET", path, token=token, **kw)

    def post(self, path, body, token, **kw):
        return self.call("POST", path, body=body, token=token, **kw)

    def reset(self, body):
        return self.call("POST", "/_test/reset", body=body)


def check(rid, desc, ok, detail=""):
    ok = bool(ok)
    with _lock:
        RESULTS.append((rid, desc, ok, "" if ok else str(detail)[:600]))
    print(("PASS" if ok else "FAIL"), rid, desc, ("" if ok else f":: {str(detail)[:600]}"),
          flush=True)
    return ok


def error_shape_ok(r: Resp) -> bool:
    j = r.json
    return (isinstance(j, dict) and isinstance(j.get("error"), dict)
            and isinstance(j["error"].get("code"), str)
            and isinstance(j["error"].get("message"), str))


def expect(rid, desc, r: Resp, status, code=None):
    """Status must match; for an error status the body must have the error shape and
    `code` (when given)."""
    ok = r.status == status
    if ok and status >= 400:
        ok = error_shape_ok(r) and (code is None or r.code == code)
    return check(rid, desc, ok, f"want {status} {code or ''}; got {r!r}")


def fleet(deps=None, teams=("ta", "tb")):
    """deps: list of (deployment_id, team_id, criticality, windows)."""
    if deps is None:
        deps = [("dp1", "ta", 3, [0]), ("dp2", "tb", 5, [0, 3]),
                ("dp3", "ta", 1, [0, 1, 2, 3, 4, 5, 6])]
    return {
        "teams": [{"team_id": t, "token": f"ex-team-{t}"} for t in teams],
        "deployments": [{"deployment_id": d, "team_id": t, "criticality": c, "windows": list(w)}
                        for d, t, c, w in deps],
        "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
    }


def team_tok(t):
    return f"ex-team-{t}"


# ---------------------------------------------------------------- versions / ranges
def vt(v: str):
    return tuple(int(x) for x in v.split("."))


def inside(v, rng):
    i, f = rng.get("introduced"), rng.get("fixed")
    return (i is None or vt(v) >= vt(i)) and (f is None or vt(v) < vt(f))


def in_any(v, ranges):
    return any(inside(v, r) for r in ranges)


def fix_by(opened, sev):
    return opened + (7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180)


def all_exposures(api, token=OPS, extra="", limit=500):
    """Every open exposure through pagination. Returns (list, error-or-None)."""
    out, after = [], None
    for _ in range(10000):
        q = f"?limit={limit}" + extra + (f"&after={after}" if after else "")
        r = api.get("/exposures" + q, token=token)
        if r.status != 200 or not isinstance(r.json, dict):
            return out, r
        out += r.json.get("exposures", [])
        if not r.json.get("has_more"):
            return out, None
        if not r.json["exposures"]:
            return out, r
        last = r.json["exposures"][-1]
        after = f"{last['deployment_id']}/{last['advisory_id']}"
    return out, "too many pages"


def summary_line():
    fails = [r for r in RESULTS if not r[2]]
    print(f"\n==== {len(RESULTS) - len(fails)} passed, {len(fails)} failed, "
          f"{len(SLOW)} slow responses ====")
    by = {}
    for rid, _, ok, _ in RESULTS:
        by.setdefault(rid, [0, 0])[0 if ok else 1] += 1
    for rid in sorted(by, key=lambda x: (len(x), x)):
        p, f = by[rid]
        print(f"  {rid:5s} {'REJECT' if f else 'ok    '} pass={p} fail={f}")
    def in_restart(t0, t1):
        return any(t0 <= (b if b else t1) and t1 >= a for a, b in RESTARTS)
    real = [x for x in SLOW if not in_restart(x[5], x[6])]
    kill = [x for x in SLOW if in_restart(x[5], x[6])]
    top = sorted((x for x in TOP if not in_restart(x[5], x[6])), reverse=True)[:8]
    print("  slowest responses outside kill windows:", [x[:5] for x in top])
    if kill:
        print("  in flight across a deliberate kill/restart (not counted):",
              [x[:5] for x in kill[:10]])
    if real:
        print("  SLOW (> half of limit, outside kill windows):",
              [x[:5] + (x[7],) for x in real[:20]])
    return 1 if fails or real else 0


def die(msg):
    print(msg, file=sys.stderr)
    sys.exit(2)


def named(got, want):
    """The parts of `got` that `want` names, at every depth (a response may carry more)."""
    if isinstance(want, dict) and isinstance(got, dict):
        return {k: named(got.get(k, "(missing)"), v) for k, v in want.items()}
    if isinstance(want, list) and isinstance(got, list) and len(got) == len(want):
        return [named(a, b) for a, b in zip(got, want)]
    return got


def same(got, want):
    return named(got, want) == want

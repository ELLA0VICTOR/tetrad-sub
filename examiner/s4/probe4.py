#!/usr/bin/env python3
"""Examiner black-box checks for exposure stage 4 (lead's R1-R33), written from
challenges/exposure/spec/stage-4.md (and stages 1-3) before reading the implementation.

Usage: python3 probe4.py BASE_URL [--only a,b] [--skip a] [--restart-cmd CMD]
Prints PASS|FAIL <R-line> <what>. Exit 0 only when all pass and no reply took more than
half its limit.

What would prove each requirement false (written before reading any code):
 R1  an amendment refused, or reads afterwards still showing the old ranges/severity;
     an amendment with neither ranges nor severity accepted.
 R2  a withdrawn advisory still listed in current exposures, or as_of reads before the
     withdrawal losing it.
 R3  a replayed amendment/withdrawal not returning the first response; no key accepted.
 R4  amend/withdraw/flag on a withdrawn advisory not 409 withdrawn (or check order broken).
 R5  amended_day / withdrawn_day missing or wrong; ranges/severity not current.
 R6-R8 since outside 0..day accepted; since < published not 409; exploited_day != since.
 R9-R12 a late scan / same-day order / amendment moment giving a different opened_day or
     an exposure on a day it did not hold at end of day.
 R13 fix_by not following the severity of the day read.
 R14 as_of reads ignoring a late scan received afterwards.
 R15 a scan 14 behind refused or 15 behind accepted; another late request accepted.
 R16 a late scan changing the current packages when a later scan exists.
 R17 last_scan_day not the highest scan day.
 R18-R19 known validation wrong, or a known read including a request accepted after the
     first request of a later day / excluding one accepted before.
 R20-R26 acceptance shape/validation/visibility wrong; accepted exposure still overdue or
     weighted; accepted_until missing or not the highest covering until.
 R27 a plan leaving slots unused while a non-accepted exposure is closable.
 R33 restart / export-import losing stage-4 history (amendments, acceptances, known reads).
"""
from __future__ import annotations

import argparse
import os
import random
import subprocess
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import lib  # noqa: E402
from lib import FEED, OPS, SCANNER, Api, check, expect, team_tok, same  # noqa: E402

A: Api = None
ARGS = None
R = lambda i, f: {"introduced": i, "fixed": f}  # noqa: E731


def rel(pkg, ver, day=0, eco=None, requires=None, **kw):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    if requires is not None:
        b["requires"] = requires
    return A.post("/releases", b, FEED, **kw)


def adv(aid, pkg, ranges, sev=50, day=0, eco=None, lik=100, **kw):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev,
         "likelihood": lik, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return A.post("/advisories", b, FEED, **kw)


def scan(dep, day, pk, **kw):
    ents = []
    for x in pk:
        if len(x) == 3:
            e, p, v = x
        else:
            (p, v), e = x, None
        d = {"package": p, "version": v}
        if e is not None:
            d["ecosystem"] = e
        ents.append(d)
    return A.post(f"/deployments/{dep}/scans", {"day": day, "packages": ents}, SCANNER, **kw)


def amend(aid, body, token=FEED, **kw):
    return A.post(f"/advisories/{aid}/amendments", body, token, **kw)


def withdraw(aid, day, token=FEED, **kw):
    return A.post(f"/advisories/{aid}/withdrawal", {"day": day}, token, **kw)


def flag(aid, day, since=None, token=FEED, **kw):
    b = {"day": day}
    if since is not None:
        b["since"] = since
    return A.post(f"/advisories/{aid}/exploited", b, token, **kw)


def accept(dep, aid, until, day, token=OPS, **kw):
    return A.post("/acceptances", {"deployment_id": dep, "advisory_id": aid, "until": until,
                                   "day": day}, token, **kw)


def plan(day, slots):
    return A.post("/plans", {"day": day, "slots": slots}, OPS)


def must(r, status=(200, 201, 204)):
    if r.status not in (status if isinstance(status, tuple) else (status,)):
        raise RuntimeError(f"setup refused: {r!r}")
    return r


FLEET = [("dp1", "ta", 3, [0]), ("dp2", "tb", 5, [0, 3]), ("dp3", "ta", 1, [0, 1, 2, 3, 4, 5, 6])]


def must_reset(deps=None):
    must(A.reset(lib.fleet(deps or FLEET)), 204)


def bump(day):
    """Raise the highest accepted day with a harmless release."""
    must(rel("bump", f"{day}.0.0", day))


def rows(extra="", token=OPS):
    ex, err = lib.all_exposures(A, token=token, extra=extra)
    return ex if err is None else ("ERR", err)


def brief(extra="", token=OPS, fields=("deployment_id", "advisory_id", "opened_day", "fix_by")):
    ex = rows(extra, token)
    if isinstance(ex, tuple):
        return ex
    return [tuple(e.get(f, "(missing)") for f in fields) for e in ex]


def summ(extra=""):
    r = A.get("/summary" + (("?" + extra.lstrip("&")) if extra else ""))
    return r.json if r.status == 200 else ("ERR", r)


def advisory(aid):
    r = A.get(f"/advisories/{aid}")
    return r.json.get("advisory") if r.status == 200 and isinstance(r.json, dict) else ("ERR", r)


# ============================================================ R1-R5 amendments, withdrawals
def sec_amend():
    must_reset()
    for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
        must(rel("libz", v))
    must(adv("A1", "libz", [R(None, "1.1.0")], 50, 0))
    must(scan("dp1", 1, [("libz", "1.0.0")]))
    must(scan("dp3", 1, [("libz", "1.1.0")]))
    a = advisory("A1")
    check("R5", "new advisory carries amended_day null and withdrawn_day null",
          isinstance(a, dict) and "amended_day" in a and a.get("amended_day") is None
          and "withdrawn_day" in a and a.get("withdrawn_day") is None, a)
    r = adv("A9", "libz", [R(None, "1.0.0")], 10, 1)
    check("R5", "POST /advisories reply carries amended_day/withdrawn_day null",
          r.status == 201 and r.json["advisory"].get("amended_day", "x") is None
          and r.json["advisory"].get("withdrawn_day", "x") is None, r)

    r = amend("A1", {"day": 3, "ranges": [R(None, "1.2.0")]})
    expect("R1", "amendment (ranges) -> 200", r, 200)
    check("R1/R5", "amendment reply: new ranges, same severity, amended_day 3, withdrawn null",
          r.status == 200 and same(r.json, {"advisory": {
              "advisory_id": "A1", "package": "libz", "ranges": [R(None, "1.2.0")],
              "severity": 50, "likelihood": 100, "published_day": 0, "exploited_day": None,
              "amended_day": 3, "withdrawn_day": None}}), r)
    check("R5", "GET advisory shows the current ranges and amended_day",
          same(advisory("A1"), {"ranges": [R(None, "1.2.0")], "amended_day": 3}), advisory("A1"))
    check("R11/R12", "after widening: dp1 keeps opened 1, dp3 opens on the amendment day 3",
          brief() == [("dp1", "A1", 1, 91), ("dp3", "A1", 3, 93)], brief())
    check("R11", "as_of=2 (before the amendment) shows only dp1",
          brief("&as_of=2") == [("dp1", "A1", 1, 91)], brief("&as_of=2"))

    r = amend("A1", {"day": 5, "severity": 95})
    check("R1", "severity-only amendment keeps ranges", r.status == 200 and same(
        r.json, {"advisory": {"ranges": [R(None, "1.2.0")], "severity": 95, "amended_day": 5}}), r)
    check("R13", "fix_by follows the new severity (1+7, 3+7)",
          brief() == [("dp1", "A1", 1, 8), ("dp3", "A1", 3, 10)], brief())
    check("R13", "as_of=4 keeps the severity of day 4 (fix_by 91, 93)",
          brief("&as_of=4") == [("dp1", "A1", 1, 91), ("dp3", "A1", 3, 93)], brief("&as_of=4"))
    must(scan("dp2", 9, []))
    s = summ()
    check("R13", "day 9: dp1 overdue (9>8), dp3 not; risk 3*95*5 + 1*95",
          s == {"day": 9, "open_exposures": 2, "overdue": 1, "exploited_open": 0,
                "risk": 3 * 95 * 5 + 95}, s)
    check("R13", "overdue flags in records", brief(fields=("deployment_id", "overdue")) ==
          [("dp1", True), ("dp3", False)], brief(fields=("deployment_id", "overdue")))
    must(amend("A1", {"day": 10, "severity": 30}))
    check("R13", "severity lowered to 30: fix_by 181 / 183, nothing overdue",
          brief(fields=("deployment_id", "fix_by", "overdue")) ==
          [("dp1", 181, False), ("dp3", 183, False)], brief())
    check("R13", "as_of=9 still uses the severity of day 9 (95): dp1 overdue",
          brief("&as_of=9", fields=("deployment_id", "fix_by", "overdue")) ==
          [("dp1", 8, True), ("dp3", 10, False)], brief("&as_of=9"))
    s = summ("as_of=9")
    check("R13", "summary as_of=9 uses severity 95", isinstance(s, dict) and
          s.get("risk") == 3 * 95 * 5 + 95 and s.get("overdue") == 1, s)
    must(amend("A1", {"day": 11, "ranges": [R(None, "1.1.0")]}))
    check("R11", "narrowed on day 11: dp3 closes", brief() == [("dp1", "A1", 1, 181)], brief())
    check("R11", "as_of=10 still shows dp3", [x[0] for x in brief("&as_of=10")] == ["dp1", "dp3"],
          brief("&as_of=10"))
    must(amend("A1", {"day": 12, "ranges": [R(None, "1.2.0")]}))
    check("R12", "widened again day 12: dp3 is a new exposure opened 12",
          brief() == [("dp1", "A1", 1, 181), ("dp3", "A1", 12, 192)], brief())
    must(amend("A1", {"day": 12, "ranges": [R(None, "1.1.0")], "severity": 30}))
    check("R9/R11", "narrowed again the same day: dp3 not open at the end of day 12",
          brief() == [("dp1", "A1", 1, 181)], brief())
    must(amend("A1", {"day": 12, "ranges": [R(None, "1.2.0")]}))

    # validation
    bad = [
        ("only day", {"day": 12}),
        ("ranges empty", {"day": 12, "ranges": []}),
        ("11 ranges", {"day": 12, "ranges": [R(None, "1.0.0")] * 11}),
        ("severity 101", {"day": 12, "severity": 101}),
        ("severity -1", {"day": 12, "severity": -1}),
        ("severity string", {"day": 12, "severity": "50"}),
        ("severity float", {"day": 12, "severity": 50.5}),
        ("severity null", {"day": 12, "severity": None}),
        ("ranges null", {"day": 12, "ranges": None}),
        ("bad plain version", {"day": 12, "ranges": [R(None, "1.0")]}),
        ("wren-only text in plain", {"day": 12, "ranges": [R(None, "1.0.0-rc.1")]}),
        ("introduced == fixed", {"day": 12, "ranges": [R("1.0.0", "1.0.0")]}),
        ("introduced > fixed", {"day": 12, "ranges": [R("2.0.0", "1.0.0")]}),
        ("range extra field", {"day": 12, "ranges": [{"introduced": None, "fixed": None, "x": 1}]}),
        ("range missing fixed", {"day": 12, "ranges": [{"introduced": None}]}),
        ("extra field likelihood", {"day": 12, "severity": 40, "likelihood": 5}),
        ("extra field package", {"day": 12, "severity": 40, "package": "libz"}),
        ("missing day", {"severity": 40}),
        ("day -1", {"day": -1, "severity": 40}),
        ("day string", {"day": "13", "severity": 40}),
        ("body list", [1]),
    ]
    for what, b in bad:
        expect("R1", f"amendment invalid: {what} -> 422", amend("A1", b), 422, "validation_failed")
    expect("R1", "amendment non-JSON -> 422",
           A.call("POST", "/advisories/A1/amendments", raw="{nope", token=FEED), 422,
           "validation_failed")
    expect("R1", "amendment unknown advisory -> 404", amend("NOPE", {"day": 12, "severity": 4}),
           404, "not_found")
    expect("R1", "amendment unknown advisory with invalid body -> 404 (path before body)",
           amend("NOPE", {"day": 12}), 404, "not_found")
    expect("R1", "amendment without token -> 401",
           A.post("/advisories/A1/amendments", {"day": 12, "severity": 4}, None), 401,
           "unauthenticated")
    for who, tok in (("scanner", SCANNER), ("ops", OPS), ("team", team_tok("ta"))):
        expect("R1", f"amendment by {who} -> 403", amend("A1", {"day": 12, "severity": 4}, tok),
               403, "forbidden")
    expect("R1", "forbidden before unknown path id: scanner on NOPE -> 403",
           amend("NOPE", {"day": 12, "severity": 4}, SCANNER), 403, "forbidden")
    expect("R1", "stale amendment -> 409 stale_time", amend("A1", {"day": 11, "severity": 4}),
           409, "stale_time")
    expect("R1", "invalid body before stale: -> 422", amend("A1", {"day": 11}), 422,
           "validation_failed")
    # wren advisory: ecosystem order for amended ranges
    must(rel("wlib", "1.0.0", 12, "wren"))
    must(adv("W1", "wlib", [R(None, "1.0.0")], 50, 12, "wren"))
    r = amend("W1", {"day": 12, "ranges": [R("1.0.0-rc.1", "1.0.0")]})
    expect("R1", "wren amendment with a pre-release bound accepted", r, 200)
    check("R1", "amended ranges kept as written", r.status == 200 and
          r.json["advisory"]["ranges"] == [R("1.0.0-rc.1", "1.0.0")]
          and r.json["advisory"].get("ecosystem") == "wren", r)
    expect("R1", "wren amendment with plain-invalid heron text -> 422",
           amend("W1", {"day": 12, "ranges": [R(None, "2.0rc1")]}), 422, "validation_failed")
    # R3 idempotency
    expect("R3", "amendment without Idempotency-Key -> 422",
           amend("A1", {"day": 12, "severity": 33}, idem=None), 422, "validation_failed")
    expect("R3", "amendment with a 201-char key -> 422",
           amend("A1", {"day": 12, "severity": 33}, idem="k" * 201), 422, "validation_failed")
    k = lib.key()
    b = {"day": 12, "severity": 60}
    r1 = amend("A1", b, idem=k)
    must(amend("A1", {"day": 13, "severity": 70}))
    r2 = amend("A1", b, idem=k)
    check("R3", "amendment replay returns the first response exactly (after a later one)",
          r1.status == 200 and r2.status == 200 and r1.text == r2.text, (r1, r2))
    check("R3", "replay changed nothing (severity still 70, amended_day 13)",
          same(advisory("A1"), {"severity": 70, "amended_day": 13}), advisory("A1"))
    expect("R3", "same key, different amendment body -> 409 idempotency_key_reuse",
           amend("A1", {"day": 12, "severity": 61}, idem=k), 409, "idempotency_key_reuse")
    expect("R3", "same key on the withdrawal path -> 409 idempotency_key_reuse",
           withdraw("A1", 13, idem=k), 409, "idempotency_key_reuse")
    kr = lib.key()
    r1 = amend("A1", {"day": 2, "severity": 1}, idem=kr)
    r2 = amend("A1", {"day": 2, "severity": 1}, idem=kr)
    check("R3", "a refused amendment (stale) is replayed as refused",
          r1.status == 409 and r2.status == 409 and r1.text == r2.text, (r1, r2))

    # withdrawal
    kw = lib.key()
    r = withdraw("A1", 14, idem=kw)
    expect("R2", "withdrawal -> 200", r, 200)
    check("R5", "withdrawal reply: withdrawn_day 14, current ranges and severity, amended_day 13",
          r.status == 200 and same(r.json, {"advisory": {
              "advisory_id": "A1", "ranges": [R(None, "1.2.0")], "severity": 70,
              "amended_day": 13, "withdrawn_day": 14}}), r)
    check("R2", "withdrawn advisory exposes nothing now",
          [x for x in brief() if x[1] == "A1"] == [], brief())
    check("R2", "as_of=13 still shows the advisory's exposures",
          [x[0] for x in brief("&as_of=13") if x[1] == "A1"] == ["dp1", "dp3"], brief("&as_of=13"))
    check("R2", "as_of=14 (end of the withdrawal day) shows none",
          [x for x in brief("&as_of=14") if x[1] == "A1"] == [], brief("&as_of=14"))
    s = summ()
    check("R2", "summary: no risk from the withdrawn advisory",
          isinstance(s, dict) and s["open_exposures"] == 0 and s["risk"] == 0, s)
    must(scan("dp2", 15, [("libz", "1.0.0")]))
    check("R2", "a new scan running a covered version opens nothing for a withdrawn advisory",
          [x for x in brief() if x[1] == "A1"] == [], brief())
    r2 = withdraw("A1", 14, idem=kw)
    check("R3", "withdrawal replay returns the first response", r2.status == 200 and
          r2.text == r.text, (r, r2))
    expect("R4", "withdrawing again -> 409 withdrawn", withdraw("A1", 15), 409, "withdrawn")
    expect("R4", "amending a withdrawn advisory -> 409 withdrawn",
           amend("A1", {"day": 15, "severity": 5}), 409, "withdrawn")
    expect("R4", "flagging a withdrawn advisory -> 409 withdrawn", flag("A1", 15), 409, "withdrawn")
    expect("R4", "flagging with since a withdrawn advisory -> 409 withdrawn",
           flag("A1", 15, 3), 409, "withdrawn")
    expect("R4", "withdrawn + invalid amendment body -> 422 (body before state)",
           amend("A1", {"day": 15}), 422, "validation_failed")
    expect("R4", "withdrawn + stale day -> 409 stale_time (stale before state)",
           amend("A1", {"day": 3, "severity": 5}), 409, "stale_time")
    for what, b in (("extra field", {"day": 15, "severity": 3}), ("empty body", {}),
                    ("day string", {"day": "15"}), ("day -2", {"day": -2})):
        expect("R2", f"withdrawal invalid: {what} -> 422",
               A.post("/advisories/A9/withdrawal", b, FEED), 422, "validation_failed")
    expect("R2", "withdrawal unknown advisory -> 404", withdraw("NOPE", 15), 404, "not_found")
    expect("R2", "withdrawal by ops -> 403", withdraw("A9", 15, OPS), 403, "forbidden")
    expect("R3", "withdrawal without key -> 422", withdraw("A9", 15, idem=None), 422,
           "validation_failed")
    # same day: published and withdrawn
    must(adv("B1", "libz", [R(None, None)], 80, 15))
    check("R2", "published day 15: dp2 exposed to B1", ("dp2", "B1") in
          [x[:2] for x in brief()], brief())
    must(withdraw("B1", 15))
    check("R2/R9", "published and withdrawn on day 15: nothing as_of 15 nor now",
          not [x for x in brief("&as_of=15") if x[1] == "B1"] and
          not [x for x in brief() if x[1] == "B1"], (brief("&as_of=15"), brief()))
    a = advisory("A9")
    check("R5", "untouched advisory still has amended_day null", isinstance(a, dict) and
          a.get("amended_day", "x") is None and a.get("withdrawn_day", "x") is None, a)


# ============================================================ R6-R8 late exploit flags
def sec_flag():
    must_reset()
    must(rel("libz", "1.0.0"))
    for aid in ("F1", "F2", "F3", "F4", "F5"):
        must(adv(aid, "libz", [R(None, None)], 50, 5))
    must(scan("dp1", 5, [("libz", "1.0.0")]))
    bump(10)
    r = flag("F1", 10, 7)
    check("R8", "flag day 10 since 7 -> 200 exploited_day 7",
          r.status == 200 and r.json["advisory"]["exploited_day"] == 7, r)
    check("R8", "GET advisory exploited_day 7", same(advisory("F1"), {"exploited_day": 7}),
          advisory("F1"))
    e = {x[1]: x[2] for x in brief("&as_of=6", fields=("deployment_id", "advisory_id", "exploited"))}
    check("R8/R14", "as_of=6: F1 not exploited", e.get("F1") is False, e)
    e = {x[1]: x[2] for x in brief("&as_of=7", fields=("deployment_id", "advisory_id", "exploited"))}
    check("R8/R14", "as_of=7 (as known now): F1 exploited", e.get("F1") is True, e)
    s = summ("as_of=8")
    check("R8", "summary as_of=8 weights F1 x10", isinstance(s, dict) and
          s.get("risk") == 3 * 50 * 10 + 4 * 3 * 50 and s.get("exploited_open") == 1, s)
    for what, v in (("since > day", 11), ("since -1", -1), ("since string", "7"),
                    ("since float", 7.5), ("since null", None), ("since bool", True)):
        b = {"day": 10, "since": v}
        expect("R6", f"flag {what} -> 422", A.post("/advisories/F2/exploited", b, FEED), 422,
               "validation_failed")
    expect("R6", "flag extra field -> 422",
           A.post("/advisories/F2/exploited", {"day": 10, "since": 6, "x": 1}, FEED), 422,
           "validation_failed")
    expect("R7", "since 4 < published 5 -> 409 before_publication", flag("F2", 10, 4), 409,
           "before_publication")
    expect("R7", "since 0 < published -> 409 before_publication", flag("F2", 10, 0), 409,
           "before_publication")
    expect("R7", "stale before before_publication", flag("F2", 9, 1), 409, "stale_time")
    expect("R6", "invalid since on an already flagged advisory -> 422 (body before state)",
           flag("F1", 10, 11), 422, "validation_failed")
    expect("R8", "already flagged, with since -> 409 already_exploited", flag("F1", 10, 8), 409,
           "already_exploited")
    r = flag("F2", 10, 5)
    check("R7", "since = published_day accepted", r.status == 200 and
          r.json["advisory"]["exploited_day"] == 5, r)
    r = flag("F3", 10, 10)
    check("R6", "since = day accepted", r.status == 200 and
          r.json["advisory"]["exploited_day"] == 10, r)
    r = flag("F4", 10)
    check("R8", "without since exploited_day = day", r.status == 200 and
          r.json["advisory"]["exploited_day"] == 10, r)
    k = lib.key()
    r1 = flag("F5", 10, 6, idem=k)
    bump(30)
    r2 = flag("F5", 10, 6, idem=k)
    check("R3/§12", "flag-with-since replay after later days returns the first response",
          r1.status == 200 and r1.text == r2.text, (r1, r2))
    expect("§12", "same key, different since -> 409 idempotency_key_reuse",
           flag("F5", 10, 7, idem=k), 409, "idempotency_key_reuse")


# ============================================================ R9-R17 late scans
def sec_late():
    must_reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        must(rel("libz", v))
    must(adv("A1", "libz", [R(None, "1.1.0")], 50, 0))
    must(scan("dp1", 2, [("libz", "1.0.0")]))
    must(scan("dp1", 10, [("libz", "1.1.0")]))
    bump(20)
    expect("R15", "scan 15 days behind -> 409 stale_time", scan("dp1", 5, [("libz", "1.1.0")]),
           409, "stale_time")
    r = scan("dp1", 6, [("libz", "1.1.0")])
    expect("R15", "scan 14 days behind -> 200", r, 200)
    check("R16/R17", "late scan reply: packages of the later scan, last_scan_day 10",
          r.status == 200 and same(r.json, {"deployment": {
              "packages": [{"package": "libz", "version": "1.1.0"}], "last_scan_day": 10}}), r)
    s = summ()
    check("R15", "late scan does not move the highest day (summary day 20)",
          isinstance(s, dict) and s.get("day") == 20, s)
    check("R14", "as_of=5: dp1 still exposed (opened 2)", brief("&as_of=5") ==
          [("dp1", "A1", 2, 92)], brief("&as_of=5"))
    for d in (6, 9, 10, 20):
        check("R14/R10", f"as_of={d}: the late scan closed dp1 from day 6", brief(f"&as_of={d}")
              == [], brief(f"&as_of={d}"))
    dep = A.get("/deployments/dp1?as_of=7").json
    check("R10", "deployment as_of=7 runs the late scan's packages, last_scan_day 6",
          same(dep, {"deployment": {"packages": [{"package": "libz", "version": "1.1.0"}],
                                    "last_scan_day": 6}}), dep)
    r = scan("dp1", 8, [("libz", "1.0.0")])
    check("R16", "late scan day 8 (1.0.0) reply still shows the day-10 packages",
          r.status == 200 and same(r.json, {"deployment": {
              "packages": [{"package": "libz", "version": "1.1.0"}], "last_scan_day": 10}}), r)
    check("R12/R16", "as_of=8,9: reopened on day 8 (fix_by 98) until the day-10 scan",
          brief("&as_of=8") == [("dp1", "A1", 8, 98)] and brief("&as_of=9") ==
          [("dp1", "A1", 8, 98)] and brief("&as_of=10") == [] and brief() == [],
          (brief("&as_of=8"), brief("&as_of=9"), brief("&as_of=10"), brief()))
    must(scan("dp1", 8, [("libz", "1.1.0")]))
    check("R9", "a second scan dated 8, accepted later, wins day 8: nothing open as_of 8",
          brief("&as_of=8") == [], brief("&as_of=8"))
    dep = A.get("/deployments/dp1?as_of=8").json
    check("R9", "deployment as_of=8 shows the later-accepted day-8 scan", same(dep, {
        "deployment": {"packages": [{"package": "libz", "version": "1.1.0"}],
                       "last_scan_day": 8}}), dep)
    dep = A.get("/deployments/dp1").json
    check("R17", "current deployment: last_scan_day 10", same(dep, {"deployment": {
        "last_scan_day": 10, "packages": [{"package": "libz", "version": "1.1.0"}]}}), dep)
    # late scan dated before the advisory's publication
    must(rel("libq", "1.0.0", 20))
    must(rel("libq", "2.0.0", 20))
    must(adv("A2", "libq", [R(None, "2.0.0")], 50, 20))
    bump(25)
    must(scan("dp2", 12, [("libq", "1.0.0")]))
    check("R11/R12", "late scan dated 12, advisory published 20: opened 20, not 12",
          brief("&deployment_id=dp2") == [("dp2", "A2", 20, 110)], brief("&deployment_id=dp2"))
    check("R11", "as_of=19: dp2 not exposed", brief("&as_of=19&deployment_id=dp2") == [],
          brief("&as_of=19&deployment_id=dp2"))
    dep = A.get("/deployments/dp2").json
    check("R17", "first-ever scan late: last_scan_day 12", same(dep, {"deployment": {
        "last_scan_day": 12}}), dep)
    # late scans around an amendment
    must(rel("libr", "1.0.0", 25))
    must(rel("libr", "1.5.0", 25))
    must(rel("libr", "3.0.0", 25))
    must(adv("A3", "libr", [R(None, "1.0.1")], 95, 25))
    must(amend("A3", {"day": 30, "ranges": [R(None, "2.0.0")]}))
    bump(36)
    must(scan("dp3", 28, [("libr", "1.5.0")]))
    check("R11/R12", "late scan of 1.5.0 dated 28; widened on 30: opened 30 (fix_by 37)",
          brief("&deployment_id=dp3") == [("dp3", "A3", 30, 37)], brief("&deployment_id=dp3"))
    must(scan("dp3", 26, [("libr", "1.0.0")]))
    check("R12", "late scan of 1.0.0 dated 26: as_of 26,27 open (opened 26)",
          brief("&as_of=27&deployment_id=dp3") == [("dp3", "A3", 26, 33)],
          brief("&as_of=27&deployment_id=dp3"))
    check("R12", "as_of 28,29 closed (1.5.0 outside the original range)",
          brief("&as_of=28&deployment_id=dp3") == [] and brief("&as_of=29&deployment_id=dp3") == [],
          brief("&as_of=28&deployment_id=dp3"))
    check("R12", "current still opened 30, overdue on day 36? (36 <= 37: no)",
          brief("&deployment_id=dp3", fields=("advisory_id", "opened_day", "fix_by", "overdue"))
          == [("A3", 30, 37, False)], brief("&deployment_id=dp3"))
    # late scan dated before a withdrawal
    must(adv("A4", "libz", [R(None, None)], 50, 36))
    must(withdraw("A4", 39))
    bump(40)
    must(scan("dp2", 37, [("libq", "1.0.0"), ("libz", "1.2.0")]))
    check("R11", "late scan dated 37, A4 withdrawn 39: exposed as_of 37,38 not 39",
          ("dp2", "A4") in [x[:2] for x in brief("&as_of=38")] and
          ("dp2", "A4") not in [x[:2] for x in brief("&as_of=39")] and
          ("dp2", "A4") not in [x[:2] for x in brief()], (brief("&as_of=38"), brief("&as_of=39")))
    # retry of a late scan once it would be stale
    k = lib.key()
    b = {"day": 30, "packages": [{"package": "libq", "version": "2.0.0"}]}
    r1 = A.post("/deployments/dp2/scans", b, SCANNER, idem=k)
    bump(60)
    r2 = A.post("/deployments/dp2/scans", b, SCANNER, idem=k)
    check("R15/§12", "late scan replay after it became stale returns its first response",
          r1.status == 200 and r2.status == 200 and r1.text == r2.text, (r1, r2))
    expect("R15", "unknown release in a late scan -> 409 unknown_release",
           scan("dp2", 50, [("libq", "9.9.9")]), 409, "unknown_release")
    expect("R15", "invalid late scan body -> 422", scan("dp2", 50, [("libq", "1")]), 422,
           "validation_failed")
    for what, r in (
            ("release", rel("libz", "5.0.0", 59)),
            ("advisory", adv("A5", "libz", [R(None, None)], 5, 59)),
            ("change", A.post("/deployments/dp1/changes", {"day": 59, "criticality": 2}, OPS)),
            ("plan", plan(59, 1)),
            ("acceptance", accept("dp2", "A2", 70, 59)),
            ("amendment", amend("A2", {"day": 59, "severity": 5})),
            ("withdrawal", withdraw("A2", 59)),
            ("flag", flag("A2", 59)),
            ("token", A.post("/tokens", {"team_id": "ta", "token": "x-new", "day": 59}, OPS)),
            ("freeze", A.post("/freezes", {"deployment_id": "dp1", "from": 59, "until": 60,
                                           "day": 59}, OPS)),
            ("yank", A.post("/yanks", {"package": "libz", "version": "1.0.0", "day": 59}, FEED))):
        expect("R15", f"a {what} one day behind -> 409 stale_time (only scans may be late)",
               r, 409, "stale_time")
    # plans use the current packages, not a late scan
    must(rel("libz", "1.3.0", 60))
    must(scan("dp1", 50, [("libz", "1.0.0")]))     # 10 behind, newer than dp1's day-10 scan
    must(scan("dp1", 52, [("libz", "1.1.0")]))
    must(scan("dp1", 47, [("libz", "1.0.0")]))     # late and older than 52
    r = plan(63, 5)                                  # 63 % 7 == 0: dp1's window
    ups = r.json["plan"]["upgrades"] if r.status == 201 else None
    check("R10/R16", "plan upgrades dp1 libz only above what the latest scan reported (1.1.0)",
          r.status == 201 and all(u["version"] in ("1.2.0", "1.3.0") for u in ups
                                  if u["deployment_id"] == "dp1" and u["package"] == "libz"), r)
    # via with a late scan
    must(rel("app", "1.0.0", 63, requires=[{"package": "libz", "range": R(None, None)}]))
    must(scan("dp3", 55, [("app", "1.0.0"), ("libz", "1.0.0")]))
    v = brief("&as_of=55&deployment_id=dp3", fields=("advisory_id", "via"))
    check("R14", "late scan dated 55: via as_of 55 is [app]", ("A1", ["app"]) in v, v)


# ============================================================ R18-R19 known
def sec_known():
    must_reset()
    must(rel("libz", "1.0.0"))
    must(rel("libz", "1.1.0"))
    must(adv("A1", "libz", [R(None, "1.1.0")], 50, 0))
    must(scan("dp1", 1, [("libz", "1.0.0")]))
    must(scan("dp2", 3, [("libz", "1.0.0")]))
    bump(6)
    must(scan("dp3", 2, [("libz", "1.0.0")]))          # late, accepted while highest is 6
    must(amend("A1", {"day": 8, "severity": 95}))
    must(flag("A1", 9, 2))
    must(accept("dp1", "A1", 30, 10, team_tok("ta")))
    bump(12)
    must(scan("dp2", 4, [("libz", "1.1.0")]))          # late, accepted while highest is 12
    r = rel("bump", "12.0.0", 14)                       # refused: not accepted
    check("R19", "setup: refused day-14 request (already_released)", r.status == 409, r)
    for what, q in (("known without as_of", "known=5"), ("known < as_of", "as_of=5&known=4"),
                    ("known > highest", "as_of=5&known=13"),
                    ("known 13 after a refused day-14 request", "as_of=12&known=13"),
                    ("known string", "as_of=5&known=x"), ("known float", "as_of=5&known=6.0"),
                    ("known negative", "as_of=5&known=-1"), ("known empty", "as_of=5&known="),
                    ("as_of bad, known ok", "as_of=x&known=6")):
        expect("R18", f"exposures {what} -> 422", A.get(f"/exposures?{q}"), 422,
               "validation_failed")
        expect("R18", f"summary {what} -> 422", A.get(f"/summary?{q}"), 422, "validation_failed")
    expect("R18", "limit 0 with valid known -> 422", A.get("/exposures?limit=0&as_of=3&known=5"),
           422, "validation_failed")
    F = ("deployment_id", "opened_day", "fix_by", "exploited", "overdue", "accepted_until")
    for as_of in (0, 2, 3, 4, 8, 10, 12):
        a, b = brief(f"&as_of={as_of}", fields=F), brief(f"&as_of={as_of}&known=12", fields=F)
        check("R19", f"as_of={as_of}: known=highest equals the plain read", a == b, (a, b))
        check("R19", f"summary as_of={as_of}: known=highest equals plain",
              summ(f"as_of={as_of}") == summ(f"as_of={as_of}&known=12"), "")
    want = {
        (2, 2): [("dp1", 1, 91, False, False, None)],
        (2, 5): [("dp1", 1, 91, False, False, None)],
        (2, 6): [("dp1", 1, 91, False, False, None), ("dp3", 2, 92, False, False, None)],
        (3, 7): [("dp1", 1, 91, False, False, None), ("dp2", 3, 93, False, False, None),
                 ("dp3", 2, 92, False, False, None)],
        (3, 8): [("dp1", 1, 91, False, False, None), ("dp2", 3, 93, False, False, None),
                 ("dp3", 2, 92, False, False, None)],
        (3, 9): [("dp1", 1, 91, True, False, None), ("dp2", 3, 93, True, False, None),
                 ("dp3", 2, 92, True, False, None)],
        (8, 8): [("dp1", 1, 8, False, False, None), ("dp2", 3, 10, False, False, None),
                 ("dp3", 2, 9, False, False, None)],
        (9, 9): [("dp1", 1, 8, True, True, None), ("dp2", 3, 10, True, False, None),
                 ("dp3", 2, 9, True, False, None)],
        (9, 10): [("dp1", 1, 8, True, True, None), ("dp2", 3, 10, True, False, None),
                  ("dp3", 2, 9, True, False, None)],
        (10, 10): [("dp1", 1, 8, True, False, 30), ("dp2", 3, 10, True, False, None),
                   ("dp3", 2, 9, True, True, None)],
    }
    # day 4 is read with the severity of day 4 (50): fix-by 91/93/92
    want[(4, 11)] = [("dp1", 1, 91, True, False, None), ("dp2", 3, 93, True, False, None),
                     ("dp3", 2, 92, True, False, None)]
    want[(4, 12)] = [("dp1", 1, 91, True, False, None), ("dp3", 2, 92, True, False, None)]
    crit = {"dp1": 3, "dp2": 5, "dp3": 1}
    for (as_of, known), w in want.items():
        g = brief(f"&as_of={as_of}&known={known}", fields=F)
        check("R19", f"exposures as_of={as_of} known={known}", g == w, f"got {g} want {w}")
        sev = 95 if as_of >= 8 else 50
        risk = sum(0 if x[5] is not None else crit[x[0]] * sev * (10 if x[3] else 1) *
                   (5 if x[4] else 1) for x in w)
        exp = {"day": as_of, "open_exposures": len(w), "overdue": sum(x[4] for x in w),
               "exploited_open": sum(x[3] for x in w), "risk": risk}
        s = summ(f"as_of={as_of}&known={known}")
        check("R19", f"summary as_of={as_of} known={known}", s == exp, f"got {s} want {exp}")
    g = brief("&as_of=3&known=7&deployment_id=dp1", token=team_tok("ta"))
    check("R18", "known works with deployment_id and a team token", g == [("dp1", "A1", 1, 91)], g)
    expect("R18", "known + another team's deployment -> 404",
           A.get("/exposures?as_of=3&known=7&deployment_id=dp2", token=team_tok("ta")), 404,
           "not_found")
    r = A.get("/exposures?as_of=3&known=7&limit=1")
    check("R18", "known with limit/after paginates", r.status == 200 and
          len(r.json["exposures"]) == 1 and r.json["has_more"] is True, r)
    r = A.get("/exposures?as_of=3&known=7&limit=1&after=dp1/A1")
    check("R18", "known with after", r.status == 200 and
          [e["deployment_id"] for e in r.json["exposures"]] == ["dp2"], r)
    r = A.get("/exposures?as_of=3&known=7&ecosystem=wren")
    check("R18", "known with ecosystem filter", r.status == 200 and r.json["exposures"] == [], r)
    expect("R18", "known on summary by a team -> 403", A.get("/summary?as_of=3&known=7",
                                                              token=team_tok("ta")), 403, "forbidden")


# ============================================================ R20-R26 acceptances
def sec_accept():
    must_reset()
    must(rel("libz", "1.0.0"))
    must(rel("libz", "1.1.0"))
    must(rel("libq", "1.0.0"))
    must(adv("A1", "libz", [R(None, "1.1.0")], 95, 0))
    must(adv("A2", "libz", [R(None, "1.1.0")], 50, 0))
    must(adv("A3", "libq", [R(None, None)], 50, 0))
    must(scan("dp1", 1, [("libz", "1.0.0")]))
    must(scan("dp2", 1, [("libz", "1.0.0")]))
    bump(12)
    k = lib.key()
    b = {"deployment_id": "dp1", "advisory_id": "A1", "until": 40, "day": 12}
    r = A.post("/acceptances", b, team_tok("ta"), idem=k)
    expect("R20", "team accepts its own exposure -> 201", r, 201)
    check("R20", "reply is the acceptance with from = day", r.status == 201 and r.json == {
        "acceptance": {"deployment_id": "dp1", "advisory_id": "A1", "from": 12, "until": 40}}, r)
    ex = rows()
    check("R25", "every exposure record carries accepted_until",
          isinstance(ex, list) and len(ex) == 4 and all("accepted_until" in e for e in ex), ex)
    F = ("deployment_id", "advisory_id", "fix_by", "overdue", "accepted_until")
    want = [("dp1", "A1", 8, False, 40), ("dp1", "A2", 91, False, None),
            ("dp2", "A1", 8, True, None), ("dp2", "A2", 91, False, None)]
    check("R25/R26", "accepted dp1/A1: accepted_until 40, not overdue", brief(fields=F) == want,
          brief(fields=F))
    s = summ()
    want_s = {"day": 12, "open_exposures": 4, "overdue": 1, "exploited_open": 0,
              "risk": 3 * 50 + 5 * 95 * 5 + 5 * 50}
    check("R26", "summary: accepted weight 0, not counted overdue, still open", s == want_s,
          (s, want_s))
    g = brief("&as_of=11", fields=F)
    check("R25", "as_of=11 (before from): not accepted, overdue",
          g[0] == ("dp1", "A1", 8, True, None), g)
    s = summ("as_of=11")
    check("R26", "summary as_of=11 weighs dp1/A1 (3*95*5)", isinstance(s, dict) and
          s.get("risk") == 3 * 95 * 5 + 3 * 50 + 5 * 95 * 5 + 5 * 50 and s.get("overdue") == 2, s)
    r2 = A.post("/acceptances", b, team_tok("ta"), idem=k)
    check("R24", "acceptance replay returns the first response", r2.status == 201 and
          r2.text == r.text, (r, r2))
    expect("R24", "same key different until -> 409 idempotency_key_reuse",
           A.post("/acceptances", dict(b, until=41), team_tok("ta"), idem=k), 409,
           "idempotency_key_reuse")
    expect("R24", "acceptance without Idempotency-Key -> 422",
           accept("dp1", "A2", 20, 12, idem=None), 422, "validation_failed")
    # who may
    expect("R22", "another team's deployment -> 404", accept("dp1", "A2", 20, 12, team_tok("tb")),
           404, "not_found")
    expect("R22", "unknown deployment -> 404", accept("nope", "A1", 20, 12), 404, "not_found")
    expect("R22", "unknown deployment and unknown advisory -> 404 (spec order)",
           accept("nope", "ZZ", 20, 12), 404, "not_found")
    for who, tok in (("feed", FEED), ("scanner", SCANNER)):
        expect("R20", f"acceptance by {who} -> 403", accept("dp1", "A2", 20, 12, tok), 403,
               "forbidden")
    expect("R20", "acceptance without token -> 401",
           A.post("/acceptances", dict(b, advisory_id="A2"), None), 401, "unauthenticated")
    expect("R23", "no exposure to a known advisory (dp3 unscanned) -> 409 not_exposed",
           accept("dp3", "A1", 20, 12), 409, "not_exposed")
    expect("R23", "unknown advisory -> 409 not_exposed", accept("dp1", "ZZ", 20, 12), 409,
           "not_exposed")
    expect("R23", "advisory of a package not run -> 409 not_exposed", accept("dp1", "A3", 20, 12),
           409, "not_exposed")
    for what, body in (
            ("until < day", {"deployment_id": "dp1", "advisory_id": "A2", "until": 11, "day": 12}),
            ("until string", {"deployment_id": "dp1", "advisory_id": "A2", "until": "20", "day": 12}),
            ("until missing", {"deployment_id": "dp1", "advisory_id": "A2", "day": 12}),
            ("until negative", {"deployment_id": "dp1", "advisory_id": "A2", "until": -1, "day": 12}),
            ("advisory missing", {"deployment_id": "dp1", "until": 20, "day": 12}),
            ("deployment missing", {"advisory_id": "A2", "until": 20, "day": 12}),
            ("day missing", {"deployment_id": "dp1", "advisory_id": "A2", "until": 20}),
            ("extra from", {"deployment_id": "dp1", "advisory_id": "A2", "until": 20, "day": 12,
                            "from": 12}),
            ("bad deployment id", {"deployment_id": "a b", "advisory_id": "A2", "until": 20,
                                   "day": 12}),
            ("advisory id number", {"deployment_id": "dp1", "advisory_id": 7, "until": 20,
                                    "day": 12}),
            ("unknown deployment, until < day", {"deployment_id": "nope", "advisory_id": "A2",
                                                 "until": 1, "day": 12})):
        expect("R21", f"acceptance invalid: {what} -> 422", A.post("/acceptances", body, OPS),
               422, "validation_failed")
    expect("R20", "stale acceptance -> 409 stale_time", accept("dp1", "A2", 20, 11), 409,
           "stale_time")
    expect("R20", "stale + not exposed -> stale_time (stale before state)",
           accept("dp1", "ZZ", 20, 11), 409, "stale_time")
    r = accept("dp2", "A2", 12, 12, team_tok("tb"))
    check("R21", "until = day accepted (team tb, own deployment)", r.status == 201 and
          r.json["acceptance"] == {"deployment_id": "dp2", "advisory_id": "A2", "from": 12,
                                   "until": 12}, r)
    r = accept("dp1", "A1", 50, 13)
    check("R20", "ops accepts any deployment", r.status == 201, r)
    must(accept("dp1", "A1", 20, 14))
    g = brief(fields=F)
    check("R25", "highest until among covering acceptances (50)", g[0][4] == 50, g)
    g = brief("&as_of=12", fields=F)
    check("R25", "as_of=12: only the first covers (40); dp2/A2 accepted until 12",
          g[0][4] == 40 and g[3][4] == 12, g)
    g = brief(fields=F)
    check("R25", "day 14: dp2/A2 acceptance (until 12) no longer covers -> null", g[3][4] is None, g)
    # accepted pair survives close + reopen
    must(scan("dp1", 15, [("libz", "1.1.0")]))
    must(scan("dp1", 16, [("libz", "1.0.0")]))
    g = brief("&deployment_id=dp1", fields=("advisory_id", "fix_by", "overdue", "accepted_until"))
    check("R25", "a new exposure of the same pair is still accepted (until 50), fix_by 23",
          g and g[0] == ("A1", 23, False, 50), g)
    bump(51)
    g = brief("&deployment_id=dp1", fields=("advisory_id", "fix_by", "overdue", "accepted_until"))
    check("R25/R26", "after until: accepted_until null and overdue again", g and
          g[0] == ("A1", 23, True, None), g)
    s = summ()
    check("R26", "after until: weight back (dp1/A1 3*95*5 included)", isinstance(s, dict) and
          s.get("risk") == 3 * 95 * 5 + 3 * 50 + 5 * 95 * 5 + 5 * 50 and s["overdue"] == 2, s)
    s = summ("as_of=50")
    check("R26", "as_of=50 (last accepted day) still weight 0 for dp1/A1", isinstance(s, dict) and
          s.get("risk") == 3 * 50 * 1 + 5 * 95 * 5 + 5 * 50 and s.get("overdue") == 1, s)
    # an exposure that held only in the past is not open
    must(scan("dp3", 52, [("libq", "1.0.0")]))
    must(scan("dp3", 53, []))
    expect("R23", "exposure closed now -> 409 not_exposed", accept("dp3", "A3", 60, 53), 409,
           "not_exposed")
    must(scan("dp3", 54, [("libq", "1.0.0")]))
    must(withdraw("A3", 55))
    expect("R23", "withdrawn advisory -> 409 not_exposed", accept("dp3", "A3", 60, 55), 409,
           "not_exposed")
    # exploited + accepted: exploited_open still counted, weight 0
    must(scan("dp3", 56, [("libz", "1.0.0")]))
    must(flag("A2", 56))
    must(accept("dp3", "A2", 60, 56))
    ex = {(e["deployment_id"], e["advisory_id"]): e for e in rows()}
    e = ex.get(("dp3", "A2"), {})
    check("R26", "accepted + exploited: exploited true, overdue false, accepted_until 60",
          e.get("exploited") is True and e.get("overdue") is False and
          e.get("accepted_until") == 60, e)


# ============================================================ R27 plans with acceptances
def sec_plans():
    must_reset([("dp1", "ta", 3, [0]), ("dp2", "tb", 5, [0, 3])])
    for p in ("libz", "libq"):
        must(rel(p, "1.0.0"))
        must(rel(p, "1.1.0"))
    must(adv("A1", "libz", [R(None, "1.1.0")], 90, 0))
    must(adv("A2", "libq", [R(None, "1.1.0")], 30, 0))
    must(scan("dp1", 1, [("libz", "1.0.0"), ("libq", "1.0.0")]))
    must(accept("dp1", "A1", 20, 2))
    r = plan(7, 2)
    ups = {(u["deployment_id"], u["package"]) for u in r.json["plan"]["upgrades"]} \
        if r.status == 201 else None
    check("R27", "slots 2, dp1/A1 accepted: the non-accepted libq exposure is still planned",
          r.status == 201 and ("dp1", "libq") in ups, r)
    check("R27", "every upgrade is legal (newer, to 1.1.0)", r.status == 201 and all(
        u["version"] == "1.1.0" for u in r.json["plan"]["upgrades"]), r)
    r = plan(14, 1)
    check("R27", "slots 1, still both open: plan takes the slot", r.status == 201 and
          len(r.json["plan"]["upgrades"]) == 1, r)
    r = plan(21, 2)
    ups = {(u["deployment_id"], u["package"]) for u in r.json["plan"]["upgrades"]} \
        if r.status == 201 else None
    check("R27", "plan day 21 (acceptance until 20 over): both exposures must be planned",
          r.status == 201 and ups == {("dp1", "libz"), ("dp1", "libq")}, r)
    # withdrawn: no closable exposure left -> empty plan allowed; a plan must not upgrade
    # to a version that is not newer
    must(withdraw("A2", 22))
    must(accept("dp1", "A1", 40, 22))
    r = plan(28, 3)
    check("R27", "only an accepted exposure and a withdrawn one: any plan legal (rule 3 only)",
          r.status == 201 and all(u["version"] == "1.1.0" for u in r.json["plan"]["upgrades"]), r)
    must(scan("dp2", 29, [("libz", "1.0.0")]))
    r = plan(31, 1)                         # 31 % 7 == 3: dp2's window only
    check("R27", "dp2's non-accepted A1 exposure planned while dp1's is accepted",
          r.status == 201 and [(u["deployment_id"], u["package"]) for u in
                               r.json["plan"]["upgrades"]] == [("dp2", "libz")], r)
    # late scan: plan from the current packages
    must(scan("dp2", 30, [("libz", "1.1.0")]))     # one day behind, newer than day 29
    r = A.get("/deployments/dp2").json
    check("R16", "a late scan dated 30 after a day-29 scan becomes current (30 > 29)",
          same(r, {"deployment": {"packages": [{"package": "libz", "version": "1.1.0"}],
                                  "last_scan_day": 30}}), r)


# ============================================================ R33 restart / transfer
def build_history():
    must_reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        must(rel("libz", v))
    must(adv("A1", "libz", [R(None, "1.1.0")], 50, 0))
    must(adv("A2", "libz", [R(None, None)], 20, 0))
    must(scan("dp1", 1, [("libz", "1.0.0")]))
    must(scan("dp2", 2, [("libz", "1.0.0")]))
    must(amend("A1", {"day": 3, "ranges": [R(None, "1.2.0")], "severity": 92}))
    bump(5)
    must(scan("dp3", 2, [("libz", "1.1.0")]))
    must(flag("A1", 6, 1))
    must(accept("dp1", "A2", 30, 7, team_tok("ta")))
    must(withdraw("A2", 8))
    bump(10)
    must(scan("dp2", 4, [("libz", "1.2.0")]))
    must(plan(14, 2))


def fingerprint():
    out = []
    for d in range(0, 15):
        out.append(A.get(f"/exposures?as_of={d}&limit=500").text)
        out.append(A.get(f"/summary?as_of={d}").text)
        out.append(A.get(f"/deployments/dp2?as_of={d}").text)
        for k in range(d, 15, 3):
            out.append(A.get(f"/exposures?as_of={d}&known={k}&limit=500").text)
            out.append(A.get(f"/summary?as_of={d}&known={k}").text)
    for a in ("A1", "A2"):
        out.append(A.get(f"/advisories/{a}").text)
    out.append(A.get("/exposures?limit=500").text)
    return out


def sec_restart():
    if not ARGS.restart_cmd:
        print("SKIP restart (no --restart-cmd)")
        return
    build_history()
    k = lib.key()
    r1 = accept("dp1", "A1", 60, 14, idem=k)
    before = fingerprint()
    lib.RESTARTS.append([time.monotonic(), None])
    subprocess.run(ARGS.restart_cmd, shell=True, check=False)
    for _ in range(600):
        if A.get("/health", token=None).status == 200:
            break
        time.sleep(0.1)
    lib.RESTARTS[-1][1] = time.monotonic()
    after = fingerprint()
    diff = [(i, a[:200], b[:200]) for i, (a, b) in enumerate(zip(before, after)) if a != b]
    check("R33", f"{len(before)} reads (as_of, known, advisories) identical after kill restart",
          not diff, diff[:2])
    r2 = accept("dp1", "A1", 60, 14, idem=k)
    check("R33", "acceptance replay identical after restart", r1.text == r2.text and
          r1.status == r2.status == 201, (r1, r2))
    expect("R33", "withdrawn after restart: still 409 withdrawn", withdraw("A2", 14), 409,
           "withdrawn")


def sec_transfer():
    build_history()
    k = lib.key()
    r1 = accept("dp1", "A1", 60, 14, idem=k)
    before = fingerprint()
    doc = A.call("GET", "/_test/export")
    check("R33", "export 200", doc.status == 200, doc)
    must_reset()
    r = A.call("POST", "/_test/import", raw=doc.text)
    expect("R33", "stage-4 export re-imported -> 204", r, 204)
    after = fingerprint()
    diff = [(i, a[:200], b[:200]) for i, (a, b) in enumerate(zip(before, after)) if a != b]
    check("R33", f"{len(before)} reads identical after export/import", not diff, diff[:2])
    r2 = accept("dp1", "A1", 60, 14, idem=k)
    check("R33", "acceptance replay identical after import", r1.text == r2.text, (r1, r2))
    r = scan("dp3", 1, [("libz", "1.0.0")])
    expect("R33", "after a stage-4 import, a scan 13 days behind is still allowed", r, 200)
    r = A.get("/exposures?as_of=1&known=2")
    expect("R33", "after a stage-4 import, known below the highest day still readable", r, 200)
    bad = A.call("POST", "/_test/import", raw='{"nope": 1}')
    expect("R33", "foreign document -> 422", bad, 422, "validation_failed")


# ============================================================ fuzz vs a moment model
def sec_fuzz():
    """Random late scans / amendments / withdrawals / acceptances on one package; every day
    and every (as_of, known) pair compared with a reference worked out from the spec's
    moment rules (independent of the service)."""
    rng = random.Random(ARGS.seed)
    for rnd in range(ARGS.rounds):
        must_reset()
        vers = ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]
        for v in vers:
            must(rel("libz", v))
        log = []          # accepted requests in order: (day, kind, payload)
        hi = 0
        sevs = {}
        aids = ["A1", "A2"]
        state = {}
        deps = ["dp1", "dp2", "dp3"]
        crit = {"dp1": 3, "dp2": 5, "dp3": 1}
        known_snap = {}
        published = set()
        withdrawn = set()
        flagged = set()
        for step in range(40):
            # snapshot known reads before the first request with a higher day
            nd = hi + (rng.random() < 0.35) * rng.randint(1, 3)
            pending, before = {}, hi
            if nd > hi:     # the service's view of day `hi`, kept if a later day starts now
                for ad in range(max(0, hi - 4), hi + 1):
                    pending[(ad, hi)] = (brief(f"&as_of={ad}", fields=FZ), summ(f"as_of={ad}"))
            x = rng.random()
            if x < 0.45:
                dep = rng.choice(deps)
                day = max(0, nd - rng.randint(0, 14)) if rng.random() < 0.4 else nd
                pk = [("libz", rng.choice(vers))] if rng.random() < 0.85 else []
                r = scan(dep, day, pk)
                if r.status == 200:
                    log.append((day, "scan", dep, dict(pk)))
                    hi = max(hi, day)
                else:
                    check("FUZZ", f"r{rnd} scan refused", False, r)
                    break
            elif x < 0.6 and len(published) < 2:
                aid = aids[len(published)]
                lo = rng.choice([None, "1.0.0", "1.1.0"])
                hi_v = rng.choice([v for v in vers + [None] if v is None or lo is None or
                                   lib.vt(v) > lib.vt(lo)])
                sev = rng.choice([20, 50, 75, 95])
                if must(adv(aid, "libz", [R(lo, hi_v)], sev, nd)):
                    published.add(aid)
                    log.append((nd, "adv", aid, ([R(lo, hi_v)], sev)))
                    hi = nd
            elif x < 0.75 and published - withdrawn:
                aid = rng.choice(sorted(published - withdrawn))
                body = {"day": nd}
                if rng.random() < 0.6:
                    lo = rng.choice([None, "1.0.0", "1.1.0"])
                    hv = rng.choice([v for v in vers + [None] if v is None or lo is None or
                                     lib.vt(v) > lib.vt(lo)])
                    body["ranges"] = [R(lo, hv)]
                if "ranges" not in body or rng.random() < 0.4:
                    body["severity"] = rng.choice([20, 50, 75, 95])
                must(amend(aid, body))
                log.append((nd, "amend", aid, body))
                hi = nd
            elif x < 0.8 and published - withdrawn:
                aid = rng.choice(sorted(published - withdrawn))
                must(withdraw(aid, nd))
                withdrawn.add(aid)
                log.append((nd, "withdraw", aid, None))
                hi = nd
            elif x < 0.87 and (published - withdrawn - flagged):
                aid = rng.choice(sorted(published - withdrawn - flagged))
                pub = min(d for d, k, a, *_ in log if k == "adv" and a == aid)
                since = rng.randint(pub, nd)
                must(flag(aid, nd, since))
                flagged.add(aid)
                log.append((nd, "flag", aid, since))
                hi = nd
            else:
                cur = rows()
                if isinstance(cur, list) and cur:
                    e = rng.choice(cur)
                    until = nd + rng.randint(0, 6)
                    must(accept(e["deployment_id"], e["advisory_id"], until, nd))
                    log.append((nd, "accept", (e["deployment_id"], e["advisory_id"]), until))
                    hi = nd
            if hi > before:
                known_snap.update(pending)
        model = MomentModel(log, crit)
        bad = 0
        for d in range(0, hi + 1):
            want = model.rows(d, hi)
            got = brief(f"&as_of={d}", fields=FZ)
            if got != want:
                bad += 1
                check("R9-R14", f"fuzz r{rnd} as_of={d}", False, f"got {got} want {want} log {log}")
                break
            s, ws = summ(f"as_of={d}"), model.summary(d, hi)
            if s != ws:
                bad += 1
                check("R13/R26", f"fuzz r{rnd} summary as_of={d}", False, f"got {s} want {ws}")
                break
        g, w = brief(fields=FZ), model.rows(hi, hi)
        if g != w:
            bad += 1
            check("R14", f"fuzz r{rnd} current", False, f"got {g} want {w}")
        for (ad, kd), (wrows, wsum) in sorted(known_snap.items()):
            g = brief(f"&as_of={ad}&known={kd}", fields=FZ)
            if g != wrows or summ(f"as_of={ad}&known={kd}") != wsum:
                bad += 1
                check("R19", f"fuzz r{rnd} as_of={ad} known={kd} differs from what the service "
                      "itself showed then", False, f"now {g} then {wrows}")
                break
        check("R9-R19", f"fuzz round {rnd}: {len(log)} requests, days 0..{hi}, "
              f"{len(known_snap)} known reads", bad == 0, "")


FZ = ("deployment_id", "advisory_id", "version", "opened_day", "fix_by", "exploited",
      "overdue", "accepted_until")


def _band(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


class MomentModel:
    """Spec stage 4 'Exposures over time', for one package (libz, plain)."""

    def __init__(self, log, crit):
        self.crit = crit
        self.events = sorted(enumerate(log), key=lambda x: (x[1][0], x[0]))   # (day, order)
        self.acc = [(e[2], e[0], e[3]) for e in log if e[1] == "accept"]   # pair, from, until
        self.flags = {e[2]: e[3] for e in log if e[1] == "flag"}

    def _sev(self, aid, day):
        sev = None
        for _, e in self.events:
            if e[0] > day:
                break
            if e[2] == aid and e[1] == "adv":
                sev = e[3][1]
            if e[2] == aid and e[1] == "amend" and "severity" in e[3]:
                sev = e[3]["severity"]
        return sev

    def _until(self, pair, day):
        return max((u for p, f, u in self.acc if p == pair and f <= day <= u), default=None)

    def rows(self, day, hi):
        run, cov, held = {}, {}, {}
        for _, e in self.events:
            if e[0] > day:
                break
            kind = e[1]
            if kind == "scan":
                run[e[2]] = e[3].get("libz")
            elif kind == "adv":
                cov[e[2]] = e[3][0]
            elif kind == "amend" and "ranges" in e[3]:
                cov[e[2]] = e[3]["ranges"]
            elif kind == "withdraw":
                cov[e[2]] = None
            for dep in ("dp1", "dp2", "dp3"):
                for aid, rg in cov.items():
                    v = run.get(dep)
                    on = v is not None and rg is not None and lib.in_any(v, rg)
                    if on and (dep, aid) not in held:
                        held[(dep, aid)] = e[0]
                    elif not on:
                        held.pop((dep, aid), None)
        out = []
        for (dep, aid), opened in sorted(held.items()):
            sev = self._sev(aid, day)
            due = opened + _band(sev)
            until = self._until((dep, aid), day)
            ex = aid in self.flags and self.flags[aid] <= day
            out.append((dep, aid, run[dep], opened, due, ex, day > due and until is None, until))
        return out

    def summary(self, day, hi):
        rs = self.rows(day, hi)
        risk = 0
        for dep, aid, _, _, due, ex, ov, until in rs:
            if until is None:
                risk += self.crit[dep] * self._sev(aid, day) * (10 if ex else 1) * \
                    (5 if day > due else 1)
        return {"day": day, "open_exposures": len(rs), "overdue": sum(r[6] for r in rs),
                "exploited_open": sum(r[5] for r in rs), "risk": risk}


# ============================================================ latency under load (stage 4 reads)
def sec_load():
    """50 in flight: known/as_of reads, late scans, acceptances, amendments at a moderate
    volume (the full-volume world_4 quarter is played by loss4.py)."""
    rng = random.Random(77)
    deps = [(f"v{i:03d}", f"t{i % 20}", 1 + i % 5, [i % 7, (i + 3) % 7]) for i in range(300)]
    must(A.reset({"teams": [{"team_id": f"t{i}", "token": team_tok(f"t{i}")} for i in range(20)],
                  "deployments": [{"deployment_id": d, "team_id": t, "criticality": c,
                                   "windows": w} for d, t, c, w in deps],
                  "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}), 204)
    pk = [f"p{i:02d}" for i in range(100)]
    for p in pk:
        for v in range(1, 31):
            must(rel(p, f"{v}.0.0"))
    for i in range(600):
        p = pk[i % 100]
        lo = rng.randint(1, 20)
        must(adv(f"VA{i:03d}", p, [R(f"{lo}.0.0", f"{lo + rng.randint(1, 8)}.0.0")],
                 rng.randint(0, 100), 0))
    for day in range(0, 120):
        batch = rng.sample(deps, 300 if day == 0 else 10)
        bodies = []
        for d, *_ in batch:
            sd = day if rng.random() < 0.8 or day < 14 else day - rng.randint(1, 14)
            bodies.append((d, {"day": sd, "packages": [
                {"package": p, "version": f"{rng.randint(1, 30)}.0.0"} for p in rng.sample(pk, 30)]}))
        with ThreadPoolExecutor(10) as ex:
            res = list(ex.map(lambda x: A.post(f"/deployments/{x[0]}/scans", x[1], SCANNER), bodies))
        if any(r.status != 200 for r in res):
            check("R35", f"load scans day {day}", False, [r for r in res if r.status != 200][:1])
            return
        if day % 5 == 1:
            i = rng.randint(0, 599)
            amend(f"VA{i:03d}", {"day": day, "severity": rng.randint(0, 100)})
        if day % 11 == 2:
            withdraw(f"VA{rng.randint(0, 599):03d}", day)
        if day % 3 == 0:
            cur = A.get("/exposures?limit=20").json["exposures"]
            for e in cur[:3]:
                accept(e["deployment_id"], e["advisory_id"], day + 20, day)
        if day % 7 == 0 and day != 119:
            r = plan(day, 40)
            if r.status != 201:
                check("R35", f"load plan day {day}", False, r)
    lib.CURRENT[0] = "load-50"
    jobs = []
    H = 119
    for i in range(500):
        q = rng.randint(0, H)
        k = rng.randint(q, H)
        kind = i % 10
        if kind == 0:
            jobs.append(("GET", f"/exposures?as_of={q}&known={k}&limit=500", None, OPS))
        elif kind == 1:
            jobs.append(("GET", f"/summary?as_of={q}&known={k}", None, OPS))
        elif kind == 2:
            jobs.append(("GET", f"/summary?as_of={q}", None, OPS))
        elif kind == 3:
            jobs.append(("GET", f"/exposures?as_of={q}&limit=500", None, OPS))
        elif kind == 4:
            d = rng.choice(deps)
            jobs.append(("GET", f"/exposures?as_of={q}&known={k}&deployment_id={d[0]}", None,
                         team_tok(d[1])))
        elif kind == 5:
            d = rng.choice(deps)[0]
            jobs.append(("POST", f"/deployments/{d}/scans", {"day": H - rng.randint(0, 14),
                         "packages": [{"package": p, "version": f"{rng.randint(1, 30)}.0.0"}
                                      for p in rng.sample(pk, 30)]}, SCANNER))
        elif kind == 6:
            jobs.append(("GET", "/summary", None, OPS))
        elif kind == 7:
            jobs.append(("GET", f"/deployments/{rng.choice(deps)[0]}?as_of={q}", None, OPS))
        elif kind == 8:
            jobs.append(("POST", f"/advisories/VA{rng.randint(0, 599):03d}/amendments",
                         {"day": H, "severity": rng.randint(0, 100)}, FEED))
        else:
            jobs.append(("GET", "/exposures?limit=500", None, OPS))
    jobs.insert(250, ("POST", "/plans", {"day": H, "slots": 1000}, OPS))
    t0 = time.monotonic()
    with ThreadPoolExecutor(50) as ex:
        res = list(ex.map(lambda j: A.call(j[0], j[1], body=j[2], token=j[3]), jobs))
    wall = time.monotonic() - t0
    errs = [r for r in res if r.status not in (200, 201) and not
            (r.status == 409 and r.code == "withdrawn")]
    check("R35", f"load: {len(jobs)} mixed stage-4 requests at 50 in flight succeeded "
          f"(wall {wall:.1f}s)", not errs, errs[:2])
    slow = sorted(res, key=lambda r: -r.dt)[:5]
    print("load slowest:", [(round(r.dt, 3), r.method, r.path[:70], r.status) for r in slow])
    check("R35", "load: slowest reply under half of 1 s", slow[0].dt < 0.5,
          [(round(r.dt, 3), r.method, r.path) for r in slow])
    doc = A.call("GET", "/_test/export", limit=1.0)
    check("R35", f"export ({doc.dt:.2f}s, {len(doc.text) // 1024} KiB)", doc.status == 200, doc)
    r = A.call("POST", "/_test/import", raw=doc.text)
    check("R35", f"import of the stage-4 export ({r.dt:.2f}s) under half of 10 s",
          r.status == 204 and r.dt < 5.0, r)


SECTIONS = [("amend", sec_amend), ("flag", sec_flag), ("late", sec_late), ("known", sec_known),
            ("accept", sec_accept), ("plans", sec_plans), ("fuzz", sec_fuzz),
            ("transfer", sec_transfer), ("restart", sec_restart), ("load", sec_load)]


def main():
    global A, ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("--only")
    ap.add_argument("--skip", default="")
    ap.add_argument("--restart-cmd")
    ap.add_argument("--seed", type=int, default=4404)
    ap.add_argument("--rounds", type=int, default=10)
    ARGS = ap.parse_args()
    A = Api(ARGS.base)
    only = set(ARGS.only.split(",")) if ARGS.only else None
    skip = set(ARGS.skip.split(",")) if ARGS.skip else set()
    for name, fn in SECTIONS:
        if (only and name not in only) or name in skip:
            continue
        print(f"\n--- section {name}", flush=True)
        lib.CURRENT[0] = name
        try:
            fn()
        except Exception:  # noqa: BLE001
            check("CRASH", f"section {name} crashed", False, traceback.format_exc()[-1500:])
    sys.exit(lib.summary_line())


if __name__ == "__main__":
    main()

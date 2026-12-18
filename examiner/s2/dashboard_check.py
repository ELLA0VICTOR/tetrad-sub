#!/usr/bin/env python3
"""Examiner browser check of the stage-2 dashboard (N25-N32), Playwright + Chromium.

Usage (challenge .venv active): python dashboard_check.py BASE_URL [--shots DIR]
Seeds state through the API (resets the service), then drives /dashboard in a real browser:
pre-open, wrong token, team token, ops token, all five filter options, refresh keeping token
and filter, more than 50 exposures, exploited/overdue/open states, empty fleet, narrow screen,
and no request to any other host.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lib  # noqa: E402
from lib import FEED, OPS, SCANNER, Api, check, fleet, team_tok  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

R = lambda i, f: {"introduced": i, "fixed": f}  # noqa: E731
TID = lambda t: f'[data-testid="{t}"]'  # noqa: E731


def seed(A):
    deps = [(f"d{i:02d}", "ta" if i % 2 else "tb", 1 + i % 5, [0, 1, 2, 3, 4, 5, 6])
            for i in range(30)]
    assert A.reset(fleet(deps)).status == 204
    rels = [("wren", "libz", "1.0.0"), ("wren", "libz", "1.1.0"), ("heron", "libz", "2.0"),
            ("heron", "libz", "2.1"), ("crane", "libq", "1.0-1"), ("crane", "libq", "1.0-2"),
            ("plain", "libp", "3.0.0"), ("plain", "libp", "3.0.1")]
    for e, p, v in rels:
        assert A.post("/releases", {"ecosystem": e, "package": p, "version": v, "day": 0},
                      FEED).status == 201
    for i, (e, p, fixed, sev) in enumerate([("wren", "libz", "1.1.0", 95),
                                            ("heron", "libz", "2.1", 75),
                                            ("crane", "libq", "1.0-2", 50),
                                            ("plain", "libp", "3.0.1", 20)]):
        assert A.post("/advisories", {"advisory_id": f"A{i}", "ecosystem": e, "package": p,
                                      "ranges": [R(None, fixed)], "severity": sev,
                                      "likelihood": 10, "day": 0}, FEED).status == 201
    for i, (d, *_rest) in enumerate(deps):
        ents = [{"ecosystem": "wren", "package": "libz", "version": "1.0.0+b"},
                {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
                {"ecosystem": "plain", "package": "libp", "version": "3.0.0"}]
        if i % 3 == 0:
            ents.append({"ecosystem": "crane", "package": "libq", "version": "1.0-1"})
        assert A.post(f"/deployments/{d}/scans", {"day": 1, "packages": ents},
                      SCANNER).status == 200
    assert A.post("/advisories/A1/exploited", {"day": 2}, FEED).status == 200
    # day 9: A0 (sev 95, fix_by 8) overdue
    assert A.post("/plans", {"day": 9, "slots": 0}, OPS).status == 201


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("--shots", default="")
    a = ap.parse_args()
    A = Api(a.base)
    host = urlparse(a.base).netloc
    seed(A)
    summary = A.get("/summary").json
    allx = A.get("/exposures?limit=500").json["exposures"]
    check("N30", f"seed: {len(allx)} exposures (> 50 so the cap matters)", len(allx) > 50, len(allx))
    foreign, failed = [], []
    with sync_playwright() as pw:
        br = pw.chromium.launch()
        ctx = br.new_context(viewport={"width": 1280, "height": 900})
        page = ctx.new_page()
        page.on("request", lambda r: urlparse(r.url).netloc not in (host, "") and
                not r.url.startswith(("data:", "blob:", "about:")) and foreign.append(r.url))
        page.on("requestfailed", lambda r: failed.append(r.url))
        t0 = time.monotonic()
        resp = page.goto(a.base + "/dashboard", wait_until="networkidle")
        check("N25", f"GET /dashboard without token is 200 ({time.monotonic() - t0:.2f}s)",
              resp is not None and resp.status == 200, resp and resp.status)
        r = A.call("GET", "/dashboard")
        check("N25", "GET /dashboard needs no token (API call without Authorization)",
              r.status == 200 and "data-testid" in r.text or r.status == 200, r.status)
        for t in ("dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem"):
            check("N26/N29", f"{t} present", page.locator(TID(t)).count() == 1,
                  page.locator(TID(t)).count())

        def visible_fleet():
            out = []
            for t in ("summary-day", "summary-open-exposures", "summary-overdue",
                      "summary-exploited-open", "summary-risk"):
                loc = page.locator(TID(t))
                if loc.count() and loc.first.is_visible():
                    out.append(t)
            rows = page.locator('[data-testid^="exposure-"]')
            for i in range(rows.count()):
                if rows.nth(i).is_visible():
                    out.append(rows.nth(i).get_attribute("data-testid"))
                    break
            return out

        def err_visible():
            loc = page.locator(TID("dashboard-error"))
            return loc.count() > 0 and loc.first.is_visible() and loc.first.inner_text().strip() != ""

        check("N32", "before open: no summary-* / exposure-* visible", visible_fleet() == [],
              visible_fleet())
        check("N27", "before open: dashboard-error absent or hidden", not err_visible())
        if a.shots:
            page.screenshot(path=os.path.join(a.shots, "1-before-open.png"), full_page=True)

        def open_with(tok):
            page.fill(TID("dashboard-token"), tok)
            page.click(TID("dashboard-open"))
            page.wait_for_load_state("networkidle")
            time.sleep(0.4)

        for nm, tok in (("unknown token", "no-such-token"), ("team token", team_tok("ta")),
                        ("feed token", FEED), ("empty token", "")):
            open_with(tok)
            check("N27", f"{nm}: dashboard-error visible with a message", err_visible(),
                  page.locator(TID("dashboard-error")).count())
            check("N27/N32", f"{nm}: no part of the fleet shown", visible_fleet() == [],
                  visible_fleet())
        if a.shots:
            page.screenshot(path=os.path.join(a.shots, "2-error.png"), full_page=True)

        open_with(OPS)
        check("N27", "ops token: dashboard-error absent or hidden", not err_visible(),
              page.locator(TID("dashboard-error")).all_inner_texts())
        for k in ("day", "open_exposures", "overdue", "exploited_open", "risk"):
            t = "summary-" + k.replace("_", "-")
            loc = page.locator(TID(t))
            got = loc.first.inner_text().strip() if loc.count() else None
            check("N28", f"{t} shows {summary[k]} as plain decimal", got == str(summary[k]) and
                  loc.first.is_visible(), got)

        def rows_check(eco, label):
            q = "/exposures?limit=50" + (f"&ecosystem={eco}" if eco else "")
            want = A.get(q).json["exposures"]
            kids = page.evaluate(
                "() => { const c = document.querySelector('[data-testid=\"exposures\"]');"
                " return c ? Array.from(c.children).filter(e => e.offsetParent !== null ||"
                " getComputedStyle(e).display !== 'none').map(e => e.getAttribute('data-testid'))"
                " : null; }")
            wids = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in want]
            check("N30", f"{label}: exposures children = first {len(want)} of GET {q}, in order",
                  kids == wids, {"got": (kids or [])[:5], "n": len(kids or []),
                                 "want": wids[:5], "nw": len(wids)})
            bad = []
            for e in want:
                rid = f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                st = "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"
                exp = {"-package": f"{e['ecosystem']} {e['package']}", "-version": e["version"],
                       "-due": str(e["fix_by"]), "-state": st}
                for suf, w in exp.items():
                    loc = page.locator(TID(rid + suf))
                    g = loc.first.inner_text().strip() if loc.count() else None
                    if g != w:
                        bad.append((rid + suf, g, w))
            check("N31", f"{label}: every row's package/version/due/state correct", not bad, bad[:5])
            return want

        want = rows_check("", "all ecosystems")
        states = {("exploited" if e["exploited"] else "overdue" if e["overdue"] else "open")
                  for e in A.get("/exposures?limit=500").json["exposures"]}
        check("N31", f"seed covers states {sorted(states)}", states == {"exploited", "overdue",
                                                                        "open"}, states)
        opts = page.eval_on_selector(TID("exposures-ecosystem"),
                                     "s => s.tagName + '|' + Array.from(s.options).map(o => o.value).join(',')")
        tag, vals = opts.split("|")
        check("N29", "exposures-ecosystem is a select with values '', plain, wren, heron, crane",
              tag == "SELECT" and sorted(vals.split(",")) == sorted(["", "plain", "wren", "heron",
                                                                     "crane"]) and
              len(vals.split(",")) == 5, opts)
        for eco in ("wren", "heron", "crane", "plain", ""):
            page.select_option(TID("exposures-ecosystem"), eco)
            page.wait_for_load_state("networkidle")
            time.sleep(0.4)
            rows_check(eco, f"filter {eco or '(every)'}")
        if a.shots:
            page.screenshot(path=os.path.join(a.shots, "3-open.png"), full_page=True)
        # refresh keeps token and filter
        page.select_option(TID("exposures-ecosystem"), "crane")
        time.sleep(0.4)
        tokval = page.input_value(TID("dashboard-token"))
        A.post("/deployments/d00/scans", {"day": 10, "packages": [
            {"ecosystem": "crane", "package": "libq", "version": "1.0-2"}]}, SCANNER)
        A.post("/advisories/A2/exploited", {"day": 11}, FEED)
        page.click(TID("dashboard-refresh"))
        page.wait_for_load_state("networkidle")
        time.sleep(0.5)
        check("N26", "refresh keeps the token", page.input_value(TID("dashboard-token")) == tokval)
        check("N26", "refresh keeps the ecosystem filter",
              page.input_value(TID("exposures-ecosystem")) == "crane",
              page.input_value(TID("exposures-ecosystem")))
        s2 = A.get("/summary").json
        got = {k: page.locator(TID("summary-" + k.replace("_", "-"))).first.inner_text().strip()
               for k in s2}
        check("N26/N28", "refresh shows the new summary", got == {k: str(v) for k, v in s2.items()},
              (got, s2))
        rows_check("crane", "after refresh (crane)")
        # narrow screen
        page.set_viewport_size({"width": 360, "height": 740})
        time.sleep(0.3)
        vis = all(page.locator(TID(t)).first.is_visible() for t in
                  ("dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem",
                   "summary-risk"))
        sw = page.evaluate("() => document.documentElement.scrollWidth")
        check("UI", f"narrow 360px: controls and summary visible (scrollWidth {sw})", vis, vis)
        if a.shots:
            page.screenshot(path=os.path.join(a.shots, "4-narrow.png"), full_page=True)
        page.set_viewport_size({"width": 1280, "height": 900})
        # wrong token after a success hides the fleet
        open_with("wrong-again")
        check("N27", "wrong token after a success: error visible", err_visible())
        check("N27", "wrong token after a success: no fleet visible", visible_fleet() == [],
              visible_fleet())
        # empty fleet
        A.reset(fleet())
        open_with(OPS)
        kids = page.evaluate("() => { const c = document.querySelector('[data-testid=\"exposures\"]');"
                             " return c ? Array.from(c.children).filter(e => e.getAttribute("
                             "'data-testid')?.startsWith('exposure-')).length : -1; }")
        check("N30", "empty fleet: exposures container has no rows", kids == 0, kids)
        check("N28", "empty fleet: summary-open-exposures shows 0",
              page.locator(TID("summary-open-exposures")).first.inner_text().strip() == "0")
        check("N27", "empty fleet with ops token: no error", not err_visible())
        if a.shots:
            page.screenshot(path=os.path.join(a.shots, "5-empty.png"), full_page=True)
        br.close()
    check("N25", "the page loads nothing from any other host", not foreign, foreign[:5])
    check("N25", "no failed requests", not failed, failed[:5])
    raise SystemExit(lib.summary_line())


if __name__ == "__main__":
    main()

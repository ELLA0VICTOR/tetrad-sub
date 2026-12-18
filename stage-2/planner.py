"""Patch plans over the fleet's reported state."""

from bisect import bisect_left
from collections import defaultdict
from itertools import accumulate
from os import getenv

from versions import parse


class _Releases:
    """An ecosystem-ordered release index, with yanked targets masked out."""

    def __init__(self, package, values, yanked):
        self.ecosystem, name = package
        ordered = sorted((parse(self.ecosystem, value), value) for value in values)
        self.keys = [key for key, _ in ordered]
        self.texts = [text for _, text in ordered]
        self.positions = {text: index for index, text in enumerate(self.texts)}
        self.all = (1 << len(ordered)) - 1
        self.available = self.all
        for index, text in enumerate(self.texts):
            if (self.ecosystem, name, text) in yanked:
                self.available ^= 1 << index

    def position(self, text):
        index = self.positions.get(text)
        if index is None:
            index = bisect_left(self.keys, parse(self.ecosystem, text))
            self.positions[text] = index
        return index

    def spans(self, advisory):
        """Convert ranges to disjoint half-open spans of release indices."""
        spans = []
        for bounds in advisory["ranges"]:
            introduced, fixed = bounds["introduced"], bounds["fixed"]
            start = 0 if introduced is None else bisect_left(self.keys, parse(self.ecosystem, introduced))
            end = len(self.keys) if fixed is None else bisect_left(self.keys, parse(self.ecosystem, fixed))
            if start < end:
                spans.append((start, end))
        merged = []
        for start, end in sorted(spans):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        return merged


def _eligible(day, deployments, frozen):
    return {name: deployment for name, deployment in deployments.items()
            if name not in frozen and day % 7 in deployment["windows"]}


def _package(row):
    return row["ecosystem"], row["package"]


def _upgrade(deployment_id, package, target):
    return {"deployment_id": deployment_id, "ecosystem": package[0],
            "package": package[1], "version": target}


def _lowest_index(mask):
    return (mask & -mask).bit_length() - 1


def make_reference_plan(day, slots, deployments, releases, advisories, exposures, *,
                        yanked=(), frozen=()):
    """The stage-2 starting policy, including the walk after all slots are in use."""
    if not slots or not exposures:
        return []
    eligible = _eligible(day, deployments, frozen)
    if not eligible:
        return []

    books = {package: _Releases(package, values, yanked) for package, values in releases.items()}
    by_advisory = {}
    for advisory_id, advisory in advisories.items():
        package = _package(advisory)
        book = books.get(package)
        if book is None:
            continue
        safe = book.available
        for start, end in book.spans(advisory):
            safe &= ~(((1 << (end - start)) - 1) << start)
        exploited = advisory["exploited_day"]
        severity = advisory["severity"] * (10 if exploited is not None and exploited <= day else 1)
        by_advisory[advisory_id] = (package, safe, severity)

    ranked = []
    for exposure in exposures:
        deployment_id = exposure["deployment_id"]
        deployment = eligible.get(deployment_id)
        if deployment is None:
            continue
        advisory_id = exposure["advisory_id"]
        package, safe, severity = by_advisory[advisory_id]
        running = books[package].position(exposure["version"])
        candidates = safe & (-2 << running)
        if candidates:
            weight = deployment["criticality"] * severity * (5 if day > exposure["fix_by"] else 1)
            ranked.append((-weight, deployment_id, advisory_id, package, candidates))
    ranked.sort()

    upgrades = []
    upgraded = set()
    paid = defaultdict(int)
    spent = 0
    for _, deployment, _, package, candidates in ranked:
        installation = deployment, package
        if installation in upgraded:
            continue
        plain = package[0] == "plain"
        if spent == slots:
            candidates = 0 if plain else candidates & paid[package]
            if not candidates:
                continue
        target = _lowest_index(candidates)
        if plain:
            spent += 1
        elif not paid[package] & (1 << target):
            paid[package] |= 1 << target
            spent += 1
        upgrades.append(_upgrade(deployment, package, books[package].texts[target]))
        upgraded.add(installation)
    return upgrades


def make_plan(day, slots, deployments, releases, advisories, exposures, *, yanked=(), frozen=()):
    return make_reference_plan(day, slots, deployments, releases, advisories, exposures,
                               yanked=yanked, frozen=frozen)

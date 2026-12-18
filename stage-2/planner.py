"""Patch plans over the fleet's reported state."""

from bisect import bisect_left
from collections import defaultdict
from functools import lru_cache
from itertools import accumulate
from os import getenv

from versions import parse


# Release, range and scan spellings are reused across plans. Only immutable keys are cached.
_version_key = lru_cache(maxsize=32768)(parse)


class _Releases:
    """An ecosystem-ordered release index, with yanked targets masked out."""

    def __init__(self, package, values, yanked):
        self.ecosystem, name = package
        ordered = sorted((_version_key(self.ecosystem, value), value) for value in values)
        self.keys = [key for key, _ in ordered]
        self.texts = [text for _, text in ordered]
        self.positions = {text: index for index, text in enumerate(self.texts)}
        self.available = (1 << len(ordered)) - 1
        if yanked:
            for index, text in enumerate(self.texts):
                if (self.ecosystem, name, text) in yanked:
                    self.available ^= 1 << index

    def position(self, text):
        index = self.positions.get(text)
        if index is None:
            index = bisect_left(self.keys, _version_key(self.ecosystem, text))
            self.positions[text] = index
        return index

    def spans(self, advisory):
        """Convert ranges to disjoint half-open spans of release indices."""
        spans = []
        for bounds in advisory["ranges"]:
            introduced, fixed = bounds["introduced"], bounds["fixed"]
            start = 0 if introduced is None else self.position(introduced)
            end = len(self.keys) if fixed is None else self.position(fixed)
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


def _reference_choices(day, deadlines, available, running, criticalities):
    """Find each installation's earliest exposure with a feasible closing target."""
    by_package = defaultdict(list)
    for advisory, (package, safe, latest, severity) in available.items():
        by_package[package].append((severity, advisory, safe, latest))
    for options in by_package.values():
        options.sort(reverse=True)

    choices = []
    for deployment, packages in running.items():
        fix_by = deadlines[deployment]
        if not fix_by:
            continue
        criticality = criticalities[deployment]
        for package, position in packages.items():
            best_weight = -1
            best_id = ""
            best_targets = 0
            for severity, advisory, safe, latest in by_package[package]:
                if 5 * severity < best_weight:
                    break
                deadline = fix_by.get(advisory)
                if deadline is None or position >= latest:
                    continue
                weight = severity * (5 if day > deadline else 1)
                if weight > best_weight or (weight == best_weight and advisory < best_id):
                    best_weight = weight
                    best_id = advisory
                    best_targets = safe
            if best_targets:
                choices.append((-best_weight * criticality, deployment, best_id,
                                package, best_targets, position))
    choices.sort()
    return choices


def make_reference_plan(day, slots, deployments, releases, advisories, exposures, *,
                        yanked=(), frozen=()):
    """The stage-2 starting policy, including the walk after all slots are in use."""
    if not slots or not exposures:
        return []
    eligible = _eligible(day, deployments, frozen)
    if not eligible:
        return []

    packages = {_package(advisory) for advisory in advisories.values()}
    books = {package: _Releases(package, values, yanked)
             for package, values in releases.items() if package in packages}
    available = {}
    for advisory_id, advisory in advisories.items():
        package = _package(advisory)
        book = books.get(package)
        if book is None:
            continue
        safe = book.available
        for start, end in book.spans(advisory):
            safe &= ~(((1 << (end - start)) - 1) << start)
        if safe:
            exploited = advisory["exploited_day"]
            weight = advisory["severity"] * (10 if exploited is not None and exploited <= day else 1)
            available[advisory_id] = (package, safe, safe.bit_length() - 1, weight)
    running = {
        name: {package: books[package].position(version)
               for package, version in deployment["packages"].items() if package in books}
        for name, deployment in eligible.items()
    }
    criticalities = {name: deployment["criticality"] for name, deployment in eligible.items()}

    deadlines = {name: {} for name in running}
    for exposure in exposures:
        fix_by = deadlines.get(exposure["deployment_id"])
        if fix_by is not None:
            fix_by[exposure["advisory_id"]] = exposure["fix_by"]

    upgrades = []
    paid = defaultdict(int)
    spent = 0
    # Until the budget fills, the first viable row for an installation always fits.
    choices = _reference_choices(day, deadlines, available, running, criticalities)
    for stop, (_, deployment, _, package, safe, position) in enumerate(choices):
        target = _lowest_index(safe & (-2 << position))
        if package[0] == "plain":
            spent += 1
        elif not paid[package] & (1 << target):
            paid[package] |= 1 << target
            spent += 1
        upgrades.append(_upgrade(deployment, package, books[package].texts[target]))
        if spent == slots:
            break
    else:
        return upgrades

    # Revisit exposures only when this installation's first row did not close
    # at a paid target and the package has a paid target newer than it runs.
    reused = []
    retry = defaultdict(dict)
    for weight, deployment, advisory, package, safe, position in choices[stop + 1:]:
        newer = paid.get(package, 0) & (-2 << position)
        closing = newer & safe
        if closing:
            reused.append((weight, deployment, advisory, package, closing, position))
        elif newer:
            retry[deployment][package] = position
    if retry:
        shared = {}
        for advisory, (package, safe, _, weight) in available.items():
            safe &= paid.get(package, 0)
            if safe:
                shared[advisory] = (package, safe, safe.bit_length() - 1, weight)
        reused.extend(_reference_choices(day, deadlines, shared, retry, criticalities))
        reused.sort()
    upgrades.extend(
        _upgrade(deployment, package, books[package].texts[_lowest_index(safe & (-2 << position))])
        for _, deployment, _, package, safe, position in reused
    )
    return upgrades


def _projected_weight(advisory, day):
    exploited = advisory["exploited_day"]
    # Exploitation flags get full weight. Likelihood gives unflagged risk a smaller premium.
    factor = 10000 if exploited is not None and exploited <= day else 1000 + 3 * advisory["likelihood"]
    severity = advisory["severity"]
    days_to_fix = next(days for floor, days in ((90, 7), (70, 30), (40, 90), (0, 180))
                       if severity >= floor)
    # Publication gives the earliest possible deadline. Spread its premium over seven days
    # and discount it because a deployment may have opened its exposure later.
    earliest_due = advisory["published_day"] + days_to_fix
    overdue_days = min(7, max(0, day + 6 - earliest_due))
    return severity * factor * (7 + 2 * overdue_days)


class _PackageRisk:
    """Index closing targets by projected risk for every possible running version."""

    def __init__(self, day, book, advisories):
        count = len(book.keys)
        cost_changes = [0] * (count + 1)
        all_spans = []
        for advisory in advisories:
            spans = book.spans(advisory)
            all_spans.append(spans)
            cost = _projected_weight(advisory, day)
            for start, end in spans:
                cost_changes[start] += cost
                cost_changes[end] -= cost

        costs = list(accumulate(cost_changes))
        # Bit order is risk order, with newer versions first among equal risks.
        ranked = sorted(range(count), key=lambda i: (costs[i], -i))
        rank_bits = [0] * count
        for rank, index in enumerate(ranked):
            rank_bits[index] = 1 << rank
        prefix = list(accumulate(rank_bits, int.__or__, initial=0))
        all_releases = prefix[-1]
        available = all_releases
        if book.available != all_releases:
            available = 0
            for index, bit in enumerate(rank_bits):
                if book.available & (1 << index):
                    available |= bit

        # Each affected span contributes this advisory's safe versions to all of its
        # running versions. A segment tree applies those range updates in logarithmic time.
        closers = [0] * (2 * count)
        for spans in all_spans:
            covered = 0
            for start, end in spans:
                covered |= prefix[end] ^ prefix[start]
            safe = available & ~covered
            if safe:
                for start, end in spans:
                    _add_closers(closers, count + start, count + end, safe)

        for index in range(2, 2 * count):
            closers[index] |= closers[index // 2]
        self.targets = []
        for running in range(count):
            allowed = closers[count + running] & (all_releases ^ prefix[running + 1])
            if allowed:
                target = ranked[_lowest_index(allowed)]
                self.targets.append((book.texts[target], costs[running] - costs[target]))
            else:
                self.targets.append(None)


def _add_closers(tree, start, end, safe):
    while start < end:
        if start % 2:
            tree[start] |= safe
            start += 1
        if end % 2:
            end -= 1
            tree[end] |= safe
        start //= 2
        end //= 2


def _make_risk_plan(day, slots, deployments, releases, advisories, exposures, yanked, frozen):
    if not slots or not exposures:
        return []
    eligible = _eligible(day, deployments, frozen)
    if not eligible:
        return []

    by_package = defaultdict(list)
    for advisory in advisories.values():
        by_package[_package(advisory)].append(advisory)
    indexes = {}
    groups = defaultdict(list)
    for deployment_id, deployment in eligible.items():
        next_window = min((window - day) % 7 or 7 for window in deployment["windows"])
        for package, installed in deployment["packages"].items():
            index = indexes.get(package)
            if index is None:
                package_advisories = by_package.get(package)
                if not package_advisories:
                    continue
                book = _Releases(package, releases[package], yanked)
                index = indexes[package] = (book, _PackageRisk(day, book, package_advisories).targets)
            book, targets = index
            choice = targets[book.position(installed)]
            if choice is None:
                continue
            target, base_gain = choice
            gain = base_gain * deployment["criticality"]
            # A longer wait until the next maintenance window makes this slot more valuable.
            if gain > 0:
                gain *= 3 + next_window
            slot = (package, target, deployment_id if package[0] == "plain" else "")
            groups[slot].append((deployment_id, gain))

    # Each installation appears in one group. A selected non-plain slot can patch
    # every profitable installation in its group without consuming another slot.
    ranked = sorted(
        groups, key=lambda slot: (
            -sum(gain for _, gain in groups[slot] if gain > 0),
            -max(gain for _, gain in groups[slot]),
            slot,
        )
    )
    take_all = len(ranked) < slots
    upgrades = []
    for slot in ranked[:slots]:
        package, target, _ = slot
        group = groups[slot]
        installations = group if take_all else [(name, gain) for name, gain in group if gain >= 0]
        if not installations:
            # A closing upgrade may be required even when it raises projected risk.
            installations = [min(group, key=lambda item: (-item[1], item[0]))]
        upgrades.extend(_upgrade(name, package, target) for name, _ in sorted(installations))
    return upgrades


def make_plan(day, slots, deployments, releases, advisories, exposures, *, yanked=(), frozen=()):
    """Select the improved policy by default, or the literal starting policy by configuration."""
    if getenv("EXPOSURE_PLANNER") == "reference":
        return make_reference_plan(day, slots, deployments, releases, advisories, exposures,
                                   yanked=yanked, frozen=frozen)
    return _make_risk_plan(day, slots, deployments, releases, advisories, exposures, yanked, frozen)

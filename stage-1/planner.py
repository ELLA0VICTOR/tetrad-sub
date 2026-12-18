"""Deterministic stage 1 patch planning over the service's reported state."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from itertools import accumulate


def _version(text):
    return tuple(map(int, text.split(".")))


def _release_index(releases):
    versions = {}
    numbers = {}
    positions = {}
    for package, values in releases.items():
        ordered = sorted((_version(value), value) for value in values)
        versions[package] = [value for _, value in ordered]
        numbers[package] = [number for number, _ in ordered]
        positions[package] = {value: index for index, value in enumerate(versions[package])}
    return versions, numbers, positions


def _release_ranges(advisory, versions):
    """Convert ranges to disjoint half-open spans of release indices."""
    spans = []
    for bounds in advisory["ranges"]:
        introduced, fixed = bounds["introduced"], bounds["fixed"]
        start = 0 if introduced is None else bisect_left(versions, _version(introduced))
        end = len(versions) if fixed is None else bisect_left(versions, _version(fixed))
        if start < end:
            spans.append((start, end))
    merged = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _upgrade(deployment_id, package, target):
    return {"deployment_id": deployment_id, "package": package, "version": target}


def make_reference_plan(day, slots, deployments, releases, advisories, exposures):
    """The §14 starting policy, with weight and both string tie-breaks exactly as specified."""
    if not slots:
        return []

    versions, numbers, positions = _release_index(releases)
    eligible = {name: deployment["criticality"] for name, deployment in deployments.items()
                if day % 7 in deployment["windows"]}
    by_advisory = {}
    for advisory_id, advisory in advisories.items():
        package = advisory["package"]
        if package not in versions:
            continue
        spans = _release_ranges(advisory, numbers[package])
        exploited_day = advisory["exploited_day"]
        exploited = exploited_day is not None and exploited_day <= day
        by_advisory[advisory_id] = (tuple(start for start, _ in spans),
                                    tuple(end for _, end in spans),
                                    advisory["severity"] * (10 if exploited else 1),
                                    positions[package], versions[package])

    best = {name: {} for name in eligible}
    for exposure in exposures:
        deployment_id = exposure["deployment_id"]
        criticality = eligible.get(deployment_id)
        if criticality is None:
            continue
        advisory_id = exposure["advisory_id"]
        starts, ends, severity, indices, targets = by_advisory[advisory_id]
        running = indices[exposure["version"]]
        # An open exposure is inside a covered span. Its first closer follows that span.
        target = ends[bisect_right(starts, running) - 1]
        if target == len(targets):
            continue
        package = exposure["package"]
        weight = criticality * severity * (5 if day > exposure["fix_by"] else 1)
        choice = (-weight, advisory_id, targets[target])
        previous = best[deployment_id].get(package)
        if previous is None or choice < previous:
            best[deployment_id][package] = choice

    ordered = sorted((weight, deployment_id, advisory_id, package, target)
                     for deployment_id, packages in best.items()
                     for package, (weight, advisory_id, target) in packages.items())
    return [_upgrade(deployment_id, package, target)
            for _, deployment_id, _, package, target in ordered[:slots]]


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

    def __init__(self, day, versions, advisories):
        count = len(versions)
        cost_changes = [0] * (count + 1)
        all_spans = []
        for advisory in advisories:
            spans = _release_ranges(advisory, versions)
            all_spans.append(spans)
            cost = _projected_weight(advisory, day)
            for start, end in spans:
                cost_changes[start] += cost
                cost_changes[end] -= cost

        self.costs = list(accumulate(cost_changes))
        # Bit order is risk order, with newer versions first among equal risks.
        ranked = sorted(range(count), key=lambda i: (self.costs[i], -i))
        rank_bits = [0] * count
        for rank, index in enumerate(ranked):
            rank_bits[index] = 1 << rank
        prefix = list(accumulate(rank_bits, int.__or__, initial=0))
        all_releases = prefix[-1]

        # Each affected span contributes this advisory's safe versions to all of its
        # running versions. A segment tree applies those range updates in logarithmic time.
        closers = [0] * (2 * count)
        for spans in all_spans:
            covered = 0
            for start, end in spans:
                covered |= prefix[end] ^ prefix[start]
            safe = all_releases ^ covered
            if safe:
                for start, end in spans:
                    _add_closers(closers, count + start, count + end, safe)

        for index in range(2, 2 * count):
            closers[index] |= closers[index // 2]
        self.targets = []
        for running in range(count):
            allowed = closers[count + running] & (all_releases ^ prefix[running + 1])
            self.targets.append(ranked[(allowed & -allowed).bit_length() - 1] if allowed else None)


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


def make_plan(day: int, slots: int, deployments: dict, releases: dict,
              advisories: dict, exposures: list) -> list[dict]:
    if not slots or not exposures:
        return []

    versions, numbers, positions = _release_index(releases)
    by_package = defaultdict(list)
    for advisory in advisories.values():
        by_package[advisory["package"]].append(advisory)

    risks = {}
    ranked = []
    # Under the service contract, a running version and the published ranges determine
    # exactly which exposures are open. Evaluate each scanned package once per deployment.
    for deployment_id, deployment in deployments.items():
        windows = deployment["windows"]
        if day % 7 not in windows:
            continue
        next_window = min((window - day) % 7 or 7 for window in windows)
        criticality = deployment["criticality"]
        for package, installed in deployment["packages"].items():
            if package not in by_package:
                continue
            risk = risks.get(package)
            if risk is None:
                risk = risks[package] = _PackageRisk(day, numbers[package], by_package[package])
            running = positions[package][installed]
            target = risk.targets[running]
            if target is None:
                continue
            gain = (risk.costs[running] - risk.costs[target]) * criticality
            if gain > 0:
                gain *= 3 + next_window
            ranked.append((-gain, deployment_id, package, versions[package][target]))
    ranked.sort()
    return [_upgrade(deployment_id, package, target)
            for _, deployment_id, package, target in ranked[:slots]]

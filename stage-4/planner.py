"""Patch plans over the fleet's reported state."""

from bisect import bisect_left
from collections import defaultdict
from functools import lru_cache
from heapq import heapify, heappop, heappush, merge
from itertools import accumulate
from os import getenv

from versions import parse


# Release, range and scan spellings are reused across plans. Only immutable keys are cached.
_version_key = lru_cache(maxsize=32768)(parse)


@lru_cache(maxsize=512)
def _release_order(ecosystem, values):
    ordered = sorted((_version_key(ecosystem, value), value) for value in values)
    keys = tuple(key for key, _ in ordered)
    texts = tuple(text for _, text in ordered)
    return keys, texts, {text: index for index, text in enumerate(texts)}


class _Releases:
    """An ecosystem-ordered release index, with yanked targets masked out."""

    def __init__(self, package, values, yanked):
        self.ecosystem, name = package
        self.keys, self.texts, positions = _release_order(self.ecosystem, tuple(values))
        self.positions = positions.copy()
        self.available = (1 << len(self.keys)) - 1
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


def _exposure_deadlines(exposures):
    """Read unaccepted exposure rows or the already-filtered worker snapshot."""
    if isinstance(exposures, dict):
        for deployment, deadlines in exposures.items():
            for advisory, deadline in deadlines.items():
                yield deployment, advisory, deadline
    else:
        for row in exposures:
            if row.get("accepted_until") is None:
                yield row["deployment_id"], row["advisory_id"], row["fix_by"]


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


def _independent_reference_plan(day, slots, deployments, releases, advisories, exposures, *,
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
    for deployment, advisory, deadline in _exposure_deadlines(exposures):
        fix_by = deadlines.get(deployment)
        if fix_by is not None:
            fix_by[advisory] = deadline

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


def _risk_from_spans(day, count, indexed):
    cost_changes = [0] * (count + 1)
    for spans, advisory in indexed:
        cost = _projected_weight(advisory, day)
        for start, end in spans:
            cost_changes[start] += cost
            cost_changes[end] -= cost
    return list(accumulate(cost_changes))


def _indices(mask):
    while mask:
        bit = mask & -mask
        yield bit.bit_length() - 1
        mask ^= bit


def _span(start, end):
    return (1 << end) - (1 << start)


class _Installation:
    def __init__(self, context, name, deployment):
        self.context = context
        self.name = name
        self.running = {package: context.books[package].position(version)
                        for package, version in deployment["packages"].items()}
        self.newer = {package: context.books[package].available & (-2 << position)
                      for package, position in self.running.items()}
        self.current = self.running.copy()
        self.versions = {package: 1 << position for package, position in self.running.items()}
        self.closing = {}
        self.changed = {}
        self.single_masks = {}
        self.components = {}
        self.active = defaultdict(dict)
        self.has_requirements = {}
        for package, position in self.running.items():
            if package in context.needs_by_package:
                self.has_requirements[package] = context.required_releases[package]
                for required, wanted in context.needs_by_package[package][position]:
                    self.active[required][package] = wanted

    def single_targets(self, package):
        cached = self.single_masks.get(package)
        if cached is not None:
            return cached
        targets = self.newer[package]
        closing = self.closing.get(package)
        if closing is not None:
            targets &= closing
        incoming = self.active.get(package)
        if incoming:
            for wanted in incoming.values():
                targets &= wanted
        constrained = targets & self.has_requirements.get(package, 0)
        if constrained:
            needs = self.context.needs_by_package[package]
            running = self.versions.get
            while constrained:
                bit = constrained & -constrained
                constrained ^= bit
                for required, wanted in needs[bit.bit_length() - 1]:
                    if not wanted & running(required, 0):
                        targets ^= bit
                        break
        self.single_masks[package] = targets
        return targets

    def permits_single(self, package, position):
        """Recheck a previously valid candidate after other packages have moved."""
        bit = 1 << position
        cached = self.single_masks.get(package)
        if cached is not None:
            return bool(cached & bit)
        incoming = self.active.get(package)
        if incoming and not all(wanted & bit for wanted in incoming.values()):
            return False
        needs = self.context.needs_by_package.get(package)
        return needs is None or all(wanted & self.versions.get(required, 0)
                                    for required, wanted in needs[position])

    def best_single(self, package, targets, ranked):
        """Find the first safe choice in risk order without building the full target mask."""
        incoming = self.active.get(package)
        if incoming:
            for wanted in incoming.values():
                targets &= wanted
        if targets:
            needs = self.context.needs_by_package.get(package)
            running = self.versions.get
            for position, bit in ranked:
                if targets & bit and (needs is None or all(wanted & running(dep, 0)
                                                           for dep, wanted in needs[position])):
                    return position
        # The proposal walk supplies every closing target. Its failure remains
        # valid until a neighboring package changes, as with an ordinary mask.
        self.single_masks[package] = 0
        return None

    def broken(self, extra):
        """Only edges incident to extra upgrades can break an already legal plan."""
        holders = set(extra)
        for package in extra:
            incoming = self.active.get(package)
            if incoming:
                holders.update(incoming)
        for holder in sorted(holders):
            position = extra.get(holder)
            if position is None:
                # A holder outside the bundle matters only for its edges into it.
                for required, wanted in self.context.needs_by_package[holder][self.current[holder]]:
                    target = extra.get(required)
                    if target is not None and not wanted & (1 << target):
                        return holder, required, wanted
            else:
                needs = self.context.needs_by_package.get(holder)
                if needs is not None:
                    for required, wanted in needs[position]:
                        target = extra.get(required)
                        running = self.versions.get(required, 0) if target is None else 1 << target
                        if not wanted & running:
                            return holder, required, wanted
        return None

    def move(self, package, position):
        old = self.current[package]
        self.current[package] = position
        self.versions[package] = 1 << position
        self.changed[package] = position
        cache = self.single_masks
        holders = self.context.incoming.get(package)
        if cache and holders:
            for holder in cache.keys() & holders:
                cache.pop(holder)
        needs = self.context.needs_by_package.get(package)
        if needs is not None:
            for required, _ in needs[old]:
                self.active[required].pop(package)
                cache.pop(required, None)
            for required, wanted in needs[position]:
                self.active[required][package] = wanted
                cache.pop(required, None)

    def component(self, package):
        if package in self.components:
            return self.components[package]
        seen = {package}
        pending = [package]
        while pending:
            neighbors = self.context.neighbors.get(pending.pop())
            if not neighbors:
                continue
            for dep in neighbors.intersection(self.running).difference(seen):
                seen.add(dep)
                pending.append(dep)
            # Large installation components are unlikely to share an identical
            # version assignment. Solve them directly without a shared cache key.
            if len(seen) > 8:
                self.components.update(dict.fromkeys(seen))
                return None
        found = tuple(sorted(seen))
        for dep in found:
            self.components[dep] = found
        return found

    def smallest_set(self, package, targets, *, max_moves=None, max_states=None):
        """Find a minimum-cardinality legal extension that closes the exposure."""
        component = self.component(package)
        if component is not None and len(component) == 1:
            return None
        budget = self.context.slots - self.context.spent
        cache = self.context.bundle_cache
        signature = None
        if component is not None:
            signature = (
                package, targets, budget, max_moves, max_states,
                tuple((dep, self.running[dep], self.changed.get(dep), self.context.paid[dep])
                      for dep in component),
            )
            if signature in cache:
                return cache[signature]
        best = None
        visited = set()
        extra = {}

        def search(package, position, remaining):
            nonlocal best
            extra[package] = position
            key = frozenset(extra.items())
            if key not in visited and (best is None or len(extra) < len(best)):
                visited.add(key)
                problem = self.broken(extra)
                if problem is None:
                    best = extra.copy()
                elif max_moves is None or len(extra) < max_moves:
                    holder, required, wanted = problem
                    # Repair a broken edge by moving its target into range or
                    # replacing the source release that declares the edge.
                    for endpoint, allowed in ((required, wanted), (holder, -1)):
                        if endpoint in self.current and endpoint not in extra and endpoint not in self.changed:
                            options = self.context.affordable(endpoint, self.newer[endpoint], remaining)
                            for target in _indices(options & allowed):
                                if max_states is not None and len(visited) >= max_states:
                                    break
                                search(endpoint, target, remaining - self.context.cost(endpoint, target))
                                if best is not None and len(best) <= len(extra) + 1:
                                    break
            del extra[package]

        for position in _indices(self.context.affordable(package, targets, budget)):
            if max_states is not None and len(visited) >= max_states:
                break
            search(package, position, budget - self.context.cost(package, position))
            if best is not None and len(best) <= 2:
                # The preceding singleton walk established that one move is impossible.
                break
        if signature is not None and len(cache) < 4096:
            cache[signature] = best
        return best


@lru_cache(maxsize=4)
def _requirement_index(ordered_releases, declared_requirements):
    """Compile ranges against the releases' stable version indices."""
    books = dict(ordered_releases)
    needs_by_package = {}
    required_releases = {}
    incoming = defaultdict(set)
    neighbors = defaultdict(set)
    for holder, declarations in declared_requirements:
        versions = books.get(holder)
        if versions is None:
            continue
        declared = dict(declarations)
        compiled = [()] * len(versions)
        required = 0
        for index, key in enumerate(versions):
            needs = []
            for dep, lower, upper in declared.get(key, ()):
                targets = books.get(dep, ())
                start = 0 if lower is None else bisect_left(targets, lower)
                end = len(targets) if upper is None else bisect_left(targets, upper)
                needs.append((dep, _span(start, end)))
                incoming[dep].add(holder)
                neighbors[holder].add(dep)
                neighbors[dep].add(holder)
            if needs:
                compiled[index] = needs
                required |= 1 << index
        if required:
            needs_by_package[holder] = compiled
            required_releases[holder] = required
    return needs_by_package, required_releases, incoming, neighbors


class _DependencyPlans:
    def __init__(self, day, slots, deployments, releases, advisories, exposures,
                 yanked, frozen, requirements):
        self.day = day
        self.slots = slots
        self.spent = 0
        self.paid = defaultdict(int)
        self.upgrades = []
        self.bundle_cache = {}
        self.books = {package: _Releases(package, values, yanked)
                      for package, values in releases.items()}
        ordered_releases = tuple((package, book.keys) for package, book in self.books.items())
        declared = tuple((package, tuple(versions.items())) for package, versions in requirements.items())
        self.needs_by_package, self.required_releases, self.incoming, self.neighbors = _requirement_index(
            ordered_releases, declared,
        )

        eligible = _eligible(day, deployments, frozen)
        self.horizon = {
            name: row["criticality"] * (3 + min((window - day) % 7 or 7 for window in row["windows"]))
            for name, row in eligible.items()
        }
        self.installations = {name: _Installation(self, name, row) for name, row in eligible.items()}
        self.criticalities = {name: row["criticality"] for name, row in eligible.items()}
        self.exposures = exposures
        self.safe = {}
        self.advisory_spans = defaultdict(list)
        for advisory, row in advisories.items():
            package = _package(row)
            book = self.books.get(package)
            if book is None:
                continue
            targets = book.available
            spans = book.spans(row)
            self.advisory_spans[package].append((spans, row))
            for start, end in spans:
                targets &= ~_span(start, end)
            if targets:
                exploited = row["exploited_day"]
                weight = row["severity"] * (10 if exploited is not None and exploited <= day else 1)
                self.safe[advisory] = package, targets, targets.bit_length() - 1, weight

    def index_closing_targets(self):
        if isinstance(self.exposures, dict):
            exposures = self.exposures
        else:
            exposures = defaultdict(set)
            for name, advisory, _ in _exposure_deadlines(self.exposures):
                exposures[name].add(advisory)

        by_advisory_set = {}
        for name, install in self.installations.items():
            advisory_ids = frozenset(exposures.get(name, ()))
            masks = by_advisory_set.get(advisory_ids)
            if masks is None:
                masks = {}
                for advisory in advisory_ids:
                    closer = self.safe.get(advisory)
                    if closer is not None:
                        package, targets, _, _ = closer
                        masks[package] = masks.get(package, 0) | targets
                by_advisory_set[advisory_ids] = masks
            install.closing = {package: newer for package, options in masks.items()
                               if (newer := options & install.newer[package])}

    def ranked_exposures(self):
        self.rows = []
        if isinstance(self.exposures, dict):
            exposures = self.exposures
        else:
            exposures = defaultdict(dict)
            for name, advisory, deadline in _exposure_deadlines(self.exposures):
                exposures[name][advisory] = deadline
        for name, install in self.installations.items():
            criticality = self.criticalities[name]
            for advisory, deadline in exposures.get(name, {}).items():
                closer = self.safe.get(advisory)
                if closer is None:
                    continue
                package, targets, latest, weight = closer
                if package not in install.changed and install.running[package] < latest:
                    weight *= criticality * (5 if self.day > deadline else 1)
                    self.rows.append((-weight, name, advisory, package, targets))
        self.rows.sort()

    def cost(self, package, position):
        return int(package[0] == "plain" or not self.paid[package] & (1 << position))

    def affordable(self, package, targets, budget):
        if budget:
            return targets
        return 0 if package[0] == "plain" else targets & self.paid[package]

    def add(self, install, moves):
        for package, position in moves.items():
            self.spent += self.cost(package, position)
            if package[0] != "plain":
                self.paid[package] |= 1 << position
            install.move(package, position)
            self.upgrades.append(_upgrade(install.name, package, self.books[package].texts[position]))

    def proposals(self, install, risks, risk_order, independent_targets):
        choices = []
        for package, targets in install.closing.items():
            running = install.running[package]
            costs = risks[package]
            if package in self.neighbors:
                target = install.best_single(package, targets, risk_order[package])
            else:
                cached = independent_targets[package]
                target = cached.get(targets)
                if target is None:
                    target = next(position for position, bit in risk_order[package] if targets & bit)
                    cached[targets] = target
            if target is not None:
                gain = costs[running] - costs[target]
                moves = ((package, target),)
            elif costs[running] > 0:
                bundle = install.smallest_set(package, targets, max_moves=3, max_states=48)
                if not bundle:
                    continue
                gain = sum(risks[dep][install.running[dep]] - risks[dep][target]
                           for dep, target in bundle.items() if dep in risks)
                moves = tuple(sorted(bundle.items()))
            else:
                continue
            if gain > 0:
                choices.append((package, moves, gain))
        return choices

    def add_independent_group(self, package, target, names):
        cost = self.cost(package, target)
        if self.spent + cost > self.slots:
            return
        bit = 1 << target
        version = self.books[package].texts[target]
        for name in names:
            install = self.installations[name]
            # An independent package has one proposal per deployment and never joins a bundle.
            install.changed[package] = install.current[package] = target
            install.versions[package] = bit
            self.upgrades.append(_upgrade(name, package, version))
        self.spent += cost
        if package[0] != "plain":
            self.paid[package] |= bit

    def improve(self):
        """Prefer lower-risk targets and share their slots across eligible deployments."""
        self.index_closing_targets()
        risks = {package: _risk_from_spans(self.day, len(self.books[package].keys), advisories)
                 for package, advisories in self.advisory_spans.items()}
        risk_order = {package: [(p, 1 << p) for p in sorted(range(len(costs) - 1),
                                                           key=lambda p: (costs[p], -p))]
                      for package, costs in risks.items()}

        groups = defaultdict(dict)
        independent_targets = defaultdict(dict)
        templates = {}
        for name, install in self.installations.items():
            if not install.closing:
                continue
            # Proposals are made before any installation changes or slots are paid.
            # Keep package iteration order for bundles proposed by overlapping exposures.
            key = tuple(install.running.items()), tuple(install.closing.items())
            template = templates.get(key)
            if template is None:
                choices = self.proposals(install, risks, risk_order, independent_targets)
                template = templates[key] = choices, install.single_masks.copy()
            else:
                choices, failed_singles = template
                install.single_masks.update(failed_singles)
            horizon = self.horizon[name]
            for package, moves, gain in choices:
                group = moves, name if package[0] == "plain" else ""
                groups[group][name] = package, gain * horizon

        ranking = sorted(groups, key=lambda group: (
            -sum(gain for _, gain in groups[group].values()) / len(group[0]), group))
        for key in ranking:
            group, _ = key
            if len(group) == 1:
                package, target = group[0]
                if package not in self.neighbors:
                    self.add_independent_group(package, target, groups[key])
                    continue
            for name, (exposed, _) in groups[key].items():
                install = self.installations[name]
                if exposed in install.changed:
                    continue
                if len(group) == 1:
                    package, target = group[0]
                    if self.spent + self.cost(package, target) <= self.slots and install.permits_single(package, target):
                        self.add(install, {package: target})
                    continue
                if any(package in install.changed and install.current[package] != target
                       for package, target in group):
                    continue
                extra = {package: target for package, target in group if package not in install.changed}
                if self.spent + sum(self.cost(package, target) for package, target in extra.items()) <= self.slots \
                        and install.broken(extra) is None:
                    self.add(install, extra)

    def finish(self, *, stop_when_full=False):
        def full():
            return stop_when_full and self.spent == self.slots

        def walk(rows):
            changed = set()
            for _, name, _, package, targets in rows:
                install = self.installations[name]
                if package in install.changed:
                    continue
                possible = self.affordable(package, targets, self.slots - self.spent)
                if not possible:
                    continue
                single = possible & install.single_targets(package)
                if single:
                    self.add(install, {package: _lowest_index(single)})
                    changed.add(name)
                    if full():
                        break
            return changed

        if full():
            return self.upgrades
        if stop_when_full and not any(install.closing.keys() - install.changed.keys()
                                      for install in self.installations.values()):
            return self.upgrades
        self.ranked_exposures()
        by_install = defaultdict(lambda: defaultdict(list))
        for row in self.rows:
            by_install[row[1]][row[3]].append(row)

        def pending(name):
            install = self.installations[name]
            budget = self.slots - self.spent
            return (rows for package, rows in by_install[name].items()
                    if package not in install.changed
                    and self.affordable(package, install.newer[package], budget))

        # If no package has a legal single target at the start of the walk,
        # no row in that walk can change a deployment.
        changed = walk(self.rows) if any(
            self.installations[name].single_targets(package)
            for name, packages in by_install.items() for package in packages
        ) else set()
        while changed and not full():
            # Paying for a single elsewhere cannot make a previously unaffordable
            # target affordable. Only a changed installation can enable new singles.
            changed = walk(merge(*(rows for name in changed for rows in pending(name))))

        generations = defaultdict(int)
        queue = [(rows[0], 0, 0) for name in by_install for rows in pending(name)]
        heapify(queue)
        tried = defaultdict(set)
        while queue and not full():
            (_, name, _, package, targets), index, generation = heappop(queue)
            install = self.installations[name]
            if generation != generations[name] or package in install.changed:
                continue
            rows = by_install[name][package]
            targets &= install.newer[package]
            key = package, targets
            if key not in tried[name] and self.affordable(package, targets, self.slots - self.spent):
                tried[name].add(key)
                bundle = install.smallest_set(package, targets)
                if bundle:
                    self.add(install, bundle)
                    while not full() and walk(merge(*pending(name))):
                        pass
                    # Rule 4 candidates ruled out on other deployments stay ruled
                    # out: adding upgrades can only increase the cost of their union.
                    tried[name].clear()
                    generations[name] += 1
                    for options in pending(name):
                        heappush(queue, (options[0], 0, generations[name]))
                    continue
            if index + 1 < len(rows):
                heappush(queue, (rows[index + 1], index + 1, generation))
        return self.upgrades


def _current_advisories(day, advisories):
    return {key: advisory for key, advisory in advisories.items()
            if advisory.get("withdrawn_day") is None or advisory["withdrawn_day"] > day}


def make_reference_plan(day, slots, deployments, releases, advisories, exposures, *,
                        yanked=(), frozen=(), requirements=None):
    """Walk the stage 3 starting policy with accepted exposures left off the list."""
    if not slots or not exposures:
        return []
    advisories = _current_advisories(day, advisories)
    if not requirements:
        return _independent_reference_plan(day, slots, deployments, releases, advisories, exposures,
                                           yanked=yanked, frozen=frozen)
    context = _DependencyPlans(day, slots, deployments, releases, advisories, exposures,
                               yanked, frozen, requirements)
    return context.finish()


def make_plan(day, slots, deployments, releases, advisories, exposures, *,
              yanked=(), frozen=(), requirements=None):
    if getenv("EXPOSURE_PLANNER") == "reference":
        return make_reference_plan(day, slots, deployments, releases, advisories, exposures,
                                   yanked=yanked, frozen=frozen, requirements=requirements)
    if not slots or not exposures:
        return []
    advisories = _current_advisories(day, advisories)
    context = _DependencyPlans(day, slots, deployments, releases, advisories, exposures,
                               yanked, frozen, requirements or {})
    context.improve()
    return context.finish(stop_when_full=True)

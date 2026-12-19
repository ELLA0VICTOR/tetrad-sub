from bisect import bisect_left, bisect_right
from collections import defaultdict, OrderedDict
from heapq import heappop, heappush
from math import inf
from urllib.parse import parse_qs

from exposure_totals import ExposureTotals
from planner import make_plan
from timeline import ScanView, contains, index_at, insert_scan, opening_day, scan_at
from validation import ID, RequestError, package_identity, require, validate_ecosystem, version_key


def missing(message):
    raise RequestError(404, "not_found", message)


def conflict(code, message):
    raise RequestError(409, code, message)


def fix_by(day, severity):
    if severity >= 90:
        return day + 7
    if severity >= 70:
        return day + 30
    if severity >= 40:
        return day + 90
    return day + 180


class Fleet:
    def __init__(self, reset=None):
        self.day = 0
        self.callers = {}
        self.tokens = {}
        self.token_history = set()
        self.deployments = {}
        self.deployment_history = {}
        self.scans = {}
        self.scan_views = OrderedDict()
        self.scan_package_templates = OrderedDict()
        self.releases = {}
        self.requirements = {}
        self.dependency_cache = OrderedDict()
        self.yanked = set()
        self.freezes = {}
        self.advisories = {}
        self.advisories_by_package = {}
        self.revisions = {}
        self.package_revision_days = {}
        self.flagged_at = {}
        self.matching_by_version = {}
        # Per deployment, map each open advisory to its opening day.
        self.exposures = {}
        self.deadlines = {}
        self.planner_deadlines = {}
        self.deadline_templates = OrderedDict()
        self.exposure_index = {}
        self.acceptances = {}
        self.active_acceptances = {}
        self.acceptance_ends = []
        self.totals = ExposureTotals()
        self.accepted_totals = ExposureTotals()
        self.plans = {}
        self.completed = {}
        self.summary_cache = OrderedDict()
        self.summary_days = []
        self.summary_history = []
        self.scan_corrections = {}
        self.deferred_corrections = {}
        self.replaying = False
        self.late_flags = []
        self.flag_corrections = OrderedDict()
        self.history_matches = OrderedDict()
        self.sequence = 0
        self.day_starts = []
        self.history_floor = 0
        self.upgrade_floor = 0
        if reset is not None:
            for role in ("feed", "scanner", "ops"):
                self.set_token((role, ""), reset[f"{role}_token"])
            for team in reset["teams"]:
                self.set_token(("team", team["team_id"]), team["token"])
            for deployment in reset["deployments"]:
                deployment_id = deployment["deployment_id"]
                self.deployments[deployment_id] = {
                    **deployment, "packages": {}, "last_scan_day": None,
                }
                self.exposures[deployment_id] = {}
                self.deadlines[deployment_id] = {}
                self.exposure_index[deployment_id] = {}
                self.scans[deployment_id] = []
                self.remember_deployment(deployment_id, 0)

    def set_token(self, caller, token):
        if caller in self.tokens:
            del self.callers[self.tokens[caller]]
        self.callers[token] = caller
        self.tokens[caller] = token
        self.token_history.add(token)

    def authenticate(self, authorization):
        scheme, separator, token = authorization.partition(" ")
        if separator and scheme.lower() == "bearer":
            caller = self.callers.get(token)
            if caller is not None:
                return caller
        raise RequestError(401, "unauthenticated", "A current bearer token is required.")

    def check_resource(self, resource, identifier, caller):
        if resource == "deployment":
            deployment = self.deployments.get(identifier)
            if deployment is None or (caller[0] == "team" and deployment["team_id"] != caller[1]):
                missing("Deployment not found.")
        elif resource == "advisory" and identifier not in self.advisories:
            missing("Advisory not found.")

    def remember_deployment(self, identifier, day):
        days, snapshots = self.deployment_history.setdefault(identifier, ([], []))
        snapshot = {key: value for key, value in self.deployments[identifier].items()
                    if key not in ("packages", "last_scan_day")}
        if days and days[-1] == day:
            snapshots[-1] = snapshot
        else:
            days.append(day)
            snapshots.append(snapshot)

    def deployment_settings_at(self, identifier, day):
        days, snapshots = self.deployment_history[identifier]
        return snapshots[bisect_right(days, day) - 1]

    def deployment_view(self, identifier, day=None):
        if day is None or day == self.day:
            deployment = self.deployments[identifier]
        else:
            last_day, packages = scan_at(self.scans[identifier], day, inf)
            deployment = {**self.deployment_settings_at(identifier, day),
                          "packages": packages, "last_scan_day": last_day}
        return {
            **deployment,
            "packages": [
                {"ecosystem": ecosystem, "package": package, "version": version}
                for (ecosystem, package), version in sorted(deployment["packages"].items())
            ],
        }

    def affected(self, advisory_id, key):
        return contains(self.revisions[advisory_id][-1][2], key)

    def matching_advisories(self, package, key):
        if key is None or package not in self.advisories_by_package:
            return frozenset()
        versions = self.matching_by_version.get(package)
        if versions is None:
            versions = self.matching_by_version[package] = {}
        matches = versions.get(key)
        if matches is None:
            matches = versions[key] = frozenset(
                identifier for identifier in self.advisories_by_package[package]
                if self.affected(identifier, key)
            )
        return matches

    def scan_view(self, identifier, day, cutoff):
        scans = self.scans[identifier]
        stop = index_at(scans, (day, inf)) + 1
        events = [event for event in scans[:stop] if event[0][1] <= cutoff]
        key = tuple(moment for moment, _ in events)
        view = self.scan_views.get(key)
        if view is None:
            view = self.scan_views[key] = ScanView(events)
            if len(self.scan_views) > 2048:
                self.scan_views.popitem(last=False)
        else:
            self.scan_views.move_to_end(key)
        return view

    def set_opening(self, deployment_id, advisory_id, package, opening, severity, old_severity=None):
        exposures = self.exposures[deployment_id]
        criticality = self.deployments[deployment_id]["criticality"]
        prior_opening = exposures.get(advisory_id)
        if old_severity is None:
            old_severity = severity
        if opening == prior_opening and (opening is None or old_severity == severity):
            return
        self.planner_deadlines.pop(deployment_id, None)
        accepted = advisory_id in self.active_acceptances.get(deployment_id, ())
        if prior_opening is not None:
            deadline = self.deadlines[deployment_id][advisory_id]
            self.totals.update(advisory_id, deadline, self.day, -1, -criticality)
            if accepted:
                self.accepted_totals.update(advisory_id, deadline, self.day, -1, -criticality)
        if opening is None:
            exposures.pop(advisory_id)
            del self.deadlines[deployment_id][advisory_id]
            self.exposure_index[deployment_id][package[0]].discard(advisory_id)
        else:
            deadline = fix_by(opening, severity)
            exposures[advisory_id] = opening
            self.deadlines[deployment_id][advisory_id] = deadline
            self.exposure_index[deployment_id].setdefault(package[0], set()).add(advisory_id)
            self.totals.update(advisory_id, deadline, self.day, 1, criticality)
            if accepted:
                self.accepted_totals.update(advisory_id, deadline, self.day, 1, criticality)

    def release(self, body):
        package = package_identity(body)
        versions = self.releases.setdefault(package, {})
        key = version_key(package[0], body["version"])
        if key in versions:
            conflict("already_released", "This version is already released.")
        versions[key] = body["version"]
        requirements = body.get("requires", [])
        if requirements:
            ecosystem = package[0]
            self.requirements.setdefault(package, {})[key] = tuple(
                (
                    (ecosystem, requirement["package"]),
                    version_key(ecosystem, requirement["range"]["introduced"]),
                    version_key(ecosystem, requirement["range"]["fixed"]),
                )
                for requirement in requirements
            )
        return 201, {"release": {**body, "ecosystem": package[0], "requires": requirements}}

    def dependency_sources(self, packages):
        if not self.requirements:
            return {package: [package[1]] for package in packages}
        # A scan replaces its package map, and the requirements of a released
        # version cannot change. Keep the map alive for as long as its key is cached.
        key = id(packages)
        cached = self.dependency_cache.get(key)
        if cached is not None:
            self.dependency_cache.move_to_end(key)
            return cached[1]

        edges = {}
        required = set()
        for package, version in packages.items():
            requirements = self.requirements.get(package, {}).get(version_key(package[0], version), ())
            targets = [target for target, _, _ in requirements if target in packages]
            if targets:
                edges[package] = targets
                required.update(targets)

        sources = {package: [] for package in packages}
        for top in sorted(packages.keys() - required):
            pending = [top]
            reached = set()
            while pending:
                package = pending.pop()
                if package in reached:
                    continue
                reached.add(package)
                sources[package].append(top[1])
                pending.extend(edges.get(package, ()))
        self.dependency_cache[key] = packages, sources
        if len(self.dependency_cache) > 1024:
            self.dependency_cache.popitem(last=False)
        return sources

    def yank(self, body):
        ecosystem, package = package_identity(body)
        key = version_key(ecosystem, body["version"])
        released = self.releases.get((ecosystem, package), {}).get(key)
        if released is None:
            conflict("unknown_release", "This version has not been released.")
        target = ecosystem, package, released
        if target in self.yanked:
            conflict("already_yanked", "This release is already yanked.")
        self.yanked.add(target)
        return 200, {"yank": {**body, "ecosystem": ecosystem, "version": released}}

    def freeze(self, body, caller):
        identifier = body["deployment_id"]
        self.check_resource("deployment", identifier, caller)
        intervals = self.freezes.setdefault(identifier, [])
        start, end = body["from"], body["until"]
        left = bisect_left(intervals, (start,))
        if left and intervals[left - 1][1] + 1 >= start:
            left -= 1
            start = intervals[left][0]
        right = left
        while right < len(intervals) and intervals[right][0] <= end + 1:
            end = max(end, intervals[right][1])
            right += 1
        intervals[left:right] = [(start, end)]
        return 201, {"freeze": body}

    def is_frozen(self, identifier, day):
        intervals = self.freezes.get(identifier, ())
        index = bisect_right(intervals, day, key=lambda interval: interval[0])
        return index > 0 and day <= intervals[index - 1][1]

    def publish(self, body):
        advisory_id, package, day = body["advisory_id"], package_identity(body), body["day"]
        if advisory_id in self.advisories:
            conflict("already_exists", "This advisory already exists.")
        advisory = {key: value for key, value in body.items() if key != "day"}
        advisory.update(ecosystem=package[0], published_day=day, exploited_day=None,
                        amended_day=None, withdrawn_day=None)
        self.advisories_by_package.setdefault(package, []).append(advisory_id)
        self.revise(advisory_id, package, day, advisory, advisory["severity"])
        return 201, {"advisory": advisory}

    def revise(self, identifier, package, day, advisory, old_severity):
        self.advisories[identifier] = advisory
        self.matching_by_version.pop(package, None)
        revision_days = self.package_revision_days.setdefault(package, [])
        if not revision_days or revision_days[-1] != day:
            revision_days.append(day)
        intervals = () if advisory["withdrawn_day"] is not None else tuple(
            (version_key(package[0], interval["introduced"]), version_key(package[0], interval["fixed"]))
            for interval in advisory["ranges"]
        )
        self.revisions.setdefault(identifier, []).append(((day, self.sequence), advisory["severity"], intervals))
        for deployment_id, deployment in self.deployments.items():
            version = deployment["packages"].get(package)
            opening = None
            if version is not None and contains(intervals, version_key(package[0], version)):
                opening = self.exposures[deployment_id].get(identifier, day)
            self.set_opening(deployment_id, identifier, package, opening, advisory["severity"], old_severity)

    def active_advisory(self, identifier):
        advisory = self.advisories[identifier]
        if advisory["withdrawn_day"] is not None:
            conflict("withdrawn", "This advisory has been withdrawn.")
        return advisory

    def amend(self, identifier, body):
        old = self.active_advisory(identifier)
        day = body["day"]
        new = {**old, "amended_day": day}
        for field in ("ranges", "severity"):
            if field in body:
                new[field] = body[field]
        self.revise(identifier, package_identity(old), day, new, old["severity"])
        return 200, {"advisory": new}

    def withdraw(self, identifier, day):
        old = self.active_advisory(identifier)
        new = {**old, "withdrawn_day": day}
        self.revise(identifier, package_identity(old), day, new, old["severity"])
        return 200, {"advisory": new}

    def mark_exploited(self, identifier, body):
        advisory = self.active_advisory(identifier)
        if advisory["exploited_day"] is not None:
            conflict("already_exploited", "This advisory is already flagged.")
        since = body.get("since", body["day"])
        if since < advisory["published_day"]:
            conflict("before_publication", "The exploitation predates the advisory's publication.")
        advisory = self.advisories[identifier] = {**advisory, "exploited_day": since}
        self.flagged_at[identifier] = self.sequence
        return 200, {"advisory": advisory}

    def scan(self, identifier, body):
        packages = {package_identity(entry): entry["version"] for entry in body["packages"]}
        keys = {package: version_key(package[0], version) for package, version in packages.items()}
        if any(key not in self.releases.get(package, ()) for package, key in keys.items()):
            conflict("unknown_release", "Every scanned version must be released.")
        template = tuple(packages.items())
        packages = self.scan_package_templates.setdefault(template, packages)
        if len(self.scan_package_templates) > 1024:
            self.scan_package_templates.popitem(last=False)
        deployment = self.deployments[identifier]
        day = body["day"]
        scans = self.scans[identifier]
        previous = insert_scan(scans, (day, self.sequence), packages)
        latest_moment, latest_packages = scans[-1]
        deployment.update(packages=latest_packages, last_scan_day=latest_moment[0])
        late_view = self.scan_view(identifier, self.day, inf) if day < self.day else None
        changed_packages = set()
        for package in previous.keys() | packages.keys():
            version = packages.get(package)
            old_version = previous.get(package)
            if version == old_version:
                continue
            changed_packages.add(package)
            if late_view is None:
                before = self.matching_advisories(package, version_key(package[0], old_version))
                after = self.matching_advisories(package, keys.get(package))
                for advisory_id in before ^ after:
                    severity = self.advisories[advisory_id]["severity"]
                    self.set_opening(identifier, advisory_id, package, day if advisory_id in after else None, severity)
            else:
                key = version_key(package[0], latest_packages.get(package))
                current = self.matching_advisories(package, key)
                history = late_view.history(package) if current else None
                for advisory_id in current | self.matching_advisories(package, version_key(package[0], old_version)):
                    revisions = self.revisions[advisory_id]
                    opening = None
                    if advisory_id in current:
                        opening = opening_day(history, self.day, revisions, len(revisions) - 1)
                    self.set_opening(identifier, advisory_id, package, opening, revisions[-1][1])
        if day < self.day and changed_packages:
            for covered_day in range(day, self.day):
                correction = identifier, self.sequence, changed_packages
                if self.replaying or covered_day in self.deferred_corrections:
                    self.deferred_corrections.setdefault(covered_day, []).append(correction)
                else:
                    self.record_scan_correction(covered_day, *correction)
        if not self.replaying:
            self.planning_deadlines(identifier)
        return 200, {"deployment": self.deployment_view(identifier)}

    def accept(self, body, caller):
        identifier, advisory_id, day = body["deployment_id"], body["advisory_id"], body["day"]
        self.check_resource("deployment", identifier, caller)
        if advisory_id not in self.exposures[identifier]:
            conflict("not_exposed", "The deployment has no open exposure to this advisory.")
        until = body["until"]
        history = self.acceptances.setdefault(identifier, {}).setdefault(advisory_id, [])
        if not history or until > history[-1][1]:
            history.append((day, until))
            active = self.active_acceptances.setdefault(identifier, {})
            if advisory_id not in active:
                self.update_accepted_totals(identifier, advisory_id, 1)
            active[advisory_id] = until
            heappush(self.acceptance_ends, (until, identifier, advisory_id))
        return 201, {"acceptance": {"deployment_id": identifier, "advisory_id": advisory_id,
                                    "from": day, "until": until}}

    def accepted_until(self, identifier, advisory_id, day):
        history = self.acceptances.get(identifier, {}).get(advisory_id, ())
        index = bisect_right(history, (day, inf)) - 1
        if index >= 0 and history[index][1] >= day:
            return history[index][1]
        return None

    def update_accepted_totals(self, identifier, advisory_id, count):
        deadline = self.deadlines[identifier].get(advisory_id)
        if deadline is not None:
            criticality = self.deployments[identifier]["criticality"]
            self.accepted_totals.update(advisory_id, deadline, self.day, count, count * criticality)

    def change(self, identifier, body):
        deployment = self.deployments[identifier]
        delta = body.get("criticality", deployment["criticality"]) - deployment["criticality"]
        if delta:
            active = self.active_acceptances.get(identifier, ())
            for advisory_id, deadline in self.deadlines[identifier].items():
                self.totals.update(advisory_id, deadline, self.day, 0, delta)
                if advisory_id in active:
                    self.accepted_totals.update(advisory_id, deadline, self.day, 0, delta)
        for field in ("criticality", "windows"):
            if field in body:
                deployment[field] = body[field]
        self.remember_deployment(identifier, body["day"])
        return 200, {"deployment": self.deployment_view(identifier)}

    def rotate(self, body):
        if "team_id" in body:
            field = "team_id"
            caller = ("team", body[field])
            if caller not in self.tokens:
                missing("Team not found.")
        else:
            field = "role"
            caller = (body[field], "")
        token = body["token"]
        if token in self.token_history:
            conflict("token_taken", "This token has already been held.")
        self.set_token(caller, token)
        return 200, {"token": {field: body[field], "day": body["day"]}}

    def planning_deadlines(self, identifier):
        deadlines = self.planner_deadlines.get(identifier)
        if deadlines is None:
            # Preserve insertion order and reuse equal, immutable planner inputs.
            # Process-pool serialization sends a shared dictionary only once.
            template = tuple(self.deadlines[identifier].items())
            deadlines = self.deadline_templates.get(template)
            if deadlines is None:
                deadlines = self.deadline_templates.setdefault(template, dict(template))
                if len(self.deadline_templates) > 256:
                    self.deadline_templates.popitem(last=False)
            self.planner_deadlines[identifier] = deadlines
        return deadlines

    def planner_inputs(self, day, slots):
        frozen = {identifier for identifier in self.freezes if self.is_frozen(identifier, day)}
        deployments = {
            identifier: deployment for identifier, deployment in self.deployments.items()
            if identifier not in frozen and day % 7 in deployment["windows"]
        }
        exposures = {}
        for identifier in deployments:
            deadlines = self.planning_deadlines(identifier)
            if active := self.active_acceptances.get(identifier):
                deadlines = deadlines.copy()
                for advisory_id, until in active.items():
                    if until >= day:
                        deadlines.pop(advisory_id, None)
            if deadlines:
                exposures[identifier] = deadlines
        if not exposures:
            return None
        releases = {package: list(versions.values()) for package, versions in self.releases.items()}
        advisories = {identifier: advisory for identifier, advisory in self.advisories.items()
                      if advisory["withdrawn_day"] is None}
        return ((day, slots, deployments, releases, advisories, exposures),
                {"yanked": self.yanked, "frozen": frozen, "requirements": self.requirements})

    def choose_upgrades(self, day, slots, executor=None):
        inputs = self.planner_inputs(day, slots)
        if inputs is None:
            return []
        args, kwargs = inputs
        if executor is not None:
            return executor.submit(make_plan, *args, **kwargs).result()
        return make_plan(*args, **kwargs)

    def plan(self, body, saved_upgrades=None):
        day, slots = body["day"], body["slots"]
        if day in self.plans:
            conflict("already_planned", "A plan already exists for this day.")
        upgrades = saved_upgrades
        if upgrades is None:
            upgrades = self.choose_upgrades(day, slots) if slots else []
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        self.plans[day] = plan
        return 201, {"plan": plan}

    def write(self, operation, identifier, body, caller, saved_upgrades=None):
        day = body["day"]
        minimum = max(self.upgrade_floor, self.day - 14) if operation == "scan" else self.day
        if day < minimum:
            conflict("stale_time", "The day precedes the highest accepted day.")
        checkpoints = self.summary_checkpoints(day) if day > self.day else ()
        self.sequence += 1
        if operation == "release":
            result = self.release(body)
        elif operation == "yank":
            result = self.yank(body)
        elif operation == "freeze":
            result = self.freeze(body, caller)
        elif operation == "advisory":
            result = self.publish(body)
        elif operation == "amendment":
            result = self.amend(identifier, body)
        elif operation == "withdrawal":
            result = self.withdraw(identifier, day)
        elif operation == "exploit_flag":
            result = self.mark_exploited(identifier, body)
        elif operation == "acceptance":
            result = self.accept(body, caller)
        elif operation == "scan":
            result = self.scan(identifier, body)
        elif operation == "change":
            result = self.change(identifier, body)
        elif operation == "token":
            result = self.rotate(body)
        elif operation == "plan":
            result = self.plan(body, saved_upgrades)
        else:
            raise ValueError(f"Unknown operation: {operation}")
        affected_day = body.get("since", day)
        if affected_day < day:
            self.late_flags.append((self.sequence, affected_day, identifier))
        if day > self.day:
            for summary in checkpoints:
                self.summary_days.append(summary["day"])
                self.summary_history.append(summary)
            self.day_starts.append((day, self.sequence))
            self.day = day
            self.totals.advance(day)
            self.accepted_totals.advance(day)
            while self.acceptance_ends and self.acceptance_ends[0][0] < day:
                until, identifier, advisory_id = heappop(self.acceptance_ends)
                active = self.active_acceptances[identifier]
                if active.get(advisory_id) == until:
                    self.update_accepted_totals(identifier, advisory_id, -1)
                    del active[advisory_id]
        if operation in ("scan", "advisory", "amendment", "withdrawal", "exploit_flag", "acceptance", "change"):
            for key in list(self.summary_cache):
                if key[1] == inf and key[0] >= affected_day:
                    del self.summary_cache[key]
        return result

    def summary_checkpoints(self, stop):
        """Capture the view through the gap before the next day with a write."""
        summary = self.current_summary(self.day)
        checkpoints = [summary]
        if stop == self.day + 1:
            return checkpoints
        changes = defaultdict(lambda: [0, 0])
        for totals, sign in ((self.totals, 1), (self.accepted_totals, -1)):
            for day, overdue, risk in totals.overdue_changes(self.day, stop, self.advisories):
                changes[day][0] += sign * overdue
                changes[day][1] += sign * risk
        for until, identifier, advisory_id in self.acceptance_ends:
            expiry = until + 1
            if expiry >= stop or self.active_acceptances[identifier].get(advisory_id) != until:
                continue
            deadline = self.deadlines[identifier].get(advisory_id)
            if deadline is None:
                continue
            advisory = self.advisories[advisory_id]
            late = expiry > deadline
            multiplier = 10 if advisory["exploited_day"] is not None else 1
            weight = self.deployments[identifier]["criticality"] * advisory["severity"] * multiplier
            changes[expiry][0] += late
            changes[expiry][1] += weight * (5 if late else 1)
            if expiry <= deadline and deadline + 1 < stop:
                changes[deadline + 1][0] += 1
                changes[deadline + 1][1] += 4 * weight
        for day, (overdue, risk) in sorted(changes.items()):
            summary = {**summary, "day": day, "overdue": summary["overdue"] + overdue,
                       "risk": summary["risk"] + risk}
            checkpoints.append(summary)
        return checkpoints

    def query_day(self, params, name, lowest):
        values = params[name]
        require(len(values) == 1, f"Provide at most one {name}.")
        value = values[0]
        require(value.isascii() and value.isdecimal(), f"Invalid {name} day.")
        digits = value.lstrip("0") or "0"
        highest = str(self.day)
        require((len(digits), digits) <= (len(highest), highest), f"{name} exceeds the highest accepted day.")
        day = int(digits)
        require(day >= lowest, f"{name} precedes the available history.")
        return day

    def as_of(self, params):
        return self.query_day(params, "as_of", self.history_floor) if "as_of" in params else self.day

    def read_moment(self, params):
        day = self.as_of(params)
        if "known" not in params:
            return day, inf
        require("as_of" in params, "known requires as_of.")
        known = self.query_day(params, "known", max(day, self.upgrade_floor))
        if known == self.day:
            return day, inf
        first_later = bisect_right(self.day_starts, (known, inf))
        return day, self.day_starts[first_later][1] - 1

    def historic_exposures(self, packages, ecosystem, day):
        exposures = {}
        for package, version in packages.items():
            if ecosystem is not None and package[0] != ecosystem:
                continue
            revision_days = self.package_revision_days.get(package)
            if revision_days is None:
                continue
            key = version_key(package[0], version)
            # The result stays the same through a run of days without a revision.
            cache_key = package, key, bisect_right(revision_days, day)
            matches = self.history_matches.get(cache_key)
            if matches is None:
                matches = []
                for advisory_id in self.advisories_by_package.get(package, ()):
                    revisions = self.revisions[advisory_id]
                    index = index_at(revisions, (day, inf))
                    if index >= 0 and contains(revisions[index][2], key):
                        matches.append((advisory_id, index))
                self.history_matches[cache_key] = matches
                if len(self.history_matches) > 65536:
                    self.history_matches.popitem(last=False)
            exposures.update((advisory_id, (package, index)) for advisory_id, index in matches)
        return exposures

    def list_exposures(self, query, caller):
        params = parse_qs(query, keep_blank_values=True)
        require(len(params.get("deployment_id", [])) <= 1, "Provide at most one deployment_id.")

        deployment_id = params.get("deployment_id", [None])[0]
        if deployment_id is not None:
            self.check_resource("deployment", deployment_id, caller)
            identifiers = [deployment_id]
        else:
            identifiers = sorted(
                identifier for identifier, deployment in self.deployments.items()
                if caller[0] == "ops" or deployment["team_id"] == caller[1]
            )

        for name in ("limit", "after", "ecosystem"):
            require(len(params.get(name, [])) <= 1, f"Provide at most one {name}.")
        ecosystem = params.get("ecosystem", [None])[0]
        if ecosystem is not None:
            validate_ecosystem(ecosystem)
        limit_text = params.get("limit", ["100"])[0]
        require(limit_text.isascii() and limit_text.isdecimal(), "Invalid exposure page limit.")
        limit_digits = limit_text.lstrip("0")
        require(0 < len(limit_digits) <= 3, "Exposure page limit must be from 1 to 500.")
        limit = int(limit_digits)
        require(1 <= limit <= 500, "Exposure page limit must be from 1 to 500.")
        cursor = params.get("after", [None])[0]
        after_deployment, after_advisory = "", ""
        if cursor is not None:
            parts = cursor.split("/")
            require(len(parts) == 2 and all(ID.fullmatch(part) for part in parts), "Invalid exposure cursor.")
            after_deployment, after_advisory = parts

        day, cutoff = self.read_moment(params)
        historic = day != self.day or cutoff != inf
        page = []
        for identifier in identifiers:
            if identifier < after_deployment:
                continue
            if historic:
                view = self.scan_view(identifier, day, cutoff)
                packages = view.packages
                exposures = self.historic_exposures(packages, ecosystem, day)
                advisory_ids = sorted(exposures)
            else:
                packages = self.deployments[identifier]["packages"]
                exposures = self.exposures[identifier]
                if ecosystem is None:
                    advisory_ids = sorted(exposures)
                else:
                    advisory_ids = sorted(self.exposure_index[identifier].get(ecosystem, ()))
            start = bisect_right(advisory_ids, after_advisory) if identifier == after_deployment else 0
            sources = None
            for advisory_id in advisory_ids[start:]:
                if len(page) == limit:
                    return {"exposures": page, "has_more": True}
                if sources is None:
                    sources = self.dependency_sources(packages)
                advisory = self.advisories[advisory_id]
                if historic:
                    package, revision_index = exposures[advisory_id]
                    revisions = self.revisions[advisory_id]
                    opened = opening_day(view.history(package), day, revisions, revision_index)
                    severity = revisions[revision_index][1]
                else:
                    package = package_identity(advisory)
                    opened = exposures[advisory_id]
                    severity = advisory["severity"]
                deadline = fix_by(opened, severity)
                accepted_until = self.accepted_until(identifier, advisory_id, day)
                page.append({
                    "deployment_id": identifier,
                    "advisory_id": advisory_id,
                    "ecosystem": package[0],
                    "package": package[1],
                    "version": packages[package],
                    "opened_day": opened,
                    "fix_by": deadline,
                    "via": sources[package],
                    "exploited": self.exploited(advisory_id, day, cutoff),
                    "overdue": day > deadline and accepted_until is None,
                    "accepted_until": accepted_until,
                })
        return {"exposures": page, "has_more": False}

    def exploited(self, advisory_id, day, cutoff):
        since = self.advisories[advisory_id]["exploited_day"]
        return since is not None and since <= day and self.flagged_at[advisory_id] <= cutoff

    def current_summary(self, day):
        summary = self.totals.summary(day, self.advisories)
        accepted = self.accepted_totals.summary(day, self.advisories)
        summary["overdue"] -= accepted["overdue"]
        summary["risk"] -= accepted["risk"]
        return summary

    def historic_summary(self, day, cutoff):
        index = bisect_right(self.summary_days, day) - 1
        summary = {**self.summary_history[index], "day": day}
        first_later = bisect_right(self.day_starts, (day, inf))
        baseline = self.day_starts[first_later][1] - 1
        # Restore the derived index one closed day at a time after an import.
        for correction_event in self.deferred_corrections.pop(day, ()):
            self.record_scan_correction(day, *correction_event)
        scans = self.scan_corrections.get(day, ())
        correction = bisect_right(scans, cutoff, key=lambda entry: entry[0]) - 1
        if correction >= 0:
            _, count, overdue, exploited, risk = scans[correction]
            summary["open_exposures"] += count
            summary["overdue"] += overdue
            summary["exploited_open"] += exploited
            summary["risk"] += risk
        start = bisect_right(self.late_flags, baseline, key=lambda entry: entry[0])
        stop = bisect_right(self.late_flags, cutoff, key=lambda entry: entry[0])
        for sequence, since, advisory_id in self.late_flags[start:stop]:
            if since <= day:
                count, risk = self.flag_correction(advisory_id, day, sequence)
                summary["exploited_open"] += count
                summary["risk"] += risk
        return summary

    def record_scan_correction(self, day, identifier, sequence, changed_packages):
        """Store a late scan's effect on a closed day, in receipt order."""
        count = overdue = exploited = risk = 0
        criticality = self.deployment_settings_at(identifier, day)["criticality"]
        for cutoff, sign in ((sequence - 1, -1), (sequence, 1)):
            view = self.scan_view(identifier, day, cutoff)
            packages = view.packages
            affected = {package: packages[package] for package in changed_packages & packages.keys()}
            exposures = self.historic_exposures(affected, None, day)
            count += sign * len(exposures)
            for advisory_id, (package, revision_index) in exposures.items():
                flagged = self.exploited(advisory_id, day, cutoff)
                late, weight = self.historic_weight(identifier, advisory_id, package, revision_index,
                                                    day, view, criticality)
                overdue += sign * late
                exploited += sign * flagged
                risk += sign * weight * (10 if flagged else 1)
        if count or overdue or exploited or risk:
            corrections = self.scan_corrections.setdefault(day, [])
            if corrections:
                _, old_count, old_overdue, old_exploited, old_risk = corrections[-1]
                count += old_count
                overdue += old_overdue
                exploited += old_exploited
                risk += old_risk
            corrections.append((sequence, count, overdue, exploited, risk))

    def flag_correction(self, advisory_id, day, sequence):
        key = advisory_id, day
        cached = self.flag_corrections.get(key)
        if cached is not None:
            return cached
        package = package_identity(self.advisories[advisory_id])
        revisions = self.revisions[advisory_id]
        revision_index = index_at(revisions, (day, inf))
        intervals = revisions[revision_index][2]
        count = risk = 0
        for identifier in self.scans:
            view = self.scan_view(identifier, day, sequence)
            if contains(intervals, version_key(package[0], view.packages.get(package))):
                criticality = self.deployment_settings_at(identifier, day)["criticality"]
                _, weight = self.historic_weight(
                    identifier, advisory_id, package, revision_index, day, view, criticality)
                count += 1
                risk += 9 * weight
        self.flag_corrections[key] = count, risk
        if len(self.flag_corrections) > 4096:
            self.flag_corrections.popitem(last=False)
        return count, risk

    def historic_weight(self, identifier, advisory_id, package, revision_index, day, view, criticality):
        if self.accepted_until(identifier, advisory_id, day) is not None:
            return False, 0
        revisions = self.revisions[advisory_id]
        severity = revisions[revision_index][1]
        # No exposure could be overdue before the advisory's own deadline.
        late = False
        if day > fix_by(revisions[0][0][0], severity):
            history = view.history(package)
            late = day > fix_by(opening_day(history, day, revisions, revision_index), severity)
        return late, criticality * severity * (5 if late else 1)

    def summary(self, day, cutoff=inf):
        key = day, cutoff
        summary = self.summary_cache.get(key)
        if summary is None:
            if day == self.day and cutoff == inf:
                summary = self.current_summary(day)
            else:
                summary = self.historic_summary(day, cutoff)
            self.summary_cache[key] = summary
            if len(self.summary_cache) > 512:
                self.summary_cache.popitem(last=False)
        else:
            self.summary_cache.move_to_end(key)
        return summary

    def read(self, operation, identifier, query, caller):
        if operation == "get_deployment":
            day = self.as_of(parse_qs(query, keep_blank_values=True))
            return {"deployment": self.deployment_view(identifier, day)}
        if operation == "get_advisory":
            return {"advisory": self.advisories[identifier].copy()}
        if operation == "exposures":
            return self.list_exposures(query, caller)
        if operation == "summary":
            return self.summary(*self.read_moment(parse_qs(query, keep_blank_values=True)))
        raise ValueError(f"Unknown operation: {operation}")

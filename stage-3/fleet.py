from bisect import bisect_left, bisect_right
from collections import OrderedDict
from urllib.parse import parse_qs

from exposure_totals import ExposureTotals
from planner import make_plan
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
        self.releases = {}
        self.requirements = {}
        self.dependency_cache = OrderedDict()
        self.yanked = set()
        self.freezes = {}
        self.advisories = {}
        self.advisories_by_package = {}
        self.intervals = {}
        self.affected_versions = {}
        self.matching_by_version = {}
        # Per deployment, map each open advisory to its deadline. Versions
        # come from scans and opening days come from the transition lists.
        self.exposures = {}
        self.exposure_index = {}
        self.exposure_history = {}
        self.totals = ExposureTotals()
        self.plans = {}
        self.completed = {}
        self.summary_cache = None
        self.summary_days = []
        self.summary_history = []
        self.history_floor = 0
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
                self.exposure_index[deployment_id] = {}
                self.exposure_history[deployment_id] = {}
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
        snapshot = self.deployments[identifier].copy()
        if days and days[-1] == day:
            snapshots[-1] = snapshot
        else:
            days.append(day)
            snapshots.append(snapshot)

    def deployment_at(self, identifier, day):
        if day == self.day:
            return self.deployments[identifier]
        days, snapshots = self.deployment_history[identifier]
        return snapshots[bisect_right(days, day) - 1]

    def deployment_view(self, identifier, day=None):
        deployment = self.deployment_at(identifier, self.day if day is None else day)
        return {
            **deployment,
            "packages": [
                {"ecosystem": ecosystem, "package": package, "version": version}
                for (ecosystem, package), version in sorted(deployment["packages"].items())
            ],
        }

    def affected(self, advisory_id, key):
        versions = self.affected_versions[advisory_id]
        if key not in versions:
            versions[key] = any(
                (lower is None or not key < lower) and (upper is None or key < upper)
                for lower, upper in self.intervals[advisory_id]
            )
        return versions[key]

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

    def open_exposures(self, deployment_id, advisory_ids, package, day):
        exposures = self.exposures[deployment_id]
        history = self.exposure_history[deployment_id]
        criticality = self.deployments[deployment_id]["criticality"]
        self.exposure_index[deployment_id].setdefault(package[0], set()).update(advisory_ids)
        for advisory_id in advisory_ids:
            deadline = fix_by(day, self.advisories[advisory_id]["severity"])
            exposures[advisory_id] = deadline
            opens_and_closes = history.get(advisory_id)
            if opens_and_closes is None:
                history[advisory_id] = [day]
            else:
                opens_and_closes.append(day)
            self.totals.update(advisory_id, deadline, self.day, 1, criticality)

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
        advisory.update(ecosystem=package[0], published_day=day, exploited_day=None)
        self.advisories[advisory_id] = advisory
        self.advisories_by_package.setdefault(package, []).append(advisory_id)
        self.matching_by_version.pop(package, None)
        self.intervals[advisory_id] = tuple(
            (version_key(package[0], interval["introduced"]), version_key(package[0], interval["fixed"]))
            for interval in advisory["ranges"]
        )
        self.affected_versions[advisory_id] = {}
        for deployment_id, deployment in self.deployments.items():
            version = deployment["packages"].get(package)
            if version is not None and self.affected(advisory_id, version_key(package[0], version)):
                self.open_exposures(deployment_id, (advisory_id,), package, day)
        return 201, {"advisory": advisory}

    def mark_exploited(self, identifier, day):
        advisory = self.advisories[identifier]
        if advisory["exploited_day"] is not None:
            conflict("already_exploited", "This advisory is already flagged.")
        advisory["exploited_day"] = day
        return 200, {"advisory": advisory}

    def scan(self, identifier, body):
        packages = {package_identity(entry): entry["version"] for entry in body["packages"]}
        keys = {package: version_key(package[0], version) for package, version in packages.items()}
        if any(key not in self.releases.get(package, ()) for package, key in keys.items()):
            conflict("unknown_release", "Every scanned version must be released.")
        deployment = self.deployments[identifier]
        previous = deployment["packages"]
        exposures = self.exposures[identifier]
        history = self.exposure_history[identifier]
        ecosystem_index = self.exposure_index[identifier]
        day = body["day"]
        for package in previous.keys() | packages.keys():
            version = packages.get(package)
            old_version = previous.get(package)
            if version != old_version:
                before = self.matching_advisories(package, version_key(package[0], old_version))
                after = self.matching_advisories(package, keys.get(package))
                closed = before - after
                if closed:
                    ecosystem_index[package[0]].difference_update(closed)
                    for advisory_id in closed:
                        deadline = exposures.pop(advisory_id)
                        history[advisory_id].append(day)
                        self.totals.update(advisory_id, deadline, self.day, -1, -deployment["criticality"])
                opened = after - before
                if opened:
                    self.open_exposures(identifier, opened, package, day)
        deployment.update(packages=packages, last_scan_day=day)
        self.remember_deployment(identifier, day)
        return 200, {"deployment": self.deployment_view(identifier)}

    def change(self, identifier, body):
        deployment = self.deployments[identifier]
        delta = body.get("criticality", deployment["criticality"]) - deployment["criticality"]
        if delta:
            for advisory_id, deadline in self.exposures[identifier].items():
                self.totals.update(advisory_id, deadline, self.day, 0, delta)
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

    def planner_inputs(self, day, slots):
        frozen = {identifier for identifier in self.freezes if self.is_frozen(identifier, day)}
        deployments = {
            identifier: deployment for identifier, deployment in self.deployments.items()
            if identifier not in frozen and day % 7 in deployment["windows"]
        }
        exposures = {
            identifier: self.exposures[identifier].copy()
            for identifier in deployments if self.exposures[identifier]
        }
        if not exposures:
            return None
        releases = {package: list(versions.values()) for package, versions in self.releases.items()}
        return ((day, slots, deployments, releases, self.advisories, exposures),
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
        if day < self.day:
            conflict("stale_time", "The day precedes the highest accepted day.")
        checkpoints = list(self.totals.history(self.day, day, self.advisories)) if day > self.day else ()
        if operation == "release":
            result = self.release(body)
        elif operation == "yank":
            result = self.yank(body)
        elif operation == "freeze":
            result = self.freeze(body, caller)
        elif operation == "advisory":
            result = self.publish(body)
        elif operation == "exploit_flag":
            result = self.mark_exploited(identifier, day)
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
        for summary in checkpoints:
            self.summary_days.append(summary["day"])
            self.summary_history.append(summary)
        self.day = day
        self.totals.advance(day)
        self.summary_cache = None
        return result

    def as_of(self, params):
        values = params.get("as_of", ())
        if not values:
            return self.day
        require(len(values) == 1, "Provide at most one as_of.")
        value = values[0]
        require(value.isascii() and value.isdecimal(), "Invalid as_of day.")
        digits = value.lstrip("0") or "0"
        highest = str(self.day)
        require((len(digits), digits) <= (len(highest), highest), "as_of exceeds the highest accepted day.")
        day = int(digits)
        require(day >= self.history_floor, "as_of precedes the available history.")
        return day

    def historic_exposures(self, packages, ecosystem, day, matching):
        exposures = {}
        for package, version in packages.items():
            if ecosystem is not None and package[0] != ecosystem:
                continue
            key = version_key(package[0], version)
            cache_key = package, key
            if cache_key not in matching:
                matching[cache_key] = [
                    advisory_id for advisory_id in self.matching_advisories(package, key)
                    if self.advisories[advisory_id]["published_day"] <= day
                ]
            exposures.update((advisory_id, (package, version)) for advisory_id in matching[cache_key])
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

        day = self.as_of(params)
        historic = day != self.day
        matching = {}
        page = []
        for identifier in identifiers:
            if identifier < after_deployment:
                continue
            packages = self.deployment_at(identifier, day)["packages"]
            if historic:
                exposures = self.historic_exposures(packages, ecosystem, day, matching)
                advisory_ids = sorted(exposures)
            else:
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
                transitions = self.exposure_history[identifier][advisory_id]
                if historic:
                    package, version = exposures[advisory_id]
                    # The package matches at this day, so the last transition is an opening.
                    opened = transitions[bisect_right(transitions, day) - 1]
                    deadline = fix_by(opened, advisory["severity"])
                else:
                    package = package_identity(advisory)
                    version = packages[package]
                    opened = transitions[-1]
                    deadline = exposures[advisory_id]
                exploited_day = advisory["exploited_day"]
                page.append({
                    "deployment_id": identifier,
                    "advisory_id": advisory_id,
                    "ecosystem": package[0],
                    "package": package[1],
                    "version": version,
                    "opened_day": opened,
                    "fix_by": deadline,
                    "via": sources[package],
                    "exploited": exploited_day is not None and exploited_day <= day,
                    "overdue": day > deadline,
                })
        return {"exposures": page, "has_more": False}

    def summary(self, day):
        if day != self.day:
            index = bisect_right(self.summary_days, day) - 1
            return {**self.summary_history[index], "day": day}
        if self.summary_cache is None:
            self.summary_cache = self.totals.summary(self.day, self.advisories)
        return self.summary_cache

    def read(self, operation, identifier, query, caller):
        if operation == "get_deployment":
            day = self.as_of(parse_qs(query, keep_blank_values=True))
            return {"deployment": self.deployment_view(identifier, day)}
        if operation == "get_advisory":
            return {"advisory": self.advisories[identifier].copy()}
        if operation == "exposures":
            return self.list_exposures(query, caller)
        if operation == "summary":
            return self.summary(self.as_of(parse_qs(query, keep_blank_values=True)))
        raise ValueError(f"Unknown operation: {operation}")

"""Replay supplied stage 3 quarters and time the pure planner at the documented limits."""

import argparse
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from subprocess import check_output
from time import perf_counter
from types import ModuleType, SimpleNamespace

from planner import make_plan, make_reference_plan
from versions import parse
from world_3 import ECOSYSTEMS, PROFILES, World, bundle_releases, fix_by, largest, make_quarter


class PlannerWorld(World):
    """Use the supplied simulator's event, plan validation and loss logic without HTTP."""

    def __init__(self, quarter, planner, compare_planner=None):
        self.requirements = {}
        self.latencies = []
        super().__init__(quarter, SimpleNamespace(reset=lambda _body: None))
        self.planner = planner
        self.compare_planner = compare_planner

    def publish(self, events):
        for row in events["releases"]:
            ecosystem, package = self.package(self.key_of(row))
            if row.get("requires"):
                self.requirements.setdefault((ecosystem, package), {})[parse(ecosystem, row["version"])] = tuple(
                    ((ecosystem, req["package"]),
                     None if req["range"]["introduced"] is None else parse(ecosystem, req["range"]["introduced"]),
                     None if req["range"]["fixed"] is None else parse(ecosystem, req["range"]["fixed"]))
                    for req in row["requires"]
                )
        super().publish(events)

    def step(self):
        # Only the live world state is needed for plan validation and the loss calculation.
        return super(World, self).step()

    def send(self, path, _token, body, *_expected):
        self.accepted = max(self.accepted, body["day"])
        if path != "/plans":
            return {}
        deployments = {
            name: {**row, "packages": {self.package(key): value
                                       for key, value in (self.reported[name] or {}).items()}}
            for name, row in self.deployments.items()
        }
        releases = {self.package(package): sorted(versions)
                    for package, versions in self.releases.items()}
        advisories = {name: {**row, "published_day": row["day"]}
                      for name, row in self.advisories.items()}
        exposures = [
            {
                **row, **self.named(row["package"]), "deployment_id": d, "advisory_id": a,
                "version": self.reported[d][row["package"]],
                "fix_by": fix_by(row["opened_day"], self.advisories[a]["severity"]),
            }
            for d, open_rows in self.open.items() for a, row in open_rows.items()
        ]
        yanked = {
            (*self.package(package), version)
            for package, versions in self.releases.items()
            for version in versions
            if any(self.same(package, version, gone) for gone in self.yanked.get(package, ()))
        }
        frozen = {
            deployment for deployment, intervals in self.frozen.items()
            if any(start <= self.day <= end for start, end in intervals)
        }
        started = perf_counter()
        upgrades = self.planner(self.day, body["slots"], deployments, releases, advisories,
                                exposures, yanked=yanked, frozen=frozen, requirements=self.requirements)
        self.latencies.append((perf_counter() - started) * 1000)
        if self.compare_planner is not None:
            previous = self.compare_planner(self.day, body["slots"], deployments, releases,
                                            advisories, exposures, yanked=yanked, frozen=frozen,
                                            requirements=self.requirements)
            assert upgrades == previous, f"plan differs from the prior revision on day {self.day}"
        return {"plan": {**body, "upgrades": upgrades}}

    @staticmethod
    def package(key):
        return tuple(key.split("/", 1))

    def compare(self):
        """Reported exposure state comes from the simulator itself in offline mode."""


def load_baseline(revision):
    root = Path(__file__).resolve().parents[2]
    code = check_output(["git", "-C", str(root), "show", f"{revision}:stage-3/planner.py"])
    module = ModuleType("baseline_planner")
    exec(compile(code, f"{revision}:stage-3/planner.py", "exec"), module.__dict__)
    return module.make_plan


def measure(case):
    seed, profile, size, parity_revision = case
    if size == "full":
        dimensions = largest(profile)
    elif size == "dev":
        dimensions = dict(deployments=40, teams=4, packages=28, advisories=100, days=45)
    else:
        dimensions = {}
    quarter = make_quarter(seed, profile=profile, **dimensions)
    reference = PlannerWorld(quarter, make_reference_plan)
    compare_planner = load_baseline(parity_revision) if parity_revision else None
    candidate = PlannerWorld(quarter, make_plan, compare_planner)
    return seed, profile, reference.play().loss, candidate.play().loss, max(candidate.latencies)


def verify_example():
    rows = bundle_releases(0, "libz", "api", "worker")
    releases = {}
    requirements = {}
    for row in rows:
        package = "wren", row["package"]
        releases.setdefault(package, []).append(row["version"])
        requirements.setdefault(package, {})[parse("wren", row["version"])] = tuple(
            (("wren", requirement["package"]),
             *(parse("wren", value) if value is not None else None
               for value in (requirement["range"]["introduced"], requirement["range"]["fixed"])))
            for requirement in row["requires"])
    deployments = {"d1": {"windows": [0], "criticality": 3,
                           "packages": {p: "1.0.0" for p in releases}}}
    advisories = {"A1": {"ecosystem": "wren", "package": "libz", "severity": 90,
                        "likelihood": 100, "published_day": 0, "exploited_day": None,
                        "ranges": [{"introduced": None, "fixed": "1.1.0"}]}}
    exposures = [{"deployment_id": "d1", "advisory_id": "A1", "fix_by": 7}]
    for planner in (make_reference_plan, make_plan):
        for slots in (2, 3):
            result = planner(0, slots, deployments, releases, advisories, exposures,
                             requirements=requirements)
            expected = {} if slots == 2 else {"api": "2.0.0", "worker": "2.0.0", "libz": "1.1.0"}
            assert {u["package"]: u["version"] for u in result} == expected, result
            print(f"{planner.__name__}, {slots} slots: {result}")


def stress_case(concentrated):
    """Full limit with all teams in-window and all 180,000 exposures open."""
    packages = [(ECOSYSTEMS[i % len(ECOSYSTEMS)], f"p{i}") for i in range(100)]
    releases = {package: [f"1.{v}.0" for v in range(30)] for package in packages}
    if concentrated:
        releases = {package: ["1.0.0"] for package in packages}
        releases[packages[1]] = [f"1.{v}.0" for v in range(2900)]
        releases[packages[5]].append("1.1.0")
    deployments = {}
    advisories = {}
    exposures = []
    for i in range(600):
        package = packages[1 if concentrated else i % 30]
        version_count = len(releases[package])
        cutoff = 300 if concentrated else 1
        ranges = [{"introduced": None, "fixed": f"1.{cutoff}.0"}]
        for offset in range(1, 10):
            start = cutoff + 1 + (i + 3 * offset) % (version_count - cutoff - 2)
            ranges.append({"introduced": f"1.{start}.0", "fixed": f"1.{start + 1}.0"})
        advisory_id = f"A{i}"
        advisories[advisory_id] = {
            "ecosystem": package[0], "package": package[1],
            "ranges": ranges, "severity": i % 101, "likelihood": i % 1001,
            "published_day": 0, "exploited_day": 31 if i % 6 == 0 else None,
        }
    for i in range(300):
        deployment_id = f"D{i}"
        running = {package: "1.0.0" for package in packages[:30]}
        if concentrated:
            running[packages[1]] = f"1.{i}.0"
        deployments[deployment_id] = {
            "criticality": 1 + i % 5, "windows": [4], "packages": running,
        }
        for advisory_id, advisory in advisories.items():
            opened_day = i % 150
            package = advisory["ecosystem"], advisory["package"]
            exposures.append({"deployment_id": deployment_id, "advisory_id": advisory_id,
                              "ecosystem": package[0], "package": package[1], "version": running[package],
                              "opened_day": opened_day,
                              "fix_by": fix_by(opened_day, advisory["severity"])})
    return 179, 1000, deployments, releases, advisories, exposures


def stress_pairs(releases, concentrated):
    packages = list(releases)
    if concentrated:
        return [(packages[5], packages[1], "1.300.0")]
    return [(packages[index + 4], packages[index], "1.1.0") for index in range(4, 24, 8)]


def stress_dependencies(releases, concentrated):
    """Pair released versions with changing dependency bounds at maximum fleet volume."""
    requirements = {}
    for holder, required, cutoff in stress_pairs(releases, concentrated):
        ecosystem = holder[0]
        cutoff = parse(ecosystem, cutoff)
        requirements[holder] = {
            parse(ecosystem, version): ((required, None, cutoff) if index == 0 else (required, cutoff, None),)
            for index, version in enumerate(releases[holder])}
    return requirements


def benchmark(runs):
    for concentrated in (False, True):
        args = stress_case(concentrated)
        requirements = stress_dependencies(args[3], concentrated)
        profile = "concentrated" if concentrated else "spread"
        for planner in (make_reference_plan, make_plan):
            durations = []
            for _ in range(runs):
                started = perf_counter()
                plan = planner(*args, requirements=requirements)
                durations.append((perf_counter() - started) * 1000)
                assert plan
            print(f"{profile:>12} {planner.__name__:>19} {max(durations):8.2f} ms max / {runs} runs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seeds", nargs="*", type=int)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--profile", choices=PROFILES, action="append")
    parser.add_argument("--size", choices=("dev", "regular", "full"), default="regular")
    parser.add_argument("--benchmark", type=int, metavar="RUNS")
    parser.add_argument("--example", action="store_true")
    parser.add_argument("--parity-revision", help="Require identical daily plans to this Git revision")
    args = parser.parse_args()
    if args.seeds:
        print("seed     profile    reference    candidate  improvement   max plan ms", flush=True)
        cases = [(seed, profile, args.size, args.parity_revision) for seed in args.seeds
                 for profile in (args.profile or ["standard"])]
        with ProcessPoolExecutor(max_workers=args.jobs) as pool:
            for seed, profile, reference, candidate, latency in pool.map(measure, cases):
                improvement = 100 * (reference - candidate) / reference if reference else 0
                print(f"{seed:>4} {profile:>11} {reference:>12,} {candidate:>12,} "
                      f"{improvement:>10.2f}% {latency:>12.2f}", flush=True)
        if args.parity_revision:
            print(f"Every daily plan matched {args.parity_revision}", flush=True)
    if args.benchmark:
        benchmark(args.benchmark)
    if args.example:
        verify_example()


if __name__ == "__main__":
    main()

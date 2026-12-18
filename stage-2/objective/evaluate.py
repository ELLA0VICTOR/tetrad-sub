"""Replay supplied stage 2 quarters and time the pure planner at the documented limits."""

import argparse
from concurrent.futures import ProcessPoolExecutor
from time import perf_counter
from types import SimpleNamespace

from planner import make_plan, make_reference_plan
from world_2 import ECOSYSTEMS, World, fix_by, make_quarter


class PlannerWorld(World):
    """Use the supplied simulator's event, plan validation and loss logic without HTTP."""

    def __init__(self, quarter, planner):
        super().__init__(quarter, SimpleNamespace(reset=lambda _body: None))
        self.planner = planner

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
        upgrades = self.planner(self.day, body["slots"], deployments, releases,
                                advisories, exposures, yanked=yanked, frozen=frozen)
        return {"plan": {**body, "upgrades": upgrades}}

    @staticmethod
    def package(key):
        return tuple(key.split("/", 1))

    def compare(self):
        """Reported exposure state comes from the simulator itself in offline mode."""


def measure(seed):
    quarter = make_quarter(seed)
    reference = PlannerWorld(quarter, make_reference_plan).play().loss
    candidate = PlannerWorld(quarter, make_plan).play().loss
    return seed, reference, candidate


def stress_case(concentrated):
    """Full limit with all teams in-window and all 180,000 exposures open."""
    packages = [(ECOSYSTEMS[i % len(ECOSYSTEMS)], f"p{i}") for i in range(100)]
    releases = {package: [f"1.{v}.0" for v in range(30)] for package in packages}
    if concentrated:
        releases = {package: ["1.0.0"] for package in packages}
        releases[packages[1]] = [f"1.{v}.0" for v in range(2901)]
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


def benchmark(runs):
    for concentrated in (False, True):
        args = stress_case(concentrated)
        profile = "concentrated" if concentrated else "spread"
        for planner in (make_reference_plan, make_plan):
            durations = []
            for _ in range(runs):
                started = perf_counter()
                plan = planner(*args)
                durations.append((perf_counter() - started) * 1000)
                assert plan
            print(f"{profile:>12} {planner.__name__:>19} {max(durations):8.2f} ms max / {runs} runs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seeds", nargs="*", type=int)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--benchmark", type=int, metavar="RUNS")
    args = parser.parse_args()
    if args.seeds:
        print("seed    reference    candidate  improvement", flush=True)
        with ProcessPoolExecutor(max_workers=args.jobs) as pool:
            for seed, reference, candidate in pool.map(measure, args.seeds):
                improvement = 100 * (reference - candidate) / reference if reference else 0
                print(f"{seed:>4} {reference:>12,} {candidate:>12,} {improvement:>10.2f}%", flush=True)
    if args.benchmark:
        benchmark(args.benchmark)


if __name__ == "__main__":
    main()

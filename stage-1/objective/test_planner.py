"""Independent rule and reference checks for the pure planner."""

import random
import unittest

from planner import _projected_weight, make_plan, make_reference_plan
from world_1 import fix_by, inside, version, weight


def closers(day, deployments, releases, advisories, exposure):
    deployment = deployments[exposure["deployment_id"]]
    if day % 7 not in deployment["windows"]:
        return []
    package = exposure["package"]
    running = version(deployment["packages"][package])
    ranges = advisories[exposure["advisory_id"]]["ranges"]
    return [target for target in releases[package]
            if version(target) > running and not inside(target, ranges)]


def scenario(seed):
    rng = random.Random(seed)
    day = rng.randrange(180)
    slots = rng.randrange(21)
    all_versions = [f"{major}.{minor}.0" for major in range(3) for minor in (1, 2, 9, 10)]
    releases = {package: rng.sample(all_versions, rng.randint(1, len(all_versions)))
                for package in ("lib-a", "lib-b", "lib-c")}
    deployments = {f"D{n}": {"criticality": rng.randint(1, 5),
                             "windows": rng.sample(range(7), rng.randint(1, 7)),
                             "packages": {p: rng.choice(values) for p, values in releases.items()
                                          if rng.randrange(4)}}
                   for n in range(10)}
    advisories = {}
    exposures = []
    for n in range(12):
        advisory_id = f"a{n}"
        package = rng.choice(list(releases))
        ranges = []
        for _ in range(rng.randint(1, 10)):
            low, high = sorted(rng.sample(range(-1, len(all_versions) + 1), 2))
            ranges.append({"introduced": None if low < 0 else all_versions[low],
                           "fixed": None if high == len(all_versions) else all_versions[high]})
        severity = rng.randrange(101)
        published_day = rng.randint(0, day)
        exploited_day = rng.randint(published_day, day) if rng.randrange(3) == 0 else None
        advisories[advisory_id] = {"package": package, "ranges": ranges, "severity": severity,
                                   "likelihood": rng.randrange(1001), "published_day": published_day,
                                   "exploited_day": exploited_day}
        for deployment_id, deployment in deployments.items():
            running = deployment["packages"].get(package)
            if running is not None and inside(running, ranges):
                opened = rng.randint(published_day, day)
                exposures.append({"deployment_id": deployment_id, "advisory_id": advisory_id,
                                  "package": package, "version": running, "opened_day": opened,
                                  "fix_by": fix_by(opened, severity)})
    rng.shuffle(exposures)
    return day, slots, deployments, releases, advisories, exposures


class PlannerTest(unittest.TestCase):
    def test_reference_matches_literal_policy(self):
        for seed in range(500):
            args = scenario(seed)
            day, slots, deployments, releases, advisories, exposures = args
            entries = []
            for exposure in exposures:
                deployment_id, advisory_id = exposure["deployment_id"], exposure["advisory_id"]
                targets = closers(day, deployments, releases, advisories, exposure)
                if targets:
                    advisory = advisories[advisory_id]
                    priority = weight(deployments[deployment_id]["criticality"], advisory["severity"],
                                      advisory["exploited_day"], day, exposure["fix_by"])
                    entries.append((-priority, deployment_id, advisory_id, exposure["package"],
                                    min(targets, key=version)))
            pairs = {}
            for _, deployment_id, _, package, target in sorted(entries):
                pairs.setdefault((deployment_id, package), {"deployment_id": deployment_id,
                                                            "package": package, "version": target})
            with self.subTest(seed=seed):
                self.assertEqual(make_reference_plan(*args), list(pairs.values())[:slots])

    def test_rules_3_and_4(self):
        for seed in range(500):
            args = scenario(seed)
            day, slots, deployments, releases, advisories, exposures = args
            possible = {}
            for exposure in exposures:
                targets = closers(day, deployments, releases, advisories, exposure)
                if targets:
                    pair = (exposure["deployment_id"], exposure["package"])
                    possible.setdefault(pair, set()).update(targets)
            for plan in (make_reference_plan, make_plan):
                with self.subTest(seed=seed, plan=plan.__name__):
                    upgrades = plan(*args)
                    self.assertEqual(len(upgrades), min(slots, len(possible)))
                    done = set()
                    for upgrade in upgrades:
                        pair = (upgrade["deployment_id"], upgrade["package"])
                        self.assertNotIn(pair, done)
                        self.assertIn(upgrade["version"], possible[pair])
                        done.add(pair)
                    self.assertEqual(upgrades, plan(*args))

    def test_candidate_target_matches_brute_force_projected_risk(self):
        for seed in range(500):
            args = scenario(seed)
            day, _, deployments, releases, advisories, exposures = args
            for upgrade in make_plan(*args):
                deployment_id, package = upgrade["deployment_id"], upgrade["package"]
                open_rows = (row for row in exposures if row["deployment_id"] == deployment_id
                             and row["package"] == package)
                options = {target for row in open_rows
                           for target in closers(day, deployments, releases, advisories, row)}
                package_advisories = [row for row in advisories.values() if row["package"] == package]
                scores = {target: sum(_projected_weight(row, day) for row in package_advisories
                                      if inside(target, row["ranges"])) for target in options}
                lowest = min(scores.values())
                expected = max((target for target, score in scores.items() if score == lowest),
                               key=version)
                with self.subTest(seed=seed, deployment=deployment_id, package=package):
                    self.assertEqual(upgrade["version"], expected)

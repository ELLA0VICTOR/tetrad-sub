"""Independent stage-2 planner validity checks using the supplied version oracle."""

import random
import unittest

from planner import make_plan, make_reference_plan
from world_2 import fix_by, inside, order, weight


VERSIONS = {
    ("plain", "common"): ("1.0.0", "1.2.0", "1.10.0", "2.0.0", "2.1.0", "3.0.0"),
    ("wren", "common"): ("1.0.0-a", "1.0.0-1", "1.0.0", "2.0.0", "2.1.0", "3.0.0"),
    ("heron", "lib"): ("1.0.dev1", "1.0rc1", "1.0", "1.0.post0", "2.1", "1!0"),
    ("crane", "lib"): ("1~rc1", "1", "1-1", "1.01", "2:0.9", "2:1.0"),
}


def package_of(row):
    return row["ecosystem"], row["package"]


def slot_of(deployment, package, target):
    return (deployment if package[0] == "plain" else None, package, target)


def closers(day, deployments, releases, advisories, exposure, yanked, frozen):
    deployment_id = exposure["deployment_id"]
    deployment = deployments[deployment_id]
    if day % 7 not in deployment["windows"] or deployment_id in frozen:
        return []
    package = package_of(exposure)
    ecosystem = package[0]
    running = order(ecosystem, deployment["packages"][package])
    ranges = advisories[exposure["advisory_id"]]["ranges"]
    return sorted((target for target in releases[package]
                   if order(ecosystem, target) > running
                   and (*package, target) not in yanked
                   and not inside(ecosystem, target, ranges)),
                  key=lambda target: order(ecosystem, target))


def scenario(seed):
    rng = random.Random(seed)
    day = rng.randrange(180)
    slots = rng.randrange(6)
    releases = {package: rng.sample(versions, rng.randint(1, len(versions)))
                for package, versions in VERSIONS.items()}
    deployments = {f"D{n}": {"criticality": rng.randint(1, 5),
                             "windows": rng.sample(range(7), rng.randint(1, 7)),
                             "packages": {p: rng.choice(values) for p, values in releases.items()
                                          if rng.randrange(4)}}
                   for n in range(10)}
    yanked = {(*package, version) for package, versions in releases.items()
              for version in versions if rng.randrange(5) == 0}
    frozen = {name for name in deployments if rng.randrange(7) == 0}
    advisories = {}
    exposures = []
    for n in range(12):
        advisory_id = f"a{n}"
        package = rng.choice(list(releases))
        ecosystem, name = package
        all_versions = VERSIONS[package]
        ranges = []
        for _ in range(rng.randint(1, 5)):
            low, high = sorted(rng.sample(range(-1, len(all_versions) + 1), 2))
            ranges.append({"introduced": None if low < 0 else all_versions[low],
                           "fixed": None if high == len(all_versions) else all_versions[high]})
        severity = rng.randrange(101)
        published_day = rng.randint(0, day)
        exploited_day = rng.randint(published_day, day) if rng.randrange(3) == 0 else None
        advisories[advisory_id] = {
            "ecosystem": ecosystem, "package": name, "ranges": ranges, "severity": severity,
            "likelihood": rng.randrange(1001), "published_day": published_day,
            "exploited_day": exploited_day,
        }
        for deployment_id, deployment in deployments.items():
            running = deployment["packages"].get(package)
            if running is not None and inside(ecosystem, running, ranges):
                opened = rng.randint(published_day, day)
                exposures.append({"deployment_id": deployment_id, "advisory_id": advisory_id,
                                  "ecosystem": ecosystem, "package": name, "version": running,
                                  "opened_day": opened, "fix_by": fix_by(opened, severity)})
    rng.shuffle(exposures)
    return (day, slots, deployments, releases, advisories, exposures), {
        "yanked": yanked, "frozen": frozen,
    }


class PlannerTest(unittest.TestCase):
    def test_reference_matches_literal_policy(self):
        for seed in range(500):
            args, restrictions = scenario(seed)
            day, slots, deployments, releases, advisories, exposures = args
            entries = []
            for exposure in exposures:
                deployment_id, advisory_id = exposure["deployment_id"], exposure["advisory_id"]
                targets = closers(day, deployments, releases, advisories, exposure, **restrictions)
                if targets:
                    advisory = advisories[advisory_id]
                    priority = weight(deployments[deployment_id]["criticality"], advisory["severity"],
                                      advisory["exploited_day"], day, exposure["fix_by"])
                    entries.append((-priority, deployment_id, advisory_id, package_of(exposure), targets))
            pairs = set()
            paid = set()
            expected = []
            for _, deployment, _, package, targets in sorted(entries):
                if (deployment, package) in pairs:
                    continue
                for target in targets:
                    slot = slot_of(deployment, package, target)
                    if len(paid) < slots or slot in paid:
                        pairs.add((deployment, package))
                        paid.add(slot)
                        expected.append({"deployment_id": deployment, "ecosystem": package[0],
                                         "package": package[1], "version": target})
                        break
            with self.subTest(seed=seed):
                self.assertEqual(make_reference_plan(*args, **restrictions), expected)

    def test_rules_3_and_4(self):
        for seed in range(500):
            args, restrictions = scenario(seed)
            day, slots, deployments, releases, advisories, exposures = args
            possible = {}
            for exposure in exposures:
                targets = closers(day, deployments, releases, advisories, exposure, **restrictions)
                if targets:
                    pair = (exposure["deployment_id"], package_of(exposure))
                    possible.setdefault(pair, set()).update(targets)
            for plan in (make_reference_plan, make_plan):
                with self.subTest(seed=seed, plan=plan.__name__):
                    upgrades = plan(*args, **restrictions)
                    done = set()
                    paid = set()
                    for upgrade in upgrades:
                        pair = (upgrade["deployment_id"], package_of(upgrade))
                        self.assertNotIn(pair, done)
                        self.assertIn(upgrade["version"], possible[pair])
                        done.add(pair)
                        paid.add(slot_of(*pair, upgrade["version"]))
                    self.assertLessEqual(len(paid), slots)
                    if len(paid) < slots:
                        self.assertEqual(done, possible.keys())
                    self.assertEqual(upgrades, plan(*args, **restrictions))


if __name__ == "__main__":
    unittest.main()

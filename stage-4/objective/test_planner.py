"""Independent stage-2 planner validity checks using the supplied version oracle."""

import random
import unittest
from itertools import product

from planner import make_plan, make_reference_plan
from versions import parse
from world_2 import fix_by, inside, order, weight
from world_3 import holds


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
    def test_accepted_and_withdrawn_advisories_do_not_seed_upgrades(self):
        active, accepted, withdrawn = (("wren", key) for key in ("active", "accepted", "withdrawn"))
        releases = {package: ("1.0.0", "2.0.0") for package in (active, accepted, withdrawn)}
        deployments = {"d1": {"criticality": 1, "windows": [0],
                              "packages": dict.fromkeys(releases, "1.0.0")}}
        advisories = {
            name: {"ecosystem": ecosystem, "package": name, "published_day": 0,
                   "exploited_day": 0, "likelihood": 1000,
                   "severity": 1 if name == "active" else 100,
                   "ranges": [{"introduced": None, "fixed": "2.0.0"}]}
            for ecosystem, name in releases
        }
        advisories["withdrawn"]["withdrawn_day"] = 0
        rows = [{"deployment_id": "d1", "advisory_id": name, "fix_by": 7,
                 "accepted_until": 0 if name == "accepted" else None}
                for name in ("active", "accepted")]
        expected = [{"deployment_id": "d1", "ecosystem": "wren", "package": "active", "version": "2.0.0"}]
        for planner in (make_reference_plan, make_plan):
            with self.subTest(planner=planner.__name__):
                self.assertEqual(planner(0, 3, deployments, releases, advisories, rows), expected)
                self.assertEqual(planner(0, 3, deployments, releases, advisories, rows[1:]), [])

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


class DependencyPlannerTest(unittest.TestCase):
    def test_simultaneous_extensions_against_exhaustive_oracle(self):
        for ecosystem in ("plain", "wren"):
            for seed in range(100):
                with self.subTest(ecosystem=ecosystem, seed=seed):
                    self.check_scenario(ecosystem, seed)

    def check_scenario(self, ecosystem, seed):
        rng = random.Random(seed)
        packages = [(ecosystem, name) for name in ("a", "b", "c", "not-installed")]
        versions = ["1.0.0", "2.0.0", "3.0.0"]
        releases = {package: versions for package in packages[:-1]}
        deployments = {name: {"criticality": 1, "windows": [0],
                              "packages": {package: rng.choice(versions[:2]) for package in releases}}
                       for name in ("d1", "d2")}
        edges = {}
        requirements = {}
        for source in releases:
            for version in versions:
                targets = rng.sample([p for p in packages if p != source], rng.randrange(3))
                needs = []
                for target in targets:
                    low, high = sorted(rng.sample(range(-1, 4), 2))
                    wanted = {"introduced": versions[low] if low >= 0 else None,
                              "fixed": versions[high] if high < 3 else None}
                    needs.append((target, wanted))
                edges[source, version] = needs
                requirements.setdefault(source, {})[parse(ecosystem, version)] = tuple(
                    (target, *(parse(ecosystem, v) if v is not None else None for v in wanted.values()))
                    for target, wanted in needs)
        yanked = {(*package, version) for package in releases for version in versions
                  if rng.randrange(7) == 0}
        slots = rng.randint(1, 5)
        advisories = {package[1]: {"ecosystem": ecosystem, "package": package[1], "severity": 90,
                                 "likelihood": 0, "published_day": 0, "exploited_day": None,
                                 "ranges": [{"introduced": None, "fixed": "3.0.0"}]}
                      for package in releases}
        exposures = [{"deployment_id": name, "advisory_id": package[1], "fix_by": 7}
                     for name, deployment in deployments.items() for package in deployment["packages"]]

        def valid(running, moves):
            final = {**running, **moves}
            return all(holds(ecosystem, final.get(target), wanted)
                       for source, version in final.items() for target, wanted in edges[source, version]
                       if source in moves or target in moves)

        def cost(planned):
            return {slot_of(name, package, target) for name, moves in planned.items()
                    for package, target in moves.items()}

        for planner in (make_reference_plan, make_plan):
            upgrades = planner(0, slots, deployments, releases, advisories, exposures,
                               requirements=requirements, yanked=yanked)
            deadlines = {name: {package[1]: 7 for package in deployment["packages"]}
                         for name, deployment in deployments.items()}
            self.assertEqual(upgrades, planner(0, slots, deployments, releases, advisories, deadlines,
                                                requirements=requirements, yanked=yanked))
            chosen = {name: {} for name in deployments}
            for upgrade in upgrades:
                name, package, target = upgrade["deployment_id"], package_of(upgrade), upgrade["version"]
                self.assertNotIn(package, chosen[name])
                self.assertIn(target, releases[package])
                self.assertNotIn((*package, target), yanked)
                self.assertGreater(order(ecosystem, target), order(ecosystem, deployments[name]["packages"][package]))
                chosen[name][package] = target
            paid = cost(chosen)
            self.assertLessEqual(len(paid), slots)
            for name, deployment in deployments.items():
                running, moves = deployment["packages"], chosen[name]
                self.assertTrue(valid(running, moves), upgrades)
                if len(paid) == slots:
                    continue
                pending = sorted(set(running) - moves.keys())
                options = [
                    [None] + [v for v in releases[p] if order(ecosystem, v) > order(ecosystem, running[p])
                              and (*p, v) not in yanked] for p in pending]
                for combination in product(*options):
                    if "3.0.0" not in combination:
                        continue
                    extra = {p: v for p, v in zip(pending, combination) if v is not None}
                    extension = {**chosen, name: {**moves, **extra}}
                    self.assertFalse(len(cost(extension)) <= slots and valid(running, extension[name]),
                                     (planner.__name__, upgrades, name, extra))


if __name__ == "__main__":
    unittest.main()

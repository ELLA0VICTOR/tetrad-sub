"""Time both planner revisions on the examiner's volume inputs without HTTP overhead."""

import argparse
from contextlib import redirect_stdout
from dataclasses import dataclass
from io import StringIO
from time import perf_counter
from types import SimpleNamespace

from evaluate import load_baseline
from fleet import Fleet
from planner import make_plan
import probe3


class SerialPool:
    def __init__(self, *_args):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def map(self, operation, items):
        return map(operation, items)


@dataclass
class Response:
    status: int
    method: str
    path: str
    dt: float = 0.0
    text: str = ""


class VolumeInput:
    def __init__(self):
        self.fleet = None
        self.cases = {}

    def reset(self, body):
        self.fleet = Fleet(body)
        return Response(204, "POST", "/_test/reset")

    def post(self, path, body, token):
        return self.call("POST", path, body, token)

    def call(self, method, path, body=None, token=None, **_kwargs):
        status = 200
        if path == "/releases":
            status, _ = self.fleet.release(body)
        elif path == "/advisories":
            status, _ = self.fleet.publish(body)
        elif path.endswith("/scans"):
            status, _ = self.fleet.scan(path.split("/")[2], body)
        elif path == "/plans":
            day, slots = body["day"], body["slots"]
            snapshot = self.fleet.planner_inputs(day, slots)
            if snapshot is not None:
                args, kwargs = snapshot
                # Later scans replace one deployment's packages. Keep this day's mapping.
                dep = {name: row.copy() for name, row in args[2].items()}
                self.cases[day] = ((day, slots, dep, *args[3:]), kwargs)
            status = 201
        elif path == "/_test/import":
            status = 204
        return Response(status, method, path)


def cases(seed):
    capture = VolumeInput()
    probe3.A = capture
    probe3.ARGS = SimpleNamespace(seed=seed)
    probe3.ThreadPoolExecutor = SerialPool
    def check_fixture(_line, label, ok, detail):
        if not ok:
            raise RuntimeError(f"{label}: {detail}")

    probe3.check = check_fixture
    with redirect_stdout(StringIO()):
        probe3.sec_volume()
    return capture.cases


def timed(planner, args, kwargs, runs):
    worst = 0
    for _ in range(runs):
        started = perf_counter()
        upgrades = planner(*args, **kwargs)
        worst = max(worst, (perf_counter() - started) * 1000)
    return worst, upgrades


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline")
    parser.add_argument("seeds", type=int, nargs="+")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--all-days", action="store_true")
    options = parser.parse_args()
    baseline = load_baseline(options.baseline)
    for seed in options.seeds:
        print(f"seed {seed}", flush=True)
        snapshots = cases(seed)
        days = sorted(snapshots) if options.all_days else [max(snapshots)]
        for day in days:
            args, kwargs = snapshots[day]
            exposures = args[-1]
            if isinstance(exposures, dict):
                exposures = [{"deployment_id": name, "advisory_id": advisory, "fix_by": deadline}
                             for name, deadlines in exposures.items() for advisory, deadline in deadlines.items()]
            before, expected = timed(baseline, (*args[:-1], exposures), kwargs, options.runs)
            after, result = timed(make_plan, args, kwargs, options.runs)
            assert result == expected, (seed, day, len(result), len(expected))
            print(f"day {day:3}: {before:7.2f} ms before, {after:7.2f} ms after, "
                  f"{len(result)} identical upgrades", flush=True)


if __name__ == "__main__":
    main()

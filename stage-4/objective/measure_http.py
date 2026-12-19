"""Measure full-volume stage 3 plans using 50 concurrent HTTP clients on two CPUs."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from itertools import count
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter, sleep

import httpx

from evaluate import stress_case, stress_pairs


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def populate(client, workers, concentrated):
    _, _, deployments, releases, advisories, _ = stress_case(concentrated)
    reset = {
        "teams": [{"team_id": f"t{i}", "token": f"team-{i}"} for i in range(20)],
        "deployments": [
            {"deployment_id": name, "team_id": f"t{i % 20}",
             "criticality": deployment["criticality"], "windows": [4]}
            for i, (name, deployment) in enumerate(deployments.items())
        ],
        "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
    }
    client.post("/_test/reset", json=reset).raise_for_status()
    keys = count()

    def write(rows, token):
        def send(item):
            key, (path, body) = item
            response = client.post(path, json={**body, "day": 0}, headers={
                "Authorization": f"Bearer {token}", "Idempotency-Key": f"seed-{key}",
            })
            if response.status_code not in (200, 201):
                raise AssertionError((path, response.status_code, response.text))

        list(workers.map(send, zip(keys, rows)))

    bounds = {holder: (required[1], cutoff)
              for holder, required, cutoff in stress_pairs(releases, concentrated)}

    def released():
        for key, versions in releases.items():
            ecosystem, package = key
            for index, version in enumerate(versions):
                row = {"ecosystem": ecosystem, "package": package, "version": version}
                if key in bounds:
                    required, cutoff = bounds[key]
                    row["requires"] = [{"package": required, "range": {
                        "introduced": cutoff if index else None, "fixed": None if index else cutoff,
                    }}]
                yield "/releases", row

    write(released(), "feed")
    write((("/advisories", {"advisory_id": identifier, **{
        k: v for k, v in advisory.items() if k not in ("published_day", "exploited_day")
    }}) for identifier, advisory in advisories.items()), "feed")
    write(((f"/deployments/{name}/scans", {
        "packages": [{"ecosystem": ecosystem, "package": package, "version": version}
                     for (ecosystem, package), version in deployment["packages"].items()]
    }) for name, deployment in deployments.items()), "scanner")
    summary = client.get("/summary", headers={"Authorization": "Bearer ops"}).json()
    assert summary["open_exposures"] == 180_000, summary


def wave(client, workers, day, retries):
    barrier = Barrier(50)

    def send(index):
        barrier.wait(timeout=15)
        started = perf_counter()
        headers = {"Authorization": "Bearer ops", "Idempotency-Key": f"day-{day}"}
        if retries or index == 0:
            response = client.post("/plans", json={"day": day, "slots": 1000}, headers=headers)
        else:
            target = ("/summary", "/exposures?limit=50", "/deployments/D0")[index % 3]
            response = client.get(target, headers=headers)
        return index, perf_counter() - started, response

    results = list(workers.map(send, range(50)))
    answer = results[0][2]
    assert answer.status_code == 201, answer.text
    assert answer.json()["plan"]["upgrades"]
    for index, _, response in results[1:]:
        if retries:
            assert response.status_code == 201 and response.content == answer.content, index
        else:
            assert response.status_code == 200, response.text
    return (max(duration for index, duration, _ in results if retries or index == 0),
            max(duration for _, duration, _ in results))


def measure(concentrated, waves, reference):
    root = Path(__file__).resolve().parents[1]
    affinity = os.sched_getaffinity(0)
    server_cpus = sorted(affinity)[-2:]
    cpus = ",".join(map(str, server_cpus))
    with TemporaryDirectory(prefix="exposure-s3-http-") as storage:
        port = free_port()
        env = {**os.environ, "PORT": str(port), "EXPOSURE_STATE_PATH": f"{storage}/fleet.sqlite3",
               "EXPOSURE_PLANNER": "reference" if reference else "risk"}
        server = subprocess.Popen(["taskset", "-c", cpus, sys.executable, str(root / "server.py")],
                                  cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            client_cpus = affinity.difference(server_cpus)
            if client_cpus:
                os.sched_setaffinity(0, client_cpus)
            with (httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=15, trust_env=False,
                               limits=httpx.Limits(max_connections=50, max_keepalive_connections=50)) as client,
                  ThreadPoolExecutor(max_workers=50) as workers):
                deadline = perf_counter() + 60
                while True:
                    try:
                        client.get("/health").raise_for_status()
                        break
                    except httpx.TransportError:
                        if server.poll() is not None or perf_counter() > deadline:
                            raise
                        sleep(0.05)
                populate(client, workers, concentrated)
                profile = "concentrated" if concentrated else "spread"
                for i in range(waves):
                    retries = i % 2 == 1
                    slow_plan, slow_request = wave(client, workers, 4 + 7 * i, retries)
                    load = "50 plan calls with the same key" if retries else "1 plan and 49 fleet reads"
                    print(f"{profile} wave {i + 1} ({load}): "
                          f"max plan {slow_plan * 1000:.1f} ms, max request {slow_request * 1000:.1f} ms",
                          flush=True)
        finally:
            os.sched_setaffinity(0, affinity)
            server.terminate()
            server.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--waves", type=int, default=6, choices=range(1, 27))
    parser.add_argument("--reference", action="store_true")
    options = parser.parse_args()
    for concentrated in (False, True):
        measure(concentrated, options.waves, options.reference)


if __name__ == "__main__":
    main()

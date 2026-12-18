# Exposure stage 3 planner verification

The planner preserves the stage 3 starting policy under `EXPOSURE_PLANNER=reference`.
The default ranks simultaneous upgrades by projected reduction in advisory weight per
slot, with extra weight for deployments that wait longer for their next maintenance
window. Non-plain upgrades share a slot when they use the same package and target.
Before returning a plan with unused slots, the planner searches for every remaining
legal closing extension. The bounded proposal search helps order choices. The final
extension search checks rule 4 without a search cutoff.

## Quarter loss

The supplied `world_3` generator and simulator replayed identical quarters for both
policies. The simulator checked plans against the applicable window, release, yank,
freeze, dependency and slot rules before applying them and computing the quarter's loss.

| Size | Seed | Profile | Starting policy | Default | Reduction |
|---|---:|---|---:|---:|---:|
| Development | 17 | standard | 698,626 | 650,597 | 6.87% |
| Development | 17 | shared | 578,259 | 558,285 | 3.45% |
| Development | 17 | staggered | 609,382 | 584,355 | 4.11% |
| Development | 29 | standard | 2,652,458 | 1,965,699 | 25.89% |
| Development | 29 | shared | 5,651,898 | 1,809,221 | 67.99% |
| Development | 29 | staggered | 3,312,578 | 1,671,308 | 49.55% |
| Regular holdout | 1459 | standard | 376,780,230 | 218,450,922 | 42.02% |
| Regular holdout | 1459 | shared | 477,475,295 | 213,180,311 | 55.35% |
| Regular holdout | 1459 | staggered | 448,319,451 | 204,213,534 | 54.45% |
| Regular holdout | 2161 | standard | 297,760,927 | 170,970,037 | 42.58% |
| Regular holdout | 2161 | shared | 417,207,362 | 176,720,095 | 57.64% |
| Regular holdout | 2161 | staggered | 386,043,521 | 155,431,349 | 59.74% |
| Largest generated quarter | 439 | shared | 1,371,102,770 | 513,708,835 | 62.53% |

Both policies reproduced the worked example. Two slots left the exposure open. Three
slots moved `libz` to `1.1.0`, `api` to `2.0.0`, and `worker` to `2.0.0` together.
The planner test also exhausts every possible extension in 200 small scenarios with
requirements, including cycles and missing targets, and checks 500 carried stage 2 scenarios.

## HTTP latency

The latency benchmark uses 20 teams, 300 deployments, 100 packages, 3,000 releases,
600 advisories, 30 installed packages per deployment, and 180,000 open exposures.
The spread case has advisories distributed across 30 packages and three pairs of
packages with version-dependent requirements. The concentrated case has all advisories
on a single package with 2,900 releases and one version-dependent client.

Four waves per case alternated a plan with 49 fleet reads and 50 concurrent plan requests
using the same idempotency key. The benchmark starts the server with affinity to two
CPUs and runs the client on the remaining CPUs when available. It measures through
receipt of the complete response body. The slowest default plan took **707.7 ms** in
the spread case and **341.4 ms** in the concentrated case. On the largest generated
quarter, the slowest in-process default plan took **349.0 ms**.

The selectable starting policy is provided for comparison. In a separate run with
the client sharing server CPUs, its slowest response exceeded one second in both
full-volume stress cases. The one-second HTTP result above is for the default planner.

## Reproduce

From the result repository, with the challenge checkout's virtual environment active,
run these commands.

```sh
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PWD/stage-3:/home/kolev/df/challenges/exposure/test"
export EXPOSURE_PLANNER=risk
python stage-3/objective/test_planner.py
python stage-3/objective/evaluate.py --example
python stage-3/objective/evaluate.py --size dev --profile standard --profile shared --profile staggered --jobs 2 17 29 101 803
python stage-3/objective/evaluate.py --profile standard --profile shared --profile staggered --jobs 3 1459 2161
python stage-3/objective/evaluate.py --size full --profile shared 439
python stage-3/objective/measure_http.py --waves 4
```

# Exposure stage 4 planner verification

The default planner proposes upgrades that close unaccepted exposures. It ranks candidates by projected risk reduction per slot, gives more weight to deployments with longer waits between maintenance windows, and shares slots across deployments when allowed. Its final search checks for legal closing extensions whenever slots remain. The reference, selected with `EXPOSURE_PLANNER=reference`, runs the stage 3 starting policy with accepted exposures removed.

The evaluator replays the same supplied `world_4` quarters with both policies. It builds planner inputs from the simulator's latest reported scans, current advisory revisions, and the exposures reconstructed by its moment-based model. The simulator verifies each daily plan against rules 3 and 4 before using its original delayed scans, acceptances, withdrawals, and upgrade failures to calculate loss.

## Quarter loss

| Size | Seed | Profile | Reference | Default | Reduction |
|---|---:|---|---:|---:|---:|
| Development | 23 | standard | 2,429,334 | 1,588,618 | 34.61% |
| Development | 23 | shared | 3,247,860 | 1,244,444 | 61.68% |
| Development | 23 | staggered | 4,292,900 | 1,398,614 | 67.42% |
| Development | 23 | interrupted | 6,634,955 | 2,072,177 | 68.77% |
| Development | 61 | standard | 907,783 | 672,063 | 25.97% |
| Development | 61 | shared | 1,091,214 | 552,490 | 49.37% |
| Development | 61 | staggered | 1,075,689 | 617,689 | 42.58% |
| Development | 61 | interrupted | 2,023,914 | 792,482 | 60.84% |
| Holdout | 941 | standard | 1,820,268 | 1,115,368 | 38.73% |
| Holdout | 941 | shared | 1,577,005 | 989,824 | 37.23% |
| Holdout | 941 | staggered | 1,780,487 | 1,062,754 | 40.31% |
| Holdout | 941 | interrupted | 2,572,110 | 1,628,223 | 36.70% |
| Holdout | 1307 | standard | 1,404,164 | 1,201,282 | 14.45% |
| Holdout | 1307 | shared | 1,641,104 | 1,215,025 | 25.96% |
| Holdout | 1307 | staggered | 1,905,277 | 1,143,644 | 39.97% |
| Holdout | 1307 | interrupted | 2,258,116 | 1,449,238 | 35.82% |
| Regular holdout | 2741 | standard | 167,975,179 | 96,882,149 | 42.32% |
| Regular holdout | 2741 | shared | 288,601,076 | 107,787,392 | 62.65% |
| Regular holdout | 2741 | staggered | 253,153,466 | 89,678,526 | 64.58% |
| Regular holdout | 2741 | interrupted | 308,471,677 | 123,414,769 | 59.99% |
| Largest generated quarter | 8191 | interrupted | 1,683,467,499 | 758,498,592 | 54.94% |

Both policies passed the stage 3 worked dependency example, and the planner checks cover acceptances and withdrawals, literal reference ordering, deterministic selection, and exhaustive rule 4 checks on small dependency graphs.

## Full-volume latency

The HTTP fixture uses 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 installed packages per deployment, and 180,000 open exposures. Both variants include version-dependent requirements. The spread fixture distributes advisories across 30 packages. The concentrated fixture places them on one package with 2,900 releases. The service runs on two CPUs.

| Fixture | Slowest plan alongside 49 fleet reads | Slowest of 50 same-key plan requests |
|---|---:|---:|
| Spread | 518.3 ms | 834.2 ms |
| Concentrated | 383.7 ms | 366.6 ms |

All eight HTTP waves stayed within the specification's 1 s limit. The spread fixture exceeded the team's 500 ms target and returned 7,578 upgrades. The timing includes receipt of the complete response body. At full volume, the in-process stress benchmark peaked at 404.78 ms for the default and 1,423.62 ms for the selectable reference. The largest generated quarter peaked at 565.62 ms before the planner's target reuse improvements.

## Reproduce

From the challenge checkout, run:

```sh
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PWD/band-work/result/stage-4:$PWD/challenges/exposure/test"
export EXPOSURE_PLANNER=risk
.venv/bin/python band-work/result/stage-4/objective/test_planner.py
.venv/bin/python band-work/result/stage-4/objective/evaluate.py --size dev --profile standard --profile shared --profile staggered --profile interrupted --example 23 61
.venv/bin/python band-work/result/stage-4/objective/evaluate.py --size dev --profile standard --profile shared --profile staggered --profile interrupted --jobs 2 941 1307
.venv/bin/python band-work/result/stage-4/objective/evaluate.py --profile standard --profile shared --profile staggered --profile interrupted 2741
.venv/bin/python band-work/result/stage-4/objective/evaluate.py --size full --profile interrupted 8191
.venv/bin/python band-work/result/stage-4/objective/evaluate.py --benchmark 3
.venv/bin/python band-work/result/stage-4/objective/measure_http.py --waves 4
```

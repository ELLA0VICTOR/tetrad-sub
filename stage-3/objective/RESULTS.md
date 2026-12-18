# Exposure Stage 2 planner verification

The default planner ranks slots by projected risk reduction. A non-plain slot combines
deployments that can take the same release. Version selection includes newly opened exposures
in the projected risk and excludes yanked releases. A plan considers only deployments that
are both in-window and unfrozen. The service can run the literal starting policy by setting
`EXPOSURE_PLANNER=reference`.

## Quarter loss

Both policies replayed the same quarters from the supplied `world_2.make_quarter` generator.
The generator defaults to 90 days, 200 deployments, 60 packages and 400 advisories. `World`
applies and validates the plans and computes loss after each day's upgrades. Seeds 1–4 were
used during development. Seeds 73517, 83921 and 92761 were first run after the candidate
policy was fixed.

| Seed | Starting policy loss | Improved policy loss | Reduction |
|---:|---:|---:|---:|
| 1 | 86,292,676 | 40,241,431 | 53.37% |
| 2 | 33,545,621 | 14,762,235 | 55.99% |
| 3 | 54,541,659 | 20,048,122 | 63.24% |
| 4 | 59,667,185 | 17,097,510 | 71.35% |
| 73517 | 44,553,902 | 19,872,029 | 55.40% |
| 83921 | 56,501,017 | 17,593,255 | 68.86% |
| 92761 | 54,914,060 | 21,554,913 | 60.75% |

## HTTP latency

The benchmark starts the stage 2 HTTP server with affinity to two CPUs and populates it
through its API. Both distributions use 20 teams, 300 deployments, 100 packages, 3,000
releases, 600 advisories, 30 packages per deployment and 180,000 open exposures. The spread
profile distributes advisories across 30 packages. The concentrated profile puts all 600 on
one package with 2,901 releases and distinct running versions across the deployments.

Six waves per profile alternated a plan with 49 fleet reads and 50 concurrent plan requests
with the same idempotency key. The slowest default plan finished in 784.8 ms in the spread
profile and in 368.2 ms in the concentrated profile. The clock stops after the client has
received the full HTTP response body. Response validation follows the timed interval.

## Reproduce

From the result repository, with the challenge checkout's virtual environment active:

```sh
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PWD/stage-2:/home/kolev/df/challenges/exposure/test"
python stage-2/objective/check_versions.py
python stage-2/objective/test_planner.py
EXPOSURE_PLANNER=risk python stage-2/objective/evaluate.py 1 2 3 4 73517 83921 92761 --jobs 2
python stage-2/objective/measure_http.py --waves 6
python stage-2/objective/measure_http.py --reference --waves 4
```

The version checks covered 12,058 inputs and 120,279 ordering and equality pairs against
the supplied stage 2 oracle. The planner checks compared the starting policy to a literal
implementation and checked both policies' legality on 500 generated scenarios. The scripts
exercise the objective and its limits. Independent service acceptance uses the challenge
harness and the examiner's black-box checks.

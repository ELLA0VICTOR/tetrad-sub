# Examiner acceptance — exposure stage 2 at f9a62d8503bbc832eb8ee61c9b3bbad665683c2d

Run folder: `band-work/checks/examiner-s2-f9a62d8-20261218T213042867082262` (fresh clone at the id).
Harness: normal `band-work/checks/exposure-stage-2-20261218T215257762549069` (stage 1 8/8, stage 2 12/12),
isolated `band-work/checks/exposure-stage-2-20261218T215419584086770` (stage 1 8/8, stage 2 12/12),
both `--repo` = the clean clone, report revision f9a62d8.

| Check | Result |
|---|---|
| run2.sh (RUN.md verbatim, 2 CPU/3 GiB, `--network none`) | PASS; healthy 6.24 s (RUN.md build+start), stage-1/ untouched, no sample ids in service code |
| probe2.py --seed 4242 (N1-N24, fuzz, kill -9, full volume) | 265 passed, 0 failed; slowest reply 0.395 s (scan); worst plan 0.147 s; 1000 reads at 50 in flight slowest 0.244 s |
| probe1_compat.py (stage-1 E lines vs stage 2) | 439 passed, 0 failed; slowest 0.169 s (import 2.725 s, limit 10 s) |
| dashboard_check.py (Chromium) | 50 passed, 0 failed |
| import1_check.py (real stage-1 export) | 23 passed, 0 failed |
| versions_fuzz.py (stage-2/versions.py, seeds 11, 12) | PASS |
| N33: EXPOSURE_PLANNER=reference vs examiner starting policy, 12 fuzz rounds | identical plans; default planner differs (7 plans) and stays legal (control) |
| N34 loss (world_2 via HTTP, examiner seeds) | 5150: 62,060,599 -> 23,421,064; 31337: 62,156,996 -> 25,321,469; 271828: 69,704,072 -> 25,063,887; largest 8086: 136,826,646 -> 53,744,187 |
| RUN.md container, kill -9 + `docker start` | state identical, yank/freeze/plan retries identical, frozen day honoured; healthy 2.84 s after kill |

Observation (not a spec line): at 360 px the exposure table scrolls sideways inside its card,
so version/due/state are off-screen until scrolled.
Note: the volume section's scan order uses threads, so the same seed does not replay the exact
same requests twice.

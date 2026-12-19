# Tetrad

Tetrad uses four seats so implementation, optimization, and acceptance have separate owners while one lead maintains the requirements and handoffs.

## Seat setup

| Seat | Harness | Model | Effort | Role |
|---|---|---|---|---|
| Lead | Claude Code | `opus` (`claude-opus-5-5` in usage logs) | `medium` | Owns the plan, assignments, acceptance ledger, and final report |
| Builder | Codex | `gpt-6.2-sol` | `high` | Implements the service and run instructions |
| Objective | Codex | `gpt-6.2-sol` | `high` | Keeps the reference policy runnable and measures candidate improvements |
| Examiner | Claude Code | `opus` (`claude-opus-5-5` in usage logs) | `medium` | Writes independent black-box checks and accepts or rejects exact commits |

The seats were created with the BAND 0.6.3 CLI and ran as BAND-owned local runtimes in Ubuntu 24.04 under WSL 2, with Docker Desktop and Python 3.12. Create one owned seat per file in [mandates/](mandates/) and paste the full file as its owner instructions. Give the runtimes access to the result workspace, Git, the harness, and Docker. The Codex seats used separate local Codex homes and workspace allowances. Lead and Examiner shared Claude Pro. Agents committed with their own seat names as authors.

## How the seats work

Lead translates the specification into numbered requirements before assigning work. Every handoff carries the complete task and specification, assigned requirement numbers, file ownership, and the evidence expected back. Builder and Objective own disjoint files, then hand their full commit IDs to Examiner. Examiner writes checks from the spec before inspecting the implementation, tests the exact commit in a clean clone, and records results per requirement. This costs an additional implementation and review cycle when a check fails, but it gives the team an explicit reason to reject a result.

Each stage had its own BAND room and one human dispatch. Earlier stage folders were frozen. Objective measured the starting policy and the candidate on the same inputs and kept the reference selectable. The timing mandates ask Builder and Objective to keep expensive planning outside request handling, and Examiner to reject replies that exceed half their stated time limit under parallel load.

## Time and usage

Room time is measured from the first to the last seat chat message in each full room download. Stage 3 ends at the last seat message because the room has no acceptance report. [usage.json](usage.json) counts the 16 formal provider sessions, one per seat per stage. It excludes 13 Toy, practice, and unbound sessions that also named the workspace.

Token totals include input, cache writes, cache reads, and output. Estimated spend uses the event harness's per-model token rates. The seats ran on existing plans and allowances. Actual billing was unavailable.

| Stage | Room time | Claude Opus 5.5 tokens (output) | GPT-6.2-Sol tokens (output) | Estimated spend |
|---|---:|---:|---:|---:|
| 1 | 20m 06s | 11,849,872 (59,975) | 8,821,778 (37,429) | USD 6.89 |
| 2 | 1h 24m 03s | 31,235,019 (144,705) | 41,192,261 (130,320) | USD 17.55 |
| 3 | 59m 16s | 13,650,675 (95,868) | 74,964,202 (175,148) | USD 16.29 |
| 4 | 2h 30m 33s | 34,832,754 (178,135) | 75,621,305 (171,361) | USD 23.85 |
| Total | 5h 13m 58s | 91,568,320 (478,683) | 200,599,546 (514,258) | USD 64.58 |

## Reviews that changed the work

- **Stage 2 timing.** Examiner's full-volume plans on `05999f0` reached 1.450 s on day 2 against a 1 s limit. Builder reduced input preparation cost in `87166da`, and Objective optimized the planner in `69c1099` and `f9a62d8`. At `f9a62d8`, Examiner measured a worst plan of 0.147 s and a worst mixed-load reply of 0.395 s. The 630 compared daily plans and associated loss were unchanged by the final speed-up. [Stage 2 room](room-2.json)
- **Stage 3 timing.** At `eb0e359`, the mixed probe showed a 558 ms plan and 546 ms scan. Builder committed admission and mutation-priority changes in `51f764a`. Builder's archived-build retest finished all 401 mixed requests, with maxima of 428 ms for planning, 408 ms for scanning, and 372 ms for reads. The separate full-size import took 6.32 s, which meets the stated 10 s limit and exceeds the team's 5 s margin. [Stage 3 room](room-3.json)

- **Stage 4 timing.** Examiner's initial parallel load probe reached 2.58 s. The team indexed historical reads and late scans, shared work between repeated requests, and reused unchanged planner inputs. At `fd51116` the same load probe's slowest reply was 0.546 s. The separate heavy plan burst still produced the 1.101 s reply described below. [Stage 4 room](room-4.json)

## Objective results

These are local comparisons to each stage's starting policy on the supplied world and the seats' chosen seeds. They are separate from the event's judging results.

| Stage | Local measurement |
|---|---|
| 1 | Examiner measured 41–56% lower loss on six default quarters and 55–64% lower loss on four largest-volume quarters. |
| 2 | Examiner measured 59–64% lower loss in four end-to-end quarters, including the largest profile. |
| 3 | Objective measured 42–60% lower loss on six held-out profiles and 62.53% lower loss on one largest generated quarter. The band stopped before independent Stage 3 acceptance. [Objective results](stage-3/objective/RESULTS.md) |
| 4 | Examiner measured 53–67% lower loss than the starting policy on four quarters at `6a4e2b9`. At `fd51116`, loss matched the preceding build on the five audited quarters using seeds 8401–8405. [Stage 4 room](room-4.json) |

## Changes from rehearsal

Rehearsal gave us two changes to the factory. We separated the Codex workspace allowances after a shared credit interruption. We introduced the half-limit timing margin after parallel load exposed slow replies. Keeping heavy checks sequential also reduced interference between Examiner and the other seats.

## Limitations

During Stage 3, Lead and Examiner reached their shared Claude allowance and Objective reached its Codex allowance. The band stopped before final acceptance. A separate isolated run from a clean clone passed all 26 available checks across Stages 1–3. The Stage 3 full-size import took 6.32 s against the event's 10 s limit and our 5 s target.

During Stage 4, Lead reported a 1.101 s reply in Examiner's 50-caller plan burst after a longer simulation, exceeding the event's 1 s limit. Six later Docker retests without the simulation passed the team's 0.5 s target, with a maximum of 0.458 s. The new trials did not reproduce the fresh-wave miss in 3 runs. The maximum fresh-wave reply was 0.730 s. The best retest with all five audited quarters completed peaked at 0.629 s. Across all three waves of each completed trial, 0 replies exceeded 1 s. Separately, in trial 3's warm-up, quarter seed 8403 timed out at 1.004 s. The remaining quarters and the burst ran in the same container. [Timing reproduction](#timing-reproduction)

Builder's Codex workspace ran out of credits after Lead's final report. The submission preserves the original timing miss. The formal run received no outside fix or follow-up dispatch. The outside-room retests are local measurements. The event's held suites and scores are separate.

## Timing reproduction

Examiner's Bash call and run logs in the [Stage 4 room](room-4.json) identify `examiner/s4/run4.sh`, the audited quarter runs `loss4.txt` and `loss4-largest.txt`, and the failing `planburst.txt`. The five original quarter runs took 1,046.8 s in total. The original full acceptance run also performed earlier feature probes and import checks.

For the reproduction, each trial started a fresh Docker container built from `fd51116` with 2 CPUs and 3 GiB of memory. The commands below ran in order against the same container, using the challenge Python environment. The reproduction began with the five quarters and omitted the earlier feature and import probes. The burst used the default `wren` fixture, with 300 deployments, 9,000 proposed upgrades and a 711,044-byte uncompressed reply.

~~~sh
python examiner/s4/loss4.py "$BASE" 8401:standard 8402:shared 8403:staggered 8404:interrupted
python examiner/s4/loss4.py "$BASE" 8405:interrupted --largest
python examiner/s4/planburst.py "$BASE"
~~~

The table covers the 50 simultaneous callers on the first plan request in each trial. P95 uses the nearest rank. The plan replay and mixed wave also ran after the fresh wave.

| Trial | Five-quarter warm-up | Worst | P95 | Median | Replies over 1 s | Replies over 0.5 s |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 14m 50s | 0.730 s | 0.721 s | 0.667 s | 0 | 50 |
| 2 | 14m 24s | 0.629 s | 0.616 s | 0.572 s | 0 | 48 |
| 3 | 14m 30s | 0.420 s | 0.415 s | 0.377 s | 0 | 0 |

## Reuse

Point [Tetrad's four mandates](mandates/) at any staged specification and paste the spec into the Lead's dispatch. Start a fresh room for each stage. Keep the earlier folders frozen, and have Examiner check the exact new commit with a fresh output directory.

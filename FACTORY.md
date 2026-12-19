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

Times are first to last seat text in each room. Stage 3 ends at the last seat reply rather than an acceptance report. Output tokens below are grouped by the provider sessions for each room. [usage.json](usage.json) includes input, cache reads, cache writes, and output from all 12 formal sessions.

| Stage | Room time | Lead output | Builder output | Objective output | Examiner output | Total output |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 20m 06s | 31,678 | 23,707 | 13,722 | 28,297 | 97,404 |
| 2 | 84m 03s | 45,004 | 52,531 | 77,789 | 99,701 | 275,025 |
| 3 | 59m 16s | 36,235 | 94,777 | 80,371 | 59,633 | 271,016 |
| Total | | 112,917 | 171,015 | 171,882 | 187,631 | 643,445 |

Claude Opus 5.5 used 300,548 output tokens. GPT-6.2-Sol used 342,897. The run used the seats' existing plans and workspace allowances. The team did not record actual billing. Cached input volumes and output counts in `usage.json` describe the workload.

## Reviews that changed the work

- **Stage 2 timing.** Examiner's full-volume plans on `05999f0` reached 1.450 s on day 2 against a 1 s limit. Builder reduced input preparation cost in `87166da`, and Objective optimized the planner in `69c1099` and `f9a62d8`. At `f9a62d8`, Examiner measured a worst plan of 0.147 s and a worst mixed-load reply of 0.395 s. The 630 compared daily plans and associated loss were unchanged by the final speed-up. [Stage 2 room](room-2.json)
- **Stage 3 timing.** At `eb0e359`, the mixed probe showed a 558 ms plan and 546 ms scan. Builder committed admission and mutation-priority changes in `51f764a`. Builder's archived-build retest finished all 401 mixed requests, with maxima of 428 ms for planning, 408 ms for scanning, and 372 ms for reads. The separate full-size import took 6.32 s, which meets the stated 10 s limit and exceeds the team's 5 s margin. [Stage 3 room](room-3.json)

## Objective results

These are local comparisons to each stage's starting policy on the supplied world and the seats' chosen seeds. They are separate from the event's judging results.

| Stage | Local measurement |
|---|---|
| 1 | Examiner measured 41–56% lower loss on six default quarters and 55–64% lower loss on four largest-volume quarters. |
| 2 | Examiner measured 59–64% lower loss in four end-to-end quarters, including the largest profile. |
| 3 | Objective measured 42–60% lower loss on six held-out profiles and 62.53% lower loss on one largest generated quarter. The band stopped before independent Stage 3 acceptance. [Objective results](stage-3/objective/RESULTS.md) |

## Failures, changes, and limits

Rehearsal gave us two changes to the factory. We separated the Codex workspace allowances after a shared credit interruption. We introduced the half-limit timing margin after parallel load exposed slow replies. Keeping heavy checks sequential also reduced interference between Examiner and the other seats.

During formal Stage 3, Lead and Examiner reached the shared Claude allowance and Objective reached its Codex allowance. The room stopped without a final acceptance report. Stage 4 was not dispatched. A separate isolated harness run from a clean clone of the existing Stage 3 commit passed Stage 1 at 8/8, Stage 2 at 12/12, and Stage 3 at 6/6. That is the basis for the shipped-check claim. The full-size import's 5 s internal margin is still open.

## Reuse

Point [Tetrad's four mandates](mandates/) at any staged specification and paste the spec into the Lead's dispatch. Start a fresh room for each stage. Keep the earlier folders frozen, and have Examiner check the exact new commit with a fresh output directory.

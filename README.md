<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/tetrad-logo-light.svg" />
    <img src="docs/tetrad-logo.svg" width="96" height="96" alt="Tetrad logo" />
  </picture>
</p>

<h1 align="center">Tetrad</h1>

<p align="center">
  <img src="https://img.shields.io/badge/BAND-0.6.3_CLI-6E56CF?style=for-the-badge&labelColor=20232A" alt="BAND 0.6.3 CLI" />
  <img src="https://img.shields.io/badge/Claude_Code-Lead_%C2%B7_Examiner-D97757?style=for-the-badge&logo=anthropic&logoColor=D97757&labelColor=20232A" alt="Claude Code: Lead and Examiner" />
  <img src="https://img.shields.io/badge/Codex-Builder_%C2%B7_Objective-10A37F?style=for-the-badge&labelColor=20232A" alt="Codex: Builder and Objective" />
</p>
<p align="center">
  <img src="https://img.shields.io/badge/claude--opus--5--5-medium-D97757?style=for-the-badge&labelColor=20232A" alt="claude-opus-5-5, medium effort" />
  <img src="https://img.shields.io/badge/gpt--6.2--sol-high-10A37F?style=for-the-badge&labelColor=20232A" alt="gpt-6.2-sol, high effort" />
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=3776AB&labelColor=20232A" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/SQLite-journal-0F80CC?style=for-the-badge&logo=sqlite&logoColor=0F80CC&labelColor=20232A" alt="SQLite journal" />
  <img src="https://img.shields.io/badge/Docker-python:3.12--slim-2496ED?style=for-the-badge&logo=docker&logoColor=2496ED&labelColor=20232A" alt="Docker python:3.12-slim" />
</p>
<p align="center">
  <img src="https://img.shields.io/badge/Track-Exposure-111111?style=for-the-badge&labelColor=20232A" alt="Track: Exposure" />
  <img src="https://img.shields.io/badge/Stages_1%E2%80%934-pass-2E9E5B?style=for-the-badge&labelColor=20232A" alt="Stages 1 to 4 pass" />
  <img src="https://img.shields.io/badge/License-MIT-18764B?style=for-the-badge&labelColor=20232A" alt="MIT license" />
</p>

<p align="center"><strong>A four-seat dark factory.</strong></p>

<p align="center">
  Four AI seats built the Exposure service through all four stages<br />
  from one dispatch per stage, with no human message after it.
</p>

<p align="center">
  <a href="#workflow">Workflow</a> ·
  <a href="#results">Results</a> ·
  <a href="#the-exposure-service">Service</a> ·
  <a href="#run-and-reproduce">Run</a> ·
  <a href="FACTORY.md">FACTORY.md</a> ·
  <a href="#license">License</a>
</p>

---

## At a glance

| | |
|---|---|
| **Track** | Exposure (Starfield × BAND: Dark Factory) |
| **Team** | Victor ([ELLA0VICTOR](https://github.com/ELLA0VICTOR)) |
| **Stage reached** | 4. Event harness, isolated mode, on a fresh clone at `610f77b`: stages 1, 2, 3 and 4 pass (highest contiguous: 4) |
| **Room time** | 5 h 13 m 58 s across four rooms |
| **Model spend** | USD 64.58, estimated at the event's per-model rates |
| **Human input** | One dispatch per stage. No human wrote or committed code under `stage-1/` to `stage-4/` |
| **Factory definition** | Four mandate files, 1,573 words in total, with no mention of the track or the event |

## Contents

- [The factory](#the-factory)
- [Workflow](#workflow)
- [Results](#results)
- [A bad result it caught](#a-bad-result-it-caught)
- [The Exposure service](#the-exposure-service)
- [Repository layout](#repository-layout)
- [Run and reproduce](#run-and-reproduce)
- [Limitations](#limitations)
- [Commit authorship](#commit-authorship)
- [Reuse the factory](#reuse-the-factory)
- [License](#license)

## The factory

Implementation, optimisation and acceptance each have their own owner, and one Lead keeps the requirements and the handoffs. No seat approves its own work.

| Seat | Harness | Model · effort | Owns |
|---|---|---|---|
| **Lead** | Claude Code | `claude-opus-5-5` · medium | The plan, assignments, acceptance ledger and final report. Writes no code. |
| **Builder** | Codex | `gpt-6.2-sol` · high | The service, its Dockerfile and `RUN.md`. |
| **Objective** | Codex | `gpt-6.2-sol` · high | The planner. Keeps the spec's starting policy runnable and measures each candidate against it on the same inputs. |
| **Examiner** | Claude Code | `claude-opus-5-5` · medium | Independent black-box checks written from the spec. Accepts or rejects exact commits. |

**Setup.** Each seat is a BAND-owned local runtime created with the BAND 0.6.3 CLI, running in Ubuntu 24.04 under WSL 2 with Docker Desktop and Python 3.12. Paste one file from [mandates/](mandates/) into each seat's owner instructions. Give the runtimes access to the result workspace, Git, the harness and Docker. The two Codex seats use separate Codex homes and workspace allowances.

**Starting point.** The formal run began from a fresh repository holding only the mandates. In stage 1 the Lead let each seat start from its own files from the team's practice run of the same stage 1 task, re-verified at the new commits ([room-1.json](room-1.json)). Stages 2–4 carry forward the previous formal stage.

**Design choices** (reasons in [FACTORY.md](FACTORY.md)):

- **Numbered requirements.** The Lead turns the spec into requirement IDs before anyone writes code. Every handoff carries the complete task and spec, the assigned IDs, file ownership and the evidence expected back.
- **Disjoint ownership.** Builder and Objective never edit the same files, and each hands its full commit ID to the Examiner.
- **Tests before reading code.** The Examiner writes checks from the spec before inspecting the implementation. It then tests the exact commit in a clean clone under the event's limits (2 CPU, 3 GiB) and records a result per requirement.
- **Half-limit timing margin.** The Examiner rejects replies slower than half the spec's stated limit under parallel load. Builder and Objective keep expensive planning out of request handling.
- **Fresh room per stage.** Earlier `stage-N/` folders stay frozen.

## Workflow

<p align="center">
  <img src="docs/workflow.svg" alt="Tetrad workflow: Dispatch, then Lead, then Builder and Objective, then Examiner, then Verdict. Accept leads to the Lead's final report, then the stage folder is frozen and the room exported. Reject returns the failing input, requirement ID and commit to the Lead, which routes the fix back." width="100%" />
</p>

1. **Dispatch.** A human sends one message to the room: the stage spec. No human writes in the room after that.
2. **Plan.** The Lead posts numbered requirements and hands full-spec tasks to Builder and Objective.
3. **Build.** Builder implements the service. Objective improves the planner and measures it against the starting policy. Each posts a full commit ID.
4. **Examine.** The Examiner runs its spec-derived checks against that exact commit in a clean clone and a limited container.
5. **Verdict.** A rejection names the failing input, the requirement and the commit. The Lead routes the fix back to the owning seat, and the loop repeats on the new commit.
6. **Close.** On acceptance the Lead writes the final report and acceptance ledger. The stage folder is frozen and the room is exported as `room-N.json`.

## Results

| Stage | Room time | Event check | Outcome in the room |
|---|---:|:---:|---|
| 1 | 20 m 06 s | pass | Accepted |
| 2 | 1 h 24 m 03 s | pass | Accepted |
| 3 | 59 m 16 s | pass | Not signed off: the seats reached their model allowances first ([Limitations](#limitations)) |
| 4 | 2 h 30 m 33 s | pass | Final report filed, with one timing miss recorded ([Limitations](#limitations)) |

**Cost.** Token totals include input, cache writes, cache reads and output, from [usage.json](usage.json) (16 sessions: one per seat per stage). Spend is estimated at the event harness's per-model rates; the seats ran on existing plans, so there is no separate bill.

| Stage | Claude Opus 5.5 tokens | GPT-6.2-Sol tokens | Est. spend |
|---|---:|---:|---:|
| 1 | 11,849,872 | 8,821,778 | USD 6.89 |
| 2 | 31,235,019 | 41,192,261 | USD 17.55 |
| 3 | 13,650,675 | 74,964,202 | USD 16.29 |
| 4 | 34,832,754 | 75,621,305 | USD 23.85 |
| **Total** | **91,568,320** | **200,599,546** | **USD 64.58** |

**Objective seat (local measurement, not the event's score).** On the largest stage 4 world quarter, simulated loss fell from `1,683,467,499` with the spec's starting policy to `758,498,592` with the team's planner: 54.94% lower. The Examiner's seeds 8411–8414 gave −54.6%, −52.9%, −66.8% and −61.9%. Per-stage figures are in [FACTORY.md](FACTORY.md#objective-results).

## A bad result it caught

Stage 4, requirement R35: every reply within 1 s with 50 requests in flight, on 2 CPU and 3 GiB (team target 0.5 s). The Examiner's probe mixes late scans, amendments and acceptances into the reads.

| UTC | Commit | Event | Slowest reply |
|---|---|---|---:|
| 09:50:32 | `05a844a` | First finding, on `GET /summary?as_of=15` | 2.58 s |
| 10:23:31 | `6a4e2b9` | **Rejected** by the Examiner: `GET /exposures?as_of=27&limit=500`, 501 requests, 50 in flight | **1.091 s** |
| 10:24:46 | – | The Lead routes it back: the Builder's own benchmarks ran no writes alongside the reads | |
| 11:25:57 | `a9864f9` | Re-check after the fix (indexed late-scan corrections, reused scan views) | 0.582 s |
| 12:05:27 | `fd51116` | Re-check on the final candidate | 0.546 s |

Review also ran the other way. At 12:06:11 the Examiner told the Lead that two rows of its final report cited runs at earlier commits; the Lead posted both corrections at 12:06:45. The full exchange is in [room-4.json](room-4.json). The stage 2 and stage 3 timing reviews are in [FACTORY.md](FACTORY.md#reviews-that-changed-the-work).

## The Exposure service

Exposure tracks which software a fleet of deployments runs, which advisories each deployment is exposed to, and which upgrades to make each day. Each `stage-N/` folder holds a complete, standalone build of that stage.

**Stack.** Python 3.12 standard library only (`http.server`, `sqlite3`, `concurrent.futures`), packaged on `python:3.12-slim`. The container runs as an unprivileged user and needs no network access after build.

**Architecture (stage 4)**

| Module | Responsibility |
|---|---|
| [`server.py`](stage-4/server.py) | Threaded HTTP server (50 connection workers). A prioritised state lock lets fleet writes go ahead of queued reads. Planning runs in a separate worker process, outside request handling. |
| [`routing.py`](stage-4/routing.py) | Route table: each operation's allowed token roles and whether it writes. |
| [`validation.py`](stage-4/validation.py) | Request validation and structured error replies. |
| [`versions.py`](stage-4/versions.py) | Version parsing and ordering for the four ecosystems: `plain`, `wren`, `heron`, `crane`. |
| [`fleet.py`](stage-4/fleet.py) | Fleet state: deployments, releases, advisories, exposures, freezes and acceptances. |
| [`timeline.py`](stage-4/timeline.py) | Per-day history and scan views behind `as_of` and `known` reads and late scans. |
| [`exposure_totals.py`](stage-4/exposure_totals.py) | Running exposure totals behind the summary. |
| [`planner.py`](stage-4/planner.py) | Daily patch plans. The spec's starting policy stays selectable with `EXPOSURE_PLANNER=reference`. |
| [`journal.py`](stage-4/journal.py) | SQLite journal of every write at `/data/exposure.sqlite3`: replay on restart, export and import. |
| [`dashboard.html`](stage-4/dashboard.html) | Fleet dashboard at `GET /dashboard`, introduced in stage 2. |

**API (stage 4).** Every call carries a token whose role decides what it may do: `feed`, `scanner`, `ops` or `team`.

| Endpoint | Roles |
|---|---|
| `POST /releases`, `POST /yanks`, `POST /advisories` | feed |
| `POST /advisories/{id}/exploited`, `/amendments`, `/withdrawal` | feed |
| `POST /deployments/{id}/scans` | scanner |
| `POST /tokens`, `POST /plans`, `POST /deployments/{id}/changes` | ops |
| `POST /freezes`, `POST /acceptances` | ops, team |
| `GET /exposures`, `GET /deployments/{id}` | ops, team |
| `GET /summary`, `GET /advisories/{id}` | ops |
| `GET /health`, `GET /dashboard` | open |
| `POST /_test/reset`, `POST /_test/import`, `GET /_test/export` | harness hooks |

`GET /exposures`, `GET /summary` and `GET /deployments/{id}` accept `as_of` to read the state at the end of a day. Exposures and summaries also accept `known` to read that day with only the information available by the end of `known`. Details are in [stage-4/RUN.md](stage-4/RUN.md).

## Repository layout

```text
.
├── README.md                  this file
├── FACTORY.md                 seats, design choices, costs, reviews, limitations, timing reproduction
├── LICENSE                    MIT
├── mandates/                  the four seat instructions: lead, builder, objective, examiner
├── room-1.json … room-4.json  full BAND room exports, one per stage
├── usage.json                 token usage for the 16 formal seat sessions
├── stage-1/ … stage-4/        one complete service per stage: Dockerfile, RUN.md, source
│   └── objective/             Objective seat's planner evaluation tools and results
├── examiner/                  Examiner seat's black-box checks, reference model and run logs
│   └── s2/ s3/ s4/            per-stage probes, loss players and load bursts
└── docs/                      logo and workflow diagram
```

## Run and reproduce

**Run one stage** (stage 4 shown; every stage has the same shape):

```sh
cd stage-4
docker build -t exposure-stage-4 .
docker run --name exposure-stage-4 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-4
```

The service is ready when `GET /health` answers. Initialise a fleet with `POST /_test/reset`, or carry state forward from any earlier stage with `POST /_test/import`. Open `http://127.0.0.1:8080/dashboard` and enter the fleet's ops token. `docker start exposure-stage-4` restarts the same container with its journal intact.

**Reproduce the event check** from the challenge checkout, with its Python environment active:

```sh
git clone https://github.com/ELLA0VICTOR/tetrad-sub <clone>
python -m harness run --track exposure --repo <clone> --all --mode isolated --out <new folder>
```

The harness notes that this run is a portion of the full tests.

**Re-run the Examiner** against any commit: `examiner/run.sh COMMIT OUT` makes a fresh clone, builds it with the `RUN.md` command, starts a limited container (2 CPU, 3 GiB) and runs the probes. The stage 4 timing reproduction is in [FACTORY.md](FACTORY.md#timing-reproduction).

## Limitations

1. **Stage 3 was never signed off.** The Lead and Examiner hit their Claude limit at 23:33:47 UTC and the Objective its Codex limit at 23:58:32. It still passes every available check; its full-size import took 6.32 s (limit 10 s).
2. **Stage 4 had one reply over the limit:** 1.101 s in the Examiner's heaviest plan burst. The Lead reported it as contradicted. A later reproduction peaked at 0.629 s.

The submission keeps the original timing miss; the formal run received no outside fix or follow-up dispatch. Full detail is in [FACTORY.md](FACTORY.md#limitations).

## Commit authorship

The history is pushed exactly as the seats made it, with no amending, rebasing or squashing.

- **Builder** and **Objective** commit under their seat names. GitHub attributes Builder's address, `builder@users.noreply.github.com`, to an unrelated account named `builder`.
- **Examiner** runs in Claude Code, so its commits carry Claude Code's `Co-Authored-By` trailer. In stages 2–4 they also carry the machine's default Git name. [FACTORY.md](FACTORY.md#commit-authorship) maps each of those 12 commits to the Examiner room message that made it; all of them touch only `examiner/`.
- The team's own commits add the mandates before the run, and the submission documents, room exports and usage file after it. None touches `stage-1/` to `stage-4/`.

## Reuse the factory

Point the four [mandates](mandates/) at any staged specification and paste the spec into the Lead's dispatch. Open a fresh room for each stage, keep earlier folders frozen, and have the Examiner check the exact new commit with a fresh output directory.

## License

[MIT](LICENSE).

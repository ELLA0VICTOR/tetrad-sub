# Tetrad

Tetrad is a four-seat generic software factory in BAND Desktop, run on the Exposure track.

**Team** Victor, solo, Nigeria.

**Highest claim on the shipped checks** Stage 4. On December 19, 2026, the isolated harness credited Stage 4 at product commit `fd51116` and passed the shipped Stage 1–4 suites against that version.

The band accepted Stages 1 and 2. Stage 3 passed the available checks in an isolated run and its room ended before final acceptance. Stage 4 ships with the timing miss recorded in Lead's final report. See [FACTORY.md](FACTORY.md) for the formal results and follow-up measurements.

| Path | Contents |
|---|---|
| [mandates/](mandates/) | The four generic seat instructions |
| [room-1.json](room-1.json), [room-2.json](room-2.json), [room-3.json](room-3.json), [room-4.json](room-4.json) | Full BAND exports for all four formal stages |
| [usage.json](usage.json) | Token usage for the 16 formal seat sessions |
| [stage-1/RUN.md](stage-1/RUN.md), [stage-2/RUN.md](stage-2/RUN.md), [stage-3/RUN.md](stage-3/RUN.md), [stage-4/RUN.md](stage-4/RUN.md) | Docker build and run instructions for each standalone stage |

Start Docker, enter the stage folder, and follow its `RUN.md`. To verify the chain with the buildathon harness, run from the challenge checkout with its Python environment active.

```sh
git clone https://github.com/ELLA0VICTOR/tetrad-sub /absolute/path/to/tetrad-sub
python -m harness run --track exposure --repo /absolute/path/to/tetrad-sub --all --mode isolated --out /absolute/path/to/new-output-folder
```

**Reuse and dependencies** The formal run started from a fresh result repository that held only the mandates. Lead's Stage 1 handoffs allowed each seat to start from its own files from the team's practice run of the same Stage 1 task, re-verified at the new commits. Builder copied its practice service files, Objective its planner and evaluation files, and Examiner its checks ([room-1.json](room-1.json)). Stages 2–4 carry forward the previous formal stage. The Dockerfiles use `python:3.12-slim`, and the service uses Python's standard library and SQLite.

**Code license** [MIT](LICENSE).

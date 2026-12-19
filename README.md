# Tetrad

Tetrad is a four-seat generic software factory in BAND Desktop, run on the Exposure track.

**Team** Victor, solo, Nigeria.

**Highest claim on the shipped checks** Stage 3. On December 19, 2026, the isolated harness claimed Stage 3 on a clean clone of commit `51f764ac5ea45d235c201c07047cc2338046fe36` with 26 of 26 collected checks passing. The results concern the shipped suite.

The band accepted Stages 1 and 2. Stage 3 stopped before the band's acceptance report after three seats reached usage limits. The Stage 3 harness check was run outside the room on the existing commit. See [FACTORY.md](FACTORY.md) for the timing caveat and the run record.

| Path | Contents |
|---|---|
| [mandates/](mandates/) | The four generic seat instructions |
| [room-1.json](room-1.json), [room-2.json](room-2.json), [room-3.json](room-3.json) | Full BAND exports for the three formal stages |
| [usage.json](usage.json) | Token usage for the 12 formal seat sessions |
| [stage-1/RUN.md](stage-1/RUN.md), [stage-2/RUN.md](stage-2/RUN.md), [stage-3/RUN.md](stage-3/RUN.md) | Docker build and run instructions for each standalone stage |

Start Docker, enter the stage folder, and follow its `RUN.md`. To verify the chain with the buildathon harness, run from the challenge checkout with its Python environment active.

```sh
git clone https://github.com/ELLA0VICTOR/tetrad-sub /absolute/path/to/tetrad-sub
python -m harness run --track exposure --repo /absolute/path/to/tetrad-sub --all --mode isolated --out /absolute/path/to/new-output-folder
```

**Reuse and dependencies** The band started with an empty result repo apart from the mandates and wrote the service during the formal run. Stages 2 and 3 carry forward the previous formal stage. The Dockerfiles use `python:3.12-slim`, and the service uses Python's standard library and SQLite.

**Code license** [MIT](LICENSE).

# Examiner checks — exposure stage 1

Black-box checks written from `challenges/exposure/spec/stage-1.md` before reading the
implementation. Each check line names the requirement (E1–E65, lead's list).

- `probe.py BASE_URL [--restart-cmd CMD] [--seed N]`: every section (reset, auth, check order,
  days, versions, names, tokens, releases/advisories, deployments, exposures + pagination,
  summary, plans, idempotency, export/import, 50-way concurrency, a reference-model fuzz with a
  rule 3/4 plan oracle, full data volume timing, kill -9 restart including a kill under load).
- `model.py`: the reference model used by the fuzz.
- `run.sh COMMIT OUT`: a fresh clone at COMMIT, the RUN.md command, a limited container
  (2 CPU, 3 GiB, `-e PORT`), time to healthy, the probe, and a `--network none` start.
- `runs/`: the logs of each examiner run.

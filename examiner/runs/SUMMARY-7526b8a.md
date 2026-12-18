# Examiner acceptance — 7526b8aab2a3e93b562f227c349c4ed675fa4ed0 (stage-1 byte-identical at 84592c1)
- harness normal: checks/exposure-stage-1-20261218T171939321559422 — stage 1 pass, 8/8
- harness --mode isolated: checks/exposure-stage-1-20261218T172749321261687 — stage 1 pass, 8/8
- run.sh (fresh clone, RUN.md cmd healthy 3.88 s, --cpus 2 --memory 3g -e PORT healthy 1.19 s, probe 439/439, kill -9 x2 + kill under load (706 acked releases survived), --network none healthy): checks/examiner-run-20261218T172200* — PASS
  first run.sh (examiner-run-20261218T171959) flagged one POST /releases at 1.004 s; re-run classifies the same case as a transport error (-1) for a request in flight across the deliberate docker kill, not a service reply
- slowest reply outside kill windows in probe: 0.098 s (import 1.728 s, limit 10 s)
- worstplan (113k→98k open exposures, 300 dep x 30 pkgs, 600 adv x 10 ranges): plan 1000 slots max 0.106 s; six 50-in-flight mixed waves max 0.415 s (POST /releases) at host load ~6; import 2.378 s; export 0.077 s; mem 145 MiB
- loss over HTTP (world_1 audit active): 1009 → 42,756,588; 2026 → 30,034,873; largest 8191 → 93,665,065 — identical to offline candidate; slowest reply 0.191 s

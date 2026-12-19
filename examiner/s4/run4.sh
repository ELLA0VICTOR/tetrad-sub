#!/usr/bin/env bash
# Examiner acceptance run for exposure stage 4 against one exact commit.
# Usage: examiner/s4/run4.sh <full-commit-id> <new-output-dir> [extra probe4 args...]
# Fresh clone -> stage-4/RUN.md command verbatim -> limited container (2 CPU, 3 GiB, -e PORT)
# -> health time -> probe4 (R lines, kill restart, 50-in-flight load) -> stage-3/2/1 probes
# (carried, R33) -> dashboard -> stage-1/2/3 exports imported into stage 4 (R29-R31)
# -> world_4 quarters with audit (as_of + known reads) -> --network none start.
set -u
COMMIT="$1"; OUT="$2"; shift 2
REPO=/home/kolev/df/band-work/result
HERE="$(cd "$(dirname "$0")" && pwd)"
VENV=/home/kolev/df/.venv/bin/activate
[ -e "$OUT" ] && { echo "output dir exists: $OUT"; exit 2; }
mkdir -p "$OUT/shots"; exec > >(tee "$OUT/run.log") 2>&1
TAG="exposure4-exam-$(date +%s%N)"
CLONE="$OUT/clone"
fail=0
step(){ echo; echo "=== $* ==="; }
freeport(){ python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
wait_health(){ local t0; t0=$(date +%s.%N)
  while :; do
    curl -s -o /dev/null -w '%{http_code}' -m 2 "http://127.0.0.1:$1/health" 2>/dev/null | grep -q '^200$' && {
      echo "healthy after $(python3 -c "print(round($(date +%s.%N)-$t0,2))")s"; return 0; }
    python3 -c "import sys; sys.exit(0 if $(date +%s.%N)-$t0 < $2 else 1)" || { echo "NOT healthy within $2s"; return 1; }
    sleep 0.2; done; }

step "fresh clone at $COMMIT"
git clone -q "$REPO" "$CLONE" && git -C "$CLONE" checkout -q "$COMMIT" || { echo "FAIL clone/checkout"; exit 1; }
echo "HEAD $(git -C "$CLONE" rev-parse HEAD)"
S="$CLONE/stage-4"
for f in Dockerfile RUN.md; do [ -f "$S/$f" ] && echo "PASS R34 delivery $f present" || { echo "FAIL R34 $f missing"; fail=1; }; done
[ -e "$S/.git" ] && { echo "FAIL R34 stage-4/.git exists"; fail=1; }
for s in stage-1 stage-2 stage-3; do
  [ -z "$(git -C "$CLONE" diff e877955 HEAD -- $s)" ] && echo "PASS R34 $s/ untouched since e877955" || { echo "FAIL R34 $s/ changed"; fail=1; }
done
echo "--- RUN.md"; cat "$S/RUN.md"; echo "--- Dockerfile"; cat "$S/Dockerfile"

step "special-casing scan (sample ids/tokens/versions in service code; inspect any hit)"
grep -rnE '"(A1|A2|A3|d1|d2|d3|d4|t1|t2|libz|api|worker|feed-token|scanner-token|ops-token|1\.0\.0\+b1)"' \
  --include='*.py' --include='*.html' --include='*.js' "$S" | grep -v '/objective/' | grep -viE 'test' || echo "no sample identifiers in service code"

step "RUN.md command verbatim (fenced block), backgrounded"
CMD=$(awk '/^```/{f=!f; next} f' "$S/RUN.md" | grep -v '^\s*#' | sed '/^\s*$/d' | head -1)
echo "CMD: $CMD"
echo "$CMD" | grep -q 'stage-4' && echo "PASS R34 RUN.md names a stage-4 image/container" || { echo "FAIL R34 RUN.md does not name stage-4"; fail=1; }
RPORT=$(echo "$CMD" | grep -oE '(-p|--publish)[ =]*([0-9.]+:)?[0-9]+:' | head -1 | grep -oE '[0-9]+:$' | tr -d ':')
RPORT=${RPORT:-8080}
if curl -s -m 1 -o /dev/null "http://127.0.0.1:$RPORT/health"; then echo "port $RPORT busy before RUN.md: skipping verbatim run (note)"; else
NAME=$(echo "$CMD" | grep -oE -- '--name[ =]+[^ ]+' | head -1 | awk '{print $2}')
[ -n "$NAME" ] && docker rm -f "$NAME" >/dev/null 2>&1
BEFORE=$(docker ps -aq --no-trunc | sort)
( cd "$S" && bash -c "$CMD" ) > "$OUT/runmd.log" 2>&1 &
RPID=$!
if wait_health "$RPORT" 600; then echo "PASS R34 RUN.md command builds and starts (port $RPORT)"; else echo "FAIL R34 RUN.md"; fail=1; tail -30 "$OUT/runmd.log"; fi
for c in $(comm -13 <(echo "$BEFORE") <(docker ps -aq --no-trunc | sort)); do docker rm -f "$c" >/dev/null; done
kill $RPID 2>/dev/null; wait $RPID 2>/dev/null; fi

step "build, then run with --cpus 2 --memory 3g -e PORT"
docker build -q -t "$TAG" "$S" > "$OUT/build.log" 2>&1 || { echo "FAIL build"; cat "$OUT/build.log"; exit 1; }
HP=$(freeport); CP=$((20000 + RANDOM % 20000))
CID=$(docker run -d --cpus 2 --memory 3g -e PORT=$CP -p 127.0.0.1:$HP:$CP --name "$TAG-c" "$TAG")
if wait_health "$HP" 60; then echo "PASS healthy within 60s on PORT=$CP"; else echo "FAIL health"; fail=1; docker logs "$CID" | tail -30; fi
RESTART="docker kill $CID >/dev/null && docker start $CID >/dev/null"
B="http://127.0.0.1:$HP"

step "probe4 (stage-4 R lines; restart = docker kill + start; load last)"
python3 "$HERE/probe4.py" "$B" --restart-cmd "$RESTART" "$@" > "$OUT/probe4.txt" 2>&1
rc=$?; grep -E '^(FAIL|NOTE)|load slowest' "$OUT/probe4.txt" | head -60; tail -40 "$OUT/probe4.txt"; [ $rc -eq 0 ] || fail=1

step "stage-3 probe (T lines, carried) -- review FAILs: exact-body checks lack accepted_until"
python3 "$HERE/../s3/probe3.py" "$B" --restart-cmd "$RESTART" > "$OUT/probe3.txt" 2>&1
rc=$?; grep -E '^FAIL|volume slowest' "$OUT/probe3.txt" | head -40; tail -40 "$OUT/probe3.txt"; [ $rc -eq 0 ] || echo "(stage-3 probe rc=$rc: review)"

step "stage-2 probe (N lines) against stage 4 -- review FAILs: exact-body checks lack requires/via"
python3 "$HERE/../s2/probe2.py" "$B" --restart-cmd "$RESTART" > "$OUT/probe2.txt" 2>&1
rc=$?; grep -E '^FAIL' "$OUT/probe2.txt" | head -40; tail -40 "$OUT/probe2.txt"; [ $rc -eq 0 ] || echo "(stage-2 probe rc=$rc: review)"

step "stage-1 probe (E lines) against stage 4 -- review FAILs: exact-body checks lack ecosystem/requires/via"
python3 "$HERE/../probe.py" "$B" --restart-cmd "$RESTART" > "$OUT/probe1.txt" 2>&1
rc=$?; grep -E '^FAIL' "$OUT/probe1.txt" | head -40; tail -45 "$OUT/probe1.txt"; [ $rc -eq 0 ] || echo "(stage-1 probe rc=$rc: review)"

step "dashboard in Chromium (N25-N32 carried)"
( source "$VENV" && python "$HERE/../s2/dashboard_check.py" "$B" --shots "$OUT/shots" ) > "$OUT/dashboard.txt" 2>&1
rc=$?; grep -E '^FAIL' "$OUT/dashboard.txt"; tail -25 "$OUT/dashboard.txt"; [ $rc -eq 0 ] || fail=1

for s in 1 2 3; do
step "R29-R31/R33 stage-$s export imported into stage 4 (stage-$s built from the same clone)"
docker build -q -t "$TAG-s$s" "$CLONE/stage-$s" > "$OUT/build-s$s.log" 2>&1
HPS=$(freeport)
CIDS=$(docker run -d -e PORT=8080 -p 127.0.0.1:$HPS:8080 "$TAG-s$s")
wait_health "$HPS" 60
python3 "$HERE/import_prev4.py" "http://127.0.0.1:$HPS" $s "$B" > "$OUT/import$s.txt" 2>&1
rc=$?; grep -E '^FAIL' "$OUT/import$s.txt"; tail -12 "$OUT/import$s.txt"; [ $rc -eq 0 ] || fail=1
docker rm -f "$CIDS" >/dev/null; docker rmi -f "$TAG-s$s" >/dev/null
done

step "world_4 quarters (examiner seeds; audit incl. as_of and known reads) -- loss + latency"
( source "$VENV" && python "$HERE/loss4.py" "$B" 8401:standard 8402:shared 8403:staggered 8404:interrupted ) > "$OUT/loss4.txt" 2>&1
cat "$OUT/loss4.txt"; grep -q broke "$OUT/loss4.txt" && fail=1
( source "$VENV" && python "$HERE/loss4.py" "$B" 8405:interrupted --largest ) > "$OUT/loss4-largest.txt" 2>&1
cat "$OUT/loss4-largest.txt"; grep -q broke "$OUT/loss4-largest.txt" && fail=1

step "R35 plan bursts: 50 same-key plans (fresh, replay), gzip/plain, mixed wave -- spread fleet"
python3 "$HERE/planburst.py" "$B" > "$OUT/planburst.txt" 2>&1
rc=$?; grep -E '^(PASS|FAIL)|burst|fleet' "$OUT/planburst.txt" | cut -c1-400; [ $rc -eq 0 ] || fail=1

docker stats --no-stream --format 'mem {{.MemUsage}} cpu {{.CPUPerc}}' "$CID"
docker logs "$CID" > "$OUT/container.log" 2>&1
docker rm -f "$CID" >/dev/null

step "no outbound network at run time: --network none"
CID=$(docker run -d --network none --cpus 2 --memory 3g -e PORT=8081 "$TAG")
ok=0; for i in $(seq 1 120); do
  docker exec "$CID" python3 -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8081/health').status)" 2>/dev/null | grep -q 200 && { ok=1; break; }
  sleep 0.5; done
[ $ok = 1 ] && echo "PASS healthy with --network none" || { echo "FAIL not healthy with --network none"; fail=1; docker logs "$CID" | tail -20; }
docker rm -f "$CID" >/dev/null
docker rmi -f "$TAG" >/dev/null
echo; echo "OVERALL (examiner run4.sh): $([ $fail = 0 ] && echo PASS || echo FAIL)  commit $COMMIT"
exit $fail

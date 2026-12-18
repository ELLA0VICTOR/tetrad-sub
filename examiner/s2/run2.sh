#!/usr/bin/env bash
# Examiner acceptance run for exposure stage 2 against one exact commit.
# Usage: examiner/s2/run2.sh <full-commit-id> <new-output-dir> [extra probe2 args...]
# Fresh clone -> stage-2/RUN.md command verbatim -> limited container (2 CPU, 3 GiB, -e PORT)
# -> health time -> probe2 (N lines, kill -9 restarts) -> stage-1 probe (E lines) ->
# dashboard in Chromium -> stage-1 export imported into stage 2 -> --network none start.
set -u
COMMIT="$1"; OUT="$2"; shift 2
REPO=/home/kolev/df/band-work/result
HERE="$(cd "$(dirname "$0")" && pwd)"
VENV=/home/kolev/df/.venv/bin/activate
[ -e "$OUT" ] && { echo "output dir exists: $OUT"; exit 2; }
mkdir -p "$OUT/shots"; exec > >(tee "$OUT/run.log") 2>&1
TAG="exposure2-exam-$(date +%s%N)"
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
S="$CLONE/stage-2"
for f in Dockerfile RUN.md; do [ -f "$S/$f" ] && echo "PASS delivery $f present" || { echo "FAIL $f missing"; fail=1; }; done
[ -d "$S/.git" ] && { echo "FAIL stage-2/.git exists"; fail=1; }
echo "stage-1 unchanged since 7526b8a: $(git -C "$CLONE" diff --stat 7526b8a HEAD -- stage-1 | tail -1)"
[ -z "$(git -C "$CLONE" diff 7526b8a HEAD -- stage-1)" ] && echo "PASS stage-1/ untouched" || { echo "FAIL stage-1/ changed"; fail=1; }
echo "--- RUN.md"; cat "$S/RUN.md"; echo "--- Dockerfile"; cat "$S/Dockerfile"

step "special-casing scan (sample ids/tokens/versions in service code; inspect any hit)"
grep -rnE '"(A1|A2|A3|d1|d2|d3|d4|t1|t2|libz|libq|libp|feed-token|scanner-token|ops-token|1\.0~rc1-1|2\.0rc1|1!0\.1)"' \
  --include='*.py' --include='*.html' --include='*.js' "$S" | grep -v '/objective/' | grep -viE 'test' || echo "no sample identifiers in service code"

step "RUN.md command verbatim (fenced block), backgrounded"
CMD=$(awk '/^```/{f=!f; next} f' "$S/RUN.md" | grep -v '^\s*#' | sed '/^\s*$/d')
echo "CMD: $CMD"
echo "$CMD" | grep -q 'stage-2' && echo "PASS RUN.md names a stage-2 image/container" || { echo "FAIL RUN.md does not name stage-2"; fail=1; }
RPORT=$(echo "$CMD" | grep -oE '(-p|--publish)[ =]*([0-9.]+:)?[0-9]+:' | head -1 | grep -oE '[0-9]+:$' | tr -d ':')
RPORT=${RPORT:-8080}
if curl -s -m 1 -o /dev/null "http://127.0.0.1:$RPORT/health"; then echo "port $RPORT busy before RUN.md: skipping verbatim run (note)"; else
BEFORE=$(docker ps -aq --no-trunc | sort)
( cd "$S" && bash -c "$CMD" ) > "$OUT/runmd.log" 2>&1 &
RPID=$!
if wait_health "$RPORT" 600; then echo "PASS RUN.md command builds and starts (port $RPORT)"; else echo "FAIL RUN.md"; fail=1; tail -30 "$OUT/runmd.log"; fi
for c in $(comm -13 <(echo "$BEFORE") <(docker ps -aq --no-trunc | sort)); do docker rm -f "$c" >/dev/null; done
kill $RPID 2>/dev/null; wait $RPID 2>/dev/null; fi

step "build, then run with --cpus 2 --memory 3g -e PORT"
docker build -q -t "$TAG" "$S" > "$OUT/build.log" 2>&1 || { echo "FAIL build"; cat "$OUT/build.log"; exit 1; }
HP=$(freeport); CP=$((20000 + RANDOM % 20000))
CID=$(docker run -d --cpus 2 --memory 3g -e PORT=$CP -p 127.0.0.1:$HP:$CP --name "$TAG-c" "$TAG")
if wait_health "$HP" 60; then echo "PASS healthy within 60s on PORT=$CP"; else echo "FAIL health"; fail=1; docker logs "$CID" | tail -30; fi
RESTART="docker kill $CID >/dev/null && docker start $CID >/dev/null"

step "probe2 (stage-2 N lines; restart = docker kill + start)"
python3 "$HERE/probe2.py" "http://127.0.0.1:$HP" --restart-cmd "$RESTART" "$@" > "$OUT/probe2.txt" 2>&1
rc=$?; grep -E '^FAIL' "$OUT/probe2.txt" | head -40; tail -40 "$OUT/probe2.txt"; [ $rc -eq 0 ] || fail=1

step "stage-1 probe (E lines) against stage 2 -- review FAILs: stage-1 exact-body checks lack 'ecosystem'"
python3 "$HERE/../probe.py" "http://127.0.0.1:$HP" --restart-cmd "$RESTART" > "$OUT/probe1.txt" 2>&1
rc=$?; grep -E '^FAIL' "$OUT/probe1.txt" | head -40; tail -40 "$OUT/probe1.txt"; [ $rc -eq 0 ] || echo "(stage-1 probe rc=$rc: review)"

step "dashboard in Chromium (N25-N32)"
( source "$VENV" && python "$HERE/dashboard_check.py" "http://127.0.0.1:$HP" --shots "$OUT/shots" ) > "$OUT/dashboard.txt" 2>&1
rc=$?; grep -E '^FAIL' "$OUT/dashboard.txt"; tail -25 "$OUT/dashboard.txt"; [ $rc -eq 0 ] || fail=1

step "N23 stage-1 export imported into stage 2 (stage-1 built from the same clone)"
docker build -q -t "$TAG-s1" "$CLONE/stage-1" > "$OUT/build-s1.log" 2>&1
HP1=$(freeport)
CID1=$(docker run -d -e PORT=8080 -p 127.0.0.1:$HP1:8080 "$TAG-s1")
wait_health "$HP1" 60
python3 "$HERE/import1_check.py" "http://127.0.0.1:$HP1" "http://127.0.0.1:$HP" > "$OUT/import1.txt" 2>&1
rc=$?; grep -E '^FAIL' "$OUT/import1.txt"; tail -20 "$OUT/import1.txt"; [ $rc -eq 0 ] || fail=1
docker rm -f "$CID1" >/dev/null; docker rmi -f "$TAG-s1" >/dev/null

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
echo; echo "OVERALL (examiner run2.sh): $([ $fail = 0 ] && echo PASS || echo FAIL)  commit $COMMIT"
exit $fail

#!/usr/bin/env bash
# Examiner acceptance run for exposure stage 1 against one exact commit.
# Usage: examiner/run.sh <full-commit-id> <new-output-dir> [extra probe args...]
# Fresh clone -> RUN.md command -> limited container (2 CPU, 3 GiB, -e PORT) -> health time ->
# black-box probe incl. docker kill restarts -> --network none start. Keeps every log in OUT.
set -u
COMMIT="$1"; OUT="$2"; shift 2
REPO=/home/kolev/df/band-work/result
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -e "$OUT" ] && { echo "output dir exists: $OUT"; exit 2; }
mkdir -p "$OUT"; exec > >(tee "$OUT/run.log") 2>&1
TAG="exposure-exam-$(date +%s%N)"
CLONE="$OUT/clone"
fail=0
step(){ echo; echo "=== $* ==="; }
freeport(){ python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
wait_health(){ # port seconds -> prints seconds
  local t0; t0=$(date +%s.%N)
  while :; do
    curl -s -o /dev/null -w '%{http_code}' -m 2 "http://127.0.0.1:$1/health" 2>/dev/null | grep -q '^200$' && {
      echo "healthy after $(python3 -c "print(round($(date +%s.%N)-$t0,2))")s"; return 0; }
    python3 -c "import sys; sys.exit(0 if $(date +%s.%N)-$t0 < $2 else 1)" || { echo "NOT healthy within $2s"; return 1; }
    sleep 0.2
  done; }

step "E8 fresh clone at $COMMIT"
git clone -q "$REPO" "$CLONE" && git -C "$CLONE" checkout -q "$COMMIT" || { echo "FAIL clone/checkout"; exit 1; }
echo "HEAD $(git -C "$CLONE" rev-parse HEAD)"
S="$CLONE/stage-1"
for f in Dockerfile RUN.md; do [ -f "$S/$f" ] && echo "PASS E8 $f present" || { echo "FAIL E8 $f missing"; fail=1; }; done
echo "--- RUN.md"; cat "$S/RUN.md"; echo "--- Dockerfile"; cat "$S/Dockerfile"

step "E65/E1 special-casing scan (sample ids/tokens in service code; inspect any hit)"
grep -rnE '"(A1|A2|d1|d2|d3|t1|t2|libz|libq|feed-token|scanner-token|ops-token|team-token-[a-z0-9]+)"' \
  --include='*.py' "$S" | grep -v '/objective/' | grep -viE 'test' || echo "no sample identifiers in service code"

step "E8 RUN.md command verbatim (fenced block), backgrounded"
CMD=$(awk '/^```/{f=!f; next} f' "$S/RUN.md" | grep -v '^\s*#' | sed '/^\s*$/d')
echo "CMD: $CMD"
RPORT=$(echo "$CMD" | grep -oE '(-p|--publish)[ =]*([0-9.]+:)?[0-9]+:' | head -1 | grep -oE '[0-9]+:$' | tr -d ':')
RPORT=${RPORT:-8080}
BEFORE=$(docker ps -aq --no-trunc | sort)
( cd "$S" && bash -c "$CMD" ) > "$OUT/runmd.log" 2>&1 &
RPID=$!
if wait_health "$RPORT" 600; then echo "PASS E8 RUN.md command builds and starts (port $RPORT)"; else echo "FAIL E8 RUN.md"; fail=1; tail -30 "$OUT/runmd.log"; fi
for c in $(comm -13 <(echo "$BEFORE") <(docker ps -aq --no-trunc | sort)); do docker rm -f "$c" >/dev/null; done
kill $RPID 2>/dev/null; wait $RPID 2>/dev/null

step "E9/E10 build, then run with --cpus 2 --memory 3g -e PORT"
docker build -q -t "$TAG" "$S" > "$OUT/build.log" 2>&1 || { echo "FAIL build"; cat "$OUT/build.log"; exit 1; }
HP=$(freeport); CP=$((20000 + RANDOM % 20000))
CID=$(docker run -d --cpus 2 --memory 3g -e PORT=$CP -p 127.0.0.1:$HP:$CP --name "$TAG-c" "$TAG")
if wait_health "$HP" 60; then echo "PASS E10 healthy within 60s on PORT=$CP"; else echo "FAIL E10"; fail=1; docker logs "$CID" | tail -30; fi

step "probe (all sections; restart = docker kill + docker start of the same container)"
python3 "$HERE/probe.py" "http://127.0.0.1:$HP" \
  --restart-cmd "docker kill $CID >/dev/null && docker start $CID >/dev/null" "$@" > "$OUT/probe.txt" 2>&1
rc=$?; tail -90 "$OUT/probe.txt"; [ $rc -eq 0 ] || fail=1
docker stats --no-stream --format 'mem {{.MemUsage}} cpu {{.CPUPerc}}' "$CID"
docker logs "$CID" > "$OUT/container.log" 2>&1
docker rm -f "$CID" >/dev/null

step "E9 no outbound network at run time: --network none"
CID=$(docker run -d --network none --cpus 2 --memory 3g -e PORT=8081 "$TAG")
ok=0; for i in $(seq 1 120); do
  docker exec "$CID" sh -c 'command -v curl >/dev/null && curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8081/health || python3 -c "import urllib.request;print(urllib.request.urlopen(\"http://127.0.0.1:8081/health\").status)"' 2>/dev/null | grep -q 200 && { ok=1; break; }
  sleep 0.5; done
[ $ok = 1 ] && echo "PASS E9 healthy with --network none" || { echo "FAIL E9 not healthy with --network none"; fail=1; docker logs "$CID" | tail -20; }
docker rm -f "$CID" >/dev/null
docker rmi -f "$TAG" >/dev/null

echo; echo "OVERALL (examiner run.sh): $([ $fail = 0 ] && echo PASS || echo FAIL)  commit $COMMIT"
exit $fail

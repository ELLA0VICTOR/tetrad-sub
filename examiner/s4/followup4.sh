#!/usr/bin/env bash
# Follow-up on a run4 result: redo the stage-1 import, repeat the wren plan burst N times on
# the commit, and run it once on a comparison commit (same fixture, same limits).
# usage: followup4.sh <commit> <cmp-commit> <out-dir> [bursts]
set -u
C=$1; CMP=$2; OUT=$3; N=${4:-2}
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
mkdir -p "$OUT"
freeport() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
wait_health() { for i in $(seq 1 $2); do curl -sf -o /dev/null "http://127.0.0.1:$1/health" && return 0; sleep 1; done; return 1; }
up() { # <tag> <dir> -> echoes "cid port"
  docker build -q -t "$1" "$2" > "$OUT/build-$1.log" 2>&1 || { echo "FAIL build $1" >&2; return 1; }
  local p; p=$(freeport); local cid; cid=$(docker run -d --cpus 2 --memory 3g -e PORT=8080 -p 127.0.0.1:$p:8080 "$1") || return 1
  wait_health "$p" 60 || { echo "FAIL health $1" >&2; }
  echo "$cid $p"
}
for c in "$C" "$CMP"; do rm -rf "$OUT/src-${c:0:7}"; git clone -q "$REPO" "$OUT/src-${c:0:7}" && git -C "$OUT/src-${c:0:7}" checkout -q "$c"; done
S="$OUT/src-${C:0:7}"
echo "=== stage-1 export imported into stage 4 at $C ==="
read CID P < <(up ex4f-${C:0:7} "$S/stage-4"); read CID1 P1 < <(up ex4f-s1 "$S/stage-1")
python3 "$HERE/import_prev4.py" "http://127.0.0.1:$P1" 1 "http://127.0.0.1:$P" > "$OUT/import1.txt" 2>&1; echo "rc=$?"
grep -E '^FAIL' "$OUT/import1.txt"; tail -6 "$OUT/import1.txt"
docker rm -f "$CID1" >/dev/null; docker rmi -f ex4f-s1 >/dev/null
for i in $(seq 1 $N); do
  echo "=== wren plan burst $i at $C (fresh restart) ==="
  docker restart "$CID" >/dev/null; wait_health "$P" 60
  python3 "$HERE/planburst.py" "http://127.0.0.1:$P" > "$OUT/planburst-${C:0:7}-$i.txt" 2>&1
  grep -E '^(PASS|FAIL)|burst' "$OUT/planburst-${C:0:7}-$i.txt" | cut -c1-300
done
docker rm -f "$CID" >/dev/null
echo "=== wren plan burst at comparison $CMP ==="
read CID P < <(up ex4f-${CMP:0:7} "$OUT/src-${CMP:0:7}/stage-4")
python3 "$HERE/planburst.py" "http://127.0.0.1:$P" > "$OUT/planburst-${CMP:0:7}.txt" 2>&1
grep -E '^(PASS|FAIL)|burst' "$OUT/planburst-${CMP:0:7}.txt" | cut -c1-300
docker rm -f "$CID" >/dev/null; docker rmi -f ex4f-${C:0:7} ex4f-${CMP:0:7} >/dev/null
echo DONE

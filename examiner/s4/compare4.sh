#!/usr/bin/env bash
# R32 objective re-run over HTTP on examiner-chosen seeds: the same world_4 quarters played
# against the built image with EXPOSURE_PLANNER=reference (stage-3 policy minus accepted) and
# with the default planner. Usage: examiner/s4/compare4.sh <full-commit> <new-out-dir> SEED:profile...
set -u
COMMIT="$1"; OUT="$2"; shift 2
REPO=/home/kolev/df/band-work/result
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -e "$OUT" ] && { echo "output dir exists: $OUT"; exit 2; }
mkdir -p "$OUT"; exec > >(tee "$OUT/run.log") 2>&1
git clone -q "$REPO" "$OUT/clone" && git -C "$OUT/clone" checkout -q "$COMMIT" || exit 1
echo "HEAD $(git -C "$OUT/clone" rev-parse HEAD)"
TAG="ex4-cmp-$(date +%s%N)"
docker build -q -t "$TAG" "$OUT/clone/stage-4" > "$OUT/build.log" 2>&1 || { cat "$OUT/build.log"; exit 1; }
for P in reference default; do
  HP=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
  ENVP=(); [ $P = reference ] && ENVP=(-e EXPOSURE_PLANNER=reference)
  CID=$(docker run -d --cpus 2 --memory 3g "${ENVP[@]}" -e PORT=8080 -p 127.0.0.1:$HP:8080 "$TAG")
  for i in $(seq 120); do curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HP/health" | grep -q 200 && break; sleep 0.5; done
  echo "=== $P"
  ( source /home/kolev/df/.venv/bin/activate && python "$HERE/loss4.py" "http://127.0.0.1:$HP" "$@" ) | tee "$OUT/$P.jsonl"
  docker rm -f "$CID" >/dev/null
done
docker rmi -f "$TAG" >/dev/null
python3 - "$OUT" <<'EOF'
import json, sys, pathlib
o = pathlib.Path(sys.argv[1])
rows = {p: [json.loads(l) for l in (o / f"{p}.jsonl").read_text().splitlines() if l.startswith("{")]
        for p in ("reference", "default")}
ok = True
print(f"{'seed':>6} {'profile':12} {'reference':>14} {'default':>14} {'change':>8} slowest(ref/def)")
for r, d in zip(rows["reference"], rows["default"]):
    if "loss" not in r or "loss" not in d or "broke" in r or "broke" in d:
        ok = False
        print("BROKE", r.get("broke"), d.get("broke"))
        continue
    ch = (d["loss"] - r["loss"]) / r["loss"] * 100 if r["loss"] else 0
    ok &= d["loss"] < r["loss"]
    print(f"{r['seed']:>6} {r['profile']:12} {r['loss']:>14,} {d['loss']:>14,} {ch:>7.2f}% {r['slowest']}/{d['slowest']}")
print("R32 default lower on every quarter:", ok)
EOF

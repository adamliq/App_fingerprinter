#!/usr/bin/env bash
# run_engine.sh NAME [BASEDIR]  - engine_bench --tune on BASEDIR/d02..d06 (default: NAME's own) + NAME/d07
set -u -o pipefail
NAME=$1
APP=${APP:-$(cd "$(dirname "$0")/../../.." && pwd)}
M=${M:-$PWD/cim_out}; export M
O=$M/$NAME; B=${2:-$O}
cd "$APP"
s=$(date +%s.%N)
node --max-old-space-size=4000 stress/engine_bench.mjs --baseline "$B/d02.json,$B/d03.json,$B/d04.json,$B/d05.json,$B/d06.json" \
  --live "$O/d07.json" --truth "$O/truth.json" --tune --anomalies "$O/anomalies.jsonl" > "$O/engine.json" 2> "$O/engine.err"
rc=$?; e=$(date +%s.%N)
echo "$(date -u +%FT%TZ) engine_bench $NAME (baseline from $B) rc=$rc wall=$(printf '%.1f' $(echo "$e-$s" | bc))s" | tee -a "$O/run.log"

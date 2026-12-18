#!/usr/bin/env bash
# run_variant_gen.sh (GEN_EXTRA="--noise X" passes generator flags) NAME "FILTER FLAGS" [DAYS]
# Streams gen.mjs -> dm_filter.mjs -> sessionize_logs.mjs per day (no raw logs on disk),
# (engine_bench is run separately by run_engine.sh).
set -u -o pipefail
NAME=$1; FLAGS=${2:-}; DAYS=${3:-"02 03 04 05 06 07"}
APP=${APP:-$(cd "$(dirname "$0")/../../.." && pwd)}
T=${T:-$(cd "$(dirname "$0")" && pwd)}
M=${M:-$PWD/cim_out}; export M
O=$M/$NAME; mkdir -p "$O"
MIN_FREE_MB=5600
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/run.log" >&2; }
free_mb() { df -BM --output=avail / | tail -1 | tr -dc 0-9; }
log "variant $NAME flags [$FLAGS] days [$DAYS] free=$(free_mb)MB"
cd "$APP"
for d in $DAYS; do
  f=$(free_mb); if [ "$f" -lt $MIN_FREE_MB ]; then log "ABORT: free disk ${f}MB < ${MIN_FREE_MB}MB"; exit 3; fi
  extra=(); [ "$d" = "07" ] && extra=(--attacks --truth "$O/truth.json")
  s=$(date +%s.%N)
  ( node stress/gen.mjs --day 2026-11-$d --hosts 2500 --events 5000000 ${GEN_EXTRA:-} "${extra[@]}" --out /dev/stdout 2>>"$O/gen.log" \
    | node "$T/dm_filter.mjs" $FLAGS 2>>"$O/filter.log" \
    | node --max-old-space-size=6000 stress/sessionize_logs.mjs - > "$O/d$d.json" 2>>"$O/sessionize.log" ) &
  pid=$!; peak=0
  while kill -0 $pid 2>/dev/null; do
    r=$(ps -eo rss=,args= | grep "[s]essionize_logs.mjs" | awk '{print $1}' | sort -n | tail -1); [ -n "$r" ] && [ "$r" -gt "$peak" ] && peak=$r
    f=$(free_mb); [ "$f" -lt $MIN_FREE_MB ] && { log "ABORT during day $d: free ${f}MB"; kill $pid; exit 3; }
    sleep 2
  done
  wait $pid; rc=$?
  e=$(date +%s.%N)
  log "day $d rc=$rc wall=$(printf '%.1f' $(echo "$e-$s" | bc))s sessionize_peak_rss=$((peak/1024))MB json=$(du -m "$O/d$d.json" | cut -f1)MB free=$(free_mb)MB"
  [ $rc -ne 0 ] && { log "FAILED day $d"; exit 4; }
done
log "done $NAME"

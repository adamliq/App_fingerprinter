#!/usr/bin/env bash
T=${T:-$(cd "$(dirname "$0")" && pwd)}
M=${M:-$PWD/cim_out}; export M
laneA() {
  $T/run_variant.sh V0 "" "03 04 05 06 07" || return
  $T/run_variant.sh V1 "--stats-as-flows" || return
  $T/run_variant.sh V2 "--cim-action" || return
  $T/run_variant.sh V0i "--timeout-as-ipconn" "07" || return
}
laneB() {
  $T/run_variant.sh V5 "--stats-as-flows --cim-action --floor-time --delta-bytes" || return
  $T/run_variant.sh V4 "--delta-bytes" || return
  $T/run_variant.sh V3 "--floor-time" || return
}
laneA > $M/laneA.log 2>&1 &
a=$!
laneB > $M/laneB.log 2>&1 &
b=$!
wait $a $b
echo "lanes finished $(date -u +%FT%TZ)"

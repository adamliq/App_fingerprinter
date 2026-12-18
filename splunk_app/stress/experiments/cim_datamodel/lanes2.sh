#!/usr/bin/env bash
T=${T:-$(cd "$(dirname "$0")" && pwd)}
M=${M:-$PWD/cim_out}; export M
$T/sens.sh VN0 "" > $M/laneN0.log 2>&1 &
a=$!
$T/sens.sh VN5 "--stats-as-flows --cim-action --floor-time --delta-bytes" > $M/laneN5.log 2>&1 &
b=$!
while kill -0 $a 2>/dev/null || kill -0 $b 2>/dev/null; do $T/compress_done.sh; sleep 30; done
$T/compress_done.sh
echo "sensitivity lanes finished $(date -u +%FT%TZ)"

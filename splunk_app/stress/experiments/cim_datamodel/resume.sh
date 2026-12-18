#!/usr/bin/env bash
# Resume after the host reboot: (a) ip-conn run through the data model (V2i, V5i; live day only,
# baseline days have no timeout lines so they equal V2's / V5's), (b) noise-sensitivity pair VN0/VN5.
T=${T:-$(cd "$(dirname "$0")" && pwd)}
M=${M:-$PWD/cim_out}; export M
free_mb() { df -BM --output=avail / | tail -1 | tr -dc 0-9; }
echo "$(date -u +%FT%TZ) resume start free=$(free_mb)MB"
$T/run_variant.sh V2i "--timeout-as-ipconn --cim-action" "07" > $M/laneV2i.log 2>&1 & a=$!
$T/run_variant.sh V5i "--timeout-as-ipconn --stats-as-flows --cim-action --floor-time --delta-bytes" "07" > $M/laneV5i.log 2>&1 & b=$!
wait $a; ra=$?; wait $b; rb=$?
$T/compress_done.sh
echo "$(date -u +%FT%TZ) ip-conn lanes rc=$ra/$rb free=$(free_mb)MB"
[ $ra -eq 0 ] && [ $rb -eq 0 ] || exit 1
$T/engines2.sh V2i:V2 V5i:V5 || exit 1
echo "$(date -u +%FT%TZ) ip-conn engines done free=$(free_mb)MB"
for v in VN0 VN5; do mkdir -p $M/$v; [ -f $M/$v/run.log ] && mv $M/$v/run.log $M/$v/run.log.interrupted_by_reboot; rm -f $M/$v/d02.json $M/$v/filter.log $M/$v/gen.log $M/$v/sessionize.log; done
$T/sens.sh VN0 "" > $M/laneN0.log 2>&1 & a=$!
$T/sens.sh VN5 "--stats-as-flows --cim-action --floor-time --delta-bytes" > $M/laneN5.log 2>&1 & b=$!
while kill -0 $a 2>/dev/null || kill -0 $b 2>/dev/null; do $T/compress_done.sh; sleep 20; done
wait $a; ra=$?; wait $b; rb=$?
$T/compress_done.sh
echo "$(date -u +%FT%TZ) noise lanes rc=$ra/$rb free=$(free_mb)MB"
[ $ra -eq 0 ] && [ $rb -eq 0 ] || exit 1
$T/engines2.sh VN0 VN5 || exit 1
echo "$(date -u +%FT%TZ) resume done free=$(free_mb)MB"

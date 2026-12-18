#!/usr/bin/env bash
# engines2.sh NAME[:BASE] ...  - like engines.sh, but the baseline variant is given explicitly
# (NAME:BASE), for live-day-only variants whose baseline days are identical to BASE's.
set -u -o pipefail
APP=${APP:-$(cd "$(dirname "$0")/../../.." && pwd)}
T=${T:-$(cd "$(dirname "$0")" && pwd)}
M=${M:-$PWD/cim_out}; export M
unpack() { # dir day
  local f=$1/d$2.json rel=$(basename $1)/d$2.json
  [ -f $f ] || gunzip -k $f.gz || return 1
  local want=$(grep "  $rel\$" $M/json_sha256.txt | tail -1 | cut -d' ' -f1)
  local got=$(sha256sum $f | cut -d' ' -f1)
  [ -z "$want" ] && { echo "NO HASH $rel" >&2; return 1; }
  [ "$want" != "$got" ] && { echo "HASH MISMATCH $rel" >&2; return 1; }
  return 0
}
for spec in "$@"; do
  v=${spec%%:*}; b=${spec#*:}; [ "$b" = "$spec" ] && b=$v
  O=$M/$v; B=$M/$b
  for d in 02 03 04 05 06; do unpack $B $d || exit 1; done
  unpack $O 07 || exit 1
  $T/run_engine.sh $v $B
  s=$(date +%s.%N)
  node --max-old-space-size=4000 $T/analyze.mjs $APP $v $B $O > $O/analysis.json 2> $O/analysis.err
  echo "$(date -u +%FT%TZ) analyze $v rc=$? wall=$(printf '%.1f' $(echo "$(date +%s.%N)-$s" | bc))s free=$(df -BM --output=avail / | tail -1 | tr -dc 0-9)MB" | tee -a $O/run.log
  rm -f $B/d0[2-6].json $O/d07.json
done

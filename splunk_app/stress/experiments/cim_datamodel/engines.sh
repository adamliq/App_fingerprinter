#!/usr/bin/env bash
# engines.sh V0 V1 ...  - one at a time: decompress a variant's day JSONs (hash-checked),
# run stress/engine_bench.mjs --tune (run_engine.sh) and analyze.mjs, then delete the
# uncompressed copies. V0i* variants use V0's baseline days (their baseline days are
# identical by construction: the generator writes timeouts only in the live-day attack).
set -u -o pipefail
APP=${APP:-$(cd "$(dirname "$0")/../../.." && pwd)}
T=${T:-$(cd "$(dirname "$0")" && pwd)}
M=${M:-$PWD/cim_out}; export M
unpack() { # dir day
  local f=$1/d$2.json rel=$(basename $1)/d$2.json
  [ -f $f ] || gunzip -k $f.gz || return 1
  local want=$(grep "  $rel\$" $M/json_sha256.txt | tail -1 | cut -d' ' -f1)
  local got=$(sha256sum $f | cut -d' ' -f1)
  [ -n "$want" ] && [ "$want" != "$got" ] && { echo "HASH MISMATCH $rel" >&2; return 1; }
  return 0
}
for v in "$@"; do
  O=$M/$v; B=$O; case $v in V0i*) B=$M/V0;; esac
  for d in 02 03 04 05 06; do unpack $B $d || exit 1; done
  unpack $O 07 || exit 1
  $T/run_engine.sh $v $B
  s=$(date +%s.%N)
  node --max-old-space-size=4000 $T/analyze.mjs $APP $v $B $O > $O/analysis.json 2> $O/analysis.err
  echo "$(date -u +%FT%TZ) analyze $v rc=$? wall=$(printf '%.1f' $(echo "$(date +%s.%N)-$s" | bc))s" | tee -a $O/run.log
  rm -f $B/d0[2-6].json $O/d07.json
done

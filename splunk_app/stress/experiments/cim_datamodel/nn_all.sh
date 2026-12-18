#!/usr/bin/env bash
# nn_all.sh NAME[:BASE] ... - unpack (hash-checked), dump_nn.mjs, clean up. One at a time.
set -u -o pipefail
APP=${APP:-$(cd "$(dirname "$0")/../../.." && pwd)}
T=${T:-$(cd "$(dirname "$0")" && pwd)}
M=${M:-$PWD/cim_out}; export M
unpack() { local f=$1/d$2.json rel=$(basename $1)/d$2.json
  [ -f $f ] || gunzip -k $f.gz || return 1
  local want=$(grep "  $rel\$" $M/json_sha256.txt | tail -1 | cut -d' ' -f1) got=$(sha256sum $f | cut -d' ' -f1)
  [ -n "$want" ] && [ "$want" = "$got" ] || { echo "HASH problem $rel" >&2; return 1; }; }
for spec in "$@"; do
  v=${spec%%:*}; b=${spec#*:}; [ "$b" = "$spec" ] && b=$v; O=$M/$v; B=$M/$b
  for d in 02 03 04 05 06; do unpack $B $d || exit 1; done; unpack $O 07 || exit 1
  s=$(date +%s.%N)
  node --max-old-space-size=4000 $T/dump_nn.mjs $APP $v $B $O > $O/nn.json 2> $O/nn.err
  echo "$(date -u +%FT%TZ) dump_nn $v (base $b) rc=$? wall=$(printf '%.1f' $(echo "$(date +%s.%N)-$s" | bc))s" | tee -a $O/run.log
  rm -f $B/d0[2-6].json $O/d07.json
done

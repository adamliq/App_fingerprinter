#!/usr/bin/env bash
# gzip finished day JSONs (day logged rc=0 in run.log), keeping sha256 of the uncompressed file
M=${M:-$PWD/cim_out}; export M
for v in $M/V*; do
  [ -f $v/run.log ] || continue
  for d in $(grep -oE "day [0-9]+ rc=0" $v/run.log | awk '{print $2}'); do
    f=$v/d$d.json
    [ -f $f ] || continue
    echo "$(sha256sum $f | cut -d' ' -f1)  $(basename $v)/d$d.json" >> $M/json_sha256.txt
    gzip -6 $f
  done
done

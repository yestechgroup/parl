#!/usr/bin/env bash
# Resumable medium benchmark: one adapter x one dataset per run, each to its own
# results/raw/bench-medium-<dataset>-<adapter>.json. Pieces whose JSON exists are skipped,
# so an interrupted run can be restarted. Set LAB_COMMIT=1 to commit and push after each piece
# (LAB_COMMIT_TRAILER is appended to each commit message).
set -u
cd "$(dirname "$0")/.."
LAB=./target/release/lab
SIZE=${SIZE:-medium}
for ds in tenant-rbac hierarchy; do
  for a in native pgperm-rbac pgperm-fga pgperm-cedar pgho basejump; do
    name="bench-$SIZE-$ds-$a"
    [ -f "results/raw/$name.json" ] && continue
    if [ "$ds" = hierarchy ] && { [ "$a" = pgperm-rbac ] || [ "$a" = basejump ]; }; then continue; fi
    RUST_BACKTRACE=0 "$LAB" --adapter "$a" bench --sizes "$SIZE" --datasets "$ds" \
      --experiments load,checks,rls,mutations --out "$name.json" > "results/raw/$name.log" 2>&1
    echo "$name exit $?"
    if [ "${LAB_COMMIT:-0}" = 1 ]; then
      git add "results/raw/$name.json" "results/raw/$name.log" 2>/dev/null
      git commit -q -m "Add $SIZE $ds benchmark results for $a${LAB_COMMIT_TRAILER:+

$LAB_COMMIT_TRAILER}"
      for i in 1 2 3 4; do git push -q origin HEAD 2>&1 && break; sleep $((2**i)); done
    fi
  done
done
echo ALL DONE

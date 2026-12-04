#!/usr/bin/env bash
# Assemble the static results website.
#
#   scripts/build-site.sh [OUT]        default OUT: _site
#
# Copies site/ and adds the data it reads: results/reports/site.json (from `lab report`),
# experiments/cedar-pg/results/reports/site.json, experiments/cedar-pg-versions/results/reports/site.json
# (cedar-pg 0.1.0 vs 0.2.0), docs/*.md, results/processed/*.csv and the
# generated Markdown and Plotly reports. Run `lab report` first to refresh the data.
# Preview: python3 -m http.server -d _site 8000
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:-_site}"
case "$out" in /*) ;; *) out="$root/$out" ;; esac

for f in results/reports/site.json experiments/cedar-pg/results/reports/site.json experiments/cedar-pg-versions/results/reports/site.json; do
  [[ -f "$root/$f" ]] || { echo "missing $f: run lab report first" >&2; exit 1; }
done

rm -rf "$out"
mkdir -p "$out/data/csv" "$out/docs" "$out/reports/cedar-pg" "$out/reports/cedar-pg-versions"
cp -R "$root/site/." "$out/"
cp "$root/results/reports/site.json" "$out/data/site.json"
cp "$root/experiments/cedar-pg/results/reports/site.json" "$out/data/cedar-pg.json"
cp "$root/experiments/cedar-pg-versions/results/reports/site.json" "$out/data/cedar-pg-versions.json"
cp "$root"/docs/*.md "$out/docs/"
cp "$root"/results/processed/*.csv "$out/data/csv/"
cp "$root"/results/reports/summary.md "$root"/results/reports/charts.html "$out/reports/"
cp "$root"/experiments/cedar-pg/results/reports/summary.md "$root"/experiments/cedar-pg/results/reports/charts.html "$out/reports/cedar-pg/"
cp "$root"/experiments/cedar-pg-versions/results/reports/summary.md "$root"/experiments/cedar-pg-versions/results/reports/charts.html "$out/reports/cedar-pg-versions/"
touch "$out/.nojekyll"
echo "site written to $out"

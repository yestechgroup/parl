# cedar-pg 0.1.0 vs 0.2.0

Before/after benchmark for epic #2.
- **Before:** cedar_pg 0.1.0 at commit `61ecb6b`.
- **After:** cedar_pg 0.2.0 at commit `38a664a`.

Both were measured one after the other on the same host and server settings:
- PostgreSQL 16.15, 4 CPUs, durability off;
- `lab bench --sizes medium`, 8 s runs after 2 s of warm-up;
- the same lab build for both, so the 0.1.0 run includes the `after_write` experiment.

`results/raw/bench-<version>.json` keep only the cedar-pg rows, relabelled `cedar-pg@0.1.0` and `cedar-pg@0.2.0` so the reports and the site draw them as two series. The 0.2.0 rows come from the same run as the head-to-head in `experiments/cedar-pg/results/raw/bench-pg16-medium-0.2.0.json`.

Regenerate the reports with `lab --root experiments/cedar-pg-versions report`. The site reads `results/reports/site.json` as `data/cedar-pg-versions.json`.

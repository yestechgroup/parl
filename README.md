# PostgreSQL Authorization Research Lab

A reproducible Rust lab that compares in-database authorization approaches for PostgreSQL. It runs each one against the same scenarios, the same randomized worlds, the same security probes and the same benchmarks, and checks every answer against a reference oracle.

| Adapter id | What it is | Upstream (pinned in `upstream.lock`) |
|---|---|---|
| `native` | Control group: hand-written tables and recursive CTEs, no extension | `migrations/native/schema.sql` |
| `pgperm-rbac` | [pg_permissions](https://github.com/kiwicopple/pg-extensions) RBAC API (`rbac_*`) | kiwicopple/pg-extensions @ `7d7a14d` (0.1.0) |
| `pgperm-fga` | pg_permissions OpenFGA-compatible API (`fga_*`) | same |
| `pgperm-cedar` | pg_permissions Cedar API (`cedar_*`) | same |
| `pgho` | [pgho_permissions](https://github.com/asghonim/pgho_permissions) | asghonim/pgho_permissions @ `077ab34` (0.0.18) |
| `basejump` | [Basejump](https://github.com/usebasejump/basejump) accounts and memberships | usebasejump/basejump @ `7a1f95c` |
| `cedar-pg` | **This lab's own** native Cedar extension (Rust, pgrx, the official `cedar-policy` crate): `cedar_policy` and `cedar_schema` types, in-backend evaluation | [`extensions/cedar_pg`](extensions/cedar_pg) |

The projects solve different problems. Basejump is a SaaS account system with a thin role layer, pgho is a hierarchical permission store, and pg_permissions is a policy engine with three models. The lab does not force them into one shape. Each adapter declares which capabilities it supports natively, by emulation, or not at all, and a scenario only runs on adapters that declare what it needs. Results are reported per capability and per question, not only as one overall rank.

**Results website:** <https://yestechgroup.github.io/parl/>, built from the committed results by `.github/workflows/pages.yml` on every push to `main` (see [Results site](#results-site)).

**Results:** [`results/reports/summary.md`](results/reports/summary.md) (tables), `results/reports/charts.html` (interactive charts, open it in a browser), and [`docs/findings.md`](docs/findings.md) (interpretation). The `cedar-pg` experiment has its own results and write-up in [`docs/cedar-pg.md`](docs/cedar-pg.md), because its extension must be built into the server and it was measured on a different PostgreSQL build.

## Quick start

Requirements: Docker with Compose, Rust 1.97 (`rust-toolchain.toml` installs it), `curl` and `sha256sum`.

```sh
scripts/fetch-upstream.sh          # download upstream SQL at the pinned commits, verify SHA-256
docker compose up -d postgres      # PostgreSQL 17, pinned by digest, pg_stat_statements on
cargo build --release
./target/release/lab adapters      # capability declarations
./target/release/lab conformance   # scenarios, random conformance, RLS conformance, security gate
./target/release/lab bench         # performance experiments (about an hour with defaults)
./target/release/lab report        # results/raw/*.json -> results/processed/*.csv, results/reports/ (incl. site.json)
```

`--adapter <id>` (repeatable) restricts any command. `lab bench --help` lists the knobs: datasets, sizes, concurrency levels, duration, warm-up, experiments and depths. The database URL comes from `LAB_DATABASE_URL`, default `postgres://postgres:postgres@localhost:5432/postgres`. Each adapter gets its own database, `lab_<id>`, which is dropped and recreated per run.

You can also run everything inside Compose: `docker compose --profile runner run --rm lab conformance`.

Tests that need no database: `cargo test` (oracle unit and property tests, scenario self-checks against the oracle, generator invariants).

## Results site

`site/` is a static website (plain HTML, CSS and JavaScript, no build step) that renders `results/reports/site.json` and `experiments/cedar-pg/results/reports/site.json`, both written by `lab report`, plus the Markdown in `docs/`. To preview it locally:

```sh
./target/release/lab report && ./target/release/lab report --root experiments/cedar-pg
scripts/build-site.sh _site
python3 -m http.server -d _site 8000
```

The `Results site` workflow does the same on GitHub and deploys `_site` to GitHub Pages. It does not re-run any benchmark: the numbers are always the committed ones. Enable it once under Settings → Pages → Source: GitHub Actions.

## Layout

```
crates/
  lab-core/                 model, capabilities, reference oracle, scenarios DSL, generators, result types
  lab-postgres/             Adapter trait, connection and database helpers, Supabase shim, metadata
  adapter-native/           control group
  adapter-pg-permissions/   rbac, fga and cedar adapters (one crate, three ids)
  adapter-pgho-permissions/
  adapter-basejump/
  adapter-cedar-pg/         the lab's own cedar_pg extension (build it first, see extensions/cedar_pg)
  scenario-suite/           30 named scenarios, random conformance, RLS conformance, security gate
  benchmark-runner/         the `lab` CLI and the performance experiments
  report-generator/         CSV, Markdown summary, Plotly charts, site.json, weighted assessment
migrations/                 Supabase compatibility shim, native control schema
docker/                     PostgreSQL configuration, runner image
extensions/cedar_pg/        cedar_pg: Cedar policy and schema types and authorization for PostgreSQL (pgrx)
experiments/cedar-pg/       raw results and reports for cedar-pg (a separate `--root`)
docs/                       architecture, methodology, capability matrix, security model, findings, judgement.json
results/raw|processed|reports
site/                       the results website (rendered from results/reports/site.json)
scripts/build-site.sh       assembles site/ and its data into _site/ for GitHub Pages
upstream.lock               pinned upstream commits and checksums
```

## Documentation

- [Architecture](docs/architecture.md): components, the adapter contract, data flow.
- [Methodology](docs/methodology.md): environment, correctness, performance, scoring, threats to validity.
- [Capability matrix](docs/capability-matrix.md): what each project supports and how the lab maps it.
- [Security model](docs/security-model.md): the gate, the probes and the observations.
- [Findings](docs/findings.md): what the numbers say, recommendations, and the next research steps.
- [cedar-pg](docs/cedar-pg.md): Cedar as first-class PostgreSQL types, evaluated in-process; design, conformance and a head-to-head with `pgperm-cedar`.

## Licences

The lab's own code is in this repository. Upstream SQL is **not** vendored: pg-extensions and pgho_permissions ship no licence file. `scripts/fetch-upstream.sh` downloads the exact pinned files from GitHub at run time and verifies their checksums.

# Methodology

## Environment

- **PostgreSQL 17** from `postgres:17-bookworm`, pinned by digest in `docker-compose.yml`. Settings are in `docker/postgres/postgresql.conf` (`shared_buffers 1GB`, `work_mem 16MB`, `jit off`, `pg_stat_statements`, `track_io_timing on`).
- **Durability is off** (`fsync`, `synchronous_commit`, `full_page_writes`). The lab measures authorization logic, not the disk. Mutation latencies are therefore lower than on a durable server, but the comparison between adapters still holds.
- The server container is limited to **2 CPUs and 4 GB**. The client (`lab`) runs on the same host. Concurrency results show contention on those 2 CPUs, which is why throughput levels off by 4 connections. Read them as relative numbers, not as capacity planning.
- **One database per adapter** (`lab_<id>`), recreated on every run. No adapter shares catalog, cache warm-up or statistics with another. `ANALYZE` runs after each load.
- Every result file records the server version and settings, `upstream.lock`, the git commit, CPU count and a timestamp (`RunMetadata`).

## Upstream sources

Nothing upstream is modified, except where it can't run otherwise:

- pgho's `@extschema@` placeholder is replaced with `pgho_permissions` because the file is installed as a script, not with `CREATE EXTENSION`.
- Basejump's migrations each run in a transaction with `set local search_path = "$user", public, extensions`, which reproduces what Supabase's database settings give them.

Where a project has an API, the adapter loads data through it: `rbac_create_role`, `rbac_assign_role`, `fga_write`, `cedar_put_entity`, `cedar_link_template`, Basejump's `auth.users` trigger and so on. Adapters write tables directly only where the project expects the application to. Examples are pgho's `role_permissions` and `action_permissions`, and Basejump's `account_user` for the lab's system user.

## Supabase compatibility

Plan Option B: `migrations/common/supabase_shim.sql` creates `auth.users`, `auth.uid()` and `auth.jwt()` (reading `request.jwt.claims` like PostgREST), the `extensions` schema with `uuid-ossp` and `pgcrypto`, and the `anon`, `authenticated` and `service_role` roles (`service_role` has `bypassrls`).

What the shim leaves out: GoTrue, PostgREST itself, Supabase's default grants and event triggers, Realtime, Storage, and Basejump's edge functions and billing webhooks. Basejump's billing tables are installed but never exercised. Option A, the full Supabase local stack, is future work. It would mainly add PostgREST round-trip and JWT verification costs, which are the same for every adapter.

## Correctness

Three independent kinds of evidence, all compared against the oracle in `lab-core`:

1. **Named scenarios** (`crates/scenario-suite`, 30 of them): RBAC, multi-tenancy, hierarchy (including 25-level and 60-level chains), teams, explicit deny (one variant per precedence model), ABAC, ReBAC and edge cases (unknown users, actions and resources; quoting and Unicode; idempotent grants). Each scenario lists the capabilities it needs and is *skipped*, not failed, on an adapter that doesn't declare them. A unit test checks every scenario's expectations against the oracle, so a scenario can't encode a wrong expectation.
2. **Random conformance**: 25 seeded random worlds per adapter, shaped by the adapter's declared capabilities and precedence model. Each world is checked exhaustively (all users × actions × resources), then 6 random mutations are applied one by one and the world is checked again after each. That gives about 15,000 checks per adapter. The generator and the oracle carry their own `proptest` properties: worlds validate, default deny, tenant isolation, revoking everything denies everything, grants flow down hierarchies, mutations keep worlds valid, and the precedence models agree when there are no denies. Database-backed checks use seeded random rather than proptest shrinking, because each case loads a database. A failure records the seed, the case and the mutation history, so it can be replayed.
3. **RLS conformance**: 8 random worlds per adapter go through the RLS harness. For every user, the set of rows visible in `lab_app.documents` must equal the oracle's accessible set exactly, with no extra rows and no missing rows.

The benchmarks keep checking: every timed check is compared with the oracle (`wrong` column), and every RLS request's row count is compared with the oracle's count.

## Security

See [security-model.md](security-model.md). Failing any gate check removes an adapter from the overall ranking.

## Performance

| Experiment | What is timed | Notes |
|---|---|---|
| `load` | Loading the whole dataset through the project's API | Also reports database size. |
| `checks` | One `check` statement: single round trip, prepared, sampled from a fixed pool of 20,000 requests that mixes allows and denies | 1, 4 and 16 connections; 2 s warm-up, then 8 s measured; hdrhistogram p50/p90/p95/p99/max; throughput; errors; wrong answers. `pg_stat_statements` is reset after the warm-up and gives the server-side mean per call. |
| `rls` | One transaction: `set local role authenticated`, set the subject, `select count(*) from lab_app.documents` | 1 and 16 connections; `statement_timeout = 5s`; a worker stops after 3 consecutive errors, so a pathological policy cannot stall the run. |
| `depth` | `check` on one resource at the bottom of a chain of depth 1–50, granted at the top | Shows how each model handles hierarchy depth; errors are recorded, not hidden. |
| `mutations` | Grant then revoke a role (tenant-RBAC); move a subtree to a new parent (hierarchy) | After reparenting, a correctness check confirms the moved subtree's permissions changed. |
| `after_write` | One connection commits a grant (then a revoke); another, already-warm connection immediately checks the granted user on the target, then repeats the same check (`steady`) | Shows costs that a write defers to the next reader, such as a policy cache rebuilt on the first decision after a change. p50/p95 of 200 grants and 200 revokes. |

**Datasets** (`lab_core::generate`, seeded, deterministic):

| Size | Tenants | Users per tenant | Resources per tenant |
|---|---:|---:|---:|
| tiny | 3 | 10 | 30 |
| small | 10 | 10 | 100 |
| medium | 100 | 100 | 1,000 |
| large | 1,000 | 100 | 1,000 |

- `tenant-rbac`: flat documents per tenant. Each user holds one role (viewer, editor or admin, weighted 3:2:1) in their own tenant, and about 10% of users are also viewers in a second tenant. It runs on every adapter.
- `hierarchy`: per tenant, 39 folders three levels deep with branching factor 3, and documents placed in random leaf folders. Each tenant has a root team (viewer on the tenant) with child teams (editor on a top-level folder, with a write deny on one subfolder), and every user has two direct document grants. It runs only on adapters that declare teams, resource hierarchy and explicit deny.

The published run uses `small` and `medium`. `large` is defined but was not run for this report. Medium runs were made one adapter and dataset at a time with `scripts/bench-pieces.sh`, which is resumable, because container restarts interrupted longer runs. Each piece has its own `results/raw/bench-medium-<dataset>-<adapter>.json`. Cedar and pgho mutations were measured again (`bench-*-mutations-*.json`) after two adapter-side query fixes; their earlier mutation rows were removed from the other files (see findings, Mutations).

### One round trip per check

Several projects read the subject from a transaction-local setting. Setting it in a separate statement would double the round trips for those adapters only. Every adapter's check is therefore a single statement that sets the subject in a subquery when it needs to. Conformance confirms the answers match the two-statement form.

### Native versus application-level checks

`checks` calls each project's decision function directly, which is what a backend service does. `rls` measures what an app sees through PostgREST: the policy plus the query. These two answer different questions, and the rankings differ between them. The difference comes from the policy shape:

- **List-based policies** (pg_permissions, Basejump, native) compute the accessible set once per query.
- **Per-row policies** (pgho's documented pattern) call the check once for every candidate row, so cost grows with table size, not with what the user can see.

The native control group uses a set-based `lab_native.visible()` function. An earlier version used a per-row `can()` call in the policy. On the `small` tenant-RBAC dataset that gave 1.8 requests/s against 476 with the set-based function, a 260× gap from policy shape alone. The per-row function is still in the schema for reference.

### Identifier encoding

OpenFGA object ids can't contain whitespace, `#` or `:`. The FGA adapter encodes ids as `x` followed by percent-encoding of every byte outside `[A-Za-z0-9._-]`, using the SQL function `lab_pp.enc`. The RLS policy and listing go through the same function. The quoting scenario checks this.

## Scoring

The weights come from the project plan:

| Category | Weight | Source |
|---|---:|---|
| Functional capabilities | 25% | Measured: capability declarations (Native 1, Emulated 0.5, Unsupported 0). Precedence counts as one capability. Each declaration is backed by scenarios that run on it. |
| Security and correctness | 25% | Measured: gate pass ratio × scenario pass ratio × random accuracy. |
| Performance | 20% | Measured: geometric mean of tenant-RBAC check throughput at the highest concurrency and RLS throughput at one connection, each relative to the best adapter, on the largest tenant-RBAC dataset. Scored on a log scale (as fast as the best = 10, 10× slower = 5, 100× slower = 0), because the results span two orders of magnitude and a linear scale would flatten everything but the leader. |
| Developer experience | 15% | Judged: `docs/judgement.json`. |
| Maintainability and extensibility | 10% | Judged. |
| Operational complexity | 5% | Judged. |

The judged scores are labelled as judged wherever they appear, and their rationale is printed next to them. Because the projects target different problems, the report also gives **leaders by question**: fastest tenant-RBAC checks, fastest hierarchy checks, fastest RLS reads, deepest hierarchy answered, widest model, and account management. A team should pick by the question that matches their problem, not by the overall total.

## Diagnostics

`EXPLAIN (ANALYZE, BUFFERS)` was used by hand to understand outliers (for example, the per-row RLS policies). It is not part of the automated run. `pg_stat_statements` per-call means are collected automatically for the `checks` experiment.

## Threats to validity

- Client and server share a 2-CPU budget. At 16 connections, client scheduling contributes to latency.
- Datasets are synthetic. Real permission graphs are more skewed, with a few huge tenants and very wide teams.
- Each adapter's mapping of the common model is the lab's own reading of the project's documentation. Another mapping might perform differently. Adapter code is short and commented, so it can be reviewed.
- Some capabilities are emulated by the adapter (pgho role inheritance). Their cost belongs to whoever integrates the project, and the lab's emulation may not be the cheapest one possible.
- Results are from one machine and one run. Re-run before relying on differences smaller than about 20%.

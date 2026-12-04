# cedar-pg: Cedar as a first-class PostgreSQL type system

`docs/findings.md` listed "`pg_cedar`-style native extensions" as a next candidate for the lab. This experiment builds one: [`extensions/cedar_pg`](../extensions/cedar_pg), a Rust/pgrx extension on the official `cedar-policy` crate (4.15). It runs through the lab as adapter `cedar-pg`. Version 0.2.0 delivers the follow-up work tracked in [epic #2](https://github.com/yestechgroup/parl/issues/2).

## What it is

- **Types.** `cedar.cedar_policy` (a policy or template) and `cedar.cedar_schema` are parsed on input, so malformed Cedar cannot be stored. A stored policy is versioned and holds Cedar's JSON policy format (the AST Cedar documents as an interchange format) plus the source text. It is never stored as raw Rust memory.
- **Introspection in SQL.** Effect, principal and resource scopes, actions, entity types, attributes read (`principal.clearance`, ...), annotations, and equivalence that ignores formatting. For example, "which policies read `principal.department`?" is one `where` clause.
- **Validation.** `cedar.validate(policy, schema)` checks one policy, and `cedar.validate_policies(schema)` checks every stored policy, template and link.
- **Evaluation inside the backend.** `authorize`, `is_authorized` (which also returns the determining policies) and `list_resources`, with `*_current` variants for RLS. There is no network hop, and Cedar is not re-implemented in PL/pgSQL.

New in 0.2.0:

- **A materialised ancestor closure.** `cedar.entity_ancestors` holds every (entity, ancestor) pair. Statement triggers on `cedar.entity_parents` keep it exact, cycles and multi-parent graphs included. A check loads its entities and all their ancestors in one indexed lookup, instead of one query per level. Cedar is handed only the ancestors a policy, the context or an attribute actually names.
- **Generic plans for SPI lookups.** Lookups are prepared once per backend with `SPI_prepare_cursor(..., CURSOR_OPT_GENERIC_PLAN)`, which pgrx does not expose. Planner frames fell from 19% to 0.03% of `perf` samples in the check path.
- **Listing by id.** `list_resources` finds candidates through the closure with a generated `eid` column, so no uid is re-parsed. Cedar runs only on candidates that need it.
- **An incremental policy cache.** Writes to policies and links log the touched ids with their transaction id (`cedar.policy_changes`). A backend re-reads only the rows that became visible since the snapshot its cache was built from.
  - Out-of-order commits and rollbacks are handled by visibility, not ordering, so a rolled-back write is never served.
  - Bulk statements, pruned history and errors fall back to a full rebuild.
  - `cedar.policy_cache_stats()` shows which path each backend took.
- **Schema enforcement.** `cedar.activate_schema(id)` validates the whole store against a stored schema, then triggers reject policies, links and entities that do not conform.
  - A session setting cannot switch it off.
  - `cedar.validate_requests` additionally validates every request against the schema, at about +10% per decision.
  - `cedar.schema_violations(schema)` lists whatever would block activation.
- **Policy change impact analysis.** `cedar.policy_impact(...)` replays recorded requests under the current policy set and under a candidate change, and returns the decisions that flip. It answers "would this change let anyone in who cannot get in today?" without writing anything.
  - Requests come from `cedar.record_request(...)` or from sampling with `cedar.record_requests`.
- **Upgrades and CI.** `ALTER EXTENSION cedar_pg UPDATE` takes a 0.1.0 database to 0.2.0 and backfills the closure.
  - A documented storage-format policy and `cedar.reencode_policies()` cover Cedar crate upgrades.
  - CI builds for PostgreSQL 16 and 17 and runs the smoke, cache, features and upgrade suites, plus lab conformance with the security gate.
  - The upgrade test installs 0.1.0 from a frozen script, upgrades it, checks every decision is unchanged and diffs the catalog against a fresh install.

The extension's [README](../extensions/cedar_pg/README.md) covers the SQL API, the design (policy cache, principal slicing, closure, listing), failing closed, upgrades and the known limits.

## Epic #2, issue by issue

| Issue | Status | Outcome |
|---|---|---|
| [#3](https://github.com/yestechgroup/parl/issues/3) Flatten check latency with depth | Done | Depth 50 p50 went from 977 µs to 209 µs (4.7×). Depths 1–50 now span 110–209 µs. The cost is reparenting: 0.7 ms became 5.2 ms. |
| [#4](https://github.com/yestechgroup/parl/issues/4) RLS listing gap on tenant-RBAC | Done | 162 → 235 reads/s on one connection, 512 → 692 on 16. That is level with `pgperm-cedar` (230 / 607) on one connection and ahead on 16. |
| [#5](https://github.com/yestechgroup/parl/issues/5) Generic plans for SPI lookups | Done | No planner frames left in the check path. Check throughput is up 25–37%. |
| [#6](https://github.com/yestechgroup/parl/issues/6) Incremental policy cache | Done | The first decision after a write went from 31 ms to 0.9 ms (tenant-RBAC) and from 66 ms to 0.6 ms (hierarchy). |
| [#7](https://github.com/yestechgroup/parl/issues/7) Upgrade scripts | Done | 0.1.0 → 0.2.0 upgrade path, storage-format policy, and an upgrade test in CI. |
| [#8](https://github.com/yestechgroup/parl/issues/8) PostgreSQL 17 image run | Deferred | CI builds and tests on PostgreSQL 17. Running the benchmark on the Docker image is still open, because no Docker daemon was available. |
| [#9](https://github.com/yestechgroup/parl/issues/9) CI | Done | `.github/workflows/cedar-pg.yml`: a pg16/pg17 matrix, test suites, and conformance gated on the JSON report. |
| [#10](https://github.com/yestechgroup/parl/issues/10) Schema enforcement | Done | Active schema, write-time triggers, optional request validation. |
| [#11](https://github.com/yestechgroup/parl/issues/11) Policy change impact | Done | `cedar.requests`, `record_request`, sampling, `policy_impact`. |
| [#12](https://github.com/yestechgroup/parl/issues/12) Independent judgement | Done | Developer experience 7, maintainability 5, operations 4, scored by a reviewer that did not write the code. See [Assessment](#assessment). |

## Mapping

The adapter is the `pgperm-cedar` mapping with only the engine swapped: the same entities, role templates, forbid templates and ABAC policy. Any difference between the two adapters is therefore the engine and its storage, not the model.

## Correctness and security

On PostgreSQL 16.15 with 0.2.0 (`experiments/cedar-pg/results/raw/conformance-cedar-pg.json`):

- 28/28 scenarios. The two skipped need most-specific-wins precedence or account management.
- 25 random worlds: 15,603 checks, 4,301 of them expected allows, with 0 mismatches before and after random mutations.
- 9/9 RLS worlds return exactly the oracle's rows.
- The security gate passed.
  - Policy, link and entity writes are refused, and so are disabling policies and switching off schema enforcement.
  - Explicit-principal functions and the entity store are not available to `authenticated`.
  - The subject is a session setting (`cedar.principal`), the same trust model as every other adapter.
- The extension's own suites run in CI on PostgreSQL 16 and 17:
  - `tests/smoke.sql`: types, introspection, validation, decisions, listing and the closure, including a random comparison against a recursive recompute.
  - `tests/cache.sql`: incremental updates, rollbacks, savepoints, pruning, and other sessions via dblink.
  - `tests/features.sql`: schema enforcement and impact analysis.
  - `tests/upgrade.sh`.

There were 0 wrong answers and 0 errors in every timed decision of both benchmark runs below.

## Performance: 0.1.0 → 0.2.0

Both versions were measured one after the other on the same host:
- PostgreSQL 16.15 (Ubuntu packages), 4 CPUs, client and server on one host;
- durability off and `shared_buffers` 512 MB;
- 8 s runs after 2 s of warm-up.

Only the extension changed: 0.1.0 is commit `61ecb6b`, and 0.2.0 is commit `38a664a`. The datasets are medium: 10,000 users and 100,000 resources. The hierarchy dataset adds 400 teams, 20,398 grants and 300 denies. The data is in `experiments/cedar-pg-versions/results/` (`lab --root experiments/cedar-pg-versions report`), and the site shows it as charts.

| | 0.1.0 | 0.2.0 | Change |
|---|---:|---:|---:|
| Checks/s, tenant-RBAC, 1 / 4 / 16 conn | 5,139 / 16,617 / 17,527 | **6,426 / 19,034 / 23,015** | +25% / +15% / +31% |
| Checks/s, hierarchy, 1 / 4 / 16 conn | 3,129 / 9,758 / 11,666 | **4,298 / 14,130 / 15,093** | +37% / +45% / +29% |
| Check p50, hierarchy, 1 conn | 285 µs | **216 µs** | −24% |
| Check p50 by chain depth 1 / 10 / 25 / 50 | 103 / 184 / 432 / 977 µs | **110 / 142 / 150 / 209 µs** | flat; 4.7× faster at 50 |
| RLS reads/s, tenant-RBAC, 1 / 16 conn | 162 / 512 | **235 / 692** | +45% / +35% |
| RLS reads/s, hierarchy, 1 / 16 conn | 246 / 708 | 228 / 732 | −7% / +3% |
| First decision after a grant, tenant-RBAC / hierarchy | 31.2 / 65.6 ms | **0.90 / 0.63 ms** | 35× / 104× faster |
| Steady-state decision (same experiment), tenant-RBAC / hierarchy | 319 / 512 µs | 385 / 271 µs | |
| Grant / revoke p50, tenant-RBAC | 663 / 498 µs | 952 / 686 µs | +44% / +38% |
| Grant / revoke p50, hierarchy | 484 / 331 µs | 860 / 583 µs | +78% / +76% |
| Move a subtree p50, hierarchy | 686 µs | 5,179 µs | 7.5× slower |
| Load, tenant-RBAC / hierarchy | 2.7 s / 3.4 s | 3.7 s / 6.8 s | +36% / 2× |
| Database size, tenant-RBAC / hierarchy | 44 MB / 52 MB | 72 MB / 154 MB | 1.6× / 3× |

What the numbers say:

1. **Reads got faster everywhere they were slow.**
   - Deep hierarchies no longer cost a query per level: the depth curve is flat.
   - Planning is gone from the hot path, so check throughput rose 25–45%.
   - The tenant-RBAC listing gap is closed.
   - Hierarchy listing, which was already level with `pgperm-cedar`, stayed level.
2. **The biggest change is the first decision after a write.**
   - In 0.1.0, any policy or link write made every backend rebuild its whole cache on its next decision: 31 ms at 11,000 links and 66 ms at 20,000. That landed on whoever read next.
   - With the incremental cache it is under 1 ms, within about 0.3–0.5 ms of a steady-state decision.
3. **Writes pay for it.** Every write now also logs its ids for the cache, and edge changes maintain the closure.
   - Grants and revokes cost about 0.2–0.4 ms more.
   - Moving a subtree rewrites its closure rows: 5.2 ms against 0.7 ms.
   - Deep hierarchies take 3× the space and twice as long to bulk-load.
   - For read-heavy authorization (checks and RLS on every query, policy changes rare) this is the right trade. A workload that reparents large subtrees constantly should measure it.

## Performance: head to head

The same 0.2.0 run also measured `pgperm-cedar` and `native` on the same host. Data: `experiments/cedar-pg/results/` (`lab --root experiments/cedar-pg report`). These numbers are **not comparable with `results/reports/summary.md`**, which used the lab's PostgreSQL 17 image with the server capped at 2 CPUs. The extension has to be built into the server, and Docker was not available (#8).

| | native | pgperm-cedar | **cedar-pg 0.2.0** |
|---|---:|---:|---:|
| Load, tenant-RBAC / hierarchy | 0.9 s / 2.4 s | 17.7 s / 28.3 s | **3.7 s / 6.8 s** |
| Database size, hierarchy | 33.5 MB | 97.0 MB | 154.4 MB |
| Checks/s, tenant-RBAC, 1 / 4 / 16 conn | 1,260 / 4,118 / 4,444 | 1,387 / 4,546 / 5,389 | **6,426 / 19,034 / 23,015** |
| Checks/s, hierarchy, 1 / 4 / 16 conn | 1,174 / 4,062 / 4,742 | 1,322 / 4,384 / 5,113 | **4,298 / 14,130 / 15,093** |
| Check p50 by chain depth 1 / 10 / 25 / 50 | 705 / 598 / 719 / 810 µs | 653 / 644 / 721 / 786 µs | **110 / 142 / 150 / 209 µs** |
| RLS reads/s, tenant-RBAC, 1 / 16 conn | 88 / 373 | 230 / 607 | **235 / 692** |
| RLS reads/s, hierarchy, 1 / 16 conn | 85 / 324 | **237** / 715 | 228 / **732** |
| First decision after a grant, tenant-RBAC | 936 µs | 1,124 µs | **899 µs** |
| Grant / revoke p50, hierarchy | **287 / 272 µs** | 1,188 / 632 µs | 860 / 583 µs |
| Move a subtree p50 | **652 µs** | 2,523 µs | 5,179 µs |

- **Direct checks are 3–5× faster than both alternatives**, at every concurrency level and every depth.
- **RLS listing** is level with `pgperm-cedar` on one connection and ahead on 16.
- **Writes** cost less than in `pgperm-cedar`, except moving a subtree, where the closure makes cedar-pg the slowest of the three.
- **Space:** cedar-pg now uses more of it than `pgperm-cedar` on the hierarchy dataset.

The first version of 0.1.0 was 5× slower on checks. Its recursive CTEs over array parameters were planned as hash joins that scanned the whole edge table on every call. That is the same lesson the main findings draw about adapter glue: in-database authorization is sensitive to query shape. Profile the backend before blaming the engine. 0.2.0 applies it twice more: generic plans, and a closure table instead of per-level lookups.

The previous 0.1.0 head-to-head, measured on a 2-CPU host, is kept in `experiments/cedar-pg/archive/pg16-0.1.0-2cpu/`.

## Assessment

The idea in the original proposal holds up as a research result. With Cedar policies and schemas as real PostgreSQL types:

- **Invalid policies are impossible to store.** With an active schema, non-conforming policies, links and entities are rejected too.
- **Policy analytics are SQL.** Which policies read an attribute, name an entity type, or are templates is answered from the AST. What a policy change would do to real requests is one function call.
- **Decisions come from Cedar's reference implementation, with explanations.** Checks are several times faster than SQL re-implementations of the same model, and stay flat with hierarchy depth.

The cost is operational. The extension is native code and must be built for the server's major version. It cannot run on managed services that do not allow custom extensions, Supabase hosted included, whereas pg_permissions is a pure-SQL install. For a self-hosted PostgreSQL, cedar-pg is the fastest fine-grained check engine the lab has measured, and it matches or beats the best fine-grained RLS listing.

**Judged scores** (issue #12) were given by a reviewer independent of the prototype's author, on the same rubric as every other adapter: developer experience 7, maintainability 5, operations 4. The rationale is in `docs/judgement.json`. With them, `experiments/cedar-pg/results/reports/summary.md` gives cedar-pg a complete weighted total of 8.6. Its performance score is normalised against the adapters in that run only, so the total is not directly comparable with the main ranking.

The reviewer also found that a delegated (non-owner) writer needed more grants than the README listed. That is now fixed: the full list is in the README, and `tests/grants.sql` checks it in CI. These points remain open:
- Some functions are declared `IMMUTABLE` although their output depends on the Cedar crate version.
- Recording requests from inside a `STABLE` function.
- Only PostgreSQL 16 and 17 are tested.
- `list_resources` can include an item that `authorize` denies, because listing evaluates all candidates against one shared entity set.

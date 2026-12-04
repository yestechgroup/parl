# cedar-pg: Cedar as a first-class PostgreSQL type system

`docs/findings.md` listed "`pg_cedar`-style native extensions" as a next candidate for the lab. This experiment builds one: [`extensions/cedar_pg`](../extensions/cedar_pg), a Rust/pgrx extension on the official `cedar-policy` crate (4.15). It runs through the lab as adapter `cedar-pg`.

## What it is

- **Types.** `cedar.cedar_policy` (a policy or template) and `cedar.cedar_schema` are parsed on input, so malformed Cedar cannot be stored. A stored policy is versioned and holds Cedar's JSON policy format (the AST Cedar documents as an interchange format) plus the source text. It is never stored as raw Rust memory.
- **Introspection in SQL.** Effect, principal and resource scopes, actions, entity types, attributes read (`principal.clearance`, ...), annotations, and equivalence that ignores formatting. For example, "which policies read `principal.department`?" is one `where` clause.
- **Validation.** `cedar.validate(policy, schema)` checks one policy, and `cedar.validate_policies(schema)` checks every stored policy, template and link.
- **Evaluation inside the backend.** `authorize`, `is_authorized` (which also returns the determining policies) and `list_resources`, with `*_current` variants for RLS. There is no network hop, and Cedar is not re-implemented in PL/pgSQL.

The extension's [README](../extensions/cedar_pg/README.md) covers the SQL API, the design (policy cache, principal slicing, listing), failing closed, and the known limits.

## Mapping

The adapter is the `pgperm-cedar` mapping with only the engine swapped: the same entities, role templates, forbid templates and ABAC policy. Any difference between the two adapters is therefore the engine and its storage, not the model.

## Correctness and security

On PostgreSQL 16.15 (`experiments/cedar-pg/results/raw/conformance-cedar-pg.json`):

- 28/28 scenarios. The two skipped need most-specific-wins precedence or account management.
- 25 random worlds: 15,603 checks, 4,301 of them expected allows, with 0 mismatches before and after random mutations.
- 9/9 RLS worlds return exactly the oracle's rows.
- The security gate passed. Policy, link and entity writes are refused, and so is disabling policies. Explicit-principal functions and the entity store are not available to `authenticated`. Only the three `*_current` wrappers are `SECURITY DEFINER`, and all three pin `search_path`. The subject is a session setting (`cedar.principal`), the same trust model as every other adapter.
- `extensions/cedar_pg/tests/smoke.sql` asserts the type and introspection behaviour, validation, decisions with reasons, listing, reparenting and link checking. It also asserts that the policy cache follows the transaction: a transaction sees its own changes and does not keep them after a rollback.

## Performance: head to head

These numbers are **not comparable with `results/reports/summary.md`**. They come from a different setup:
- PostgreSQL 16.15 from Ubuntu packages, not the lab's PostgreSQL 17 image. The extension has to be built into the server, and Docker was not available.
- The server was pinned to 2 CPUs with `taskset` and the client ran on the other 2. There was no memory cap, and `shared_buffers` was 512 MB.

The three adapters were measured in one run on the same server, so they can be compared with each other. Data and reports: `experiments/cedar-pg/results/` (`lab --root experiments/cedar-pg report`).

Medium datasets: 10,000 users and 100,000 resources. The hierarchy dataset adds 400 teams, 20,398 grants and 300 denies.

| | native | pgperm-cedar | **cedar-pg** |
|---|---:|---:|---:|
| Load, tenant-RBAC / hierarchy | 0.8 s / 2.2 s | 17.0 s / 26.6 s | **2.4 s / 2.7 s** |
| Database size, hierarchy | 33.5 MB | 97.0 MB | 52.0 MB |
| Checks/s, tenant-RBAC, 1 / 4 / 16 conn | 1,390 / 2,755 / 2,709 | 1,443 / 3,545 / 3,298 | **6,624 / 15,054 / 12,742** |
| Checks/s, hierarchy, 1 / 4 / 16 conn | 1,227 / 2,452 / 2,362 | 1,322 / 2,963 / 2,944 | **3,738 / 8,087 / 7,648** |
| Check p50, hierarchy, 1 conn | 804 µs | 738 µs | **250 µs** |
| Check p50 by chain depth 1 / 10 / 25 / 50 | 615 / 528 / 623 / 738 µs | 539 / 623 / 606 / 801 µs | **87 / 163 / 381** / 910 µs |
| RLS reads/s, tenant-RBAC, 1 / 16 conn | 92 / 189 | **235 / 519** | 179 / 364 |
| RLS reads/s, hierarchy, 1 / 16 conn | 87 / 187 | 273 / 552 | **279 / 590** |
| Grant / revoke p50, hierarchy | 214 / 200 µs | 1,140 / 611 µs | 513 / 380 µs |
| Move a subtree p50 | 443 µs | 1,928 µs | 591 µs |

There were 0 wrong answers and 0 errors in every timed check and every RLS read.

What the numbers say:

1. **Direct checks are 2.5–4.6× faster than both alternatives, at every concurrency level.** In-process Cedar over a principal-sliced policy set costs about 0.1–0.2 ms of server time. Each other adapter spends 0.5–0.8 ms per check in SQL or PL/pgSQL. This is the clearest gain of the experiment.
2. **Loading is 7–10× faster than pg_permissions Cedar**, and the database is half the size. Links are plain rows and entities are inserted in bulk. Nothing is compiled per link.
3. **Depth costs more than it should.** Check latency grows with chain depth: 87 µs at depth 1, 910 µs at depth 50. The engine walks ancestors one level per SPI call, while pgperm-cedar and native stay roughly flat at 0.5–0.8 ms. Up to depth 25 cedar-pg is still the fastest of the three, and at 50 it is about equal. A materialised ancestor closure, or one generic-plan recursive query, would flatten the curve.
4. **RLS listing is level with pg_permissions, not better.** On the hierarchy dataset it is slightly ahead (279 vs 273 reads/s on one connection). On tenant-RBAC it is 24–30% behind (179 vs 235). There, every user sees their whole tenant (about 1,000 resources), so the cost is moving 1,000 ids through SPI, parsing each uid, and returning the set. Cedar evaluation is nearly absent, because the fast path proves all of them from unconditional permits. Storing the entity type and raw id in columns, so that uids are not re-parsed, is the obvious next fix.
5. **Writes are cheaper than in pg_permissions but dearer than native.** Each policy or link write bumps the cache generation, and the next decision in every backend rebuilds the cache. With about 20,000 links that takes a few milliseconds. The mutation latencies above don't include that rebuild, because it lands on the next read. Stores that change policies often would need incremental cache maintenance.

The first version was 5× slower on checks. Its recursive CTEs over array parameters were planned as hash joins that scanned the whole edge table on every call. That's the same lesson the main findings draw about adapter glue: in-database authorization is sensitive to query shape. Profile the backend before blaming the engine.

## Assessment

The idea in the original proposal holds up as a research result. With Cedar policies and schemas as real PostgreSQL types:

- **Invalid policies are impossible to store.** Validation against a schema is a SQL call away.
- **Policy analytics are SQL.** Which policies read an attribute, name an entity type, or are templates is answered from the AST.
- **Decisions come from Cedar's reference implementation, with explanations.** Checks are several times faster than SQL re-implementations of the same model.

The cost is operational. The extension is native code and must be built for the server's major version. It cannot run on managed services that do not allow custom extensions, Supabase hosted included, whereas pg_permissions is a pure-SQL install. For a self-hosted PostgreSQL, cedar-pg is the fastest fine-grained check engine the lab has measured, and it matches the best fine-grained RLS listing. The work this experiment points to next is a closure-based ancestor lookup, generic plans, cheaper id handling in listing, incremental cache maintenance, upgrade scripts, and impact analysis of policy changes using recorded requests.

`docs/judgement.json` has no entry for cedar-pg, so its weighted total in `experiments/cedar-pg/results/reports/summary.md` is partial and it is not ranked. Scoring the lab's own prototype on developer experience and maintainability should be left to someone other than its author.

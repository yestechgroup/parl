# Findings

All numbers come from `results/reports/summary.md`, which is generated from `results/raw/*.json`. The setup was PostgreSQL 17.12 with 2 CPUs and 4 GB for the server, and durability off. The client ran on the same host. Datasets are `small` (10 tenants, 100 users, 1,000 resources) and `medium` (100 tenants, 10,000 users, 100,000 resources). See [methodology.md](methodology.md) for how each number is produced and for the threats to validity.

## 1. Correctness: every adapter is correct for what it claims

- **0 wrong answers anywhere.** That covers about 15,000 random conformance checks per adapter (25 random worlds × all users × actions × resources, before and after 6 random mutations each), 8 random worlds through RLS per adapter, and every timed check and RLS read in every benchmark.
- **Scenarios** (30 total, run only where the capability is declared): native 28/28, pgperm-cedar 28/28, pgho 25/25, pgperm-rbac 10/10, basejump 8/8, and pgperm-fga 25/26.
- **pgperm-fga's one error is a limit, not a bug.** A 60-level resource chain exceeds OpenFGA's resolution depth of 25 ("Authorization Model resolution required too many rewrite rules"). The check raises an error rather than allowing, so it fails closed. In the depth benchmark the same limit shows up as errors at depth 50.
- pgho needs its own precedence model (most specific wins) to be judged correctly. Under deny-overrides it would look wrong on every scenario where a user-level allow beats a team-level deny. That is a design difference, not a defect, and teams moving between engines should treat precedence as part of the migration.

## 2. Security: all pass the gate; three observations matter

All six adapters refused every privilege-escalation probe, showed no rows by default, and blocked writes through the RLS harness. The details are in [security-model.md](security-model.md). Three observations are worth acting on:

1. **The subject is a session setting for all six.** Anyone who can run SQL as `authenticated` can claim to be anyone. That is safe behind PostgREST, which sets claims from a verified JWT, or behind a backend that sets the subject itself. It is not safe with direct client SQL access.
2. **pgho** grants `has_action_permission` to `PUBLIC`, so anyone can ask about any principal. Four of its `SECURITY DEFINER` lookup functions also lack a pinned `search_path`.
3. **pgho**'s documented policy raises an error for signed-out reads instead of returning no rows. That fails closed, but anonymous requests turn into errors.

pg_permissions has the cleanest client/admin split. All 39 of its definer functions pin `search_path`, and every explicit-subject function is admin-only.

## 3. Performance

### Direct checks: one decision per round trip

Medium dataset, checks per second at 1 and at 16 connections:

| Adapter | tenant-RBAC, 1 conn | tenant-RBAC, 16 conn | hierarchy, 1 conn | hierarchy, 16 conn |
|---|---:|---:|---:|---:|
| native | 1,076 | 2,090 | 1,097 | 2,135 |
| pgperm-rbac | **5,877** | **26,708** | – | – |
| pgperm-fga | 910 | 1,524 | 461 | 785 |
| pgperm-cedar | 1,277 | 2,456 | 1,082 | 2,381 |
| pgho | 1,572 | 4,292 | **1,546** | **3,593** |
| basejump | 4,002 | 11,901 | – | – |

- **The two narrow models are the fastest.** pg_permissions RBAC (about 0.15 ms per check, 0.024 ms on the server) and Basejump (about 0.2 ms) only answer tenant-level role questions, and they answer them close to the cost of a primary-key lookup.
- **Among the hierarchical models, pgho is fastest.** Its closure tables turn inheritance into an indexed lookup: 0.36–0.45 ms from depth 1 to 50, essentially flat. Cedar and the native recursive CTE are also flat with depth, at about 1–1.4 ms.
- **OpenFGA resolution grows with depth**: 0.9 ms at depth 1, 8.6 ms at depth 25, and an error beyond 25. It is also the slowest on the hierarchy dataset.
- With 2 server CPUs, throughput stops scaling by 4 connections for every adapter except pg_permissions RBAC and Basejump. Read the 16-connection numbers as saturation, not capacity.
- Going from `small` to `medium` (100× the data) barely changes direct-check cost for any adapter. Every check is an indexed lookup or a walk up a short chain.

### Reads through RLS: the policy shape decides everything

Requests per second on one connection, where each request is a `count(*)` over the protected table:

| Adapter | Policy shape | tenant-RBAC small | tenant-RBAC medium | hierarchy small | hierarchy medium |
|---|---|---:|---:|---:|---:|
| native | set-based `visible()` | 456 | 82 | 443 | 77 |
| pgperm-rbac | list of tenants | **1,526** | **1,178** | – | – |
| pgperm-fga | `fga_list_object_ids_current` | 45 | 0.5 | 44 | 0.4 |
| pgperm-cedar | `cedar_list_resources_current` | 724 | 224 | **705** | **211** |
| pgho | per-row `has_action_permission` | 28 | 0.5 | 27 | 0.4 |
| basejump | list of accounts | 1,003 | 136 | – | – |

At medium size, both pgperm-fga and pgho needed about 2.5 s per request at one connection, and every request timed out (at 5 s) at 16 connections. That failed closed: no wrong rows, only errors.

- **Listing scopes beats listing resources, and both beat per-row checks.** pg_permissions RBAC and Basejump return a handful of tenant or account ids, and the database then uses an index on the tenant column. Their cost hardly moves from 1,000 to 100,000 resources.
- **Cedar's resource listing scales best of the fine-grained engines**: about 3× slower when the data is 100× larger, and still above 200 requests/s on 100,000 resources with hierarchy and denies.
- **pgho's documented per-row policy** calls the check for every candidate row, so its cost follows table size, not what the user can see. The checks themselves are the fastest hierarchical ones measured; the policy shape is the problem. A list-style helper, such as a set-returning "resources this principal can do X on" over the closure table, would probably fix it. The lab did not measure one because pgho does not provide or document it.
- **OpenFGA listing** (`fga_list_object_ids_current`) expands relations object by object, and it hits the same wall as pgho at 100,000 resources.
- The native control shows how much of this is policy design rather than engine. The same rules written as a per-row `can()` policy ran at 1.8 requests/s on the small dataset, against 456 as a set-based `visible()`.

### Mutations

Median latency on the medium datasets, one mutation per transaction:

| Adapter | grant | revoke | move a subtree (avg 110 resources) |
|---|---:|---:|---:|
| native | 0.42–0.47 ms | 0.42–0.44 ms | 1.1 ms |
| pgperm-rbac | 0.40 ms | 0.35 ms | – |
| pgperm-fga | 0.97–1.24 ms | 1.04–1.31 ms | 2.7 ms |
| pgperm-cedar | 1.01–1.30 ms | 0.69–0.83 ms | 2.1 ms |
| pgho | 0.98–1.05 ms | 0.85–0.93 ms | 3.7 ms |
| basejump | 0.49 ms | 0.37 ms | – |

- Every write costs about a millisecond or less, so the choice of engine doesn't matter for write latency at this scale.
- Moving a 110-resource subtree costs a few milliseconds everywhere. pgho maintains its closure table in triggers and is the slowest here, but only by about 2 ms. After each move, a 500-check sample agreed with the oracle on every adapter.
- **The adapter is an easy place to lose performance.** The first measurements showed pgho revokes at 337 ms and Cedar revokes at 25 ms. Both costs came from the lab's adapters, not the projects. The pgho adapter called lookup functions inside `WHERE` clauses, so `action_permissions` was scanned. The Cedar adapter checked whether a link existed by listing every policy. Rewriting those queries brought both under 1 ms with unchanged conformance. Teams integrating pgho should expect to write this kind of glue themselves: role-to-action expansion and revocation bookkeeping are left to the application.

### Load

Loading 100,000 resources through each project's API took 1–33 s. Cedar was the slowest (19 s for tenant-RBAC, 33 s for hierarchy), because every grant becomes a template link and every resource an entity with attributes. On disk, sizes ranged from 21 MB (native and pgperm-rbac) to 127 MB (pgho, whose closure tables and expanded action rows grow fastest).

## 4. Assessment and recommendations

The weighted totals from the plan are printed at the end of `summary.md`. Three of the six categories are judgements (in `docs/judgement.json`, with a rationale for each). With the measured scores and these judgements, the order is: **pgperm-cedar 8.2**, pgperm-rbac 7.8, native 7.0, basejump 6.8, pgperm-fga 6.5, pgho 6.1. pgperm-fga and pgho score 0 on performance, because the score is measured on medium-size RLS reads, where both time out. Their direct checks are competitive. Because the projects solve different problems, the more useful output is **which project to pick for which question**:

| If you need… | Pick | Why |
|---|---|---|
| Multi-tenant SaaS with accounts, invitations and billing on Supabase | **Basejump** | The only one with account management. Fast checks and fast RLS. Add your own role → action table. |
| Tenant-scoped roles with inheritance, nothing finer | **pg_permissions RBAC** | Fastest checks (27k/s) and RLS (1,178/s at medium), clean privilege split, small API. |
| Hierarchies, teams, denies, attributes, behind RLS | **pg_permissions Cedar** | Widest model (functional 9.4), the only one with decision explanations, and the only fine-grained engine whose RLS stayed usable at 100,000 resources. |
| OpenFGA semantics or portability to an OpenFGA server | **pg_permissions OpenFGA** | Correct, but avoid it as an RLS list source at scale, and keep chains under 25 levels. |
| Very fast hierarchical *checks* from a backend, most-specific-wins | **pgho** | Fastest hierarchical checks, flat with depth. Don't use its per-row RLS pattern on large tables, and revoke `PUBLIC` execute first. |
| No dependency, full control | **native SQL** | Competitive on checks, but every feature, test and security property is yours to build. The lab's version took a set-based rewrite to make RLS usable. |

Recommendations for anyone adopting one of these:

1. **Design RLS policies around a list, not a per-row check.** This was the largest effect in the lab, larger than the choice of engine.
2. **Keep the subject trustworthy.** Use PostgREST or a backend that sets the subject; never let clients run SQL as `authenticated` directly.
3. **Pin your precedence model in tests.** Deny-overrides and most-specific-wins disagree on ordinary data.
4. **Run this lab's conformance suite against your own adapter or mapping** before trusting a migration. Writing these adapters turned up id-encoding (OpenFGA), role-meaning (pgho, Basejump) and one-role-per-account (Basejump) issues that documentation alone did not.

## Exploration: where the R&D could go next

### A unified authorization model

The lab's `World` model is a working, though small, version of the unified model the plan asked about. Every adapter loads it, and the oracle gives one reference meaning in two precedence variants. The model covers subjects (users and nested teams), scopes (tenants and nested resources), roles as action sets with inheritance, grants, denies and one family of attribute conditions. Three things came out of building it:

1. **Precedence is part of the model, not an implementation detail.** Deny-overrides and most-specific-wins give different answers on the same data. A unified layer has to name the precedence it uses, and a migration between engines has to translate it, not just copy rows.
2. **Role meaning lives in different places.** Cedar and OpenFGA store it in policy or model, pg_permissions RBAC stores it in role definitions, and pgho and Basejump leave it to the application. A portable model needs a role → action table as a first-class object, which is what `role_actions` became in every adapter that lacked one.
3. **Listing is the capability that decides RLS performance.** Any engine meant to sit behind RLS needs an efficient "which ids may this subject see?" function, not just "may this subject see this id?". In the lab, list-based policies were two to three orders of magnitude faster than per-row ones at the same dataset size.

A next step would be to make `World` a published schema (JSON Schema or a small SQL schema) with compilers to each engine. The adapters already are those compilers.

### Explainability

Only Cedar returns *why*: the determining policy ids. The oracle already returns a `Reason` (which grant, deny or rule decided). A useful experiment is a common `explain(user, action, resource)` result type: the decision, the deciding fact, and the path through the team and resource hierarchies. Each engine's answer would be compared with the oracle's, the way decisions are compared now. For OpenFGA this means `expand`; for native SQL, the recursive CTE can return the path.

### A declarative DSL

The scenario builder (`ScenarioBuilder::world(...).allow(...).deny(...).mutate(...)`) is already a small test DSL for authorization behaviour. It is engine-neutral and checked against the oracle, which makes it a good candidate for a reusable conformance format. A YAML or TOML form of scenarios would let other projects run the suite without writing Rust. Compiling *policies* from one DSL into Cedar, OpenFGA and SQL is the bigger and riskier idea. The capability matrix shows where it would leak: ABAC on stored attributes has no OpenFGA equivalent, multi-team membership has no pgho equivalent, and several roles per account have no Basejump equivalent.

### Reusable conformance suite

The suite is engine-neutral apart from the `Adapter` trait. Packaging `lab-core` and `scenario-suite` as a library, so that a new engine needs only an adapter, is cheap and the most broadly useful next step. Candidates to add:

- an OpenFGA server (out-of-database) and SpiceDB, for a network-hop baseline;
- `pg_cedar`-style native extensions. **Done:** the lab now has its own, [`cedar_pg`](cedar-pg.md), with Cedar policy and schema types and in-backend evaluation by the `cedar-policy` crate. It is conformant, and direct checks are 2.5–4.6× faster than pg_permissions Cedar and the native control on the same server. Its RLS listing is level with pg_permissions Cedar;
- a native control with a materialized closure table, to separate model cost from recursive-CTE cost.

### Methodology follow-ups

- Run the full Supabase local stack (plan Option A) to measure PostgREST plus JWT overhead end to end.
- Add skewed datasets (a few very large tenants, very wide teams) and a `large` run on dedicated hardware.
- Automate `EXPLAIN (ANALYZE, BUFFERS)` capture for the RLS experiment, so plan changes between versions show up in reports.
- Re-run on each upstream release (bump `upstream.lock`) and track results over time.

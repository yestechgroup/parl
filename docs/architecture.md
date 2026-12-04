# Architecture

```
                 ┌──────────────────────── lab-core (no database) ────────────────────────┐
                 │ World model · Capability · Oracle (2 precedence models) · Scenario DSL │
                 │ random_world / random_mutation · dataset presets · result types        │
                 └───────────────┬───────────────────────────────┬────────────────────────┘
                                 │                               │
          scenario-suite ────────┤                               ├──────── benchmark-runner (`lab`)
  (scenarios, random + RLS       │                               │   load · checks · rls · depth ·
   conformance, security gate)   ▼                               ▼   mutations · pg_stat_statements
                 ┌───────────────── lab-postgres: trait Adapter ──────────────────┐
                 │ install · reset · load · apply(mutation) · check · list ·       │
                 │ install_rls · subject_sql · escalation_probes · info()          │
                 └──┬──────────┬──────────┬──────────┬──────────┬──────────┬───────┘
                 native  pgperm-rbac pgperm-fga pgperm-cedar   pgho     basejump   (+ cedar-pg, see docs/cedar-pg.md)
                    │          └──────────┴──────────┘           │          │
                    ▼                     ▼                       ▼          ▼
              PostgreSQL 17 (Docker, pinned digest), one database per adapter: lab_<id>
                                          │
                                results/raw/*.json ──► report-generator ──► results/processed/*.csv
                                                                          results/reports/summary.md, charts.html
```

## The model

`lab_core::model::World` is the common description every adapter loads:

- tenants; users with attributes (`department`, `level`);
- teams, optionally nested (`parent`), and memberships;
- roles as action sets with inheritance (`viewer ⊂ editor ⊂ admin` in the fixtures);
- resources in a tenant, optionally nested (`parent`), with attributes;
- grants of a role from a user or a team on a tenant or a resource;
- explicit denies of an action for a user or a team on a resource;
- ABAC rules (currently `DepartmentClearance { action }`: same department and `user.level >= resource.level`).

A `Mutation` (grant, revoke, add or remove member, add or remove deny, move resource) changes a world. `World::apply` keeps the reference copy in step, and `Adapter::apply` receives the world after the change, so adapters that keep derived data can recompute it.

## The oracle

`lab_core::oracle::Oracle` answers `check(user, action, resource)` for a world under one of two precedence models:

- **DenyOverrides** (Cedar `forbid`, OpenFGA `but not`, the native control): any applicable deny wins; otherwise any applicable grant or ABAC rule allows.
- **MostSpecificWins** (pgho): the decision closest to the principal wins (user before its team, child team before parent team), then the decision closest to the resource.

Both agree on worlds without denies, which a property test checks. Each adapter declares which model it implements, and scenarios and random worlds are generated only with features the adapter supports.

## Capabilities

`lab_core::capability::Capability` lists 18 capabilities. Each adapter declares `Native`, `Emulated` or `Unsupported` for each, with a note. `Emulated` means the lab or the application has to supply logic the project does not provide. Examples are pgho role inheritance, which the adapter expands into action rows, and Basejump role meaning. Emulated capabilities are still tested, but they score half in the functional category.

## The adapter contract

`lab_postgres::Adapter` (in `crates/lab-postgres/src/adapter.rs`):

| Method | Purpose |
|---|---|
| `info()` | id, project, version, upstream commit, capability declarations, precedence model |
| `install(pool)` / `reset(pool)` | install upstream SQL and adapter-side tables into a fresh database |
| `load(pool, world)` | translate a world into the project's API calls (not raw inserts, where the project has an API) |
| `apply(pool, world_after, mutation)` | apply one change through the project's API |
| `check(conn, request)` | one authorization decision, as one SQL statement |
| `list(conn, user, action)` | accessible resources, when the project can list them |
| `install_rls(pool, world)` | install the project's documented RLS pattern on `lab_app.documents` |
| `subject_sql(user)` | how a request authenticates: the setting or JWT claims the project reads |
| `escalation_probes(world)` | SQL an attacker with the `authenticated` role might try, gate or observation |

Every check is **one round trip**. Where a project reads the subject from a transaction-local setting, the statement sets it in a subquery: `... from (select set_config('permissions.subject_id', $1, true)) s`. Conformance checks that this gives the same answer as a separate `set_config` call.

## RLS harness

`lab_app.documents` mirrors the resources (`id`, `uid`, `tenant`, `tenant_uid`, `title`). Each adapter installs the policy its project documents:

| Adapter | Policy shape |
|---|---|
| native | `id in (select lab_native.visible('read'))`: one set-based recursive CTE per query |
| pgperm-rbac | `tenant = any (array(select unnest(permissions.rbac_scopes_with_permission('read'))))` |
| pgperm-fga | `lab_pp.enc(id) = any (array(select permissions.fga_list_object_ids_current('resource', 'can_read')))` |
| pgperm-cedar | `id = any (array(select permissions.cedar_list_resources_current('Action::"read"', 'Resource')))` |
| pgho | `has_action_permission(principal('user', auth.uid()), action('read'), resource(...))` per row, as in its README |
| basejump | `tenant_uid in (select basejump.get_accounts_with_role(...) ...)` per role |
| cedar-pg | `id = any (array(select cedar.list_resources_current('Action::"read"', 'Resource')))` |

The harness reads as `authenticated` and sets the subject with `subject_sql`.

## Supabase compatibility

Basejump and pgho assume Supabase: an `auth` schema with `auth.users` and `auth.uid()`, an `extensions` schema, and the `anon`, `authenticated` and `service_role` roles. `migrations/common/supabase_shim.sql` provides a minimal version of each, and `auth.uid()` reads `request.jwt.claims` as PostgREST does. This is plan Option B. The [methodology](methodology.md#supabase-compatibility) covers what it leaves out.

## Results

Every run writes JSON to `results/raw/` with metadata: PostgreSQL version and settings, `upstream.lock`, git commit, CPU count and timestamp. `lab report` reads every `*.json` file there except `*.scratch.json`. It writes one CSV per experiment to `results/processed/`, plus `results/reports/summary.md` and `charts.html`.

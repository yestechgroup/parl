# cedar_pg

`cedar_pg` is a PostgreSQL extension, written in Rust with [pgrx](https://github.com/pgcentralfoundation/pgrx), that makes Cedar authorization a first-class part of the database. It provides:

- **Types.** `cedar.cedar_policy` holds a parsed Cedar policy or template. `cedar.cedar_schema` holds a Cedar schema. Both are parsed on input, so a malformed policy or schema can never be stored.
- **Introspection.** SQL functions over the policy AST: effect, scopes, actions, entity types, attributes read, annotations, and equivalence that ignores formatting and comments.
- **Validation.** Check a policy, or every stored policy, against a schema with Cedar's validator.
- **Schema enforcement.** Optionally, an active schema that every policy, link and entity write is validated against, and opt-in validation of requests at evaluation time.
- **Impact analysis.** Record requests, then ask which decisions a candidate policy change would flip.
- **Authorization inside the backend.** Decisions come from the official [`cedar-policy`](https://crates.io/crates/cedar-policy) crate (4.15). There is no network hop and no PL/pgSQL re-implementation of Cedar. Every decision can report its determining policies.
- **RLS.** A list function and `*_current` variants read the principal from a session setting, for row level security policies.

It is the experiment that `docs/findings.md` proposed as "`pg_cedar`-style native extensions". The lab drives it through the `cedar-pg` adapter (`crates/adapter-cedar-pg`), with the same entity and template mapping as `pgperm-cedar`. Results are in [`docs/cedar-pg.md`](../../docs/cedar-pg.md).

**Status: research prototype.** It passes the lab's conformance suite and security gate. The extension version is 0.2.0, upgradable from 0.1.0 with `ALTER EXTENSION cedar_pg UPDATE` (see [Upgrades](#upgrades)). The storage format version is 1.

## Build and install

You need Rust 1.89 or later, `cargo-pgrx` 0.19.5, clang/libclang, and the PostgreSQL server headers (`postgresql-server-dev-NN`).

```sh
cargo install --locked cargo-pgrx --version 0.19.5
cargo pgrx init --pg16 $(which pg_config)          # or --pg17 ...
cd extensions/cedar_pg
cargo pgrx install --release --pg-config $(which pg_config) --features pg16 --no-default-features
# add --sudo when the server's lib and share directories are not writable by you
```

`cargo pgrx install` (and `cargo pgrx package`) writes the `.so`, the control file and the generated `cedar_pg--0.2.0.sql`, and copies the hand-written upgrade scripts `sql/cedar_pg--A--B.sql` next to them. Nothing else is needed for `ALTER EXTENSION ... UPDATE` to find them.

PostgreSQL 13 to 18 are feature flags (`pg13` … `pg18`); `pg16` is the default. `docker/postgres-cedar-pg.Dockerfile` builds the lab's PostgreSQL 17 image with the extension preinstalled.

Then, as a superuser:

```sql
create extension cedar_pg;   -- everything lives in schema `cedar`
```

Regression test (run it in a scratch database; it stops at the first failed assertion):

```sh
createdb cedar_smoke && psql -X -v ON_ERROR_STOP=1 -d cedar_smoke -f tests/smoke.sql
```

Feature test (schema enforcement and impact analysis; it creates and drops the role `cedar_features_user`):

```sh
createdb cedar_features && psql -X -v ON_ERROR_STOP=1 -d cedar_features -f tests/features.sql
```

Upgrade test (needs the libpq variables for a superuser, and write access to the server's extension directory, or `SUDO=sudo`; it creates and leaves the scratch databases `cedar_upgrade` and `cedar_upgrade_fresh`):

```sh
PG_CONFIG=$(which pg_config) tests/upgrade.sh
```

CI (`.github/workflows/cedar-pg.yml`) runs these and `tests/cache.sql` on PostgreSQL 16 and 17, plus `lab --adapter cedar-pg conformance` on 16.

## Tour

```sql
-- Policies are values. This fails at insert time if the Cedar is malformed.
insert into cedar.policies (id, policy) values
  ('finance-read', $$
     @id("finance-read")
     permit (principal in Group::"Finance", action == Action::"read", resource is Document)
     when { principal.clearance >= resource.classification };
   $$),
  ('viewer', 'permit (principal == ?principal, action == Action::"read", resource in ?resource);');

-- Templates are linked, one row per grant.
select cedar.link('bob-f1', 'viewer', 'User::"bob"', 'Folder::"f1"');

-- Entities in Cedar's JSON entity format.
select cedar.put_entities('[
  {"uid": {"type": "User", "id": "alice"}, "attrs": {"clearance": 5},
   "parents": [{"type": "Group", "id": "Finance"}]},
  {"uid": {"type": "Document", "id": "d1"}, "attrs": {"classification": 3},
   "parents": [{"type": "Folder", "id": "f1"}]}
]');

-- Introspection: which policies read principal.clearance?
select id from cedar.policies where 'principal.clearance' = any (cedar.policy_attributes(policy));

-- Validation against a schema, for one policy or for the whole store.
select cedar.validate(policy, $$ entity Group; entity User in [Group] { clearance: Long }; ... $$)
from cedar.policies;
select * from cedar.validate_policies((select schema from cedar.schemas where id = 'app'));

-- Decisions.
select cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"');           -- true
select cedar.is_authorized('User::"alice"', 'Action::"read"', 'Document::"d1"');
--  {"decision": "allow", "reasons": ["finance-read"], "errors": []}
select * from cedar.list_resources('User::"bob"', 'Action::"read"', 'Document');

-- RLS: the application sets the principal per transaction (PostgREST: from the verified JWT).
create policy documents_read on documents for select to authenticated
  using (id = any (array(select cedar.list_resources_current('Action::"read"', 'Document'))));
select set_config('cedar.principal', 'User::"bob"', true);
```

## SQL reference

| Function | Returns | Notes |
|---|---|---|
| `policy_json(p)` / `policy_from_json(jsonb)` | `jsonb` / `cedar_policy` | Cedar's JSON policy format (EST) |
| `policy_canonical(p)` | `text` | Cedar's own rendering (comments dropped) |
| `policy_effect(p)` | `text` | `permit` or `forbid` |
| `policy_principal_scope(p)`, `policy_resource_scope(p)` | `text` | `any`, `== E`, `in E`, `is T`, `is T in E`, with `?principal`/`?resource` for slots |
| `policy_actions(p)` | `text[]` | NULL when the policy applies to every action |
| `policy_entity_types(p)` | `text[]` | every entity type named anywhere in the policy |
| `policy_attributes(p)` | `text[]` | `principal.x`, `resource.y`, `context.z` read or tested with `has` |
| `policy_annotations(p)` | `jsonb` | |
| `policy_is_template(p)`, `policy_is_unconditional(p)` | `boolean` | unconditional: no `when`/`unless` |
| `policy_equivalent(a, b)` | `boolean` | same AST, whatever the formatting |
| `schema_json(s)`, `schema_text(s)` | `jsonb`, `text` | convert between the two schema formats |
| `schema_entity_types(s)`, `schema_actions(s)` | `text[]` | |
| `validate(p, s)`, `is_valid(p, s)` | `text[]`, `boolean` | strict-mode validation |
| `validate_policies(s)` | `table(policy_id, message)` | every enabled policy, template and link |
| `authorize(principal, action, resource, context jsonb = '{}')` | `boolean` | admin only |
| `is_authorized(...)` | `jsonb` | decision, determining policies, evaluation errors; admin only |
| `list_resources(principal, action, resource_type, context = '{}')` | `setof text` | entity ids; admin only |
| `authorize_current`, `is_authorized_current`, `list_resources_current` | | principal from `cedar.principal`; executable by everyone |
| `put_entities(jsonb)`, `delete_entities(text[])` | | admin only |
| `put_policy(id, p)`, `delete_policy(id)`, `link(id, template, principal, resource)`, `unlink(id)` | | admin only |
| `uid(type, id)`, `uid_id(uid)`, `uid_type(uid)`, `canonical_uid(uid)` | `text` | build, split and normalise `Type::"id"` |
| `reset_cache()` | | drop this backend's policy cache |
| `policy_cache_stats()` | `jsonb` | this backend's policy cache: size, generation, full rebuilds and incremental updates so far; admin only |
| `policy_format_version(p)` | `integer` | storage format version (`v`) of a stored value |
| `policy_reencode(p)` | `cedar_policy` | the value in the current storage format, EST re-emitted by the current Cedar crate |
| `reencode_policies()` | `bigint` | rewrite `cedar.policies` with `policy_reencode`; returns rows changed; admin only |
| `activate_schema(id)`, `deactivate_schema()` | | make a stored schema the enforced one (validating the store first), or stop enforcing; admin only |
| `schema_violations(s)` | `table(kind, id, message)` | every enabled policy, template, link (`kind` `policy`/`link`) and entity (`entity`) that does not conform to `s`; admin only |
| `enforce_schema(kind, ids)` | | used by the enforcement triggers; admin only |
| `record_request(principal, action, resource, context = '{}')` | | add a request to `cedar.requests`; admin only |
| `policy_impact(put_policies jsonb = '{}', delete_policies text[] = '{}', put_links jsonb = '[]', delete_links text[] = '{}', requests jsonb = NULL)` | `table(principal, action, resource, context, before, after, before_reasons, after_reasons)` | requests whose decision a candidate change flips; writes nothing; admin only |

Settings: `cedar.principal` (the current principal, see RLS), `cedar.validate_requests` (boolean, default off, any session: validate requests and entities against the active schema when deciding) and `cedar.record_requests` (0 to 1, default 0, superuser only: the fraction of `authorize`/`is_authorized` requests to record).

Tables: `cedar.policies` (id, policy, enabled), `cedar.links` (template links), `cedar.entities` (with `eid`, the id part of `uid`, generated) and `cedar.entity_parents`, the ancestor closure `cedar.entity_ancestors` (entity, ancestor; maintained by triggers on `entity_parents`), `cedar.schemas` (id, schema, active), `cedar.requests` (recorded requests), and the policy cache's change log `cedar.policy_changes` with `cedar.policy_changes_horizon` (maintained by triggers). No privileges are granted on them. Every function that reads them, other than the `*_current` wrappers, is revoked from `PUBLIC`.

## Design

**Storage.** A `cedar_policy` value is a versioned record holding two things. The first is Cedar's JSON policy format (the EST), which is the structured AST that Cedar documents as an interchange format. The second is the source text as written, for comments, formatting and review diffs. pgrx serialises the record as CBOR. Every function rebuilds the AST from the EST, never from Rust memory, so a Cedar upgrade cannot make stored policies unreadable. A value with an unknown format version raises an error instead of being guessed at.

**Policy cache.** Each backend keeps the enabled policies and links parsed, tagged with `cedar.state.generation`. Statement triggers on `policies` and `links` set the generation from a sequence. Because the generation is read through the caller's snapshot, a transaction sees its own policy changes and never sees uncommitted ones. Because a sequence value is never reused, a rolled-back change cannot leave behind a generation number that a later commit repeats. An unchanged generation means the cached copy is current.

**Incremental cache updates.** When the generation has changed, the backend updates its cache rather than rebuilding it. Rebuilding parses every policy and link again, on the first decision after any write. In the lab's `after_write` experiment (`lab --adapter cedar-pg bench --experiments after_write --sizes medium,large`), that first decision took a p50 of 43 ms at 11,000 links, 81 ms at 20,000 links (hierarchy) and 550 ms at 110,000 links. With incremental updates it takes 0.6 to 0.8 ms, against 0.3 to 0.5 ms for a decision with no pending change. These numbers come from a shared, noisy host. Statement triggers with transition tables log the ids that each write touched in `cedar.policy_changes`, together with the writer's transaction id (`xid8`). The cache records the snapshot it was loaded under (`pg_current_snapshot()`). The changes it lacks are the log rows that are visible to the caller's snapshot and whose transaction was not visible to the recorded one (`pg_visible_in_snapshot`). The cache drops those policies and links and reads them again through the caller's snapshot. A changed template also reads its links again. Re-reading an unchanged id is harmless, so the scheme only has to never miss a change:

- *Rollbacks.* A rolled-back transaction's log rows are never visible, so nothing of it is applied.
- *Out-of-order commits.* The test is visibility, not order. A writer whose transaction id is older than one that committed before it was in the recorded snapshot's in-progress list, so it is still not visible there when it commits, and it is picked up.
- *The caller's own writes* are always included. The ids are also remembered and read again at the next update, so a transaction or savepoint that is rolled back after the cache served its writes is corrected.
- *Consistency.* The snapshot is captured in the same statement as the log rows. The generation is read before that statement and the policies are loaded after it, so the cache can only be newer than its tags. At worst, the next update reads a few ids again.

The cache falls back to a full rebuild when an incremental update is not safe or would not be cheaper. That happens after a TRUNCATE, or after a statement that touched more than 1,000 rows (logged as a NULL id), or when more than 1,000 ids need reading again. It also happens when log rows that the recorded snapshot had not seen were pruned, when the cache predates `ALTER EXTENSION UPDATE` to 0.2.0, or when an incremental update hits an error. A full rebuild reports the error as before. `cedar.policy_cache_stats()` counts both paths, and `tests/cache.sql` checks them. Those checks cover adds, edits and removals of policies, links and templates, rollbacks, savepoints and REPEATABLE READ, and, through dblink, commits from other sessions, including an older transaction committing after a newer one.

*Pruning.* Each write to `policies` or `links` also deletes log rows that are older than ten minutes and that belong to transactions every snapshot now sees (`xid` below the oldest running transaction). It records the largest deleted `xid` in `cedar.policy_changes_horizon`. A cache whose snapshot had not seen that transaction rebuilds in full. In practice, that is a backend that made no decision for ten minutes while policies changed. The log therefore holds about ten minutes of writes, and nothing needs scheduling. A long-running transaction delays pruning until it ends. Writers other than the extension owner need grants on these tables too; see *Delegated writers* below.

**Delegated writers.** The `put_*`/`link` functions are for the extension owner. A role that is not the owner and writes the tables directly (for example a migration or admin role) needs exactly these grants, which `tests/grants.sql` checks in CI:

```sql
grant usage on schema cedar to writer;
grant select, insert, update, delete on cedar.policies, cedar.links, cedar.entities, cedar.entity_parents to writer;
grant select, update on cedar.state to writer;                      -- generation bump
grant usage on sequence cedar.generation_seq to writer;
grant select, insert, delete on cedar.policy_changes to writer;     -- cache change log and its pruning
grant select, update on cedar.policy_changes_horizon to writer;
grant select on cedar.schemas to writer;                            -- schema enforcement triggers
grant execute on function cedar.enforce_schema(text, text[]) to writer;
```

The ancestor closure is maintained by `SECURITY DEFINER` triggers, so writers need no grant on `cedar.entity_ancestors`.

**Slicing.** Cedar's authorizer evaluates every policy it is given, and with one link per grant that can be tens of thousands. The cache therefore indexes policies by the entity in their principal scope. A request is evaluated against the policies keyed by its principal or one of the principal's ancestors, plus those with no principal entity, minus those whose action scope excludes the action. Policies outside that slice cannot match the request, so the decision is the one Cedar would give over the whole set.

**Entities.** `cedar.entity_ancestors` holds the transitive closure of `cedar.entity_parents` (every pair joined by a path of one or more edges, so a member of a cycle is its own ancestor). Statement triggers with transition tables keep it exact on every write to `entity_parents`, whether through `put_entities`, `delete_entities` or plain DML: an insert that extends no chain within its own batch adds (child and its descendants) × (parent and its ancestors); any other change recomputes the closure of the touched children and their descendants and writes only the rows that differ; TRUNCATE empties it. `tests/smoke.sql` checks it against a recursive recomputation after chains, DAGs, reparenting, deletes, cycles, direct DML and a random sequence of writes. A request loads the principal, action and resource with their whole ancestor sets in one lookup, so the cost does not grow with depth. Of the ancestors, only those a policy in the slice, the context or a loaded attribute names are handed to Cedar, with each entity's parents cut down to those: Cedar computes its own transitive closure over whatever it is given, and with all ancestors that cost grew with the square of the depth. The decision is the same, because a policy can only test membership in an entity it names. If the store has a cycle anywhere, every ancestor is loaded, so Cedar reports the cycle as before. With `cedar.validate_requests` on, every ancestor is loaded with its stored parents, as the schema check needs. The lookups run through prepared statements that are kept per backend. They are prepared with `CURSOR_OPT_GENERIC_PLAN` (through `SPI_prepare_cursor`, which pgrx does not wrap): left to the default plan cache mode, PostgreSQL re-plans every `= any($1)` lookup as a custom plan, because the custom plan for a known short array always looks cheaper than the generic one, and that planning cost about a quarter of a check's server time. A generic plan for a recursive CTE over an array parameter tends to become a hash join that scans the whole edge table on every call. That made the first version 5× slower on checks and much worse on 100,000-row hierarchies.

**Listing.** `list_resources` turns the resource scopes of the permits in the slice into candidates: the scope entity and its descendants (from the closure), or every entity of the type for an unscoped permit. Candidates are handled as ids (`cedar.entities.eid`, a stored generated column), not parsed uids. A candidate is allowed without evaluation when two things hold. It was reached through a permit with no `when` or `unless` clause, so its scope already proves the permit applies. And it lies outside the resource scope of every forbid in the slice. Every other candidate goes through Cedar's authorizer. With `cedar.validate_requests` on, no candidate skips evaluation, and the request and entities are checked against the active schema as `authorize` checks them. Because candidates are a superset of what any permit can allow, the list equals what `authorize` would say for each resource. The lab's RLS and random conformance checks verify this against the oracle.

**Failing closed.** If policies or entities cannot be loaded, or a stored policy is unreadable, the function raises an error rather than returning a decision. A policy that errors during evaluation is skipped, as Cedar specifies, and the error is reported in `is_authorized`. With no `cedar.principal` set, the `*_current` functions deny and list nothing.

## Schema enforcement

Validation used to be a separate step (`validate`, `validate_policies`). Now a stored schema can be made the *active* one, and the store is then kept conforming to it:

```sql
insert into cedar.schemas (id, schema) values ('app', $$ entity Group; entity User in [Group] { clearance: Long }; ... $$);
select * from cedar.schema_violations((select schema from cedar.schemas where id = 'app'));  -- what would block it
select cedar.activate_schema('app');      -- fails, changing nothing, unless the store conforms
select cedar.put_entities('[{"uid": {"type": "User", "id": "x"}, "attrs": {"clearance": "high"}, "parents": []}]');
-- ERROR:  cedar_pg: entity write rejected: 1 item does not conform to the active schema
select cedar.deactivate_schema();
```

- **Choosing the schema.** `cedar.schemas.active` marks it, and a partial unique index allows at most one. It is a stored flag, not a session setting, so enforcement cannot be bypassed by a session: only a role that can update `cedar.schemas` (the extension owner, or roles it grants) can switch it, and the lab's security gate probes that an unprivileged role cannot.
- **Activation.** A statement that leaves a schema active (`activate_schema`, an `UPDATE` of the flag, or a change to the active schema's text) validates every enabled policy and template (Cedar's validator, strict mode), every template link and every entity with its parents, and fails with the first ten violations if any. It takes SHARE locks on `policies`, `links`, `entities` and `entity_parents` first, so no write slips in while it checks, and it must run in a READ COMMITTED transaction so the check sees every write committed before the locks were granted. Disabled policies are not checked; enabling one is a write and is.
- **Writes.** Statement triggers on the four tables check what each statement wrote while a schema is active: inserted or updated enabled policies and templates (and the links of a changed template), inserted or updated links, and inserted or updated entities and edges (the entity is checked with its current attributes and all its current parents, so the separate statements of `put_entities` are each checked against the final state of what they touch). Removing or disabling never conflicts. With no schema active a trigger costs one lookup in `cedar.schemas` per statement.
- **What conforms.** Validation errors are what Cedar's validator and its schema-based entity parser report; validator *warnings* (for example a link that can never apply) are not rejected. Entities must have exactly the declared attributes with the declared types, a declared type, and parents of permitted types. Stored `Action` entities must match the schema's action declarations exactly.
- **Evaluation time.** With `set cedar.validate_requests = on` and a schema active, `authorize` and `is_authorized` (and the `*_current` wrappers, and `policy_impact`) check the request against the schema: principal and resource types for the action, the action itself, and the context. They also load entities through the schema, which checks them and adds the schema's action hierarchy (`action read in [readish]`), so policies on action groups declared only in the schema apply. A request that does not conform is denied, with the reason in `is_authorized`'s `errors`. It is a session setting because it only ever turns more requests into denials. `list_resources` does not use it. Measured cost (shared, noisy host, A/B interleaved, 10 × 3,000 checks on 2,000 users and 10,000 documents): a median of 130 µs per check with it on against 117 µs with it off, about +10%. The schema is parsed once per backend and kept until the active schema row changes.
- **Write cost** (same host and store): `put_entities` of 10,000 documents took 940 ms with a schema active against 310 ms without; a single-entity `put_entities` 0.5 ms against 0.17 ms; 2,000 links in one `INSERT` 25 ms against 31 ms (noise); activating over 12,000 entities and 2,000 links about 0.4 s.
- **Caches.** Statement triggers on `cedar.schemas` bump `cedar.state.generation` like policy writes do. The policy cache does not depend on the schema, and its incremental update finds no policy changes to apply, so it only takes the new generation. The parsed active schema is cached per backend with the generation and the schema row's version, so a schema change (or rollback) is seen by the next decision in every session.
- **Isolation.** A REPEATABLE READ or SERIALIZABLE transaction whose snapshot predates an activation and that writes after it commits is not checked against it (policy and link writers conflict on `cedar.state` and get a serialization error; entity writers do not). `schema_violations` finds such rows.

## Policy change impact

"Would this policy change allow anyone who currently cannot access something, or lock anyone out?" `cedar.policy_impact` answers it for a set of requests, without writing anything:

```sql
-- Record requests: explicitly, or sample live decisions (superuser setting; per database or role works too).
select cedar.record_request('User::"alice"', 'Action::"read"', 'Document::"d2"');
alter database app set cedar.record_requests = 0.01;

-- What would change if we added a policy and dropped a template (and so its links)?
select * from cedar.policy_impact(
  put_policies    => '{"contractors-read": "permit (principal in Group::\"Contractors\", action == Action::\"read\", resource);"}',
  delete_policies => array['viewer']);
--  principal | action | resource | context | before | after | before_reasons | after_reasons
```

- **The candidate** is the backend's policy cache, copied in memory, with the change applied in order: `delete_policies` (a template takes its links with it, as the foreign key does), `put_policies` (`{"id": Cedar source or EST object}`, added or replacing; a replaced template keeps its links, and replacing a template that has links with a static policy is an error), `delete_links`, `put_links` (`[{"id", "template", "principal", "resource"}]`, added or replacing). Candidate policies are enabled. Links of a currently disabled template are not brought back by re-enabling it in the candidate. Candidate policies are not checked against the active schema; use `validate` for that.
- **The requests** are `requests` (`[{"principal", "action", "resource", "context"}]`) or, by default, the distinct requests in `cedar.requests`. Each is decided under the current policies and under the candidate, against the same entities (and, with `cedar.validate_requests`, the same schema checks). Rows whose decision differs are returned, with the determining policies of both.
- **Recording.** `cedar.record_requests` (0 to 1) samples `authorize` and `is_authorized` decisions, including `*_current` ones made inside RLS, into `cedar.requests`. The insert runs as the table's owner, so callers need no privilege on it; only superusers can change the rate, so an ordinary session can neither flood the table nor switch recording off. It is skipped in read-only transactions, on standbys and in parallel mode, where a decision cannot write; those decisions are still made. Recording writes from inside a `STABLE` function, which PostgreSQL permits from C but which means a sampled decision costs an insert, and a statement that checks many rows records many requests; keep the rate low on hot paths. `list_resources` is not recorded. The table is append-only and is not pruned automatically: `delete from cedar.requests where recorded_at < now() - interval '30 days'`.
- **Privileges.** `policy_impact`, `record_request` and `cedar.requests` are for the extension owner (or roles it grants), like the other functions that read the store.

## Upgrades

Install the new build (`cargo pgrx install`, or the new package), then in every database that has the extension:

```sql
alter extension cedar_pg update;          -- 0.1.0 -> 0.2.0, runs sql/cedar_pg--0.1.0--0.2.0.sql
select extversion from pg_extension where extname = 'cedar_pg';
```

Installing replaces `cedar_pg.so` at once, while each database keeps its old SQL definitions until it is updated. So a new library must keep serving every older version's SQL: a C function that an older install script references keeps its symbol and its argument and return types. A function whose SQL signature changes is dropped and recreated by the upgrade script. 0.2.0 changes no existing signature; it adds `policy_format_version`, `policy_reencode` and `reencode_policies`, the policy cache's change log, and the schema enforcement and impact analysis objects (the `active` column of `cedar.schemas`, `cedar.requests` and their functions and triggers). No schema is active after the update. `tests/upgrade.sh` creates the extension at 0.1.0 from a frozen copy of its install script (`tests/fixtures/cedar_pg--0.1.0.sql`), loads policies, templates, links, entities and a schema, records every decision, updates, and requires the same decisions, listings, validation and introspection results. It also requires that the upgraded extension's catalog (functions, flags, privileges, tables, indexes, triggers, comments) matches a fresh `CREATE EXTENSION`, and that `tests/smoke.sql` passes on the fresh one.

**Storage format.** `cedar_policy` and `cedar_schema` values carry a format version, `v` (currently 1 for both), in their CBOR encoding. Every function that reads a value checks `v` and raises an error for a version it does not know, rather than guessing. The format version changes only when the stored layout changes: fields added, removed or reinterpreted. A new Rust function or SQL object does not change it. When it does change:

1. Bump `POLICY_FORMAT` or `SCHEMA_FORMAT` in `src/types.rs`. Keep decoding every older version, and convert older values to the new layout in `policy_reencode` (for policies).
2. In the upgrade script, after the functions it needs exist, migrate the stored values: `select cedar.reencode_policies();` for `cedar.policies`, and the equivalent for `cedar.schemas` and any user table with a cedar column.
3. Extend `tests/upgrade.sh` to check that the values are in the new format and that the decisions are unchanged.

`select cedar.policy_format_version(policy), count(*) from cedar.policies group by 1` shows which formats are stored.

**Cedar crate upgrades.** The EST (Cedar's JSON policy format) is what is stored and what every function rebuilds the AST from, so a newer `cedar-policy` crate can read policies stored by an older one as long as Cedar keeps the EST compatible, which it documents as a stable interchange format. A Cedar upgrade still has to be checked against real stores, because its parser or validator may accept or reject things differently:

1. Re-validate. For each schema, `select * from cedar.validate_policies((select schema from cedar.schemas where id = '...'))` must return no new errors. Stored policies that the new crate can no longer read make `policy_reencode`, and therefore the step below, raise an error, instead of the first authorization request that loads them.
2. Re-emit. `select cedar.reencode_policies();` rebuilds each policy's AST with the new crate and stores the EST that the crate emits. It rewrites only rows whose EST changes, and returns how many it rewrote; 0 means the new crate emits the same EST. If the EST format changed, put this call in the upgrade script so every database is migrated by `ALTER EXTENSION ... UPDATE`.
3. Run `tests/upgrade.sh` and the lab's conformance suite; both must still pass unchanged.

**Adding to an upgrade script.** `sql/cedar_pg--0.1.0--0.2.0.sql` has one section per batch of work (`-- == Batch: <name> ==`), and `tests/upgrade/after.sql` has the matching sections for their checks. Copy new definitions from `cargo pgrx schema` output, keep `MODULE_PATHNAME`, schema-qualify names, and give every new function the same `REVOKE`/`GRANT` as the `storage_and_privileges` block in `src/lib.rs`; the catalog comparison in `tests/upgrade.sh` fails on any difference, including whitespace in SQL function bodies. The next release starts a new script, `cedar_pg--0.2.0--0.3.0.sql`, and a frozen `tests/fixtures/cedar_pg--0.2.0.sql`.

## Known limits and next steps

- **The principal is a session setting.** It is the same trust model as every adapter in the lab: safe behind PostgREST or a backend that sets it, unsafe when clients run arbitrary SQL.
- **SPI.** About 40% of a check's server time is still in SPI executor start-up and index lookups (the lookups no longer re-plan: they run kept generic plans).
- **The closure costs writes and space.** `cedar.entity_ancestors` has one row per (entity, ancestor) pair, about 3× the database size on the lab's 100,000-resource hierarchy (52 MB to 154 MB). Moving an entity rewrites the closure rows of its whole subtree: the lab's reparent (a team with its users and resources) went from a p50 of 1.5 ms to 7 ms. Bulk loads cost about twice as long (hierarchy medium: 4.2 s to 9 s). A batch of edges that chain onto each other within one statement takes the recompute path, which is slower than the additive one.
- **Cache updates.** A backend brings its policy cache up to date incrementally on the first decision after a write (see "Incremental cache updates"). Bulk writes (more than 1,000 rows in a statement, or more than 1,000 ids since the backend's last decision), TRUNCATE, and backends idle for longer than the log's ten-minute retention still rebuild in full, which takes tens of milliseconds per 10,000 links. The retention is fixed in `cedar.log_policy_changes()`. Each write also costs a few log rows and an index probe to prune. The cache is per backend, so every connection still pays for its own update, and a large pool multiplies that cost.
- **Schema enforcement is opt-in and partial at evaluation time.** Writes are checked only while a schema is active. Evaluation-time validation needs `cedar.validate_requests`, and with it `list_resources` evaluates every candidate. Validator warnings (impossible policies) are not rejected.
- **Impact analysis is per request, not symbolic.** It compares decisions on the recorded (or given) requests only; a change can still affect requests nobody has made yet. Each request is evaluated twice, so a large `cedar.requests` takes a while (about two checks' time per distinct request).
- **Schemas have no re-encode function.** `cedar_schema` stores only its source text, which is re-parsed on use, so nothing needs migrating at format version 1. A future schema format change would need its own migration.
- **Not done yet.** `cedar_entity` and `cedar_policyset` types (`policy_impact` takes its change as JSON instead), and partial evaluation for listing over attribute-only policies.

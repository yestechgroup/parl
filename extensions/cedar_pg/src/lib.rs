//! cedar_pg: Cedar policies, schemas and authorization as first-class PostgreSQL objects.
//!
//! * Types: `cedar.cedar_policy` (a parsed policy or template) and `cedar.cedar_schema`.
//! * Introspection: `cedar.policy_effect`, `policy_actions`, `policy_principal_scope`,
//!   `policy_resource_scope`, `policy_entity_types`, `policy_attributes`, `policy_json`, ...
//! * Validation: `cedar.validate(policy, schema)`, `cedar.validate_policies(schema)`.
//! * Store: `cedar.policies`, `cedar.links` (template links), `cedar.entities`.
//! * Authorization, evaluated in-process by the official Cedar engine:
//!   `cedar.authorize`, `cedar.is_authorized` (with determining policies) and
//!   `cedar.list_resources`, plus `*_current` variants for RLS that read the principal from the
//!   `cedar.principal` setting.
//! * Schema enforcement: an active schema (`cedar.activate_schema`) that triggers check every
//!   policy, link and entity write against, and optional evaluation-time validation of requests
//!   (`cedar.validate_requests`). See `src/engine/schema.rs`.
//! * Impact analysis: recorded requests (`cedar.requests`, `cedar.record_requests`) and
//!   `cedar.policy_impact`, which compares decisions under a candidate policy change. See
//!   `src/engine/impact.rs`.
//!
//! See README.md in this directory.

use pgrx::prelude::*;

mod engine;
mod graph;
mod types;

::pgrx::pg_module_magic!(name, version);

/// Register the settings `cedar.validate_requests` and `cedar.record_requests`.
#[pg_guard]
pub extern "C-unwind" fn _PG_init() {
    engine::init();
}

extension_sql!(
    r#"
-- ------------------------------------------------------------------------------------------
-- Storage
-- ------------------------------------------------------------------------------------------

create table cedar.policies (
    id text primary key,
    policy cedar.cedar_policy not null,
    enabled boolean not null default true,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);
comment on table cedar.policies is 'Static Cedar policies and templates. Disabled rows are ignored by authorization.';

create table cedar.links (
    id text primary key,
    template_id text not null references cedar.policies (id) on delete cascade,
    principal text check (principal = cedar.canonical_uid(principal)),
    resource text check (resource = cedar.canonical_uid(resource))
);
create index links_template on cedar.links (template_id);
create index links_principal on cedar.links (principal);
create index links_resource on cedar.links (resource);
comment on table cedar.links is 'Template-linked policies: one row per (template, ?principal, ?resource).';

create table cedar.entities (
    uid text primary key check (uid = cedar.canonical_uid(uid)),
    type text not null,
    attrs jsonb not null default '{}'
);
create index entities_type on cedar.entities (type);
comment on table cedar.entities is 'Cedar entities. Write through cedar.put_entities, which also maintains cedar.entity_parents.';

create table cedar.entity_parents (
    child text not null,
    parent text not null,
    primary key (child, parent)
);
create index entity_parents_parent on cedar.entity_parents (parent);

create table cedar.schemas (
    id text primary key,
    schema cedar.cedar_schema not null,
    created_at timestamptz not null default now(),
    active boolean not null default false
);
create unique index schemas_one_active on cedar.schemas ((true)) where active;
comment on column cedar.schemas.active is 'The schema that policies, links and entities are validated against on write (at most one). Set it with cedar.activate_schema.';

-- Policy cache invalidation. The generation is taken from a sequence, so a value is never
-- reused, even by a rolled-back transaction.
create sequence cedar.generation_seq;
create table cedar.state (
    singleton boolean primary key default true check (singleton),
    generation bigint not null
);
insert into cedar.state (generation) values (nextval('cedar.generation_seq'));

create function cedar.bump_generation() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
    update cedar.state set generation = nextval('cedar.generation_seq');
    return null;
end $$;

create trigger policies_changed after insert or update or delete or truncate on cedar.policies
    for each statement execute function cedar.bump_generation();
create trigger links_changed after insert or update or delete or truncate on cedar.links
    for each statement execute function cedar.bump_generation();

-- Change log for incremental cache maintenance (the `cache` block). Named to fire after
-- *_changed, so every writer takes the cedar.state row lock first.
create trigger policies_log_insert after insert on cedar.policies referencing new table as new_rows
    for each statement execute function cedar.log_policy_changes('policy');
create trigger policies_log_update after update on cedar.policies referencing old table as old_rows new table as new_rows
    for each statement execute function cedar.log_policy_changes('policy');
create trigger policies_log_delete after delete on cedar.policies referencing old table as old_rows
    for each statement execute function cedar.log_policy_changes('policy');
create trigger policies_log_truncate after truncate on cedar.policies
    for each statement execute function cedar.log_policy_changes('policy');
create trigger links_log_insert after insert on cedar.links referencing new table as new_rows
    for each statement execute function cedar.log_policy_changes('link');
create trigger links_log_update after update on cedar.links referencing old table as old_rows new table as new_rows
    for each statement execute function cedar.log_policy_changes('link');
create trigger links_log_delete after delete on cedar.links referencing old table as old_rows
    for each statement execute function cedar.log_policy_changes('link');
create trigger links_log_truncate after truncate on cedar.links
    for each statement execute function cedar.log_policy_changes('link');

-- Schema enforcement (the `features` block). Named to fire after the generation bump, so the
-- active schema is read under the new generation. Writes are checked only while a schema is
-- active; activating one checks the whole store.
create trigger schemas_changed after insert or update or delete or truncate on cedar.schemas
    for each statement execute function cedar.bump_generation();
create trigger schemas_enforce_insert after insert on cedar.schemas referencing new table as new_rows
    for each statement execute function cedar.check_schema_activation();
create trigger schemas_enforce_update after update on cedar.schemas referencing new table as new_rows
    for each statement execute function cedar.check_schema_activation();
create trigger policies_schema_insert after insert on cedar.policies referencing new table as new_rows
    for each statement execute function cedar.check_schema_writes('policy');
create trigger policies_schema_update after update on cedar.policies referencing new table as new_rows
    for each statement execute function cedar.check_schema_writes('policy');
create trigger links_schema_insert after insert on cedar.links referencing new table as new_rows
    for each statement execute function cedar.check_schema_writes('link');
create trigger links_schema_update after update on cedar.links referencing new table as new_rows
    for each statement execute function cedar.check_schema_writes('link');
create trigger entities_schema_insert after insert on cedar.entities referencing new table as new_rows
    for each statement execute function cedar.check_schema_writes('entity');
create trigger entities_schema_update after update on cedar.entities referencing new table as new_rows
    for each statement execute function cedar.check_schema_writes('entity');
create trigger entity_parents_schema_insert after insert on cedar.entity_parents referencing new table as new_rows
    for each statement execute function cedar.check_schema_writes('entity_parent');
create trigger entity_parents_schema_update after update on cedar.entity_parents referencing new table as new_rows
    for each statement execute function cedar.check_schema_writes('entity_parent');

create function cedar.touch_policy() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
    new.updated_at := now();
    return new;
end $$;
create trigger policies_touch before update on cedar.policies
    for each row execute function cedar.touch_policy();

-- ------------------------------------------------------------------------------------------
-- Administration helpers
-- ------------------------------------------------------------------------------------------

create function cedar.put_policy(id text, policy cedar.cedar_policy) returns void
language sql set search_path = pg_catalog, pg_temp as $$
    insert into cedar.policies (id, policy) values (id, policy)
    on conflict on constraint policies_pkey do update set policy = excluded.policy;
$$;

create function cedar.delete_policy(id text) returns boolean
language sql set search_path = pg_catalog, pg_temp as $$
    with d as (delete from cedar.policies p where p.id = delete_policy.id returning 1)
    select exists (select 1 from d);
$$;

create function cedar.unlink(id text) returns boolean
language sql set search_path = pg_catalog, pg_temp as $$
    with d as (delete from cedar.links l where l.id = unlink.id returning 1)
    select exists (select 1 from d);
$$;

create function cedar.delete_entities(uids text[]) returns bigint
language sql set search_path = pg_catalog, pg_temp as $$
    with p as (delete from cedar.entity_parents where child = any (uids)),
         d as (delete from cedar.entities where uid = any (uids) returning 1)
    select count(*) from d;
$$;

-- Rewrite stored policies in the current storage format, re-emitting each EST with the Cedar
-- crate this library was built with. Only rows whose stored value changes are updated. Returns
-- the number of rows rewritten. Run it after an upgrade that changes the storage format or the
-- Cedar crate (see README.md, "Upgrades").
create function cedar.reencode_policies() returns bigint
language sql set search_path = pg_catalog, pg_temp as $$
    with r as (
        select p.id, cedar.policy_reencode(p.policy) as policy,
               cedar.policy_format_version(p.policy) as old_v
          from cedar.policies p
    ), u as (
        update cedar.policies p set policy = r.policy
          from r
         where p.id = r.id
           and case when r.old_v <> cedar.policy_format_version(r.policy) then true
                    -- Only compare ESTs once the old value is known to be in the current format.
                    else cedar.policy_json(r.policy) is distinct from cedar.policy_json(p.policy) end
        returning 1
    )
    select count(*) from u;
$$;

-- ------------------------------------------------------------------------------------------
-- The current principal, for RLS. The application (PostgREST, a backend) sets it per
-- transaction: select set_config('cedar.principal', 'User::"alice"', true);
-- ------------------------------------------------------------------------------------------

create function cedar.current_principal() returns text
language sql stable set search_path = pg_catalog, pg_temp as $$
    select nullif(current_setting('cedar.principal', true), '');
$$;

create function cedar.authorize_current(action text, resource text, context jsonb default '{}')
returns boolean
language sql stable security definer set search_path = pg_catalog, pg_temp as $$
    select case when cedar.current_principal() is null then false
                else cedar.authorize(cedar.current_principal(), action, resource, context) end;
$$;

create function cedar.is_authorized_current(action text, resource text, context jsonb default '{}')
returns jsonb
language sql stable security definer set search_path = pg_catalog, pg_temp as $$
    select case when cedar.current_principal() is null
                then '{"decision": "deny", "reasons": [], "errors": ["no current principal"]}'::jsonb
                else cedar.is_authorized(cedar.current_principal(), action, resource, context) end;
$$;

create function cedar.list_resources_current(action text, resource_type text, context jsonb default '{}')
returns setof text
language sql stable security definer set search_path = pg_catalog, pg_temp as $$
    select r from cedar.list_resources(cedar.current_principal(), action, resource_type, context) r
     where cedar.current_principal() is not null;
$$;

-- ------------------------------------------------------------------------------------------
-- Privileges. Reading and writing the store, explicit-principal decisions and cache control
-- are for the extension owner (or roles it grants). Everyone may use the types, the pure
-- introspection functions and the *_current functions.
-- ------------------------------------------------------------------------------------------

revoke all on all tables in schema cedar from public;
revoke all on all sequences in schema cedar from public;
revoke execute on all functions in schema cedar from public;
grant usage on schema cedar to public;
grant execute on function
    cedar.current_principal(),
    cedar.authorize_current(text, text, jsonb),
    cedar.is_authorized_current(text, text, jsonb),
    cedar.list_resources_current(text, text, jsonb),
    cedar.canonical_uid(text), cedar.uid(text, text), cedar.uid_id(text), cedar.uid_type(text),
    cedar.policy_json(cedar.cedar_policy), cedar.policy_from_json(jsonb),
    cedar.policy_canonical(cedar.cedar_policy), cedar.policy_effect(cedar.cedar_policy),
    cedar.policy_is_template(cedar.cedar_policy), cedar.policy_is_unconditional(cedar.cedar_policy),
    cedar.policy_principal_scope(cedar.cedar_policy), cedar.policy_resource_scope(cedar.cedar_policy),
    cedar.policy_actions(cedar.cedar_policy), cedar.policy_entity_types(cedar.cedar_policy),
    cedar.policy_attributes(cedar.cedar_policy), cedar.policy_annotations(cedar.cedar_policy),
    cedar.policy_equivalent(cedar.cedar_policy, cedar.cedar_policy),
    cedar.policy_format_version(cedar.cedar_policy), cedar.policy_reencode(cedar.cedar_policy),
    cedar.schema_json(cedar.cedar_schema), cedar.schema_text(cedar.cedar_schema),
    cedar.schema_entity_types(cedar.cedar_schema), cedar.schema_actions(cedar.cedar_schema),
    cedar.validate(cedar.cedar_policy, cedar.cedar_schema), cedar.is_valid(cedar.cedar_policy, cedar.cedar_schema)
to public;
-- Type input and output functions must stay executable for casts.
grant execute on function
    cedar.cedar_policy_in(cstring), cedar.cedar_policy_out(cedar.cedar_policy),
    cedar.cedar_schema_in(cstring), cedar.cedar_schema_out(cedar.cedar_schema)
to public;

-- ==========================================================================================
-- Added in 0.2.0 (graph-perf). Kept at the end of this block, in the same order as in the
-- upgrade script, so that a fresh install and an upgraded one have the same catalog. (A block
-- of its own cannot run after this one: pgrx allows a single `finalize` block.)
-- ==========================================================================================

-- ------------------------------------------------------------------------------------------
-- Entity graph: raw ids and the ancestor closure
-- ------------------------------------------------------------------------------------------

-- The id part of the uid, unescaped, so that listing returns ids without parsing uids.
alter table cedar.entities add column eid text generated always as (cedar.uid_id(uid)) stored;

-- Transitive closure of cedar.entity_parents: one row per (entity, ancestor) pair where ancestor
-- is reachable from entity through one or more edges. So an entity is its own ancestor only when
-- it lies on a cycle (which Cedar rejects at evaluation). Triggers on cedar.entity_parents keep it
-- exact; never write it directly.
create table cedar.entity_ancestors (
    entity text not null,
    ancestor text not null,
    primary key (entity, ancestor)
);
create index entity_ancestors_ancestor on cedar.entity_ancestors (ancestor, entity);
-- Normally empty: lets a check find out with one probe whether the store has a cycle.
create index entity_ancestors_cycles on cedar.entity_ancestors (entity) where entity = ancestor;
comment on table cedar.entity_ancestors is 'Transitive closure of cedar.entity_parents, maintained by triggers on it.';
revoke all on cedar.entity_ancestors from public;

-- Recompute the closure rows of `children` and of every entity below them (the affected set)
-- from cedar.entity_parents, writing only the rows that change. The rows of any other entity
-- cannot change with the edges out of `children`, so the walk up from an affected entity stops
-- at the first entity outside the set and takes that entity's stored rows. The lateral
-- subqueries (kept apart by OFFSET 0) are index lookups per row: the planner cannot estimate the
-- walk, and would otherwise hash the whole closure table.
-- The plan does not depend on the sizes (every lookup is per row), so it is planned once per
-- backend; and JIT is off, since the walk's cost estimates are wild.
create function cedar.refresh_entity_ancestors(children text[]) returns void
language plpgsql set search_path = pg_catalog, pg_temp
set plan_cache_mode = force_generic_plan set jit = off as $$
declare
    affected text[];
begin
    if coalesce(cardinality(children), 0) = 0 then
        return;
    end if;
    affected := array(select c from unnest(children) c
                      union
                      select d.entity
                        from unnest(children) c,
                             lateral (select a.entity from cedar.entity_ancestors a where a.ancestor = c offset 0) d);
    with recursive walk (entity, node) as (
        select x, p.parent
          from unnest(affected) x,
               lateral (select p.parent from cedar.entity_parents p where p.child = x offset 0) p
        union
        select w.entity, p.parent
          from walk w,
               lateral (select p.parent from cedar.entity_parents p where p.child = w.node offset 0) p
         where w.node in (select unnest(affected))
    ), fresh (entity, ancestor) as (
        select w.entity, w.node from walk w
        union
        select w.entity, a.ancestor
          from walk w,
               lateral (select a.ancestor from cedar.entity_ancestors a where a.entity = w.node offset 0) a
         where w.node not in (select unnest(affected))
    ), stored (entity, ancestor) as (
        select x, a.ancestor
          from unnest(affected) x,
               lateral (select a.ancestor from cedar.entity_ancestors a where a.entity = x offset 0) a
    ), gone as (
        delete from cedar.entity_ancestors a
         where (a.entity, a.ancestor) in (select * from stored except select * from fresh)
    )
    insert into cedar.entity_ancestors (entity, ancestor)
    select * from fresh except select * from stored;
end $$;

-- New edges only add paths. When no new edge starts at or above the end of a new edge (no chain
-- of new edges, and no new cycle), every new path uses exactly one new edge (c, p), so the rows
-- to add are ({c} + everything below c) x ({p} + everything above p), all read from the closure
-- as it was. Otherwise, recompute.
create function cedar.entity_edges_inserted() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp
set plan_cache_mode = force_generic_plan set jit = off as $$
begin
    -- (INTERSECT, not a join: the plan is generic, with no row estimate for new_edges, and a
    -- join would be a nested loop, quadratic in the batch.)
    if exists (select n.child from new_edges n
               intersect
               (select e.parent from new_edges e
                union all
                select a.ancestor
                  from new_edges e,
                       lateral (select a.ancestor from cedar.entity_ancestors a where a.entity = e.parent offset 0) a)) then
        perform cedar.refresh_entity_ancestors(array(select distinct child from new_edges));
    else
        insert into cedar.entity_ancestors (entity, ancestor)
        select d.entity, u.ancestor
          from new_edges n,
               lateral (select n.child as entity
                        union all
                        select a.entity from cedar.entity_ancestors a where a.ancestor = n.child offset 0) d,
               lateral (select n.parent as ancestor
                        union all
                        select a.ancestor from cedar.entity_ancestors a where a.entity = n.parent offset 0) u
        on conflict do nothing;
    end if;
    return null;
end $$;

create function cedar.entity_edges_deleted() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
    perform cedar.refresh_entity_ancestors(array(select distinct child from old_edges));
    return null;
end $$;

create function cedar.entity_edges_updated() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
    perform cedar.refresh_entity_ancestors(array(select child from old_edges union select child from new_edges));
    return null;
end $$;

create function cedar.entity_edges_truncated() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
    truncate cedar.entity_ancestors;
    return null;
end $$;

create trigger entity_parents_insert after insert on cedar.entity_parents
    referencing new table as new_edges
    for each statement execute function cedar.entity_edges_inserted();
create trigger entity_parents_delete after delete on cedar.entity_parents
    referencing old table as old_edges
    for each statement execute function cedar.entity_edges_deleted();
create trigger entity_parents_update after update on cedar.entity_parents
    referencing old table as old_edges new table as new_edges
    for each statement execute function cedar.entity_edges_updated();
create trigger entity_parents_truncate after truncate on cedar.entity_parents
    for each statement execute function cedar.entity_edges_truncated();

revoke execute on function
    cedar.refresh_entity_ancestors(text[]),
    cedar.entity_edges_inserted(), cedar.entity_edges_deleted(),
    cedar.entity_edges_updated(), cedar.entity_edges_truncated()
from public;
"#,
    name = "storage_and_privileges",
    finalize
);

extension_sql!(
    r#"
-- ------------------------------------------------------------------------------------------
-- Policy cache change log. Backends bring their policy cache up to date from it instead of
-- rebuilding it (see src/engine/delta.rs and README.md, "Policy cache"). The triggers that
-- write it are created with the tables, in the storage_and_privileges block, whose blanket
-- REVOKEs also cover these objects.
-- ------------------------------------------------------------------------------------------

create table cedar.policy_changes (
    xid xid8 not null default pg_current_xact_id(),
    kind text not null check (kind in ('policy', 'link')),
    id text,
    logged_at timestamptz not null default now()
);
create index policy_changes_xid on cedar.policy_changes (xid);
create index policy_changes_logged_at on cedar.policy_changes (logged_at);
comment on table cedar.policy_changes is 'Ids of policies and links changed by each transaction, for incremental policy cache maintenance. A NULL id means every row of that kind. Pruned automatically.';

create table cedar.policy_changes_horizon (
    singleton boolean primary key default true check (singleton),
    pruned_xid xid8 not null
);
insert into cedar.policy_changes_horizon (pruned_xid) values ('0');
comment on table cedar.policy_changes_horizon is 'The largest xid pruned from cedar.policy_changes. A cache whose snapshot had not seen it is rebuilt.';

-- Statement trigger on cedar.policies and cedar.links (TG_ARGV[0] is 'policy' or 'link'), with
-- the transition tables new_rows and/or old_rows. Logs the ids the statement touched, or a NULL
-- id for TRUNCATE and statements touching more than 1000 rows. Then prunes rows older than ten
-- minutes from transactions that every snapshot now sees, and records the largest pruned xid.
create function cedar.log_policy_changes() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
declare
    ids text[];
begin
    if tg_op = 'INSERT' then
        select array_agg(distinct r.id) into ids from new_rows r;
    elsif tg_op = 'UPDATE' then
        select array_agg(r.id) into ids from (select id from old_rows union select id from new_rows) r;
    elsif tg_op = 'DELETE' then
        select array_agg(distinct r.id) into ids from old_rows r;
    end if;
    if tg_op = 'TRUNCATE' or cardinality(ids) > 1000 then
        insert into cedar.policy_changes (kind, id) values (tg_argv[0], null);
    elsif ids is not null then
        insert into cedar.policy_changes (kind, id) select tg_argv[0], unnest(ids);
    end if;
    with pruned as (
        delete from cedar.policy_changes
         where logged_at < now() - interval '10 minutes'
           and xid < pg_snapshot_xmin(pg_current_snapshot())
        returning xid
    )
    update cedar.policy_changes_horizon h set pruned_xid = m.xid
      from (select max(xid) as xid from pruned) m
     where m.xid > h.pruned_xid;
    return null;
end $$;
"#,
    name = "cache"
);

extension_sql!(
    r#"
-- ------------------------------------------------------------------------------------------
-- Schema enforcement and policy change impact analysis (see src/engine/schema.rs,
-- src/engine/impact.rs and README.md). The triggers and the `active` column of cedar.schemas
-- are created with the tables, in the storage_and_privileges block, whose blanket REVOKEs also
-- cover these objects.
-- ------------------------------------------------------------------------------------------

-- Statement trigger on cedar.policies, cedar.links, cedar.entities and cedar.entity_parents
-- (TG_ARGV[0] is the kind passed to cedar.enforce_schema), with the transition table new_rows.
-- While a schema is active, rejects the statement if a row it wrote does not conform.
create function cedar.check_schema_writes() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
    if exists (select 1 from cedar.schemas where active) then
        if tg_argv[0] = 'entity' then
            perform cedar.enforce_schema('entity', array(select r.uid from new_rows r));
        elsif tg_argv[0] = 'entity_parent' then
            perform cedar.enforce_schema('entity_parent', array(select distinct r.child from new_rows r));
        else
            perform cedar.enforce_schema(tg_argv[0], array(select r.id from new_rows r));
        end if;
    end if;
    return null;
end $$;

-- Statement trigger on cedar.schemas: a statement that leaves a schema active (activating one,
-- or changing the active one) validates the whole store against it and fails if anything does
-- not conform. SHARE locks keep writers out until the transaction ends, and READ COMMITTED
-- makes the check see every write committed before the locks were granted.
create function cedar.check_schema_activation() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
    if exists (select 1 from new_rows where active) then
        if current_setting('transaction_isolation') <> 'read committed' then
            raise exception 'cedar_pg: activate or change the active schema in a READ COMMITTED transaction'
                using errcode = 'invalid_transaction_state';
        end if;
        lock table cedar.policies, cedar.links, cedar.entities, cedar.entity_parents in share mode;
        perform cedar.enforce_schema('all', null);
    end if;
    return null;
end $$;

-- Make the schema `id` the active one (deactivating any other). Fails, changing nothing, if a
-- policy, link or entity does not conform to it: see cedar.schema_violations.
create function cedar.activate_schema(id text) returns void
language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
    if not exists (select 1 from cedar.schemas s where s.id = activate_schema.id) then
        raise exception 'cedar_pg: no schema %', activate_schema.id using errcode = 'no_data_found';
    end if;
    update cedar.schemas s set active = false where s.active and s.id <> activate_schema.id;
    update cedar.schemas s set active = true where s.id = activate_schema.id and not s.active;
end $$;

-- Stop enforcing a schema.
create function cedar.deactivate_schema() returns void
language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
    update cedar.schemas set active = false where active;
end $$;

-- Recorded requests, for cedar.policy_impact. Written by cedar.record_request, and by
-- cedar.authorize / cedar.is_authorized when the cedar.record_requests setting samples them.
create table cedar.requests (
    id bigint generated always as identity primary key,
    principal text not null,
    action text not null,
    resource text not null,
    context jsonb not null default '{}',
    recorded_at timestamptz not null default now()
);
create index requests_recorded_at on cedar.requests (recorded_at);
comment on table cedar.requests is 'Requests recorded for cedar.policy_impact (cedar.record_request, or sampled by the cedar.record_requests setting). Append-only; prune it yourself.';
"#,
    name = "features"
);

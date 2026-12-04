-- cedar_pg upgrade script: 0.1.0 -> 0.2.0. Run by ALTER EXTENSION cedar_pg UPDATE [TO '0.2.0'].
--
-- `cargo pgrx install` and `cargo pgrx package` copy every sql/cedar_pg--A--B.sql into the
-- server's extension directory next to the generated cedar_pg--<version>.sql.
--
-- Conventions (later batches append to their own section, in order, and touch nothing else):
--   * The new cedar_pg.so is installed before this script runs, and it must keep serving the
--     0.1.0 SQL definitions until then: never remove or rename a C symbol (`<fn>_wrapper`) that
--     the 0.1.0 script references, and never change the argument or return types of one.
--   * The end state must match a fresh CREATE EXTENSION at 0.2.0 exactly, privileges included.
--     tests/upgrade.sh compares the two catalogs; generate the reference definitions with
--     `cargo pgrx schema` and copy them here with MODULE_PATHNAME left as is.
--   * New functions start executable by PUBLIC. Every new function needs an explicit
--     REVOKE ... FROM PUBLIC, plus GRANT ... TO PUBLIC when the fresh install grants it, so the
--     ACLs match those of the `storage_and_privileges` block in src/lib.rs.
--   * Changed SQL signature: DROP FUNCTION the old one, then CREATE the new one (CREATE OR
--     REPLACE cannot change a return type or argument names). Changed body only: CREATE OR
--     REPLACE. Changed volatility/strictness/parallel safety: ALTER FUNCTION or CREATE OR REPLACE.
--   * Schema-qualify everything with `cedar.`.
--   * The whole script runs in one transaction. Any data migration (for example a new storage
--     format) belongs here too, after the functions it needs exist; it then runs as the user who
--     runs ALTER EXTENSION, which must be a superuser (superuser = true in cedar_pg.control).
--   * Add matching assertions to tests/upgrade.sh in the section with the same batch name.

\echo Use "ALTER EXTENSION cedar_pg UPDATE TO '0.2.0'" to load this file. \quit

-- == Batch: foundation (0.2.0) ==
--
-- No 0.1.0 function changed its SQL signature. Added: storage format migration helpers.

CREATE FUNCTION cedar.policy_format_version(
	"policy" cedar.cedar_policy
) RETURNS INT
IMMUTABLE STRICT PARALLEL SAFE
LANGUAGE c
AS 'MODULE_PATHNAME', 'policy_format_version_wrapper';

CREATE FUNCTION cedar.policy_reencode(
	"policy" cedar.cedar_policy
) RETURNS cedar.cedar_policy
IMMUTABLE STRICT PARALLEL SAFE
LANGUAGE c
AS 'MODULE_PATHNAME', 'policy_reencode_wrapper';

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

revoke execute on function
    cedar.policy_format_version(cedar.cedar_policy),
    cedar.policy_reencode(cedar.cedar_policy),
    cedar.reencode_policies()
from public;
grant execute on function
    cedar.policy_format_version(cedar.cedar_policy),
    cedar.policy_reencode(cedar.cedar_policy)
to public;

-- == Batch: graph-perf ==
--
-- No 0.1.0 function changed its SQL signature. Added: cedar.entities.eid, the ancestor closure
-- cedar.entity_ancestors with its maintenance triggers, then the closure backfilled from the
-- stored edges. Same text as the end of the `storage_and_privileges` block in src/lib.rs.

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

-- Backfill: the closure of every stored edge (eid is filled in by the ALTER TABLE above).
select cedar.refresh_entity_ancestors(array(select distinct child from cedar.entity_parents));

-- == Batch: cache ==
--
-- Incremental policy cache maintenance: a change log written by statement triggers on
-- cedar.policies and cedar.links (definitions copied from the `cache` and
-- `storage_and_privileges` blocks in src/lib.rs). The log starts empty; caches loaded before
-- the update have no snapshot and are rebuilt once, as before.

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

CREATE FUNCTION cedar.policy_cache_stats() RETURNS jsonb
STRICT
LANGUAGE c
AS 'MODULE_PATHNAME', 'policy_cache_stats_wrapper';

revoke all on table cedar.policy_changes, cedar.policy_changes_horizon from public;
revoke execute on function cedar.log_policy_changes(), cedar.policy_cache_stats() from public;

-- == Batch: features ==
--
-- Schema enforcement and policy change impact analysis (definitions copied from the `features`
-- and `storage_and_privileges` blocks in src/lib.rs and from `cargo pgrx schema`). No schema is
-- active after the update, so nothing is enforced until cedar.activate_schema is called.

alter table cedar.schemas add column active boolean not null default false;
create unique index schemas_one_active on cedar.schemas ((true)) where active;
comment on column cedar.schemas.active is 'The schema that policies, links and entities are validated against on write (at most one). Set it with cedar.activate_schema.';

CREATE FUNCTION cedar.enforce_schema(
	"kind" TEXT,
	"ids" TEXT[]
) RETURNS void
LANGUAGE c
AS 'MODULE_PATHNAME', 'enforce_schema_wrapper';

CREATE FUNCTION cedar.schema_violations(
	"schema" cedar.cedar_schema
) RETURNS TABLE (
	"kind" TEXT,
	"id" TEXT,
	"message" TEXT
)
STRICT STABLE
LANGUAGE c
AS 'MODULE_PATHNAME', 'schema_violations_wrapper';

CREATE FUNCTION cedar.record_request(
	"principal" TEXT,
	"action" TEXT,
	"resource" TEXT,
	"context" jsonb DEFAULT '{}'
) RETURNS void
STRICT
LANGUAGE c
AS 'MODULE_PATHNAME', 'record_request_wrapper';

CREATE FUNCTION cedar.policy_impact(
	"put_policies" jsonb DEFAULT '{}',
	"delete_policies" TEXT[] DEFAULT '{}',
	"put_links" jsonb DEFAULT '[]',
	"delete_links" TEXT[] DEFAULT '{}',
	"requests" jsonb DEFAULT NULL
) RETURNS TABLE (
	"principal" TEXT,
	"action" TEXT,
	"resource" TEXT,
	"context" jsonb,
	"before" TEXT,
	"after" TEXT,
	"before_reasons" TEXT[],
	"after_reasons" TEXT[]
)
STABLE
LANGUAGE c
AS 'MODULE_PATHNAME', 'policy_impact_wrapper';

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

revoke all on table cedar.requests from public;
revoke all on sequence cedar.requests_id_seq from public;
revoke execute on function
    cedar.enforce_schema(text, text[]),
    cedar.schema_violations(cedar.cedar_schema),
    cedar.record_request(text, text, text, jsonb),
    cedar.policy_impact(jsonb, text[], jsonb, text[], jsonb),
    cedar.check_schema_writes(),
    cedar.check_schema_activation(),
    cedar.activate_schema(text),
    cedar.deactivate_schema()
from public;

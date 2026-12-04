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
    -- (A count, not EXISTS: the planner would expect an early match and pick a nested loop.)
    if (select count(*)
          from new_edges n
          join (select e.parent as node from new_edges e
                union all
                select a.ancestor
                  from new_edges e,
                       lateral (select a.ancestor from cedar.entity_ancestors a where a.entity = e.parent offset 0) a
               ) up on up.node = n.child) > 0 then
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
-- (reserved for the cache batch)

-- == Batch: features ==
-- (reserved for the features batch)

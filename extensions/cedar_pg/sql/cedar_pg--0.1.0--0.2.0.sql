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
-- (reserved for the graph-perf batch)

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
-- (reserved for the features batch)

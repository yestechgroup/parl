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
-- (reserved for the cache batch)

-- == Batch: features ==
-- (reserved for the features batch)

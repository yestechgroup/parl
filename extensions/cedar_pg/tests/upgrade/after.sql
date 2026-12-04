-- Upgrade test, part 2 (run by tests/upgrade.sh in a new session, after ALTER EXTENSION cedar_pg
-- UPDATE): the decisions recorded by before.sql must be unchanged. Every check is an assertion.
--
-- Later batches: add assertions for what your section of sql/cedar_pg--0.1.0--0.2.0.sql adds,
-- under the matching header below. The policy store from before.sql is still loaded, and
-- upgrade_check.* holds what the old version said.
\set QUIET on
\set ON_ERROR_STOP on
select set_config('upgrade.to_version', :'to_version', false) \g /dev/null

do $$
begin
  assert (select extversion from pg_extension where extname = 'cedar_pg') = current_setting('upgrade.to_version'),
    format('extversion is %s, expected %s',
           (select extversion from pg_extension where extname = 'cedar_pg'), current_setting('upgrade.to_version'));
end $$;

-- The checks run twice: on the upgraded store as it is, then after cedar.reencode_policies().
create function pg_temp.check_unchanged(stage text) returns void language plpgsql as $$
declare
  n bigint;
begin
  select count(*) into n
    from upgrade_check.decisions o,
         lateral cedar.is_authorized(o.principal, o.action, o.resource, o.ctx) d
   where cedar.authorize(o.principal, o.action, o.resource, o.ctx) is distinct from o.allowed
      or d ->> 'decision' is distinct from o.decision
      or array(select jsonb_array_elements_text(d -> 'reasons') order by 1) is distinct from o.reasons
      or jsonb_array_length(d -> 'errors') is distinct from o.n_errors;
  assert n = 0, format('%s: %s decisions changed', stage, n);
  assert (select count(*) from upgrade_check.decisions) > 0;

  select count(*) into n
    from upgrade_check.listings o
   where array(select x from cedar.list_resources(o.principal, o.action, o.type, o.ctx) x order by 1)
         is distinct from o.resources;
  assert n = 0, format('%s: %s listings changed', stage, n);

  assert (select count(*) from (
            (select policy_id, message from cedar.validate_policies((select schema from cedar.schemas where id = 'app'))
             except all select policy_id, message from upgrade_check.validation)
            union all
            (select policy_id, message from upgrade_check.validation
             except all select policy_id, message from cedar.validate_policies((select schema from cedar.schemas where id = 'app')))
          ) x) = 0, format('%s: validation output changed', stage);

  select count(*) into n
    from upgrade_check.introspection o join cedar.policies p using (id)
   where p.policy::text is distinct from o.src
      or cedar.policy_json(p.policy) is distinct from o.est
      or cedar.policy_canonical(p.policy) is distinct from o.canonical
      or cedar.policy_effect(p.policy) is distinct from o.effect
      or cedar.policy_principal_scope(p.policy) is distinct from o.pscope
      or cedar.policy_resource_scope(p.policy) is distinct from o.rscope
      or cedar.policy_actions(p.policy) is distinct from o.actions
      or cedar.policy_attributes(p.policy) is distinct from o.attrs
      or cedar.policy_is_template(p.policy) is distinct from o.template;
  assert n = 0, format('%s: %s policies read back differently', stage, n);
  assert (select count(*) from cedar.policies) = (select count(*) from upgrade_check.introspection);
end $$;

select pg_temp.check_unchanged('after update') \g /dev/null

-- ------------------------------------------------------------------------------------------
-- == Batch: foundation (0.2.0) ==
-- ------------------------------------------------------------------------------------------
do $$
begin
  -- Every stored value is in format 1, and re-encoding with the same Cedar crate is a no-op.
  assert (select bool_and(cedar.policy_format_version(policy) = 1) from cedar.policies);
  assert cedar.reencode_policies() = 0, 'reencode_policies rewrote policies it should not have';
  -- The new functions carry the same privileges as on a fresh install.
  assert has_function_privilege('public', 'cedar.policy_format_version(cedar.cedar_policy)', 'execute');
  assert has_function_privilege('public', 'cedar.policy_reencode(cedar.cedar_policy)', 'execute');
  assert not has_function_privilege('public', 'cedar.reencode_policies()', 'execute');
end $$;
-- Force a rewrite of every row (as a format change would) and check nothing moves.
update cedar.policies set policy = cedar.policy_reencode(policy);
select pg_temp.check_unchanged('after reencode') \g /dev/null

-- ------------------------------------------------------------------------------------------
-- == Batch: graph-perf ==
-- ------------------------------------------------------------------------------------------
-- (reserved for the graph-perf batch)

-- ------------------------------------------------------------------------------------------
-- == Batch: cache ==
-- ------------------------------------------------------------------------------------------
-- The change log exists (the foundation section's rewrite above already wrote to it), and
-- caches are brought up to date from it: a write is seen by the next decision without a full
-- rebuild.
do $$
begin
  assert (select count(*) from cedar.policy_changes_horizon) = 1;
  assert not has_table_privilege('public', 'cedar.policy_changes', 'select');
  assert not has_function_privilege('public', 'cedar.policy_cache_stats()', 'execute');
  assert not has_function_privilege('public', 'cedar.log_policy_changes()', 'execute');
  assert (cedar.policy_cache_stats() ->> 'loaded')::boolean, 'check_unchanged loaded no cache';
  assert (cedar.policy_cache_stats() ->> 'incremental')::boolean, 'cache cannot be updated incrementally';
end $$;
select set_config('upgrade.cache_full_builds', cedar.policy_cache_stats() ->> 'full_builds', false) \g /dev/null
select set_config('upgrade.log_rows', (select count(*) from cedar.policy_changes)::text, false) \g /dev/null
-- A write and its revert, each in its own transaction, then every decision again.
update cedar.policies set enabled = not enabled where id = (select min(id) from cedar.policies);
do $$
begin
  assert (select count(*) from cedar.policy_changes) = current_setting('upgrade.log_rows')::bigint + 1,
    'the change log is not written';
end $$;
update cedar.policies set enabled = not enabled where id = (select min(id) from cedar.policies);
select pg_temp.check_unchanged('after a policy write and its revert') \g /dev/null
do $$
begin
  assert (cedar.policy_cache_stats() ->> 'full_builds')::bigint = current_setting('upgrade.cache_full_builds')::bigint,
    'a write forced a full cache rebuild';
  assert (cedar.policy_cache_stats() ->> 'incremental_updates')::bigint > 0;
end $$;

-- ------------------------------------------------------------------------------------------
-- == Batch: features ==
-- ------------------------------------------------------------------------------------------
-- (reserved for the features batch)

-- Last: every check again, after whatever the sections above did to the store.
select pg_temp.check_unchanged('end of upgrade test') \g /dev/null

\echo upgrade test: decisions unchanged after the update

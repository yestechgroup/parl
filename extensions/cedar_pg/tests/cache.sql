-- Policy cache maintenance test for cedar_pg: incremental updates from cedar.policy_changes,
-- transactions, rollbacks and (with dblink) other sessions' commits. Every check is an
-- assertion; the script stops at the first failure. Run it as a superuser against a scratch
-- database, with the libpq variables of the server (the dblink part connects back to it):
--
--   createdb cedar_cache && psql -X -v ON_ERROR_STOP=1 -d cedar_cache -f tests/cache.sql
\set QUIET on
create extension cedar_pg;

select cedar.put_entities($$[
  {"uid": {"type": "User", "id": "alice"}, "attrs": {}, "parents": []},
  {"uid": {"type": "User", "id": "bob"}, "attrs": {}, "parents": []},
  {"uid": {"type": "User", "id": "carol"}, "attrs": {}, "parents": []},
  {"uid": {"type": "Folder", "id": "f1"}, "attrs": {}, "parents": []},
  {"uid": {"type": "Document", "id": "d1"}, "attrs": {}, "parents": [{"type": "Folder", "id": "f1"}]},
  {"uid": {"type": "Document", "id": "d2"}, "attrs": {}, "parents": [{"type": "Folder", "id": "f1"}]},
  {"uid": {"type": "Document", "id": "d3"}, "attrs": {}, "parents": []}
]$$) \g /dev/null
select cedar.put_policy('alice-d1', 'permit (principal == User::"alice", action == Action::"read", resource == Document::"d1");') \g /dev/null
select cedar.put_policy('viewer', 'permit (principal == ?principal, action == Action::"read", resource in ?resource);') \g /dev/null
select cedar.link('bob-f1', 'viewer', 'User::"bob"', 'Folder::"f1"') \g /dev/null

-- can('bob', 'd1'): may User::"bob" read Document::"d1"?
create function pg_temp.can(p text, r text) returns boolean language sql as $$
  select cedar.authorize(cedar.uid('User', p), 'Action::"read"', cedar.uid('Document', r));
$$;
create function pg_temp.stat(k text) returns bigint language sql as $$
  select (cedar.policy_cache_stats() ->> k)::bigint;
$$;
-- Baseline counters, then: the decision, and whether the cache was updated incrementally
-- (inc) or rebuilt (full) since the last mark.
create temp table mark (full_builds bigint, incremental bigint);
insert into mark values (0, 0);
create function pg_temp.mark() returns void language sql as $$
  update mark set full_builds = pg_temp.stat('full_builds'), incremental = pg_temp.stat('incremental_updates');
$$;
create function pg_temp.since() returns text language sql as $$
  select format('full=%s inc=%s', pg_temp.stat('full_builds') - full_builds, pg_temp.stat('incremental_updates') - incremental) from mark;
$$;

select cedar.reset_cache() \g /dev/null
do $$
begin
  assert pg_temp.can('alice', 'd1') and not pg_temp.can('alice', 'd2');
  assert pg_temp.can('bob', 'd1') and pg_temp.can('bob', 'd2') and not pg_temp.can('bob', 'd3');
  assert (cedar.policy_cache_stats() ->> 'incremental')::boolean, 'cache has no snapshot';
  assert pg_temp.stat('entries') = 2 and pg_temp.stat('templates') = 1;
end $$;
select pg_temp.mark() \g /dev/null

-- ------------------------------------------------------------------------------------------
-- Committed changes, one transaction each: applied incrementally, never a full rebuild.
-- ------------------------------------------------------------------------------------------
-- Static policy: add, edit, remove.
select cedar.put_policy('carol-d3', 'permit (principal == User::"carol", action == Action::"read", resource == Document::"d3");') \g /dev/null
do $$ begin assert pg_temp.can('carol', 'd3'); assert pg_temp.since() = 'full=0 inc=1', pg_temp.since(); end $$;
select cedar.put_policy('carol-d3', 'permit (principal == User::"carol", action == Action::"read", resource == Document::"d2");') \g /dev/null
do $$ begin assert not pg_temp.can('carol', 'd3') and pg_temp.can('carol', 'd2'); assert pg_temp.since() = 'full=0 inc=2', pg_temp.since(); end $$;
-- Static to forbid, with a different principal key.
select cedar.put_policy('carol-d3', 'forbid (principal == User::"bob", action, resource == Document::"d2");') \g /dev/null
do $$ begin assert not pg_temp.can('carol', 'd2') and not pg_temp.can('bob', 'd2') and pg_temp.can('bob', 'd1'); end $$;
select cedar.delete_policy('carol-d3') \g /dev/null
do $$ begin assert pg_temp.can('bob', 'd2'); assert pg_temp.since() = 'full=0 inc=4', pg_temp.since(); end $$;

-- Links: add, edit (same id, new slot values), remove.
select cedar.link('carol-f1', 'viewer', 'User::"carol"', 'Folder::"f1"') \g /dev/null
do $$ begin assert pg_temp.can('carol', 'd1') and pg_temp.can('carol', 'd2'); end $$;
select cedar.link('carol-f1', 'viewer', 'User::"carol"', 'Document::"d3"') \g /dev/null
do $$ begin assert not pg_temp.can('carol', 'd1') and pg_temp.can('carol', 'd3'); end $$;
select cedar.unlink('carol-f1') \g /dev/null
do $$ begin assert not pg_temp.can('carol', 'd3'); assert pg_temp.since() = 'full=0 inc=7', pg_temp.since(); end $$;
-- Ids are matched as stored, whatever characters they hold.
select cedar.link(E'q"\\é\n', 'viewer', 'User::"carol"', 'Document::"d3"') \g /dev/null
do $$ begin assert pg_temp.can('carol', 'd3'); end $$;
select cedar.unlink(E'q"\\é\n') \g /dev/null
do $$ begin assert not pg_temp.can('carol', 'd3') and pg_temp.stat('entries') = 2; end $$;
select pg_temp.mark() \g /dev/null

-- A template edit re-reads its links; disabling it drops them, enabling brings them back.
select cedar.put_policy('viewer', 'permit (principal == ?principal, action == Action::"read", resource == ?resource);') \g /dev/null
do $$ begin assert not pg_temp.can('bob', 'd1'); end $$;
select cedar.put_policy('viewer', 'permit (principal == ?principal, action == Action::"read", resource in ?resource);') \g /dev/null
do $$ begin assert pg_temp.can('bob', 'd1'); end $$;
update cedar.policies set enabled = false where id = 'viewer';
do $$ begin assert not pg_temp.can('bob', 'd1') and pg_temp.stat('templates') = 0; end $$;
update cedar.policies set enabled = true where id = 'viewer';
do $$ begin assert pg_temp.can('bob', 'd1') and pg_temp.stat('entries') = 2; end $$;
do $$ begin assert pg_temp.since() = 'full=0 inc=4', pg_temp.since(); end $$;

-- Several changes in one transaction, and a static policy turned into a template and back.
begin;
select cedar.put_policy('tmp', 'permit (principal == ?principal, action == Action::"read", resource == Document::"d3");') \g /dev/null
select cedar.link('tmp-alice', 'tmp', 'User::"alice"', null) \g /dev/null
commit;
do $$ begin assert pg_temp.can('alice', 'd3'); end $$;
select cedar.put_policy('tmp', 'permit (principal == User::"carol", action == Action::"read", resource == Document::"d3");') \g /dev/null
do $$
begin
  -- The link now points at a static policy: loading it fails, as a full rebuild would.
  perform pg_temp.can('alice', 'd3');
  assert false, 'link to a static policy loaded';
exception when others then
  assert sqlerrm like '%is not a template%', sqlerrm;
end $$;
select cedar.unlink('tmp-alice') \g /dev/null
select cedar.delete_policy('tmp') \g /dev/null
do $$ begin assert not pg_temp.can('alice', 'd3') and not pg_temp.can('carol', 'd3') and pg_temp.stat('entries') = 2; end $$;
select pg_temp.mark() \g /dev/null

-- ------------------------------------------------------------------------------------------
-- Own uncommitted writes are seen; rolled-back ones are never served, then or later.
-- ------------------------------------------------------------------------------------------
begin;
select cedar.link('carol-d3', 'viewer', 'User::"carol"', 'Document::"d3"') \g /dev/null
select cedar.unlink('bob-f1') \g /dev/null
do $$ begin assert pg_temp.can('carol', 'd3') and not pg_temp.can('bob', 'd1'); end $$;
rollback;
do $$ begin assert not pg_temp.can('carol', 'd3') and pg_temp.can('bob', 'd1'); end $$;
-- A later committed change elsewhere must not bring the rolled-back state back.
select cedar.put_policy('alice-d1', 'permit (principal == User::"alice", action == Action::"read", resource == Document::"d2");') \g /dev/null
do $$
begin
  assert not pg_temp.can('carol', 'd3') and pg_temp.can('bob', 'd1') and pg_temp.can('alice', 'd2');
  assert pg_temp.since() = 'full=0 inc=3', pg_temp.since();
end $$;

-- Savepoints: a write rolled back to a savepoint stops being served within the transaction.
begin;
select cedar.link('carol-d3', 'viewer', 'User::"carol"', 'Document::"d3"') \g /dev/null
savepoint s;
select cedar.unlink('carol-d3') \g /dev/null
select cedar.delete_policy('alice-d1') \g /dev/null
do $$ begin assert not pg_temp.can('carol', 'd3') and not pg_temp.can('alice', 'd2'); end $$;
rollback to savepoint s;
do $$ begin assert pg_temp.can('carol', 'd3') and pg_temp.can('alice', 'd2'); end $$;
commit;
do $$ begin assert pg_temp.can('carol', 'd3') and pg_temp.can('alice', 'd2'); end $$;
select cedar.unlink('carol-d3') \g /dev/null
do $$ begin assert not pg_temp.can('carol', 'd3'); end $$;

-- A rolled-back transaction that burnt generation numbers leaves no gap that matters.
begin;
select cedar.link('x1', 'viewer', 'User::"carol"', 'Document::"d1"') \g /dev/null
select cedar.link('x2', 'viewer', 'User::"carol"', 'Document::"d2"') \g /dev/null
rollback;
select cedar.link('x3', 'viewer', 'User::"carol"', 'Document::"d3"') \g /dev/null
do $$ begin assert pg_temp.can('carol', 'd3') and not pg_temp.can('carol', 'd1') and not pg_temp.can('carol', 'd2'); end $$;
select cedar.unlink('x3') \g /dev/null

-- TRUNCATE and statements touching many rows fall back to a full rebuild.
select pg_temp.mark() \g /dev/null
insert into cedar.links (id, template_id, principal, resource)
  select 'bulk-' || i, 'viewer', 'User::"carol"', 'Document::"d' || i || '"' from generate_series(3, 1202) i;
do $$
begin
  assert pg_temp.can('carol', 'd3');
  assert pg_temp.since() = 'full=1 inc=0', pg_temp.since();
  assert pg_temp.stat('entries') = 1200 + 2;
end $$;
delete from cedar.links where id like 'bulk-%';
do $$ begin assert not pg_temp.can('carol', 'd3') and pg_temp.stat('entries') = 2; end $$;
select pg_temp.mark() \g /dev/null
begin;
truncate cedar.links;
do $$ begin assert not pg_temp.can('bob', 'd1'); assert pg_temp.since() = 'full=1 inc=0', pg_temp.since(); end $$;
rollback;
do $$ begin assert pg_temp.can('bob', 'd1'); assert pg_temp.since() = 'full=2 inc=0', pg_temp.since(); end $$;

-- The log holds one row per id and statement, and is pruned (here: forced by ageing it).
do $$
begin
  assert exists (select from cedar.policy_changes where kind = 'link' and id = 'bob-f1');
  assert exists (select from cedar.policy_changes where kind = 'link' and id is null);
end $$;
-- Rows the cache has not seen yet get pruned: it rebuilds rather than miss them. Here the
-- cache's snapshot predates link A, and the write of link B prunes A (aged by hand).
do $$ begin assert not pg_temp.can('carol', 'd3') and not pg_temp.can('carol', 'd1'); end $$;
select cedar.link('carol-d3', 'viewer', 'User::"carol"', 'Document::"d3"') \g /dev/null
update cedar.policy_changes set logged_at = logged_at - interval '1 hour';
select cedar.link('carol-d1', 'viewer', 'User::"carol"', 'Document::"d1"') \g /dev/null
do $$
begin
  assert (select count(*) from cedar.policy_changes) = 1, 'log not pruned';
  assert (select pruned_xid from cedar.policy_changes_horizon) > '0';
  perform pg_temp.mark();
  assert pg_temp.can('carol', 'd3') and pg_temp.can('carol', 'd1');
  assert pg_temp.since() = 'full=1 inc=0', pg_temp.since();
end $$;
select cedar.unlink('carol-d3') \g /dev/null
select cedar.unlink('carol-d1') \g /dev/null
do $$ begin assert not pg_temp.can('carol', 'd3') and not pg_temp.can('carol', 'd1'); end $$;

-- ------------------------------------------------------------------------------------------
-- Other sessions (dblink): commits are applied incrementally, including a writer whose
-- transaction id is older than one that committed before it. Skipped without dblink.
-- ------------------------------------------------------------------------------------------
select exists (select from pg_available_extensions where name = 'dblink') as have_dblink \gset
\if :have_dblink
\getenv pgpassword PGPASSWORD
\if :{?pgpassword}
\else
\set pgpassword ''
\endif
create extension dblink;
select format('host=%s port=%s dbname=%s user=%s password=%s',
              split_part(current_setting('unix_socket_directories'), ',', 1), current_setting('port'),
              current_database(), current_user, :'pgpassword') as conninfo \gset
select dblink_connect('w1', :'conninfo') \g /dev/null
select dblink_connect('w2', :'conninfo') \g /dev/null
select pg_temp.mark() \g /dev/null

-- Committed elsewhere: seen here, incrementally.
select from dblink('w1', $$select cedar.link('carol-d3', 'viewer', 'User::"carol"', 'Document::"d3"')$$) as t(x text) \g /dev/null
do $$ begin assert pg_temp.can('carol', 'd3'); assert pg_temp.since() = 'full=0 inc=1', pg_temp.since(); end $$;

-- Uncommitted elsewhere: not seen; rolled back elsewhere: never seen.
select dblink_exec('w1', 'begin') \g /dev/null
select from dblink('w1', $$select cedar.unlink('carol-d3')$$) as t(x text) \g /dev/null
do $$ begin assert pg_temp.can('carol', 'd3'); end $$;
select dblink_exec('w1', 'rollback') \g /dev/null
do $$ begin assert pg_temp.can('carol', 'd3'); end $$;

-- Out of order: w2 takes a transaction id first, w1 then writes and commits, this session
-- refreshes (w2 still running), and only then w2 writes and commits. A refresh that only looked
-- at transaction ids above the last one it applied would miss w2's change.
select dblink_exec('w2', 'begin') \g /dev/null
select x from dblink('w2', 'select pg_current_xact_id()::text') as t(x text) \g /dev/null
select from dblink('w1', $$select cedar.link('alice-d3', 'viewer', 'User::"alice"', 'Document::"d3"')$$) as t(x text) \g /dev/null
do $$ begin assert pg_temp.can('alice', 'd3') and pg_temp.can('carol', 'd3'); end $$;
select from dblink('w2', $$select cedar.unlink('carol-d3')$$) as t(x text) \g /dev/null
do $$ begin assert pg_temp.can('carol', 'd3'), 'uncommitted change from w2 served'; end $$;
select dblink_exec('w2', 'commit') \g /dev/null
do $$
begin
  assert not pg_temp.can('carol', 'd3'), 'change from the older transaction missed';
  assert pg_temp.can('alice', 'd3');
  assert pg_temp.since() = 'full=0 inc=3', pg_temp.since();
end $$;

-- A REPEATABLE READ transaction keeps its snapshot's policies while others commit.
begin isolation level repeatable read;
do $$ begin assert pg_temp.can('alice', 'd3'); end $$;
select from dblink('w1', $$select cedar.unlink('alice-d3')$$) as t(x text) \g /dev/null
do $$ begin assert pg_temp.can('alice', 'd3'); end $$;
commit;
do $$ begin assert not pg_temp.can('alice', 'd3'); end $$;

select dblink_disconnect('w1') \g /dev/null
select dblink_disconnect('w2') \g /dev/null
drop extension dblink;
\else
\echo cache test: dblink is not available, skipping the multi-session checks
\endif

-- Everything above agrees with a cache built from scratch.
do $$
declare
  u text; d text; before boolean[] := '{}'; after boolean[] := '{}';
begin
  for u, d in select x, y from unnest(array['alice', 'bob', 'carol']) x, unnest(array['d1', 'd2', 'd3']) y loop
    before := before || pg_temp.can(u, d);
  end loop;
  perform cedar.reset_cache();
  for u, d in select x, y from unnest(array['alice', 'bob', 'carol']) x, unnest(array['d1', 'd2', 'd3']) y loop
    after := after || pg_temp.can(u, d);
  end loop;
  assert before = after, format('incremental %s, rebuilt %s', before, after);
end $$;

\echo cedar_pg cache test passed

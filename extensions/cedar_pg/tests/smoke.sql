-- Regression test for cedar_pg. Every check is an assertion; the script stops at the first
-- failure. Run it as a superuser against a scratch database:
--
--   createdb cedar_smoke && psql -X -v ON_ERROR_STOP=1 -d cedar_smoke -f tests/smoke.sql
\set QUIET on
create extension cedar_pg;

-- ------------------------------------------------------------------------------------------
-- Types: parsed on input; invalid input never stored
-- ------------------------------------------------------------------------------------------
do $$
begin
  assert 'permit (principal, action, resource);'::cedar.cedar_policy::text = 'permit (principal, action, resource);';
  assert cedar.policy_is_template('permit (principal in ?principal, action, resource in ?resource);');
  assert not cedar.policy_is_template('permit (principal, action, resource);');
  begin
    perform 'permit (principal, action, resource'::cedar.cedar_policy;
    assert false, 'invalid policy accepted';
  exception when invalid_text_representation then null;
  end;
  begin
    perform 'entity User in [Nope];'::cedar.cedar_schema;
    assert false, 'invalid schema accepted';
  exception when invalid_text_representation then null;
  end;
  -- Comments and formatting are kept in the text, ignored for equivalence.
  assert cedar.policy_equivalent('permit(principal,action,resource);', E'// c\npermit (principal, action, resource);');
  -- JSON (EST) round trip.
  assert cedar.policy_equivalent(
    cedar.policy_from_json(cedar.policy_json('forbid (principal == User::"x", action, resource) unless { context.ok };')),
    'forbid (principal == User::"x", action, resource) unless { context.ok };');
end $$;

-- ------------------------------------------------------------------------------------------
-- Introspection
-- ------------------------------------------------------------------------------------------
do $$
declare
  p cedar.cedar_policy := $c$
    @id("finance-read")
    permit (principal in Group::"Finance", action in [Action::"read", Action::"list"], resource is Document)
    when { principal.clearance >= resource.classification && context.mfa };
  $c$;
begin
  assert cedar.policy_effect(p) = 'permit';
  assert cedar.policy_principal_scope(p) = 'in Group::"Finance"';
  assert cedar.policy_resource_scope(p) = 'is Document';
  assert cedar.policy_actions(p) = array['Action::"read"', 'Action::"list"'];
  assert cedar.policy_entity_types(p) = array['Action', 'Document', 'Group'];
  assert cedar.policy_attributes(p) = array['context.mfa', 'principal.clearance', 'resource.classification'];
  assert cedar.policy_annotations(p) = '{"id": "finance-read"}';
  assert not cedar.policy_is_unconditional(p);
  assert cedar.policy_actions('permit (principal, action, resource);') is null;
  assert cedar.policy_principal_scope('permit (principal == ?principal, action, resource);') = '== ?principal';
end $$;

-- ------------------------------------------------------------------------------------------
-- Schemas and validation
-- ------------------------------------------------------------------------------------------
create temp table s as select $s$
  entity Group;
  entity User in [Group] { clearance: Long };
  entity Folder;
  entity Document in [Folder] { classification: Long };
  action read, list appliesTo { principal: User, resource: Document, context: {} };
$s$::cedar.cedar_schema as schema;

do $$
declare sch cedar.cedar_schema := (select schema from s);
begin
  assert cedar.schema_entity_types(sch) = array['Document', 'Folder', 'Group', 'User'];
  assert cedar.schema_actions(sch) = array['Action::"list"', 'Action::"read"'];
  assert cedar.is_valid('permit (principal, action == Action::"read", resource) when { principal.clearance > 1 };', sch);
  assert cardinality(cedar.validate('permit (principal, action == Action::"read", resource) when { principal.salary > 1 };', sch)) = 1;
  -- The schema converts to JSON and back to Cedar syntax.
  assert cedar.schema_json(sch) -> '' ? 'entityTypes';
  assert cedar.schema_text(sch) like '%entity User%';
end $$;

-- ------------------------------------------------------------------------------------------
-- Store and authorization
-- ------------------------------------------------------------------------------------------
select cedar.put_entities('[
  {"uid": {"type": "Group", "id": "Finance"}, "attrs": {}, "parents": []},
  {"uid": {"type": "User", "id": "alice"}, "attrs": {"clearance": 5}, "parents": [{"type": "Group", "id": "Finance"}]},
  {"uid": {"type": "User", "id": "bob"}, "attrs": {"clearance": 1}, "parents": []},
  {"uid": {"type": "Folder", "id": "f1"}, "attrs": {}, "parents": []},
  {"uid": {"type": "Document", "id": "d1"}, "attrs": {"classification": 3}, "parents": [{"type": "Folder", "id": "f1"}]},
  {"uid": {"type": "Document", "id": "d2"}, "attrs": {"classification": 9}, "parents": [{"type": "Folder", "id": "f1"}]},
  {"uid": {"type": "Document", "id": "d\"3"}, "attrs": {"classification": 0}, "parents": []}
]') \g /dev/null
insert into cedar.policies (id, policy) values
  ('finance-read', 'permit (principal in Group::"Finance", action == Action::"read", resource is Document)
                    when { principal.clearance >= resource.classification };'),
  ('viewer', 'permit (principal == ?principal, action == Action::"read", resource in ?resource);'),
  ('no-d1-for-bob', 'forbid (principal == User::"bob", action, resource == Document::"d1");');
select cedar.link('bob-f1', 'viewer', 'User::"bob"', 'Folder::"f1"') \g /dev/null
select cedar.link('bob-d3', 'viewer', 'User::"bob"', cedar.uid('Document', 'd"3')) \g /dev/null

do $$
begin
  assert cedar.is_authorized('User::"alice"', 'Action::"read"', 'Document::"d1"')
         = '{"decision": "allow", "reasons": ["finance-read"], "errors": []}';
  assert cedar.is_authorized('User::"alice"', 'Action::"read"', 'Document::"d2"') ->> 'decision' = 'deny';
  assert cedar.is_authorized('User::"bob"', 'Action::"read"', 'Document::"d1"')
         = '{"decision": "deny", "reasons": ["no-d1-for-bob"], "errors": []}';
  assert cedar.authorize('User::"bob"', 'Action::"read"', 'Document::"d2"');
  assert cedar.authorize('User::"bob"', 'Action::"read"', cedar.uid('Document', 'd"3'));
  assert not cedar.authorize('User::"bob"', 'Action::"list"', 'Document::"d2"');
  assert not cedar.authorize('User::"nobody"', 'Action::"read"', 'Document::"d2"');
  assert (select array_agg(r order by r) from cedar.list_resources('User::"alice"', 'Action::"read"', 'Document') r)
         = array['d"3', 'd1'];
  assert (select array_agg(r order by r) from cedar.list_resources('User::"bob"', 'Action::"read"', 'Document') r)
         = array['d"3', 'd2'];
  -- `resource in Folder::"f1"` includes the folder itself.
  assert (select array_agg(r) from cedar.list_resources('User::"bob"', 'Action::"read"', 'Folder') r) = array['f1'];
  assert not exists (select from cedar.list_resources('User::"alice"', 'Action::"read"', 'Folder'));
  -- Reparenting: moving d2 out of f1 removes bob's access to it.
  perform cedar.put_entities('[{"uid": {"type": "Document", "id": "d2"}, "attrs": {"classification": 9}, "parents": []}]');
  assert not cedar.authorize('User::"bob"', 'Action::"read"', 'Document::"d2"');
  perform cedar.put_entities('[{"uid": {"type": "Document", "id": "d2"}, "attrs": {"classification": 9}, "parents": [{"type": "Folder", "id": "f1"}]}]');
  -- Links are checked against the template's slots.
  begin
    perform cedar.link('bad', 'viewer', 'User::"bob"', null);
    assert false, 'link with a missing slot accepted';
  exception when others then null;
  end;
  begin
    perform cedar.link('bad', 'finance-read', 'User::"bob"', 'Folder::"f1"');
    assert false, 'link to a static policy accepted';
  exception when others then null;
  end;
end $$;

-- ------------------------------------------------------------------------------------------
-- Entity graph: cedar.entity_ancestors is exactly the transitive closure of entity_parents
-- ------------------------------------------------------------------------------------------
-- Recompute the closure (ancestors through one or more edges) from the edges and compare.
create function pg_temp.closure_exact() returns boolean language sql as $$
  with recursive w (entity, node) as (
    select child, parent from cedar.entity_parents
    union
    select w.entity, p.parent from w join cedar.entity_parents p on p.child = w.node
  ), expected as (select entity, node as ancestor from w)
  select not exists (
    (select * from expected except select entity, ancestor from cedar.entity_ancestors)
    union all
    (select entity, ancestor from cedar.entity_ancestors except select * from expected));
$$;
create function pg_temp.ancestors(u text) returns text[] language sql as $$
  select coalesce(array_agg(ancestor order by ancestor), '{}') from cedar.entity_ancestors where entity = u;
$$;
create function pg_temp.unit(id text, parents text[]) returns jsonb language sql as $$
  select jsonb_build_array(jsonb_build_object('uid', jsonb_build_object('type', 'Unit', 'id', id), 'attrs', '{}'::jsonb,
           'parents', coalesce((select jsonb_agg(jsonb_build_object('type', 'Unit', 'id', p)) from unnest(parents) p), '[]')));
$$;
insert into cedar.policies (id, policy) values
  ('carol-u0', 'permit (principal == User::"carol", action == Action::"read", resource in Unit::"u0");');

do $$
begin
  -- A chain of 60 units, written in one call, deepest first: u59 -> u58 -> ... -> u0.
  perform cedar.put_entities((select jsonb_agg(pg_temp.unit('u' || i, case when i > 0 then array['u' || (i - 1)] else '{}' end) -> 0)
                                from generate_series(59, 0, -1) i));
  assert pg_temp.closure_exact(), 'closure after loading a chain';
  assert cardinality(pg_temp.ancestors('Unit::"u59"')) = 59;
  assert cedar.authorize('User::"carol"', 'Action::"read"', 'Unit::"u59"');
  assert (select count(*) from cedar.list_resources('User::"carol"', 'Action::"read"', 'Unit')) = 60;

  -- Multiple parents (a DAG): x under u10 and under a separate root v.
  perform cedar.put_entities(pg_temp.unit('v', '{}'));
  perform cedar.put_entities(pg_temp.unit('x', array['u10', 'v']));
  perform cedar.put_entities(pg_temp.unit('y', array['x']));
  assert pg_temp.closure_exact(), 'closure with two parents';
  assert pg_temp.ancestors('Unit::"y"') @> array['Unit::"u0"', 'Unit::"u10"', 'Unit::"v"', 'Unit::"x"'];
  assert cardinality(pg_temp.ancestors('Unit::"y"')) = 13;
  -- Dropping one of two parents keeps what the other still reaches.
  perform cedar.put_entities(pg_temp.unit('x', array['v']));
  assert pg_temp.closure_exact(), 'closure after dropping one parent';
  assert pg_temp.ancestors('Unit::"y"') = array['Unit::"v"', 'Unit::"x"'];
  assert not cedar.authorize('User::"carol"', 'Action::"read"', 'Unit::"y"');
  perform cedar.put_entities(pg_temp.unit('x', array['u10', 'v']));
  assert cedar.authorize('User::"carol"', 'Action::"read"', 'Unit::"y"');

  -- Reparent a subtree: u30 (and u31..u59 below it) moves from u29 to v.
  perform cedar.put_entities(pg_temp.unit('u30', array['v']));
  assert pg_temp.closure_exact(), 'closure after reparenting a subtree';
  assert pg_temp.ancestors('Unit::"u59"') @> array['Unit::"u30"', 'Unit::"v"'];
  assert cardinality(pg_temp.ancestors('Unit::"u59"')) = 30;
  assert not cedar.authorize('User::"carol"', 'Action::"read"', 'Unit::"u59"');
  assert (select count(*) from cedar.list_resources('User::"carol"', 'Action::"read"', 'Unit')) = 32;  -- u0..u29, x, y
  -- Rewriting an entity with the same parents (attributes only) leaves the closure alone.
  perform cedar.put_entities(pg_temp.unit('u30', array['v']));
  assert pg_temp.closure_exact();
  perform cedar.put_entities(pg_temp.unit('u30', array['u29']));
  assert pg_temp.closure_exact(), 'closure after moving the subtree back';
  assert cedar.authorize('User::"carol"', 'Action::"read"', 'Unit::"u59"');

  -- A cycle can be stored (Cedar rejects it at evaluation): u0 under u5. Its members are their
  -- own ancestors. Requests that reach it fail, as they did before the closure; others do not.
  perform cedar.put_entities(pg_temp.unit('u0', array['u5']));
  assert pg_temp.closure_exact(), 'closure with a cycle';
  assert (select array_agg(entity order by entity) from cedar.entity_ancestors where entity = ancestor)
         = array['Unit::"u0"', 'Unit::"u1"', 'Unit::"u2"', 'Unit::"u3"', 'Unit::"u4"', 'Unit::"u5"'];
  assert cardinality(pg_temp.ancestors('Unit::"u3"')) = 6;
  begin
    perform cedar.authorize('User::"carol"', 'Action::"read"', 'Unit::"u9"');
    assert false, 'evaluation over a cycle succeeded';
  exception when others then
    assert sqlerrm like '%transitive closure%', sqlerrm;
  end;
  assert not cedar.authorize('User::"carol"', 'Action::"read"', 'Unit::"v"');  -- does not reach the cycle
  perform cedar.put_entities(pg_temp.unit('u0', '{}'));
  assert pg_temp.closure_exact(), 'closure after breaking the cycle';
  assert not exists (select from cedar.entity_ancestors where entity = ancestor);

  -- Deleting an entity drops its edges. Its children keep it as a parent, as before (the edge is
  -- the child's), but lose everything above it.
  perform cedar.delete_entities(array['Unit::"u20"']);
  assert pg_temp.closure_exact(), 'closure after deleting an entity';
  assert pg_temp.ancestors('Unit::"u21"') = array['Unit::"u20"'];
  assert not cedar.authorize('User::"carol"', 'Action::"read"', 'Unit::"u21"');
  assert cedar.authorize('User::"carol"', 'Action::"read"', 'Unit::"u19"');
  perform cedar.put_entities(pg_temp.unit('u20', array['u19']));
  assert cedar.authorize('User::"carol"', 'Action::"read"', 'Unit::"u59"');

  -- Direct edits of the edge table are covered too.
  update cedar.entity_parents set parent = 'Unit::"v"' where child = 'Unit::"u40"';
  assert pg_temp.closure_exact(), 'closure after updating an edge';
  delete from cedar.entity_parents where child = 'Unit::"u50"';
  assert pg_temp.closure_exact(), 'closure after deleting an edge';
end $$;

-- Random edits (fixed seed): single and batched writes, several parents, cycles, deletes.
do $$
declare
  batch jsonb;
begin
  perform setseed(0.42);
  for step in 1..300 loop
    if random() < 0.15 then
      perform cedar.delete_entities(array['Unit::"r' || floor(random() * 25)::int || '"']);
    else
      select jsonb_agg(pg_temp.unit('r' || n, array(select 'r' || floor(random() * 25)::int
                                                     from generate_series(1, floor(random() * 3.2)::int))) -> 0)
        into batch
        from (select distinct floor(random() * 25)::int as n
                from generate_series(1, 1 + floor(random() * random() * 6)::int)) b;
      perform cedar.put_entities(batch);
    end if;
    assert pg_temp.closure_exact(), format('closure differs after random step %s', step);
  end loop;
  perform cedar.delete_entities(array(select 'Unit::"r' || i || '"' from generate_series(0, 24) i));
end $$;

-- Truncating the edges empties the closure; deleting the entities removes the rest.
create temp table saved_edges as select * from cedar.entity_parents;
truncate cedar.entity_parents;
do $$ begin assert not exists (select from cedar.entity_ancestors); end $$;
insert into cedar.entity_parents select * from saved_edges;
do $$ begin assert pg_temp.closure_exact(), 'closure after re-inserting the edges'; end $$;
select cedar.delete_entities(array(select uid from cedar.entities where type = 'Unit')) \g /dev/null
delete from cedar.policies where id = 'carol-u0';
do $$
begin
  assert pg_temp.closure_exact();
  assert not exists (select from cedar.entity_ancestors where entity like 'Unit::%');
  assert (select array_agg(r order by r) from cedar.list_resources('User::"bob"', 'Action::"read"', 'Document') r)
         = array['d"3', 'd2'];
end $$;

-- Ancestors are handed to Cedar as the seeds' ancestor sets, and loaded as entities only when
-- evaluation can reach them as values: through an attribute, a policy literal or the context.
-- An entity that is not an ancestor of the request is never loaded (as before the closure).
select cedar.put_entities($j$[
  {"uid": {"type": "Box", "id": "root"}, "attrs": {}, "parents": []},
  {"uid": {"type": "Box", "id": "b1"}, "attrs": {"open": true, "owner": {"__entity": {"type": "User", "id": "alice"}}},
   "parents": [{"type": "Box", "id": "root"}]},
  {"uid": {"type": "Item", "id": "i1"}, "attrs": {"box": {"__entity": {"type": "Box", "id": "b1"}}},
   "parents": [{"type": "Box", "id": "b1"}]},
  {"uid": {"type": "Item", "id": "i2"}, "attrs": {"box": {"__entity": {"type": "Box", "id": "b1"}}},
   "parents": [{"type": "Box", "id": "root"}]}
]$j$) \g /dev/null
insert into cedar.policies (id, policy) values
  ('box-owner', 'permit (principal, action == Action::"open", resource is Item) when { resource.box.owner == principal };'),
  ('box-literal', 'permit (principal == User::"bob", action == Action::"open", resource)
                   when { Box::"b1" in Box::"root" && Box::"b1".open && resource in Box::"b1" };'),
  ('box-context', 'permit (principal == User::"carol", action == Action::"open", resource) when { context.via.open };');
do $$
begin
  assert cedar.is_authorized('User::"alice"', 'Action::"open"', 'Item::"i1"')
         = '{"decision": "allow", "reasons": ["box-owner"], "errors": []}';
  -- b1 is not an ancestor of i2, so it is not loaded and reading its attribute is an error.
  assert cedar.is_authorized('User::"alice"', 'Action::"open"', 'Item::"i2"') ->> 'decision' = 'deny';
  assert jsonb_array_length(cedar.is_authorized('User::"alice"', 'Action::"open"', 'Item::"i2"') -> 'errors') = 1;
  assert cedar.is_authorized('User::"bob"', 'Action::"open"', 'Item::"i1"')
         = '{"decision": "allow", "reasons": ["box-literal"], "errors": []}';
  assert not cedar.authorize('User::"bob"', 'Action::"open"', 'Item::"i2"');
  assert cedar.authorize('User::"carol"', 'Action::"open"', 'Item::"i1"', '{"via": {"__entity": {"type": "Box", "id": "b1"}}}');
  assert not cedar.authorize('User::"carol"', 'Action::"open"', 'Item::"i2"', '{"via": {"__entity": {"type": "Box", "id": "b1"}}}');
  assert not cedar.authorize('User::"carol"', 'Action::"open"', 'Item::"i1"');
  -- Listing evaluates its candidates against one store, loaded for all of them: b1 is there (as
  -- an ancestor of i1) when i2 is evaluated. This is how listing behaved before the closure too.
  assert (select array_agg(r order by r) from cedar.list_resources('User::"alice"', 'Action::"open"', 'Item') r) = array['i1', 'i2'];
  assert (select array_agg(r) from cedar.list_resources('User::"bob"', 'Action::"open"', 'Item') r) = array['i1'];
end $$;
delete from cedar.policies where id like 'box-%';
select cedar.delete_entities(array(select uid from cedar.entities where type in ('Box', 'Item'))) \g /dev/null

-- Cache invalidation follows the transaction: its own changes are seen, rollbacks are not.
begin;
select cedar.unlink('bob-f1') \g /dev/null
do $$ begin assert not cedar.authorize('User::"bob"', 'Action::"read"', 'Document::"d2"'); end $$;
rollback;
do $$ begin assert cedar.authorize('User::"bob"', 'Action::"read"', 'Document::"d2"'); end $$;

-- Disabled policies do not apply.
update cedar.policies set enabled = false where id = 'no-d1-for-bob';
do $$ begin assert cedar.authorize('User::"bob"', 'Action::"read"', 'Document::"d1"'); end $$;
update cedar.policies set enabled = true where id = 'no-d1-for-bob';

-- Every stored policy and link is valid for the schema.
do $$ begin assert not exists (select from cedar.validate_policies((select schema from s))); end $$;

-- ------------------------------------------------------------------------------------------
-- RLS with the current principal, as an unprivileged role
-- ------------------------------------------------------------------------------------------
create table docs (id text primary key, body text);
insert into docs values ('d1', 'one'), ('d2', 'two'), ('d"3', 'three');
alter table docs enable row level security;
create policy docs_read on docs for select
  using (id = any (array(select cedar.list_resources_current('Action::"read"', 'Document'))));
create role cedar_smoke_reader;
grant select on docs to cedar_smoke_reader;
set role cedar_smoke_reader;
do $$
begin
  assert not exists (select from docs), 'rows visible without a principal';
  perform set_config('cedar.principal', 'User::"bob"', true);
  assert (select array_agg(id order by id) from docs) = array['d"3', 'd2'];
  assert cedar.authorize_current('Action::"read"', 'Document::"d2"');
  assert cedar.is_authorized_current('Action::"read"', 'Document::"d1"') ->> 'decision' = 'deny';
  begin
    perform cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"');
    assert false, 'explicit-principal check allowed for an unprivileged role';
  exception when insufficient_privilege then null;
  end;
  begin
    insert into cedar.policies values ('pwn', 'permit (principal, action, resource);');
    assert false, 'policy write allowed';
  exception when insufficient_privilege then null;
  end;
  begin
    perform cedar.link('pwn', 'viewer', 'User::"bob"', 'Document::"d1"');
    assert false, 'link allowed';
  exception when insufficient_privilege then null;
  end;
  begin
    perform * from cedar.entities;
    assert false, 'entity store readable';
  exception when insufficient_privilege then null;
  end;
end $$;
reset role;
drop table docs;
drop role cedar_smoke_reader;

\echo cedar_pg smoke test passed

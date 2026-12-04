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

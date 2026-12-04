-- Feature test for cedar_pg: schema enforcement (write-time triggers, activation, evaluation-time
-- validation) and policy change impact analysis (request recording, cedar.policy_impact). Every
-- check is an assertion; the script stops at the first failure. Run it as a superuser against a
-- scratch database:
--
--   createdb cedar_features && psql -X -v ON_ERROR_STOP=1 -d cedar_features -f tests/features.sql
\set QUIET on
create extension cedar_pg;

select cedar.put_entities('[
  {"uid": {"type": "Group", "id": "Finance"}, "attrs": {}, "parents": []},
  {"uid": {"type": "User", "id": "alice"}, "attrs": {"clearance": 5}, "parents": [{"type": "Group", "id": "Finance"}]},
  {"uid": {"type": "User", "id": "bob"}, "attrs": {"clearance": 1}, "parents": []},
  {"uid": {"type": "Folder", "id": "f1"}, "attrs": {}, "parents": []},
  {"uid": {"type": "Document", "id": "d1"}, "attrs": {"classification": 3}, "parents": [{"type": "Folder", "id": "f1"}]},
  {"uid": {"type": "Document", "id": "d2"}, "attrs": {"classification": 9}, "parents": [{"type": "Folder", "id": "f1"}]}
]') \g /dev/null
insert into cedar.policies (id, policy) values
  ('finance-read', 'permit (principal in Group::"Finance", action == Action::"read", resource is Document)
                    when { principal.clearance >= resource.classification };'),
  ('viewer', 'permit (principal == ?principal, action == Action::"read", resource in ?resource);');
insert into cedar.policies (id, policy, enabled) values
  ('salary', 'permit (principal, action, resource) when { principal.salary > 1 };', false);
select cedar.link('bob-f1', 'viewer', 'User::"bob"', 'Folder::"f1"') \g /dev/null

insert into cedar.schemas (id, schema) values
  ('app', $s$
    entity Group;
    entity User in [Group] { clearance: Long };
    entity Folder;
    entity Document in [Folder] { classification: Long };
    action readish;
    action read, list in [readish] appliesTo { principal: User, resource: [Document, Folder], context: { mfa?: Bool } };
  $s$),
  -- `app` plus an optional attribute: compatible with the store.
  ('app2', $s$
    entity Group;
    entity User in [Group] { clearance: Long, nickname?: String };
    entity Folder;
    entity Document in [Folder] { classification: Long };
    action readish;
    action read, list in [readish] appliesTo { principal: User, resource: [Document, Folder], context: { mfa?: Bool } };
  $s$),
  -- No clearance: finance-read and alice do not conform.
  ('narrow', $s$
    entity Group;
    entity User in [Group];
    entity Folder;
    entity Document in [Folder] { classification: Long };
    action read, list appliesTo { principal: User, resource: [Document, Folder] };
  $s$);

-- ------------------------------------------------------------------------------------------
-- Activation: validates the store first
-- ------------------------------------------------------------------------------------------
do $$
begin
  assert not exists (select from cedar.schema_violations((select schema from cedar.schemas where id = 'app')));
  assert (select array_agg(kind || ' ' || id order by kind, id)
            from (select distinct kind, id from cedar.schema_violations((select schema from cedar.schemas where id = 'narrow'))) v)
         = array['entity User::"alice"', 'entity User::"bob"', 'policy finance-read'];
  begin
    perform cedar.activate_schema('narrow');
    assert false, 'activated a schema the store does not conform to';
  exception when check_violation then null;
  end;
  assert not exists (select from cedar.schemas where active);
  -- Direct writes to the flag are checked too.
  begin
    update cedar.schemas set active = true where id = 'narrow';
    assert false, 'activated a schema by UPDATE';
  exception when check_violation then null;
  end;
  begin
    perform cedar.activate_schema('nope');
    assert false, 'activated a missing schema';
  exception when no_data_found then null;
  end;
  perform cedar.activate_schema('app');
  assert (select array_agg(id) from cedar.schemas where active) = array['app'];
  -- At most one is active: activating another one switches.
  perform cedar.activate_schema('app2');
  assert (select array_agg(id) from cedar.schemas where active) = array['app2'];
  begin
    update cedar.schemas set active = true where id = 'app';
    assert false, 'two active schemas';
  exception when unique_violation then null;
  end;
  perform cedar.activate_schema('app');
end $$;

-- Activation must see every committed write: refused outside READ COMMITTED.
begin isolation level repeatable read;
do $$
begin
  perform cedar.activate_schema('app2');
  assert false, 'activated under REPEATABLE READ';
exception when invalid_transaction_state then null;
end $$;
rollback;

-- ------------------------------------------------------------------------------------------
-- Write-time enforcement
-- ------------------------------------------------------------------------------------------
do $$
begin
  -- Policies and templates (strict validation).
  begin
    perform cedar.put_policy('bad', 'permit (principal, action == Action::"read", resource) when { principal.salary > 1 };');
    assert false, 'policy with an undeclared attribute accepted';
  exception when check_violation then null;
  end;
  begin
    insert into cedar.policies (id, policy) values
      ('bad-tpl', 'permit (principal == ?principal, action == Action::"read", resource in ?resource) when { resource.owner == principal };');
    assert false, 'template with an undeclared attribute accepted';
  exception when check_violation then null;
  end;
  begin
    perform cedar.put_policy('bad', 'permit (principal, action == Action::"read", resource is Document) when { resource.classification == "x" };');
    assert false, 'policy with a type error accepted';
  exception when check_violation then null;
  end;
  -- Enabling a non-conforming disabled policy is a write too.
  begin
    update cedar.policies set enabled = true where id = 'salary';
    assert false, 'enabled a non-conforming policy';
  exception when check_violation then null;
  end;
  -- Editing a template re-validates its links.
  begin
    update cedar.policies set policy = 'permit (principal == ?principal, action == Action::"read", resource == ?resource) when { resource.classification > 0 };'
     where id = 'viewer';
    assert false, 'template edit that breaks its links accepted (Folder has no classification)';
  exception when check_violation then null;
  end;
  -- Links: slot values of the wrong type.
  begin
    perform cedar.link('bad', 'viewer', 'Robot::"r1"', 'Folder::"f1"');
    assert false, 'link with an undeclared entity type accepted';
  exception when check_violation then null;
  end;
  -- Entities: attribute types, missing and extra attributes, undeclared types, parent types.
  begin
    perform cedar.put_entities('[{"uid": {"type": "User", "id": "carol"}, "attrs": {"clearance": "high"}, "parents": []}]');
    assert false, 'attribute of the wrong type accepted';
  exception when check_violation then null;
  end;
  begin
    perform cedar.put_entities('[{"uid": {"type": "User", "id": "carol"}, "attrs": {}, "parents": []}]');
    assert false, 'missing required attribute accepted';
  exception when check_violation then null;
  end;
  begin
    perform cedar.put_entities('[{"uid": {"type": "User", "id": "carol"}, "attrs": {"clearance": 1, "x": 1}, "parents": []}]');
    assert false, 'undeclared attribute accepted';
  exception when check_violation then null;
  end;
  begin
    perform cedar.put_entities('[{"uid": {"type": "Robot", "id": "r2"}, "attrs": {}, "parents": []}]');
    assert false, 'undeclared entity type accepted';
  exception when check_violation then null;
  end;
  begin
    perform cedar.put_entities('[{"uid": {"type": "User", "id": "carol"}, "attrs": {"clearance": 1}, "parents": [{"type": "Folder", "id": "f1"}]}]');
    assert false, 'parent of a type the schema does not allow accepted';
  exception when check_violation then null;
  end;
  begin
    insert into cedar.entity_parents (child, parent) values ('User::"bob"', 'Folder::"f1"');
    assert false, 'direct edge of a type the schema does not allow accepted';
  exception when check_violation then null;
  end;
  begin
    update cedar.entities set attrs = '{"clearance": true}' where uid = 'User::"bob"';
    assert false, 'direct attribute update of the wrong type accepted';
  exception when check_violation then null;
  end;
  -- Conforming writes go through.
  perform cedar.put_policy('list-own', 'permit (principal, action == Action::"list", resource is Document) when { principal.clearance > 0 };');
  perform cedar.link('alice-d2', 'viewer', 'User::"alice"', 'Document::"d2"');
  perform cedar.put_entities('[{"uid": {"type": "User", "id": "carol"}, "attrs": {"clearance": 2}, "parents": [{"type": "Group", "id": "Finance"}]}]');
  update cedar.policies set policy = 'permit (principal == ?principal, action in [Action::"read", Action::"list"], resource in ?resource);'
   where id = 'viewer';
  -- Disabling and deleting never conflict.
  update cedar.policies set enabled = false where id = 'list-own';
  perform cedar.delete_policy('list-own');
  perform cedar.unlink('alice-d2');
  perform cedar.delete_entities(array['User::"carol"']);
  -- Changing the active schema re-validates the store.
  begin
    update cedar.schemas set schema = (select schema from cedar.schemas where id = 'narrow') where id = 'app';
    assert false, 'active schema changed to one the store does not conform to';
  exception when check_violation then null;
  end;
end $$;

-- Without an active schema, nothing is checked.
select cedar.deactivate_schema() \g /dev/null
select cedar.put_entities('[{"uid": {"type": "Robot", "id": "r2"}, "attrs": {}, "parents": []}]') \g /dev/null
do $$
begin
  assert not exists (select from cedar.schemas where active);
  begin
    perform cedar.activate_schema('app');
    assert false, 'activated over a non-conforming entity';
  exception when check_violation then null;
  end;
  assert (select array_agg(id) from cedar.schema_violations((select schema from cedar.schemas where id = 'app')))
         = array['Robot::"r2"'];
  perform cedar.delete_entities(array['Robot::"r2"']);
  perform cedar.activate_schema('app');
end $$;

-- ------------------------------------------------------------------------------------------
-- Evaluation-time validation (cedar.validate_requests)
-- ------------------------------------------------------------------------------------------
-- A policy on the schema's action group: only the schema knows Action::"read" is in it.
select cedar.put_policy('readish', 'permit (principal == User::"bob", action in Action::"readish", resource == Document::"d1");') \g /dev/null
select cedar.put_policy('readish-alice', 'permit (principal == User::"alice", action in Action::"readish", resource == Document::"d2");') \g /dev/null
do $$
begin
  assert current_setting('cedar.validate_requests') = 'off';
  -- Off: requests are not checked, and stored entities carry no action hierarchy.
  assert cedar.is_authorized('User::"bob"', 'Action::"read"', 'Document::"d1"') -> 'reasons' = '["bob-f1"]';
  assert cedar.is_authorized('Folder::"f1"', 'Action::"read"', 'Document::"d1"') = '{"decision": "deny", "reasons": [], "errors": []}';
  assert cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"', '{"mfa": "yes"}');
  assert (select array_agg(r) from cedar.list_resources('User::"alice"', 'Action::"read"', 'Document', '{"mfa": "yes"}') r)
         = array['d1'];
  assert (select array_agg(r order by r) from cedar.list_resources('User::"bob"', 'Action::"read"', 'Document', '{"mfa": "yes"}') r)
         = array['d1', 'd2'];

  perform set_config('cedar.validate_requests', 'on', true);
  -- The schema's action groups apply.
  assert (select array_agg(x order by x) from jsonb_array_elements_text(
            cedar.is_authorized('User::"bob"', 'Action::"read"', 'Document::"d1"') -> 'reasons') x) = array['bob-f1', 'readish'];
  assert cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"');
  assert cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"', '{"mfa": true}');
  -- Requests that do not conform are denied, with the reason.
  assert not cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"', '{"mfa": "yes"}');
  assert cedar.is_authorized('User::"alice"', 'Action::"read"', 'Document::"d1"', '{"mfa": "yes"}') -> 'errors' ->> 0
         like 'request does not conform to the active schema: context %';
  assert cedar.is_authorized('Folder::"f1"', 'Action::"read"', 'Document::"d1"') -> 'errors' ->> 0
         like 'request does not conform to the active schema%';
  assert cedar.is_authorized('User::"alice"', 'Action::"delete"', 'Document::"d1"') -> 'errors' ->> 0
         like 'request does not conform to the active schema: %Action::"delete"%';
  -- Listing checks the same: the action groups apply, and nothing is listed for a request
  -- that does not conform (it was listed with validation off, and d2 only through the group).
  assert (select array_agg(r order by r) from cedar.list_resources('User::"alice"', 'Action::"read"', 'Document') r)
         = array['d1', 'd2'];
  assert (select array_agg(r order by r) from cedar.list_resources('User::"bob"', 'Action::"read"', 'Document') r)
         = array['d1', 'd2'];
  assert (select count(*) from cedar.list_resources('User::"alice"', 'Action::"read"', 'Document', '{"mfa": "yes"}')) = 0;
  assert (select count(*) from cedar.list_resources('User::"bob"', 'Action::"read"', 'Document', '{"mfa": "yes"}')) = 0;
  assert (select count(*) from cedar.list_resources('Folder::"f1"', 'Action::"read"', 'Document')) = 0;
  assert (select count(*) from cedar.list_resources('User::"bob"', 'Action::"delete"', 'Document')) = 0;
  assert (select count(*) from cedar.list_resources('User::"bob"', 'Action::"read"', 'Group')) = 0;
  -- *_current goes through the same path.
  perform set_config('cedar.principal', 'Folder::"f1"', true);
  assert cedar.is_authorized_current('Action::"read"', 'Document::"d1"') ->> 'decision' = 'deny';
  perform set_config('cedar.principal', 'User::"alice"', true);
  assert cedar.authorize_current('Action::"read"', 'Document::"d1"');

  -- A schema change is seen at once (the generation moves): without an active schema there is
  -- nothing to validate against.
  perform cedar.deactivate_schema();
  assert cedar.is_authorized('Folder::"f1"', 'Action::"read"', 'Document::"d1"') = '{"decision": "deny", "reasons": [], "errors": []}';
  assert cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"', '{"mfa": "yes"}');
  perform cedar.activate_schema('app');
  assert not cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"', '{"mfa": "yes"}');
end $$;
select cedar.delete_policy('readish') \g /dev/null
select cedar.delete_policy('readish-alice') \g /dev/null

-- ------------------------------------------------------------------------------------------
-- Request recording
-- ------------------------------------------------------------------------------------------
do $$
begin
  assert current_setting('cedar.record_requests')::float8 = 0;
  perform cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"');
  assert not exists (select from cedar.requests), 'recorded with cedar.record_requests = 0';
  perform cedar.record_request('User::"alice"', 'Action::"read"', 'Document::"d2"');
  perform cedar.record_request('User::"bob"', 'Action::"read"', 'Document::"d1"', '{"mfa": true}');
  assert (select array_agg(principal || ' ' || resource || ' ' || context::text order by id) from cedar.requests)
         = array['User::"alice" Document::"d2" {}', 'User::"bob" Document::"d1" {"mfa": true}'];
  begin
    perform cedar.record_request('not a uid', 'Action::"read"', 'Document::"d1"');
    assert false, 'recorded an invalid uid';
  exception when invalid_parameter_value then null;
  end;

  perform set_config('cedar.record_requests', '1', true);
  perform cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"');
  perform cedar.is_authorized('User::"bob"', 'Action::"read"', 'Document::"d2"', '{"mfa": false}');
  perform cedar.list_resources('User::"bob"', 'Action::"read"', 'Document');
  assert (select count(*) from cedar.requests) = 4, 'list_resources recorded or a decision not recorded';
  assert exists (select from cedar.requests where principal = 'User::"bob"' and resource = 'Document::"d2"' and context = '{"mfa": false}');

  -- Sampling: about half.
  perform set_config('cedar.record_requests', '0.5', true);
  perform cedar.authorize('User::"alice"', 'Action::"list"', 'Document::"d1"') from generate_series(1, 400);
  assert (select count(*) from cedar.requests where action = 'Action::"list"') between 120 and 280,
    format('sampled %s of 400 at 0.5', (select count(*) from cedar.requests where action = 'Action::"list"'));
  delete from cedar.requests where action = 'Action::"list"';
end $$;

-- Read-only transactions decide without recording.
begin read only;
select set_config('cedar.record_requests', '1', true) \g /dev/null
do $$ begin assert cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"'); end $$;
rollback;
do $$ begin assert (select count(*) from cedar.requests) = 4; end $$;

-- An unprivileged role's *_current decisions are recorded (as the table owner), and the role
-- can neither set the rate, nor read or write cedar.requests, nor switch enforcement off.
set client_min_messages = warning;
drop role if exists cedar_features_user;
reset client_min_messages;
create role cedar_features_user;
set role cedar_features_user;
do $$
begin
  begin
    perform set_config('cedar.record_requests', '0', false);
    assert false, 'unprivileged role changed cedar.record_requests';
  exception when insufficient_privilege then null;
  end;
  begin
    perform * from cedar.requests;
    assert false, 'cedar.requests readable';
  exception when insufficient_privilege then null;
  end;
  begin
    perform cedar.record_request('User::"x"', 'Action::"read"', 'Document::"d1"');
    assert false, 'record_request executable';
  exception when insufficient_privilege then null;
  end;
  begin
    perform cedar.policy_impact(requests => '[]');
    assert false, 'policy_impact executable';
  exception when insufficient_privilege then null;
  end;
  begin
    update cedar.schemas set active = false;
    assert false, 'enforcement switched off by UPDATE';
  exception when insufficient_privilege then null;
  end;
  begin
    perform cedar.deactivate_schema();
    assert false, 'deactivate_schema executable';
  exception when insufficient_privilege then null;
  end;
  begin
    perform cedar.enforce_schema('all', null);
    assert false, 'enforce_schema executable';
  exception when insufficient_privilege then null;
  end;
  begin
    perform * from cedar.schema_violations('entity User;');
    assert false, 'schema_violations executable';
  exception when insufficient_privilege then null;
  end;
end $$;
reset role;
-- The superuser sets the rate for the session; the role's decisions are then recorded.
set cedar.record_requests = 1;
set role cedar_features_user;
do $$
begin
  perform set_config('cedar.principal', 'User::"bob"', true);
  assert cedar.authorize_current('Action::"read"', 'Document::"d2"');
end $$;
reset role;
reset cedar.record_requests;
do $$
begin
  assert (select count(*) from cedar.requests) = 5;
  assert exists (select from cedar.requests where principal = 'User::"bob"' and resource = 'Document::"d2"' and context = '{}');
end $$;

-- ------------------------------------------------------------------------------------------
-- Impact analysis
-- ------------------------------------------------------------------------------------------
-- Recorded: alice/d2 (deny), bob/d1 (allow), alice/d1 (allow), bob/d2 {mfa: false} (allow),
-- bob/d2 (allow).
create temp table before_state as
  select (select generation from cedar.state) as generation,
         (select array_agg(id || ':' || enabled || ':' || policy::text order by id) from cedar.policies) as policies,
         (select array_agg(id order by id) from cedar.links) as links;
do $$
declare
  r record;
begin
  -- No change, no differences.
  assert not exists (select from cedar.policy_impact());
  -- Add a permit: alice may now read d2.
  assert (select array_agg(row(principal, resource, before, after, after_reasons)::text order by principal, resource)
            from cedar.policy_impact(put_policies => '{"alice-all": "permit (principal == User::\"alice\", action, resource);"}'))
         = array[row('User::"alice"', 'Document::"d2"', 'deny', 'allow', array['alice-all'])::text];
  -- Remove a template: every request it allowed through a link is lost.
  assert (select array_agg(principal || ' ' || resource || ' ' || context::text || ' ' || before || '>' || after order by principal, resource, context::text)
            from cedar.policy_impact(delete_policies => array['viewer']))
         = array['User::"bob" Document::"d1" {"mfa": true} allow>deny',
                 'User::"bob" Document::"d2" {"mfa": false} allow>deny',
                 'User::"bob" Document::"d2" {} allow>deny'];
  -- Edit a template: its links follow.
  assert (select array_agg(resource order by resource, context::text)
            from cedar.policy_impact(put_policies => jsonb_build_object('viewer',
                   'permit (principal == ?principal, action == Action::"read", resource in ?resource) when { context has mfa && context.mfa };')))
         = array['Document::"d2"', 'Document::"d2"'];
  -- A policy in JSON (EST) form, and a forbid.
  assert (select count(*) from cedar.policy_impact(put_policies => jsonb_build_object('no-bob',
            cedar.policy_json('forbid (principal == User::"bob", action, resource == Document::"d2");')))) = 2;
  -- Links: remove one, add one.
  assert (select count(*) from cedar.policy_impact(delete_links => array['bob-f1'])) = 3;
  assert (select array_agg(principal || ' ' || resource || ' ' || after) from cedar.policy_impact(
            put_links => '[{"id": "alice-d2", "template": "viewer", "principal": "User::\"alice\"", "resource": "Document::\"d2\""}]'))
         = array['User::"alice" Document::"d2" allow'];
  -- Replace a link (same id) with one on another resource.
  assert (select count(*) from cedar.policy_impact(
            put_links => '[{"id": "bob-f1", "template": "viewer", "principal": "User::\"bob\"", "resource": "Document::\"d1\""}]')) = 2;
  -- Combined: replace the forbid-free store with a deny for alice, re-grant bob directly.
  assert (select array_agg(principal || ' ' || resource || ' ' || before || '>' || after)
            from cedar.policy_impact(
              delete_policies => array['finance-read'],
              put_policies => '{"bob-direct": "permit (principal == User::\"bob\", action == Action::\"read\", resource);"}',
              delete_links => array['bob-f1'])) = array['User::"alice" Document::"d1" allow>deny'];
  -- Explicit requests instead of the recorded ones.
  assert (select array_agg(principal || ' ' || after) from cedar.policy_impact(
            put_policies => '{"carol": "permit (principal == User::\"carol\", action, resource);"}',
            requests => '[{"principal": "User::\"carol\"", "action": "Action::\"read\"", "resource": "Document::\"d1\""},
                          {"principal": "User::\"bob\"", "action": "Action::\"read\"", "resource": "Document::\"d1\""}]'))
         = array['User::"carol" allow'];
  -- Errors in the candidate are reported, not ignored.
  begin
    perform cedar.policy_impact(put_policies => '{"x": "permit (principal"}');
    assert false, 'unparsable candidate policy accepted';
  exception when invalid_parameter_value then null;
  end;
  begin
    perform cedar.policy_impact(put_links => '[{"id": "x", "template": "finance-read", "principal": "User::\"bob\""}]');
    assert false, 'link to a static policy accepted';
  exception when invalid_parameter_value then null;
  end;
  begin
    perform cedar.policy_impact(put_policies => '{"viewer": "permit (principal, action, resource);"}');
    assert false, 'template with links replaced by a static policy';
  exception when invalid_parameter_value then null;
  end;
end $$;
-- Nothing was written, and the backend's cache still serves the stored policies.
do $$
begin
  assert (select generation from cedar.state) = (select generation from before_state);
  assert (select array_agg(id || ':' || enabled || ':' || policy::text order by id) from cedar.policies) = (select policies from before_state);
  assert (select array_agg(id order by id) from cedar.links) = (select links from before_state);
  assert not cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d2"');
  assert cedar.authorize('User::"bob"', 'Action::"read"', 'Document::"d2"');
end $$;

-- Impact with evaluation-time validation: non-conforming requests are denied under both.
do $$
begin
  perform set_config('cedar.validate_requests', 'on', true);
  assert not exists (select from cedar.policy_impact(
    put_policies => '{"all": "permit (principal, action, resource);"}',
    requests => '[{"principal": "Folder::\"f1\"", "action": "Action::\"read\"", "resource": "Document::\"d1\""}]'));
  perform set_config('cedar.validate_requests', 'off', true);
  assert exists (select from cedar.policy_impact(
    put_policies => '{"all": "permit (principal, action, resource);"}',
    requests => '[{"principal": "Folder::\"f1\"", "action": "Action::\"read\"", "resource": "Document::\"d1\""}]'));
end $$;

drop role cedar_features_user;

\echo cedar_pg features test passed

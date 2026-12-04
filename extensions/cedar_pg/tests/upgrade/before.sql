-- Upgrade test, part 1 (run by tests/upgrade.sh): create cedar_pg at the old version, load a
-- policy store and record every decision it makes. Every check is an assertion.
\set QUIET on
\set ON_ERROR_STOP on

create extension cedar_pg version :'from_version';
select set_config('upgrade.from_version', :'from_version', false) \g /dev/null
do $$
begin
  assert (select extversion from pg_extension where extname = 'cedar_pg') = current_setting('upgrade.from_version'),
    'extension not created at the old version';
end $$;

-- ------------------------------------------------------------------------------------------
-- A policy store: static policies, a forbid, a context condition, a disabled policy,
-- templates with links, entities with a hierarchy, and a schema.
-- ------------------------------------------------------------------------------------------
insert into cedar.policies (id, policy) values
  ('finance-read', $c$
     // Finance can read documents up to their clearance.
     @id("finance-read")
     permit (principal in Group::"Finance", action == Action::"read", resource is Document)
     when { principal.clearance >= resource.classification };
   $c$),
  ('admins-all', 'permit (principal in Group::"Admins", action, resource);'),
  ('no-delete-locked', $c$
     forbid (principal, action == Action::"delete", resource)
     when { resource has locked && resource.locked };
   $c$),
  ('write-needs-mfa', $c$
     forbid (principal, action == Action::"write", resource is Document)
     unless { context has mfa && context.mfa };
   $c$),
  ('owner-write', $c$
     permit (principal, action in [Action::"write", Action::"delete"], resource is Document)
     when { resource has owner && resource.owner == principal };
   $c$),
  ('viewer', 'permit (principal == ?principal, action == Action::"read", resource in ?resource);'),
  ('group-editor', 'permit (principal in ?principal, action in [Action::"read", Action::"write"], resource in ?resource);'),
  ('everyone-read-public', 'permit (principal, action == Action::"read", resource in Folder::"public");');
insert into cedar.policies (id, policy, enabled) values
  ('disabled-allow-all', 'permit (principal, action, resource);', false);

select cedar.link('bob-f1', 'viewer', 'User::"bob"', 'Folder::"f1"') \g /dev/null
select cedar.link('carol-d4', 'viewer', 'User::"carol"', 'Document::"d4"') \g /dev/null
select cedar.link('eng-f2', 'group-editor', 'Group::"Eng"', 'Folder::"f2"') \g /dev/null

select cedar.put_entities($j$[
  {"uid": {"type": "Group", "id": "Finance"}, "attrs": {}, "parents": []},
  {"uid": {"type": "Group", "id": "Eng"}, "attrs": {}, "parents": []},
  {"uid": {"type": "Group", "id": "Admins"}, "attrs": {}, "parents": [{"type": "Group", "id": "Eng"}]},
  {"uid": {"type": "User", "id": "alice"}, "attrs": {"clearance": 5}, "parents": [{"type": "Group", "id": "Finance"}]},
  {"uid": {"type": "User", "id": "bob"}, "attrs": {"clearance": 1}, "parents": []},
  {"uid": {"type": "User", "id": "carol"}, "attrs": {"clearance": 2}, "parents": [{"type": "Group", "id": "Eng"}]},
  {"uid": {"type": "User", "id": "dave"}, "attrs": {"clearance": 9}, "parents": [{"type": "Group", "id": "Admins"}]},
  {"uid": {"type": "User", "id": "erin"}, "attrs": {"clearance": 3}, "parents": [{"type": "Group", "id": "Finance"}, {"type": "Group", "id": "Eng"}]},
  {"uid": {"type": "Folder", "id": "f1"}, "attrs": {}, "parents": []},
  {"uid": {"type": "Folder", "id": "f2"}, "attrs": {}, "parents": [{"type": "Folder", "id": "f1"}]},
  {"uid": {"type": "Folder", "id": "public"}, "attrs": {}, "parents": []},
  {"uid": {"type": "Document", "id": "d1"}, "attrs": {"classification": 3, "owner": {"__entity": {"type": "User", "id": "bob"}}}, "parents": [{"type": "Folder", "id": "f1"}]},
  {"uid": {"type": "Document", "id": "d2"}, "attrs": {"classification": 7, "locked": true}, "parents": [{"type": "Folder", "id": "f2"}]},
  {"uid": {"type": "Document", "id": "d3"}, "attrs": {"classification": 1}, "parents": [{"type": "Folder", "id": "public"}]},
  {"uid": {"type": "Document", "id": "d4"}, "attrs": {"classification": 5, "owner": {"__entity": {"type": "User", "id": "carol"}}, "locked": false}, "parents": []},
  {"uid": {"type": "Action", "id": "read"}, "attrs": {}, "parents": []},
  {"uid": {"type": "Action", "id": "write"}, "attrs": {}, "parents": []},
  {"uid": {"type": "Action", "id": "delete"}, "attrs": {}, "parents": []}
]$j$) \g /dev/null

insert into cedar.schemas (id, schema) values ('app', $s$
  entity Group in [Group];
  entity User in [Group] { clearance: Long };
  entity Folder in [Folder];
  entity Document in [Folder] { classification: Long, owner?: User, locked?: Bool };
  action read, write, delete appliesTo { principal: [User], resource: [Document, Folder], context: { mfa?: Bool } };
$s$);

-- ------------------------------------------------------------------------------------------
-- Record what the old version says. Kept in schema upgrade_check, outside the extension.
-- ------------------------------------------------------------------------------------------
create schema upgrade_check;

create table upgrade_check.contexts (ctx jsonb primary key);
insert into upgrade_check.contexts values ('{}'), ('{"mfa": true}'), ('{"mfa": false}');

-- authorize / is_authorized over every principal x action x resource x context.
create table upgrade_check.decisions as
select p.uid as principal, a.uid as action, r.uid as resource, c.ctx,
       cedar.authorize(p.uid, a.uid, r.uid, c.ctx) as allowed,
       d ->> 'decision' as decision,
       array(select jsonb_array_elements_text(d -> 'reasons') order by 1) as reasons,
       jsonb_array_length(d -> 'errors') as n_errors
  from cedar.entities p, cedar.entities a, cedar.entities r, upgrade_check.contexts c,
       lateral cedar.is_authorized(p.uid, a.uid, r.uid, c.ctx) d
 where p.type = 'User' and a.type = 'Action' and r.type in ('Document', 'Folder');

-- list_resources per principal x action x resource type x context.
create table upgrade_check.listings as
select p.uid as principal, a.uid as action, t.type, c.ctx,
       array(select x from cedar.list_resources(p.uid, a.uid, t.type, c.ctx) x order by 1) as resources
  from cedar.entities p, cedar.entities a, (values ('Document'), ('Folder')) t (type),
       upgrade_check.contexts c
 where p.type = 'User' and a.type = 'Action';

-- Validation and introspection of every stored policy.
create table upgrade_check.validation as
select policy_id, message from cedar.validate_policies((select schema from cedar.schemas where id = 'app'));

create table upgrade_check.introspection as
select id, policy::text as src, cedar.policy_json(policy) as est, cedar.policy_canonical(policy) as canonical,
       cedar.policy_effect(policy) as effect, cedar.policy_principal_scope(policy) as pscope,
       cedar.policy_resource_scope(policy) as rscope, cedar.policy_actions(policy) as actions,
       cedar.policy_attributes(policy) as attrs, cedar.policy_is_template(policy) as template
  from cedar.policies;

do $$
begin
  -- Sanity: the matrix is not trivially all-deny or all-allow.
  assert (select count(*) from upgrade_check.decisions where allowed) > 10, 'too few allows';
  assert (select count(*) from upgrade_check.decisions where not allowed) > 10, 'too few denies';
  assert (select bool_and(allowed = (decision = 'allow')) from upgrade_check.decisions);
  assert (select count(*) from upgrade_check.decisions where reasons && array['bob-f1', 'eng-f2']) > 0,
    'template links never decide';
  assert (select count(*) from upgrade_check.decisions where 'disabled-allow-all' = any (reasons)) = 0;
  assert (select count(*) from upgrade_check.listings where cardinality(resources) > 0) > 0;
end $$;

\echo upgrade test: old version recorded

-- A delegated writer: a role that is not the extension owner and writes policies, links and
-- entities directly, holding exactly the grants the README lists under "Delegated writers".
-- Run in a fresh database: psql -X -v ON_ERROR_STOP=1 -d <db> -f tests/grants.sql
\set QUIET on
create extension if not exists cedar_pg;
drop role if exists cedar_grants_writer;
create role cedar_grants_writer;

grant usage on schema cedar to cedar_grants_writer;
grant select, insert, update, delete on cedar.policies, cedar.links, cedar.entities, cedar.entity_parents to cedar_grants_writer;
grant select, update on cedar.state to cedar_grants_writer;
grant usage on sequence cedar.generation_seq to cedar_grants_writer;
grant select, insert, delete on cedar.policy_changes to cedar_grants_writer;
grant select, update on cedar.policy_changes_horizon to cedar_grants_writer;
grant select on cedar.schemas to cedar_grants_writer;
grant execute on function cedar.enforce_schema(text, text[]) to cedar_grants_writer;

set role cedar_grants_writer;
insert into cedar.policies (id, policy) values
  ('viewer', 'permit (principal == ?principal, action == Action::"read", resource in ?resource);');
insert into cedar.entities (uid, type, attrs) values
  ('User::"alice"', 'User', '{}'), ('Folder::"f1"', 'Folder', '{}'), ('Document::"d1"', 'Document', '{}');
insert into cedar.entity_parents (child, parent) values ('Document::"d1"', 'Folder::"f1"');
insert into cedar.links (id, template_id, principal, resource) values ('alice-f1', 'viewer', 'User::"alice"', 'Folder::"f1"');
update cedar.policies set enabled = false where id = 'viewer';
update cedar.policies set enabled = true where id = 'viewer';
reset role;

-- The writes are visible to decisions and the closure followed the edge.
do $$ begin
  assert cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"'), 'delegated grant not visible';
  assert exists (select from cedar.entity_ancestors where entity = 'Document::"d1"' and ancestor = 'Folder::"f1"'), 'closure not maintained';
end $$;

-- Under an active schema the same writer's writes are checked, and conforming ones still pass.
insert into cedar.schemas (id, schema) values ('app',
  'entity User; entity Folder; entity Document in [Folder]; action read appliesTo { principal: User, resource: [Folder, Document] };');
select cedar.activate_schema('app') \gset
set role cedar_grants_writer;
insert into cedar.entities (uid, type, attrs) values ('Document::"d2"', 'Document', '{}');
insert into cedar.entity_parents (child, parent) values ('Document::"d2"', 'Folder::"f1"');
do $$ begin
  begin
    insert into cedar.policies (id, policy) values ('bad', 'permit (principal, action == Action::"write", resource);');
    raise exception 'non-conforming policy was accepted';
  exception when others then
    if sqlerrm not like '%does not conform to the active schema%' then raise; end if;
  end;
end $$;
delete from cedar.links where id = 'alice-f1';
delete from cedar.entity_parents where child = 'Document::"d2"';
reset role;

do $$ begin
  assert not cedar.authorize('User::"alice"', 'Action::"read"', 'Document::"d1"'), 'delegated revoke not visible';
end $$;

select cedar.deactivate_schema() \gset
drop owned by cedar_grants_writer;
drop role cedar_grants_writer;
\echo cedar_pg grants test passed

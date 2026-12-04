//! cedar_pg: Cedar policies, schemas and authorization as first-class PostgreSQL objects.
//!
//! * Types: `cedar.cedar_policy` (a parsed policy or template) and `cedar.cedar_schema`.
//! * Introspection: `cedar.policy_effect`, `policy_actions`, `policy_principal_scope`,
//!   `policy_resource_scope`, `policy_entity_types`, `policy_attributes`, `policy_json`, ...
//! * Validation: `cedar.validate(policy, schema)`, `cedar.validate_policies(schema)`.
//! * Store: `cedar.policies`, `cedar.links` (template links), `cedar.entities`.
//! * Authorization, evaluated in-process by the official Cedar engine:
//!   `cedar.authorize`, `cedar.is_authorized` (with determining policies) and
//!   `cedar.list_resources`, plus `*_current` variants for RLS that read the principal from the
//!   `cedar.principal` setting.
//!
//! See README.md in this directory.

use pgrx::prelude::*;

mod engine;
mod graph;
mod types;

::pgrx::pg_module_magic!(name, version);

extension_sql!(
    r#"
-- ------------------------------------------------------------------------------------------
-- Storage
-- ------------------------------------------------------------------------------------------

create table cedar.policies (
    id text primary key,
    policy cedar.cedar_policy not null,
    enabled boolean not null default true,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);
comment on table cedar.policies is 'Static Cedar policies and templates. Disabled rows are ignored by authorization.';

create table cedar.links (
    id text primary key,
    template_id text not null references cedar.policies (id) on delete cascade,
    principal text check (principal = cedar.canonical_uid(principal)),
    resource text check (resource = cedar.canonical_uid(resource))
);
create index links_template on cedar.links (template_id);
create index links_principal on cedar.links (principal);
create index links_resource on cedar.links (resource);
comment on table cedar.links is 'Template-linked policies: one row per (template, ?principal, ?resource).';

create table cedar.entities (
    uid text primary key check (uid = cedar.canonical_uid(uid)),
    type text not null,
    attrs jsonb not null default '{}'
);
create index entities_type on cedar.entities (type);
comment on table cedar.entities is 'Cedar entities. Write through cedar.put_entities, which also maintains cedar.entity_parents.';

create table cedar.entity_parents (
    child text not null,
    parent text not null,
    primary key (child, parent)
);
create index entity_parents_parent on cedar.entity_parents (parent);

create table cedar.schemas (
    id text primary key,
    schema cedar.cedar_schema not null,
    created_at timestamptz not null default now()
);

-- Policy cache invalidation. The generation is taken from a sequence, so a value is never
-- reused, even by a rolled-back transaction.
create sequence cedar.generation_seq;
create table cedar.state (
    singleton boolean primary key default true check (singleton),
    generation bigint not null
);
insert into cedar.state (generation) values (nextval('cedar.generation_seq'));

create function cedar.bump_generation() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
    update cedar.state set generation = nextval('cedar.generation_seq');
    return null;
end $$;

create trigger policies_changed after insert or update or delete or truncate on cedar.policies
    for each statement execute function cedar.bump_generation();
create trigger links_changed after insert or update or delete or truncate on cedar.links
    for each statement execute function cedar.bump_generation();

create function cedar.touch_policy() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
    new.updated_at := now();
    return new;
end $$;
create trigger policies_touch before update on cedar.policies
    for each row execute function cedar.touch_policy();

-- ------------------------------------------------------------------------------------------
-- Administration helpers
-- ------------------------------------------------------------------------------------------

create function cedar.put_policy(id text, policy cedar.cedar_policy) returns void
language sql set search_path = pg_catalog, pg_temp as $$
    insert into cedar.policies (id, policy) values (id, policy)
    on conflict on constraint policies_pkey do update set policy = excluded.policy;
$$;

create function cedar.delete_policy(id text) returns boolean
language sql set search_path = pg_catalog, pg_temp as $$
    with d as (delete from cedar.policies p where p.id = delete_policy.id returning 1)
    select exists (select 1 from d);
$$;

create function cedar.unlink(id text) returns boolean
language sql set search_path = pg_catalog, pg_temp as $$
    with d as (delete from cedar.links l where l.id = unlink.id returning 1)
    select exists (select 1 from d);
$$;

create function cedar.delete_entities(uids text[]) returns bigint
language sql set search_path = pg_catalog, pg_temp as $$
    with p as (delete from cedar.entity_parents where child = any (uids)),
         d as (delete from cedar.entities where uid = any (uids) returning 1)
    select count(*) from d;
$$;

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

-- ------------------------------------------------------------------------------------------
-- The current principal, for RLS. The application (PostgREST, a backend) sets it per
-- transaction: select set_config('cedar.principal', 'User::"alice"', true);
-- ------------------------------------------------------------------------------------------

create function cedar.current_principal() returns text
language sql stable set search_path = pg_catalog, pg_temp as $$
    select nullif(current_setting('cedar.principal', true), '');
$$;

create function cedar.authorize_current(action text, resource text, context jsonb default '{}')
returns boolean
language sql stable security definer set search_path = pg_catalog, pg_temp as $$
    select case when cedar.current_principal() is null then false
                else cedar.authorize(cedar.current_principal(), action, resource, context) end;
$$;

create function cedar.is_authorized_current(action text, resource text, context jsonb default '{}')
returns jsonb
language sql stable security definer set search_path = pg_catalog, pg_temp as $$
    select case when cedar.current_principal() is null
                then '{"decision": "deny", "reasons": [], "errors": ["no current principal"]}'::jsonb
                else cedar.is_authorized(cedar.current_principal(), action, resource, context) end;
$$;

create function cedar.list_resources_current(action text, resource_type text, context jsonb default '{}')
returns setof text
language sql stable security definer set search_path = pg_catalog, pg_temp as $$
    select r from cedar.list_resources(cedar.current_principal(), action, resource_type, context) r
     where cedar.current_principal() is not null;
$$;

-- ------------------------------------------------------------------------------------------
-- Privileges. Reading and writing the store, explicit-principal decisions and cache control
-- are for the extension owner (or roles it grants). Everyone may use the types, the pure
-- introspection functions and the *_current functions.
-- ------------------------------------------------------------------------------------------

revoke all on all tables in schema cedar from public;
revoke all on all sequences in schema cedar from public;
revoke execute on all functions in schema cedar from public;
grant usage on schema cedar to public;
grant execute on function
    cedar.current_principal(),
    cedar.authorize_current(text, text, jsonb),
    cedar.is_authorized_current(text, text, jsonb),
    cedar.list_resources_current(text, text, jsonb),
    cedar.canonical_uid(text), cedar.uid(text, text), cedar.uid_id(text), cedar.uid_type(text),
    cedar.policy_json(cedar.cedar_policy), cedar.policy_from_json(jsonb),
    cedar.policy_canonical(cedar.cedar_policy), cedar.policy_effect(cedar.cedar_policy),
    cedar.policy_is_template(cedar.cedar_policy), cedar.policy_is_unconditional(cedar.cedar_policy),
    cedar.policy_principal_scope(cedar.cedar_policy), cedar.policy_resource_scope(cedar.cedar_policy),
    cedar.policy_actions(cedar.cedar_policy), cedar.policy_entity_types(cedar.cedar_policy),
    cedar.policy_attributes(cedar.cedar_policy), cedar.policy_annotations(cedar.cedar_policy),
    cedar.policy_equivalent(cedar.cedar_policy, cedar.cedar_policy),
    cedar.policy_format_version(cedar.cedar_policy), cedar.policy_reencode(cedar.cedar_policy),
    cedar.schema_json(cedar.cedar_schema), cedar.schema_text(cedar.cedar_schema),
    cedar.schema_entity_types(cedar.cedar_schema), cedar.schema_actions(cedar.cedar_schema),
    cedar.validate(cedar.cedar_policy, cedar.cedar_schema), cedar.is_valid(cedar.cedar_policy, cedar.cedar_schema)
to public;
-- Type input and output functions must stay executable for casts.
grant execute on function
    cedar.cedar_policy_in(cstring), cedar.cedar_policy_out(cedar.cedar_policy),
    cedar.cedar_schema_in(cstring), cedar.cedar_schema_out(cedar.cedar_schema)
to public;
"#,
    name = "storage_and_privileges",
    finalize
);

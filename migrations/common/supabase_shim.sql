-- Minimal Supabase compatibility layer for plain PostgreSQL ("Option B" in docs/methodology.md).
--
-- Basejump and pgho_permissions are written for Supabase. They need:
--   * the roles anon, authenticated and service_role (created cluster-wide by the lab);
--   * an `extensions` schema holding uuid-ossp and pgcrypto;
--   * auth.users and auth.uid(), which read the JWT claims PostgREST puts in
--     request.jwt.claims / request.jwt.claim.sub.
--
-- This is NOT a Supabase deployment: there is no GoTrue, no PostgREST and no JWT verification.
-- Whoever can run SQL can set request.jwt.claims. Results that depend on Supabase-only
-- behaviour must be re-checked on the Supabase local stack (see docs/methodology.md).

create schema if not exists extensions;
create extension if not exists "uuid-ossp" with schema extensions;
create extension if not exists pgcrypto with schema extensions;
grant usage on schema extensions to anon, authenticated, service_role;
-- Supabase puts `extensions` on the search_path; Basejump calls gen_random_bytes() unqualified.
do $$ begin
  execute format('alter database %I set search_path = "$user", public, extensions', current_database());
end $$;
set search_path = "$user", public, extensions;

create schema if not exists auth;
grant usage on schema auth to anon, authenticated, service_role;

create table if not exists auth.users (
    id uuid primary key,
    email text,
    raw_user_meta_data jsonb default '{}'::jsonb,
    created_at timestamptz default now()
);

create or replace function auth.uid() returns uuid
language sql stable
as $$
  select nullif(
    coalesce(
      current_setting('request.jwt.claim.sub', true),
      (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')
    ),
    ''
  )::uuid
$$;

create or replace function auth.role() returns text
language sql stable
as $$
  select coalesce(
    current_setting('request.jwt.claim.role', true),
    (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role')
  )
$$;

create or replace function auth.jwt() returns jsonb
language sql stable
as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;

grant execute on function auth.uid(), auth.role(), auth.jwt() to anon, authenticated, service_role;

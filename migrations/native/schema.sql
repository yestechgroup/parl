-- Control group: hand-written PostgreSQL authorization, no extension.
--
-- This is what a competent team might write themselves: plain tables, a recursive-CTE check
-- with deny-overrides precedence, and a SECURITY DEFINER wrapper for RLS that reads the
-- subject from a transaction-local setting. It exists to show the cost and benefit each
-- project adds on top of "just SQL".

create schema lab_native;
revoke all on schema lab_native from public;

create table lab_native.tenants (id text primary key);
create table lab_native.users (id text primary key, department text, level int);
create table lab_native.teams (
    id text primary key,
    tenant text not null references lab_native.tenants,
    parent text references lab_native.teams on delete set null
);
create table lab_native.team_members (
    user_id text not null references lab_native.users on delete cascade,
    team_id text not null references lab_native.teams on delete cascade,
    primary key (user_id, team_id)
);
create index on lab_native.teams (parent);

-- Effective actions per role, inheritance already expanded (roles are static in the lab).
create table lab_native.role_actions (role text not null, action text not null, primary key (role, action));

create table lab_native.resources (
    id text primary key,
    tenant text not null references lab_native.tenants,
    parent text references lab_native.resources on delete set null,
    department text,
    level int
);
create index on lab_native.resources (parent);
create index on lab_native.resources (tenant);

create table lab_native.grants (
    subject_type text not null check (subject_type in ('user', 'team')),
    subject_id text not null,
    role text not null,
    target_type text not null check (target_type in ('tenant', 'resource')),
    target_id text not null,
    primary key (target_type, target_id, subject_type, subject_id, role)
);
create index on lab_native.grants (subject_type, subject_id);

create table lab_native.denies (
    subject_type text not null check (subject_type in ('user', 'team')),
    subject_id text not null,
    action text not null,
    resource_id text not null,
    primary key (resource_id, subject_type, subject_id, action)
);

create table lab_native.abac_rules (rule text not null, action text not null, primary key (rule, action));

-- Explicit-subject check. Admin only: it answers for any user.
create function lab_native.check(p_user text, p_action text, p_resource text)
returns boolean
language sql
stable
as $$
  with recursive
  teams(id) as (
      select tm.team_id from lab_native.team_members tm where tm.user_id = p_user
      union
      select t.parent from lab_native.teams t join teams on t.id = teams.id where t.parent is not null
  ),
  principals(kind, id) as (
      select 'user'::text, p_user
      union all
      select 'team'::text, id from teams
  ),
  ancestors(id, tenant, parent) as (
      select r.id, r.tenant, r.parent from lab_native.resources r where r.id = p_resource
      union
      select r.id, r.tenant, r.parent from lab_native.resources r join ancestors a on r.id = a.parent
  ),
  targets(kind, id) as (
      select 'resource'::text, id from ancestors
      union all
      select 'tenant'::text, r.tenant from lab_native.resources r where r.id = p_resource
  )
  select
      not exists (
          select 1
          from lab_native.denies d
          join principals p on p.kind = d.subject_type and p.id = d.subject_id
          join ancestors a on a.id = d.resource_id
          where d.action = p_action
      )
      and (
          exists (
              select 1
              from lab_native.grants g
              join targets t on t.kind = g.target_type and t.id = g.target_id
              join principals p on p.kind = g.subject_type and p.id = g.subject_id
              join lab_native.role_actions ra on ra.role = g.role and ra.action = p_action
          )
          or exists (
              select 1
              from lab_native.abac_rules ar
              join lab_native.users u on u.id = p_user
              join lab_native.resources r on r.id = p_resource
              where ar.rule = 'department_clearance'
                and ar.action = p_action
                and u.department = r.department
                and u.level >= r.level
          )
      )
$$;
revoke all on function lab_native.check(text, text, text) from public;

-- Current-subject check for RLS. The subject comes from a transaction-local setting that the
-- application (or PostgREST) sets after authenticating the request.
create function lab_native.can(p_action text, p_resource text)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select coalesce(
      lab_native.check(nullif(current_setting('lab.subject', true), ''), p_action, p_resource),
      false
  )
$$;
revoke all on function lab_native.can(text, text) from public;
grant usage on schema lab_native to authenticated;
grant execute on function lab_native.can(text, text) to authenticated;

-- Set-based variant: every resource `p_user` may perform `p_action` on. Same semantics as
-- `check` (deny overrides grants and ABAC; grants and denies flow down the hierarchy), but
-- computed once per query instead of once per row, which is what an RLS policy needs.
create function lab_native.accessible(p_user text, p_action text)
returns setof text
language sql
stable
as $$
  with recursive
  teams(id) as (
      select tm.team_id from lab_native.team_members tm where tm.user_id = p_user
      union
      select t.parent from lab_native.teams t join teams on t.id = teams.id where t.parent is not null
  ),
  principals(kind, id) as (
      select 'user'::text, p_user
      union all
      select 'team'::text, id from teams
  ),
  granted(id) as (
      select r.id
      from lab_native.grants g
      join principals p on p.kind = g.subject_type and p.id = g.subject_id
      join lab_native.role_actions ra on ra.role = g.role and ra.action = p_action
      join lab_native.resources r
        on (g.target_type = 'resource' and r.id = g.target_id)
        or (g.target_type = 'tenant' and r.tenant = g.target_id)
      union
      select r.id from lab_native.resources r join granted on r.parent = granted.id
  ),
  denied(id) as (
      select d.resource_id
      from lab_native.denies d
      join principals p on p.kind = d.subject_type and p.id = d.subject_id
      where d.action = p_action
      union
      select r.id from lab_native.resources r join denied on r.parent = denied.id
  )
  (
      select id from granted
      union
      select r.id
      from lab_native.abac_rules ar
      join lab_native.users u on u.id = p_user
      join lab_native.resources r on r.department = u.department and r.level <= u.level
      where ar.rule = 'department_clearance' and ar.action = p_action
  )
  except
  select id from denied
$$;
revoke all on function lab_native.accessible(text, text) from public;

-- Current-subject list for RLS policies: `id in (select lab_native.visible('read'))`.
create function lab_native.visible(p_action text)
returns setof text
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select lab_native.accessible(nullif(current_setting('lab.subject', true), ''), p_action)
  where nullif(current_setting('lab.subject', true), '') is not null
$$;
revoke all on function lab_native.visible(text) from public;
grant execute on function lab_native.visible(text) to authenticated;

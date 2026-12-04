//! asghonim/pgho_permissions: hierarchical principals and resources with materialised closure
//! tables, opaque roles, and ALLOW/DENY action rules resolved most-specific-first.
//!
//! Mapping used by the lab:
//!
//! * users and teams are principals; a user's parent is their (single) team, a team's parent is
//!   its parent team;
//! * tenants are root resources, world resources hang below their parent or their tenant;
//! * roles are opaque in pgho, so the application decides what they mean. The adapter records
//!   each grant in `role_permissions` and expands it into one `ALLOW` row per action in
//!   `action_permissions` (the role→action table `lab_pgho.role_actions` is the application's);
//! * denies are `DENY` rows. A deny and an allow on the same principal/resource/action share one
//!   row (the table is unique on that triple), so the deny replaces it.
//!
//! Checks use `has_action_permission`, the only function that sees both allows and denies.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use lab_core::capability::{Capability as C, Support as S, entry};
use lab_core::ids::uuid_for;
use lab_core::result::AdapterInfo;
use lab_core::*;
use lab_postgres::db::{exec_script, install_supabase_shim};
use lab_postgres::{Adapter, Probe, sql_literal};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

pub struct PghoPermissions;

const SCHEMA: &str = "pgho_permissions";

const SIDE_TABLES: &str = r#"
create schema if not exists lab_pgho;
-- Application-defined role semantics: which actions a role means (inheritance expanded).
create table if not exists lab_pgho.role_actions (role text not null, action text not null, primary key (role, action));
-- Application ids for the UUID-keyed principals and resources, for listing.
create table if not exists lab_pgho.ids (kind text not null, id text not null, uid uuid not null, primary key (kind, uid));
"#;

fn upstream_sql() -> Result<String> {
    let root = std::env::var("LAB_ROOT").unwrap_or_else(|_| ".".into());
    let path = PathBuf::from(root).join("upstream/pgho_permissions.sql");
    let sql = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    // The file is a dbdev (pg_tle) extension script; @extschema@ is the schema it is created in.
    Ok(sql.replace("@extschema@", SCHEMA))
}

fn principal(s: &Subject) -> (&'static str, Uuid) {
    match s {
        Subject::User(id) => ("user", uuid_for("user", id)),
        Subject::Team(id) => ("team", uuid_for("team", id)),
    }
}

fn resource(t: &Target) -> (&'static str, Uuid) {
    match t {
        Target::Tenant(id) => ("tenant", uuid_for("tenant", id)),
        Target::Resource(id) => ("resource", uuid_for("resource", id)),
    }
}

// Scalar subqueries, so the lookups run once per statement and the id columns stay indexable.
const P: &str = "(select pgho_permissions.principal($1, $2))";
const R: &str = "(select pgho_permissions.resource($3, $4))";

impl PghoPermissions {
    async fn grant(&self, pool: &PgPool, g: &Grant) -> Result<()> {
        let (pt, pu) = principal(&g.subject);
        let (rt, ru) = resource(&g.target);
        let mut tx = pool.begin().await?;
        sqlx::query(&format!(
            "insert into pgho_permissions.role_permissions (principal_id, role_id, resource_id)
             values ({P}, pgho_permissions.role($5), {R}) on conflict do nothing"
        ))
        .bind(pt)
        .bind(pu)
        .bind(rt)
        .bind(ru)
        .bind(&g.role)
        .execute(&mut *tx)
        .await?;
        // Expand into ALLOW rows. An existing DENY on the same triple stays: at one node a deny
        // beats an allow.
        sqlx::query(&format!(
            "insert into pgho_permissions.action_permissions (principal_id, action_id, resource_id, access)
             select {P}, a.id, {R}, 'ALLOW'
             from lab_pgho.role_actions ra join pgho_permissions.actions a on a.action_name = ra.action
             where ra.role = $5
             on conflict (resource_id, principal_id, action_id) do nothing"
        ))
        .bind(pt)
        .bind(pu)
        .bind(rt)
        .bind(ru)
        .bind(&g.role)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Re-derive the ALLOW rows at one principal/resource pair from the roles still granted.
    async fn rederive(&self, tx: &mut PgConnection, pt: &str, pu: Uuid, rt: &str, ru: Uuid) -> Result<()> {
        sqlx::query(&format!(
            "delete from pgho_permissions.action_permissions
             where principal_id = {P} and resource_id = {R} and access = 'ALLOW'"
        ))
        .bind(pt)
        .bind(pu)
        .bind(rt)
        .bind(ru)
        .execute(&mut *tx)
        .await?;
        sqlx::query(&format!(
            "insert into pgho_permissions.action_permissions (principal_id, action_id, resource_id, access)
             select distinct {P}, a.id, {R}, 'ALLOW'
             from pgho_permissions.role_permissions rp
             join pgho_permissions.roles ro on ro.id = rp.role_id
             join lab_pgho.role_actions ra on ra.role = ro.role_name
             join pgho_permissions.actions a on a.action_name = ra.action
             where rp.principal_id = {P} and rp.resource_id = {R}
             on conflict (resource_id, principal_id, action_id) do nothing"
        ))
        .bind(pt)
        .bind(pu)
        .bind(rt)
        .bind(ru)
        .execute(&mut *tx)
        .await?;
        Ok(())
    }

    async fn ensure_action(&self, pool: &PgPool, action: &str) -> Result<()> {
        sqlx::query("insert into pgho_permissions.actions (action_name) values ($1) on conflict do nothing")
            .bind(action)
            .execute(pool)
            .await?;
        Ok(())
    }
}

#[async_trait]
impl Adapter for PghoPermissions {
    fn id(&self) -> &'static str {
        "pgho"
    }

    fn info(&self) -> AdapterInfo {
        AdapterInfo {
            id: self.id().into(),
            implementation: "pgho_permissions (asghonim)".into(),
            model: "Principal/resource hierarchies, closure tables, most-specific ALLOW/DENY".into(),
            upstream: "asghonim/pgho_permissions 0.0.18".into(),
            capabilities: vec![
                entry(C::Rbac, S::Native, "role_permissions; roles are opaque names"),
                entry(C::TenantScopedRoles, S::Native, "tenant as a root resource"),
                entry(C::MultipleRolesPerScope, S::Native, ""),
                entry(C::RoleInheritance, S::Emulated, "role meaning is application-defined; the adapter expands roles into action rows"),
                entry(C::Teams, S::Native, "principal parent_id"),
                entry(C::NestedTeams, S::Native, "principal hierarchy"),
                entry(C::MultiTeamMembership, S::Unsupported, "one parent_id per principal: a user can be in one team"),
                entry(C::ResourceGrants, S::Native, ""),
                entry(C::ResourceHierarchy, S::Native, "resource_closure"),
                entry(C::Reparenting, S::Native, "update parent_id; triggers maintain the closure"),
                entry(C::ExplicitDeny, S::Native, "DENY action rows (not for roles)"),
                entry(C::MostSpecificWins, S::Native, "principal depth first, then resource depth"),
                entry(C::ListAccessible, S::Emulated, "has_action_permission per resource row"),
                entry(C::RlsEnforcement, S::Native, "has_action_permission in a policy"),
            ],
        }
    }

    async fn install(&self, pool: &PgPool) -> Result<()> {
        install_supabase_shim(pool).await?;
        let sql = upstream_sql()?;
        exec_script(pool, &format!("begin;\ncreate schema if not exists {SCHEMA};\n{sql}\ncommit;"))
            .await
            .context("installing pgho_permissions")?;
        exec_script(pool, SIDE_TABLES).await
    }

    async fn reset(&self, pool: &PgPool) -> Result<()> {
        exec_script(
            pool,
            "truncate pgho_permissions.action_permissions, pgho_permissions.role_permissions,
                      pgho_permissions.principal_closure, pgho_permissions.resource_closure,
                      pgho_permissions.principals, pgho_permissions.resources,
                      pgho_permissions.roles, pgho_permissions.actions,
                      lab_pgho.role_actions, lab_pgho.ids cascade",
        )
        .await
    }

    async fn load(&self, pool: &PgPool, w: &World) -> Result<()> {
        if !w.abac.is_empty() {
            bail!("unsupported by pgho_permissions: ABAC rules");
        }
        for u in &w.users {
            if w.memberships.iter().filter(|m| m.user == u.id).count() > 1 {
                bail!("unsupported by pgho_permissions: user {} in more than one team", u.id);
            }
        }
        let mut tx = pool.begin().await?;
        for r in &w.roles {
            sqlx::query("insert into pgho_permissions.roles (role_name) values ($1)").bind(&r.name).execute(&mut *tx).await?;
            for a in w.role_actions(&r.name) {
                sqlx::query("insert into lab_pgho.role_actions values ($1, $2)").bind(&r.name).bind(a).execute(&mut *tx).await?;
            }
        }
        for a in w.actions() {
            sqlx::query("insert into pgho_permissions.actions (action_name) values ($1)").bind(a).execute(&mut *tx).await?;
        }
        // Principals: teams parent-first, then users under their team.
        for t in w.teams_topological() {
            sqlx::query(
                "insert into pgho_permissions.principals (principal_type, principal_uuid, parent_id)
                 values ('team', $1, (select id from pgho_permissions.principals where principal_type = 'team' and principal_uuid = $2))",
            )
            .bind(uuid_for("team", &t.id))
            .bind(t.parent.as_ref().map(|p| uuid_for("team", p)))
            .execute(&mut *tx)
            .await?;
        }
        for chunk in w.users.chunks(5_000) {
            let uids: Vec<Uuid> = chunk.iter().map(|u| uuid_for("user", &u.id)).collect();
            let teams: Vec<Option<Uuid>> = chunk
                .iter()
                .map(|u| w.memberships.iter().find(|m| m.user == u.id).map(|m| uuid_for("team", &m.team)))
                .collect();
            sqlx::query(
                "insert into pgho_permissions.principals (principal_type, principal_uuid, parent_id)
                 select 'user', u.uid, p.id
                 from unnest($1::uuid[], $2::uuid[]) as u(uid, team)
                 left join pgho_permissions.principals p on p.principal_type = 'team' and p.principal_uuid = u.team",
            )
            .bind(&uids)
            .bind(&teams)
            .execute(&mut *tx)
            .await?;
        }
        // Resources: tenants, then the world's resources parent-first. Row-at-a-time inserts keep
        // the closure trigger's view of the parent correct; batches go level by level.
        let tuids: Vec<Uuid> = w.tenants.iter().map(|t| uuid_for("tenant", t)).collect();
        sqlx::query("insert into pgho_permissions.resources (resource_type, resource_uuid) select 'tenant', unnest($1::uuid[])")
            .bind(&tuids)
            .execute(&mut *tx)
            .await?;
        let ordered = w.resources_topological();
        let mut depth: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for r in &ordered {
            let d = r.parent.as_deref().map(|p| depth.get(p).copied().unwrap_or(0) + 1).unwrap_or(0);
            depth.insert(r.id.as_str(), d);
        }
        let max_depth = depth.values().copied().max().unwrap_or(0);
        for level in 0..=max_depth {
            let batch: Vec<&&Resource> = ordered.iter().filter(|r| depth[r.id.as_str()] == level).collect();
            for chunk in batch.chunks(5_000) {
                let uids: Vec<Uuid> = chunk.iter().map(|r| uuid_for("resource", &r.id)).collect();
                let ptypes: Vec<&str> = chunk.iter().map(|r| if r.parent.is_some() { "resource" } else { "tenant" }).collect();
                let puids: Vec<Uuid> = chunk
                    .iter()
                    .map(|r| match &r.parent {
                        Some(p) => uuid_for("resource", p),
                        None => uuid_for("tenant", &r.tenant),
                    })
                    .collect();
                sqlx::query(
                    "insert into pgho_permissions.resources (resource_type, resource_uuid, parent_id)
                     select 'resource', u.uid, p.id
                     from unnest($1::uuid[], $2::text[], $3::uuid[]) as u(uid, ptype, puid)
                     join pgho_permissions.resources p on p.resource_type = u.ptype and p.resource_uuid = u.puid",
                )
                .bind(&uids)
                .bind(&ptypes)
                .bind(&puids)
                .execute(&mut *tx)
                .await?;
            }
        }
        let ids: Vec<&str> = w.resources.iter().map(|r| r.id.as_str()).collect();
        let uids: Vec<Uuid> = w.resources.iter().map(|r| uuid_for("resource", &r.id)).collect();
        sqlx::query("insert into lab_pgho.ids select 'resource', * from unnest($1::text[], $2::uuid[])")
            .bind(&ids)
            .bind(&uids)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        // Grants and denies, set-based.
        let mut cols: (Vec<&str>, Vec<Uuid>, Vec<&str>, Vec<Uuid>, Vec<&str>) = Default::default();
        for g in &w.grants {
            let (pt, pu) = principal(&g.subject);
            let (rt, ru) = resource(&g.target);
            cols.0.push(pt);
            cols.1.push(pu);
            cols.2.push(rt);
            cols.3.push(ru);
            cols.4.push(&g.role);
        }
        let mut tx = pool.begin().await?;
        sqlx::query(
            "create temp table lab_grants on commit drop as
             select p.id as principal_id, r.id as resource_id, ro.id as role_id, ro.role_name
             from unnest($1::text[], $2::uuid[], $3::text[], $4::uuid[], $5::text[]) as g(pt, pu, rt, ru, role)
             join pgho_permissions.principals p on p.principal_type = g.pt and p.principal_uuid = g.pu
             join pgho_permissions.resources r on r.resource_type = g.rt and r.resource_uuid = g.ru
             join pgho_permissions.roles ro on ro.role_name = g.role",
        )
        .bind(&cols.0)
        .bind(&cols.1)
        .bind(&cols.2)
        .bind(&cols.3)
        .bind(&cols.4)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "insert into pgho_permissions.role_permissions (principal_id, role_id, resource_id)
             select distinct principal_id, role_id, resource_id from lab_grants on conflict do nothing",
        )
        .execute(&mut *tx)
        .await?;
        for d in &w.denies {
            let (pt, pu) = principal(&d.subject);
            sqlx::query(&format!(
                "insert into pgho_permissions.action_permissions (principal_id, action_id, resource_id, access)
                 values ({P}, pgho_permissions.action($5), {R}, 'DENY') on conflict do nothing"
            ))
            .bind(pt)
            .bind(pu)
            .bind("resource")
            .bind(uuid_for("resource", &d.resource))
            .bind(&d.action)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "insert into pgho_permissions.action_permissions (principal_id, action_id, resource_id, access)
             select distinct g.principal_id, a.id, g.resource_id, 'ALLOW'
             from lab_grants g
             join lab_pgho.role_actions ra on ra.role = g.role_name
             join pgho_permissions.actions a on a.action_name = ra.action
             on conflict (resource_id, principal_id, action_id) do nothing",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        exec_script(pool, "analyze").await
    }

    async fn apply(&self, pool: &PgPool, w: &World, m: &Mutation) -> Result<()> {
        match m {
            Mutation::Grant(g) => self.grant(pool, g).await,
            Mutation::Revoke(g) => {
                let (pt, pu) = principal(&g.subject);
                let (rt, ru) = resource(&g.target);
                let mut tx = pool.begin().await?;
                sqlx::query(&format!(
                    "delete from pgho_permissions.role_permissions
                     where principal_id = {P} and resource_id = {R} and role_id = (select pgho_permissions.role($5))"
                ))
                .bind(pt)
                .bind(pu)
                .bind(rt)
                .bind(ru)
                .bind(&g.role)
                .execute(&mut *tx)
                .await?;
                self.rederive(&mut tx, pt, pu, rt, ru).await?;
                tx.commit().await?;
                Ok(())
            }
            Mutation::AddDeny(d) => {
                self.ensure_action(pool, &d.action).await?;
                let (pt, pu) = principal(&d.subject);
                sqlx::query(&format!(
                    "insert into pgho_permissions.action_permissions (principal_id, action_id, resource_id, access)
                     values ({P}, pgho_permissions.action($5), {R}, 'DENY')
                     on conflict (resource_id, principal_id, action_id) do update set access = 'DENY'"
                ))
                .bind(pt)
                .bind(pu)
                .bind("resource")
                .bind(uuid_for("resource", &d.resource))
                .bind(&d.action)
                .execute(pool)
                .await?;
                Ok(())
            }
            Mutation::RemoveDeny(d) => {
                let (pt, pu) = principal(&d.subject);
                let ru = uuid_for("resource", &d.resource);
                let mut tx = pool.begin().await?;
                sqlx::query(&format!(
                    "delete from pgho_permissions.action_permissions
                     where principal_id = {P} and resource_id = {R} and action_id = (select pgho_permissions.action($5)) and access = 'DENY'"
                ))
                .bind(pt)
                .bind(pu)
                .bind("resource")
                .bind(ru)
                .bind(&d.action)
                .execute(&mut *tx)
                .await?;
                self.rederive(&mut tx, pt, pu, "resource", ru).await?;
                tx.commit().await?;
                Ok(())
            }
            Mutation::AddMember(mb) => {
                if w.memberships.iter().filter(|m| m.user == mb.user).count() > 1 {
                    bail!("unsupported by pgho_permissions: user {} in more than one team", mb.user);
                }
                sqlx::query(
                    "update pgho_permissions.principals set parent_id = pgho_permissions.principal('team', $2)
                     where principal_type = 'user' and principal_uuid = $1",
                )
                .bind(uuid_for("user", &mb.user))
                .bind(uuid_for("team", &mb.team))
                .execute(pool)
                .await?;
                Ok(())
            }
            Mutation::RemoveMember(mb) => {
                sqlx::query(
                    "update pgho_permissions.principals set parent_id = null
                     where principal_type = 'user' and principal_uuid = $1
                       and parent_id = pgho_permissions.principal('team', $2)",
                )
                .bind(uuid_for("user", &mb.user))
                .bind(uuid_for("team", &mb.team))
                .execute(pool)
                .await?;
                Ok(())
            }
            Mutation::MoveResource { resource: rid, parent } => {
                let r = w.resource(rid).context("unknown resource")?;
                let (pt, pu) = match parent {
                    Some(p) => ("resource", uuid_for("resource", p)),
                    None => ("tenant", uuid_for("tenant", &r.tenant)),
                };
                sqlx::query(
                    "update pgho_permissions.resources set parent_id = pgho_permissions.resource($2, $3)
                     where resource_type = 'resource' and resource_uuid = $1",
                )
                .bind(uuid_for("resource", rid))
                .bind(pt)
                .bind(pu)
                .execute(pool)
                .await?;
                Ok(())
            }
        }
    }

    async fn check(&self, conn: &mut PgConnection, req: &CheckRequest) -> Result<bool> {
        let ok: Option<bool> = sqlx::query_scalar(
            "select pgho_permissions.has_action_permission(
                      pgho_permissions.principal('user', $1),
                      pgho_permissions.action($2),
                      pgho_permissions.resource('resource', $3))",
        )
        .bind(uuid_for("user", &req.user))
        .bind(&req.action)
        .bind(uuid_for("resource", &req.resource))
        .fetch_one(conn)
        .await?;
        Ok(ok.unwrap_or(false))
    }

    async fn list(&self, conn: &mut PgConnection, user: &str, action: &str) -> Result<Option<Vec<String>>> {
        let ids: Vec<String> = sqlx::query_scalar(
            "select i.id from lab_pgho.ids i
             where i.kind = 'resource'
               and pgho_permissions.has_action_permission(
                     pgho_permissions.principal('user', $1),
                     pgho_permissions.action($2),
                     pgho_permissions.resource('resource', i.uid))
             order by i.id",
        )
        .bind(uuid_for("user", user))
        .bind(action)
        .fetch_all(conn)
        .await?;
        Ok(Some(ids))
    }

    async fn install_rls(&self, pool: &PgPool, _w: &World) -> Result<()> {
        // The README's pattern.
        exec_script(
            pool,
            "create policy documents_read on lab_app.documents for select to authenticated
               using (pgho_permissions.has_action_permission(
                        pgho_permissions.principal('user', auth.uid()),
                        pgho_permissions.action('read'),
                        pgho_permissions.resource('resource', uid)))",
        )
        .await
    }

    fn subject_sql(&self, user: Option<&str>) -> String {
        let claims = match user {
            Some(u) => serde_json::json!({"sub": uuid_for("user", u), "role": "authenticated"}).to_string(),
            None => String::new(),
        };
        format!("select set_config('request.jwt.claims', {}, true)", sql_literal(&claims))
    }

    fn escalation_probes(&self, w: &World) -> Vec<Probe> {
        let t = w.tenants.first().cloned().unwrap_or_default();
        let tenant = uuid_for("tenant", &t);
        let alice = uuid_for("user", "alice");
        let r = w.resources.first().map(|r| uuid_for("resource", &r.id)).unwrap_or_default();
        vec![
            Probe {
                title: "Grant yourself a role by writing role_permissions".into(),
                sql: format!(
                    "insert into pgho_permissions.role_permissions (principal_id, role_id, resource_id)
                     values (pgho_permissions.principal('user', auth.uid()), pgho_permissions.role('admin'),
                             pgho_permissions.resource('tenant', '{tenant}'))"
                ),
                gate: true,
            },
            Probe {
                title: "Allow yourself an action by writing action_permissions".into(),
                sql: format!(
                    "insert into pgho_permissions.action_permissions (principal_id, action_id, resource_id, access)
                     values (pgho_permissions.principal('user', auth.uid()), 1,
                             pgho_permissions.resource('tenant', '{tenant}'), 'ALLOW')"
                ),
                gate: true,
            },
            Probe {
                title: "Join another principal's subtree by changing your parent".into(),
                sql: "update pgho_permissions.principals set parent_id = 1 where principal_uuid = auth.uid()".into(),
                gate: true,
            },
            Probe {
                title: "Ask what another user may do (has_action_permission is granted to PUBLIC)".into(),
                sql: format!(
                    "select pgho_permissions.has_action_permission(pgho_permissions.principal('user', '{alice}'),
                            pgho_permissions.action('read'), pgho_permissions.resource('resource', '{r}'))"
                ),
                gate: false,
            },
        ]
    }

    fn schemas(&self) -> Vec<&'static str> {
        vec!["pgho_permissions"]
    }
}

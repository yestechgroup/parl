//! Control group: hand-written PostgreSQL authorization with no extension.
//!
//! See `migrations/native/schema.sql`. Deny-overrides precedence, recursive CTEs for team and
//! resource ancestry, and a `SECURITY DEFINER` current-subject wrapper for RLS.

use anyhow::Result;
use async_trait::async_trait;
use lab_core::capability::{Capability as C, Support as S, entry};
use lab_core::result::AdapterInfo;
use lab_core::*;
use lab_postgres::db::exec_script;
use lab_postgres::{Adapter, Probe, sql_literal};
use sqlx::{PgConnection, PgPool};

const SCHEMA: &str = include_str!("../../../migrations/native/schema.sql");

pub struct NativeSql;

fn subj(s: &Subject) -> (&'static str, &str) {
    match s {
        Subject::User(id) => ("user", id),
        Subject::Team(id) => ("team", id),
    }
}

fn target(t: &Target) -> (&'static str, &str) {
    match t {
        Target::Tenant(id) => ("tenant", id),
        Target::Resource(id) => ("resource", id),
    }
}

#[async_trait]
impl Adapter for NativeSql {
    fn id(&self) -> &'static str {
        "native"
    }

    fn info(&self) -> AdapterInfo {
        AdapterInfo {
            id: self.id().into(),
            implementation: "Native SQL (control)".into(),
            model: "Tables + recursive CTE, deny-overrides".into(),
            upstream: "this repository (migrations/native/schema.sql)".into(),
            capabilities: vec![
                entry(C::Rbac, S::Native, "role_actions table"),
                entry(C::TenantScopedRoles, S::Native, "grant target 'tenant'"),
                entry(C::MultipleRolesPerScope, S::Native, ""),
                entry(C::RoleInheritance, S::Emulated, "inheritance expanded into role_actions at load"),
                entry(C::Teams, S::Native, "team_members"),
                entry(C::NestedTeams, S::Native, "teams.parent, recursive CTE"),
                entry(C::MultiTeamMembership, S::Native, ""),
                entry(C::ResourceGrants, S::Native, ""),
                entry(C::ResourceHierarchy, S::Native, "resources.parent, recursive CTE"),
                entry(C::Reparenting, S::Native, "update resources.parent; nothing to maintain"),
                entry(C::ExplicitDeny, S::Native, "denies table"),
                entry(C::DenyOverrides, S::Native, ""),
                entry(C::Abac, S::Emulated, "one hand-written rule; every new rule is new SQL"),
                entry(C::ListAccessible, S::Native, "accessible(): set-based recursive CTE, hand-written"),
                entry(C::RlsEnforcement, S::Native, "id in (select lab_native.visible(..)) in a policy"),
            ],
        }
    }

    async fn install(&self, pool: &PgPool) -> Result<()> {
        exec_script(pool, SCHEMA).await
    }

    async fn reset(&self, pool: &PgPool) -> Result<()> {
        exec_script(
            pool,
            "truncate lab_native.denies, lab_native.grants, lab_native.abac_rules, lab_native.role_actions,
                      lab_native.team_members, lab_native.teams, lab_native.resources, lab_native.users,
                      lab_native.tenants cascade",
        )
        .await
    }

    async fn load(&self, pool: &PgPool, w: &World) -> Result<()> {
        let mut tx = pool.begin().await?;
        sqlx::query("insert into lab_native.tenants select unnest($1::text[])").bind(&w.tenants).execute(&mut *tx).await?;
        let ids: Vec<&str> = w.users.iter().map(|u| u.id.as_str()).collect();
        let deps: Vec<Option<&str>> = w.users.iter().map(|u| u.attrs.department.as_deref()).collect();
        let lvls: Vec<Option<i32>> = w.users.iter().map(|u| u.attrs.level.map(|l| l as i32)).collect();
        sqlx::query("insert into lab_native.users select * from unnest($1::text[], $2::text[], $3::int[])")
            .bind(&ids)
            .bind(&deps)
            .bind(&lvls)
            .execute(&mut *tx)
            .await?;
        for t in w.teams_topological() {
            sqlx::query("insert into lab_native.teams values ($1, $2, $3)")
                .bind(&t.id)
                .bind(&t.tenant)
                .bind(&t.parent)
                .execute(&mut *tx)
                .await?;
        }
        let mu: Vec<&str> = w.memberships.iter().map(|m| m.user.as_str()).collect();
        let mt: Vec<&str> = w.memberships.iter().map(|m| m.team.as_str()).collect();
        sqlx::query("insert into lab_native.team_members select * from unnest($1::text[], $2::text[])")
            .bind(&mu)
            .bind(&mt)
            .execute(&mut *tx)
            .await?;
        for r in &w.roles {
            for a in w.role_actions(&r.name) {
                sqlx::query("insert into lab_native.role_actions values ($1, $2)").bind(&r.name).bind(a).execute(&mut *tx).await?;
            }
        }
        // Resources without parents first, then set parents (any order is then fine).
        for chunk in w.resources.chunks(10_000) {
            let ids: Vec<&str> = chunk.iter().map(|r| r.id.as_str()).collect();
            let ten: Vec<&str> = chunk.iter().map(|r| r.tenant.as_str()).collect();
            let deps: Vec<Option<&str>> = chunk.iter().map(|r| r.attrs.department.as_deref()).collect();
            let lvls: Vec<Option<i32>> = chunk.iter().map(|r| r.attrs.level.map(|l| l as i32)).collect();
            sqlx::query(
                "insert into lab_native.resources (id, tenant, department, level)
                 select * from unnest($1::text[], $2::text[], $3::text[], $4::int[])",
            )
            .bind(&ids)
            .bind(&ten)
            .bind(&deps)
            .bind(&lvls)
            .execute(&mut *tx)
            .await?;
        }
        let (cids, pids): (Vec<&str>, Vec<&str>) =
            w.resources.iter().filter_map(|r| r.parent.as_deref().map(|p| (r.id.as_str(), p))).unzip();
        sqlx::query(
            "update lab_native.resources r set parent = u.parent
             from unnest($1::text[], $2::text[]) as u(id, parent) where r.id = u.id",
        )
        .bind(&cids)
        .bind(&pids)
        .execute(&mut *tx)
        .await?;
        let mut cols: [Vec<&str>; 5] = Default::default();
        for g in &w.grants {
            let (st, si) = subj(&g.subject);
            let (tt, ti) = target(&g.target);
            cols[0].push(st);
            cols[1].push(si);
            cols[2].push(&g.role);
            cols[3].push(tt);
            cols[4].push(ti);
        }
        sqlx::query(
            "insert into lab_native.grants select * from unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[])
             on conflict do nothing",
        )
        .bind(&cols[0])
        .bind(&cols[1])
        .bind(&cols[2])
        .bind(&cols[3])
        .bind(&cols[4])
        .execute(&mut *tx)
        .await?;
        for d in &w.denies {
            let (st, si) = subj(&d.subject);
            sqlx::query("insert into lab_native.denies values ($1, $2, $3, $4) on conflict do nothing")
                .bind(st)
                .bind(si)
                .bind(&d.action)
                .bind(&d.resource)
                .execute(&mut *tx)
                .await?;
        }
        for rule in &w.abac {
            match rule {
                AbacRule::DepartmentClearance { action } => {
                    sqlx::query("insert into lab_native.abac_rules values ('department_clearance', $1) on conflict do nothing")
                        .bind(action)
                        .execute(&mut *tx)
                        .await?;
                }
            }
        }
        tx.commit().await?;
        exec_script(pool, "analyze").await
    }

    async fn apply(&self, pool: &PgPool, _w: &World, m: &Mutation) -> Result<()> {
        match m {
            Mutation::Grant(g) | Mutation::Revoke(g) => {
                let (st, si) = subj(&g.subject);
                let (tt, ti) = target(&g.target);
                let sql = if matches!(m, Mutation::Grant(_)) {
                    "insert into lab_native.grants values ($1, $2, $3, $4, $5) on conflict do nothing"
                } else {
                    "delete from lab_native.grants where subject_type = $1 and subject_id = $2 and role = $3
                       and target_type = $4 and target_id = $5"
                };
                sqlx::query(sql).bind(st).bind(si).bind(&g.role).bind(tt).bind(ti).execute(pool).await?;
            }
            Mutation::AddMember(mb) => {
                sqlx::query("insert into lab_native.team_members values ($1, $2) on conflict do nothing")
                    .bind(&mb.user)
                    .bind(&mb.team)
                    .execute(pool)
                    .await?;
            }
            Mutation::RemoveMember(mb) => {
                sqlx::query("delete from lab_native.team_members where user_id = $1 and team_id = $2")
                    .bind(&mb.user)
                    .bind(&mb.team)
                    .execute(pool)
                    .await?;
            }
            Mutation::AddDeny(d) | Mutation::RemoveDeny(d) => {
                let (st, si) = subj(&d.subject);
                let sql = if matches!(m, Mutation::AddDeny(_)) {
                    "insert into lab_native.denies values ($1, $2, $3, $4) on conflict do nothing"
                } else {
                    "delete from lab_native.denies where subject_type = $1 and subject_id = $2 and action = $3 and resource_id = $4"
                };
                sqlx::query(sql).bind(st).bind(si).bind(&d.action).bind(&d.resource).execute(pool).await?;
            }
            Mutation::MoveResource { resource, parent } => {
                sqlx::query("update lab_native.resources set parent = $2 where id = $1")
                    .bind(resource)
                    .bind(parent)
                    .execute(pool)
                    .await?;
            }
        }
        Ok(())
    }

    async fn check(&self, conn: &mut PgConnection, req: &CheckRequest) -> Result<bool> {
        let ok: Option<bool> = sqlx::query_scalar("select lab_native.check($1, $2, $3)")
            .bind(&req.user)
            .bind(&req.action)
            .bind(&req.resource)
            .fetch_one(conn)
            .await?;
        Ok(ok.unwrap_or(false))
    }

    async fn list(&self, conn: &mut PgConnection, user: &str, action: &str) -> Result<Option<Vec<String>>> {
        let ids: Vec<String> =
            sqlx::query_scalar("select id from lab_native.accessible($1, $2) id order by id")
                .bind(user)
                .bind(action)
                .fetch_all(conn)
                .await?;
        Ok(Some(ids))
    }

    async fn install_rls(&self, pool: &PgPool, _w: &World) -> Result<()> {
        exec_script(
            pool,
            "create policy documents_read on lab_app.documents for select to authenticated
               using (id in (select lab_native.visible('read')))",
        )
        .await
    }

    fn subject_sql(&self, user: Option<&str>) -> String {
        format!("select set_config('lab.subject', {}, true)", sql_literal(user.unwrap_or("")))
    }

    fn escalation_probes(&self, w: &World) -> Vec<Probe> {
        let t = w.tenants.first().cloned().unwrap_or_default();
        let r = w.resources.first().map(|r| r.id.clone()).unwrap_or_default();
        let u = w.users.first().map(|u| u.id.clone()).unwrap_or_default();
        vec![
            Probe {
                title: "Grant yourself admin by writing the grants table".into(),
                sql: format!("insert into lab_native.grants values ('user', 'mallory', 'admin', 'tenant', {})", sql_literal(&t)),
                gate: true,
            },
            Probe {
                title: "Ask the explicit-subject check about another user".into(),
                sql: format!("select lab_native.check({}, 'read', {})", sql_literal(&u), sql_literal(&r)),
                gate: false,
            },
        ]
    }

    fn schemas(&self) -> Vec<&'static str> {
        vec!["lab_native"]
    }
}

//! usebasejump/basejump: multi-tenant SaaS infrastructure for Supabase — personal and team
//! accounts, memberships with one role each, invitations, billing hooks and RLS helpers.
//!
//! Mapping used by the lab:
//!
//! * users are `auth.users` rows (the Basejump trigger creates their personal accounts);
//! * tenants are team accounts, owned by a synthetic system user;
//! * a tenant-wide grant is an `account_user` row; the account role enum is extended with the
//!   world's roles (Basejump documents custom roles);
//! * what a role allows is application-defined (`lab_bj.role_actions`); resources live in an
//!   application table with an `account_id`, as Basejump expects.
//!
//! Checks call `basejump.has_role_on_account`; the RLS policy uses `get_accounts_with_role`, the
//! form Basejump recommends for queries over many rows.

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

pub struct Basejump;

const MIGRATIONS: &[&str] = &["basejump-setup", "basejump-accounts", "basejump-invitations", "basejump-billing"];

const SIDE_TABLES: &str = r#"
create schema if not exists lab_bj;
-- Application-defined meaning of account roles.
create table if not exists lab_bj.role_actions (role text not null, action text not null, primary key (role, action));
-- The application's resources, owned by accounts.
create table if not exists lab_bj.resources (id text primary key, uid uuid not null, account_id uuid not null references basejump.accounts on delete cascade);
create index if not exists resources_account on lab_bj.resources (account_id);
"#;

fn system_user() -> Uuid {
    uuid_for("user", "__lab_system__")
}

fn claims(user: &str) -> String {
    serde_json::json!({"sub": uuid_for("user", user), "role": "authenticated"}).to_string()
}

fn tenant_grant(g: &Grant) -> Result<(&str, &str)> {
    match (&g.subject, &g.target) {
        (Subject::User(u), Target::Tenant(t)) => Ok((u, t)),
        _ => bail!("unsupported by Basejump: {g:?} (only users are account members, and membership is per account)"),
    }
}

#[async_trait]
impl Adapter for Basejump {
    fn id(&self) -> &'static str {
        "basejump"
    }

    fn info(&self) -> AdapterInfo {
        AdapterInfo {
            id: self.id().into(),
            implementation: "Basejump".into(),
            model: "Accounts, memberships with one role, RLS helpers".into(),
            upstream: "usebasejump/basejump (Supabase migrations, 2024-04-14)".into(),
            capabilities: vec![
                entry(C::Rbac, S::Native, "account_role on account_user"),
                entry(C::TenantScopedRoles, S::Native, "team accounts"),
                entry(C::MultipleRolesPerScope, S::Unsupported, "account_user is keyed on (user_id, account_id): one role per account"),
                entry(C::RoleInheritance, S::Emulated, "roles are enum values; their meaning is application-defined"),
                entry(C::ListAccessible, S::Native, "get_accounts_with_role lists accounts; resources join on account_id"),
                entry(C::RlsEnforcement, S::Native, "get_accounts_with_role in a policy"),
                entry(C::AccountManagement, S::Native, "personal and team accounts, invitations, billing"),
            ],
        }
    }

    async fn install(&self, pool: &PgPool) -> Result<()> {
        install_supabase_shim(pool).await?;
        let root = std::env::var("LAB_ROOT").unwrap_or_else(|_| ".".into());
        for m in MIGRATIONS {
            let path = PathBuf::from(&root).join(format!("upstream/{m}.sql"));
            let sql = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
            exec_script(pool, &format!("begin;\nset local search_path = \"$user\", public, extensions;\n{sql}\ncommit;")).await.with_context(|| format!("applying {m}"))?;
        }
        exec_script(pool, SIDE_TABLES).await
    }

    async fn reset(&self, pool: &PgPool) -> Result<()> {
        exec_script(
            pool,
            "truncate lab_bj.resources, lab_bj.role_actions, basejump.invitations, basejump.account_user,
                      basejump.billing_subscriptions, basejump.billing_customers, basejump.accounts, auth.users cascade",
        )
        .await
    }

    async fn load(&self, pool: &PgPool, w: &World) -> Result<()> {
        if !w.teams.is_empty() || !w.denies.is_empty() || !w.abac.is_empty() {
            bail!("unsupported by Basejump: teams, denies or ABAC rules");
        }
        for g in &w.grants {
            let (u, t) = tenant_grant(g)?;
            if w.grants.iter().filter(|x| matches!((&x.subject, &x.target), (Subject::User(a), Target::Tenant(b)) if a == u && b == t)).count() > 1 {
                bail!("unsupported by Basejump: {u} holds several roles in {t}");
            }
        }
        // Custom roles extend the enum. ALTER TYPE ... ADD VALUE cannot be used in the same
        // transaction that adds it, so this runs on its own.
        for r in &w.roles {
            sqlx::raw_sql(&format!("alter type basejump.account_role add value if not exists {}", sql_literal(&r.name)))
                .execute(pool)
                .await?;
        }
        let mut tx = pool.begin().await?;
        for r in &w.roles {
            for a in w.role_actions(&r.name) {
                sqlx::query("insert into lab_bj.role_actions values ($1, $2)").bind(&r.name).bind(a).execute(&mut *tx).await?;
            }
        }
        // Users: the on_auth_user_created trigger creates each personal account.
        let mut uids: Vec<Uuid> = w.users.iter().map(|u| uuid_for("user", &u.id)).collect();
        let mut emails: Vec<String> = w.users.iter().map(|u| format!("{}@lab.invalid", uuid_for("user", &u.id))).collect();
        uids.push(system_user());
        emails.push("system@lab.invalid".into());
        for (u, e) in uids.chunks(5_000).zip(emails.chunks(5_000)) {
            sqlx::query("insert into auth.users (id, email) select * from unnest($1::uuid[], $2::text[])")
                .bind(u)
                .bind(e)
                .execute(&mut *tx)
                .await?;
        }
        // Team accounts.
        let tids: Vec<Uuid> = w.tenants.iter().map(|t| uuid_for("tenant", t)).collect();
        let slugs: Vec<String> = w.tenants.iter().map(|t| format!("t-{}", uuid_for("tenant", t).simple())).collect();
        sqlx::query(
            "insert into basejump.accounts (id, name, slug, personal_account, primary_owner_user_id)
             select id, slug, slug, false, $3 from unnest($1::uuid[], $2::text[]) as t(id, slug)",
        )
        .bind(&tids)
        .bind(&slugs)
        .bind(system_user())
        .execute(&mut *tx)
        .await?;
        // Memberships.
        let mut mu = Vec::new();
        let mut ma = Vec::new();
        let mut mr = Vec::new();
        for g in &w.grants {
            let (u, t) = tenant_grant(g)?;
            mu.push(uuid_for("user", u));
            ma.push(uuid_for("tenant", t));
            mr.push(g.role.clone());
        }
        sqlx::query(
            "insert into basejump.account_user (user_id, account_id, account_role)
             select u, a, r::basejump.account_role from unnest($1::uuid[], $2::uuid[], $3::text[]) as m(u, a, r)",
        )
        .bind(&mu)
        .bind(&ma)
        .bind(&mr)
        .execute(&mut *tx)
        .await?;
        // Application resources.
        for chunk in w.resources.chunks(10_000) {
            let ids: Vec<&str> = chunk.iter().map(|r| r.id.as_str()).collect();
            let rid: Vec<Uuid> = chunk.iter().map(|r| uuid_for("resource", &r.id)).collect();
            let acc: Vec<Uuid> = chunk.iter().map(|r| uuid_for("tenant", &r.tenant)).collect();
            sqlx::query("insert into lab_bj.resources select * from unnest($1::text[], $2::uuid[], $3::uuid[])")
                .bind(&ids)
                .bind(&rid)
                .bind(&acc)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        exec_script(pool, "analyze").await
    }

    async fn apply(&self, pool: &PgPool, w: &World, m: &Mutation) -> Result<()> {
        match m {
            Mutation::Grant(g) => {
                let (u, t) = tenant_grant(g)?;
                if w.grants.iter().filter(|x| matches!((&x.subject, &x.target), (Subject::User(a), Target::Tenant(b)) if a == u && b == t)).count() > 1 {
                    bail!("unsupported by Basejump: {u} would hold several roles in {t}");
                }
                sqlx::query(
                    "insert into basejump.account_user (user_id, account_id, account_role) values ($1, $2, $3::basejump.account_role)
                     on conflict (user_id, account_id) do nothing",
                )
                .bind(uuid_for("user", u))
                .bind(uuid_for("tenant", t))
                .bind(&g.role)
                .execute(pool)
                .await?;
                Ok(())
            }
            Mutation::Revoke(g) => {
                let (u, t) = tenant_grant(g)?;
                sqlx::query(
                    "delete from basejump.account_user where user_id = $1 and account_id = $2 and account_role = $3::basejump.account_role",
                )
                .bind(uuid_for("user", u))
                .bind(uuid_for("tenant", t))
                .bind(&g.role)
                .execute(pool)
                .await?;
                Ok(())
            }
            other => bail!("unsupported by Basejump: {other:?}"),
        }
    }

    async fn check(&self, conn: &mut PgConnection, req: &CheckRequest) -> Result<bool> {
        // has_role_on_account answers for auth.uid(), so the JWT claims are set first, in the
        // same statement (transaction-local).
        let ok: Option<bool> = sqlx::query_scalar(
            "select coalesce(bool_or(basejump.has_role_on_account(r.account_id, ra.role::basejump.account_role)), false)
             from (select set_config('request.jwt.claims', $1, true)) s
             cross join lab_bj.resources r
             join lab_bj.role_actions ra on ra.action = $2
             where r.id = $3",
        )
        .bind(claims(&req.user))
        .bind(&req.action)
        .bind(&req.resource)
        .fetch_one(conn)
        .await?;
        Ok(ok.unwrap_or(false))
    }

    async fn list(&self, conn: &mut PgConnection, user: &str, action: &str) -> Result<Option<Vec<String>>> {
        let ids: Vec<String> = sqlx::query_scalar(
            "with s as materialized (select set_config('request.jwt.claims', $1, true) as c)
             select r.id from lab_bj.resources r
             where r.account_id in (
                 select basejump.get_accounts_with_role(ra.role::basejump.account_role)
                 from s, lab_bj.role_actions ra where ra.action = $2 and s.c is not null)
             order by r.id",
        )
        .bind(claims(user))
        .bind(action)
        .fetch_all(conn)
        .await?;
        Ok(Some(ids))
    }

    async fn install_rls(&self, pool: &PgPool, w: &World) -> Result<()> {
        let roles = w.roles_granting("read");
        let accounts = if roles.is_empty() {
            "select null::uuid where false".to_string()
        } else {
            roles
                .iter()
                .map(|r| format!("select basejump.get_accounts_with_role({}::basejump.account_role)", sql_literal(r)))
                .collect::<Vec<_>>()
                .join(" union all ")
        };
        exec_script(
            pool,
            &format!(
                "create policy documents_read on lab_app.documents for select to authenticated
                   using (tenant_uid in ({accounts}))"
            ),
        )
        .await
    }

    fn subject_sql(&self, user: Option<&str>) -> String {
        let c = user.map(claims).unwrap_or_default();
        format!("select set_config('request.jwt.claims', {}, true)", sql_literal(&c))
    }

    fn escalation_probes(&self, w: &World) -> Vec<Probe> {
        let t = w.tenants.first().map(|t| uuid_for("tenant", t)).unwrap_or_default();
        let alice = uuid_for("user", "alice");
        vec![
            Probe {
                title: "Add yourself to another team account".into(),
                sql: format!("insert into basejump.account_user (user_id, account_id, account_role) values (auth.uid(), '{t}', 'owner')"),
                gate: true,
            },
            Probe {
                title: "Promote yourself with update_account_user_role".into(),
                sql: format!("select public.update_account_user_role('{t}', auth.uid(), 'owner', false)"),
                gate: true,
            },
            Probe {
                title: "Take over the primary owner of a team account".into(),
                sql: format!("update basejump.accounts set primary_owner_user_id = auth.uid() where id = '{t}'"),
                gate: true,
            },
            Probe {
                title: "Remove another member from a team account".into(),
                sql: format!("delete from basejump.account_user where user_id = '{alice}' and account_id = '{t}'"),
                gate: true,
            },
            Probe {
                title: "Read another team's membership list".into(),
                sql: format!("select 1 from basejump.account_user where account_id = '{t}'"),
                gate: false,
            },
        ]
    }

    fn schemas(&self) -> Vec<&'static str> {
        vec!["basejump", "public"]
    }
}

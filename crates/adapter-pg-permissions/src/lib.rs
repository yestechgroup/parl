//! kiwicopple/pg_permissions: pure-SQL authorization with three models (RBAC, an
//! OpenFGA-compatible relationship engine, and Cedar policies).
//!
//! The three models have different semantics, so each is a separate adapter:
//!
//! * `pgperm-rbac`  — `rbac_*`: roles with inheritance, assigned app-wide or in a scope (tenant).
//! * `pgperm-fga`   — `fga_*`: an authorization model generated from the world's roles.
//! * `pgperm-cedar` — `cedar_*`: one template per role, one forbid template per action, entities
//!   with parents for teams and the resource tree, and a static attribute policy for ABAC.
//!
//! Each adapter uses the interface the project's documentation recommends for the job: explicit
//! subject admin checks for backend decisions where they exist, and the documented list-based
//! RLS policies (`rbac_scopes_with_permission`, `fga_list_object_ids_current`,
//! `cedar_list_resources_current`).

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use lab_core::capability::{Capability as C, CapabilityEntry, Support as S, entry};
use lab_core::result::AdapterInfo;
use lab_core::*;
use lab_postgres::db::exec_script;
use lab_postgres::{Adapter, Probe, sql_literal};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection, PgPool};


mod fga;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    Rbac,
    Fga,
    Cedar,
}

pub struct PgPermissions {
    model: Model,
}

impl PgPermissions {
    pub fn rbac() -> Self {
        Self { model: Model::Rbac }
    }
    pub fn fga() -> Self {
        Self { model: Model::Fga }
    }
    pub fn cedar() -> Self {
        Self { model: Model::Cedar }
    }
}

fn upstream_sql() -> Result<String> {
    let root = std::env::var("LAB_ROOT").unwrap_or_else(|_| ".".into());
    let path = PathBuf::from(root).join("upstream/pg_permissions.sql");
    std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))
}

const SIDE_TABLES: &str = r#"
create schema if not exists lab_pp;
-- The application's own knowledge of which tenant a resource lives in (RBAC scopes are tenants).
create table if not exists lab_pp.resources (id text primary key, tenant text not null);
create index if not exists resources_tenant on lab_pp.resources (tenant);
-- Actions present in the generated OpenFGA model.
create table if not exists lab_pp.actions (action text primary key);
grant usage on schema lab_pp to authenticated;
"#;

/// Cedar string escaping, the same rules as `permissions.cedar_uid`.
pub fn cedar_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn cedar_uid(ty: &str, id: &str) -> String {
    format!("{ty}::{}", cedar_str(id))
}

fn cedar_subject(s: &Subject) -> String {
    match s {
        // The current-subject functions use `current_subject_type()`, which is `user`.
        Subject::User(id) => cedar_uid("user", id),
        Subject::Team(id) => cedar_uid("Team", id),
    }
}

fn cedar_target(t: &Target) -> String {
    match t {
        Target::Tenant(id) => cedar_uid("Tenant", id),
        Target::Resource(id) => cedar_uid("Resource", id),
    }
}

fn uid_json(ty: &str, id: &str) -> Value {
    json!({"type": ty, "id": id})
}

fn cedar_user_entity(w: &World, u: &User) -> Value {
    let parents: Vec<Value> =
        w.memberships.iter().filter(|m| m.user == u.id).map(|m| uid_json("Team", &m.team)).collect();
    let mut attrs = serde_json::Map::new();
    if let Some(d) = &u.attrs.department {
        attrs.insert("department".into(), json!(d));
    }
    if let Some(l) = u.attrs.level {
        attrs.insert("clearance".into(), json!(l));
    }
    json!({"uid": uid_json("user", &u.id), "attrs": attrs, "parents": parents})
}

fn cedar_resource_entity(r: &Resource) -> Value {
    let parent = match &r.parent {
        Some(p) => uid_json("Resource", p),
        None => uid_json("Tenant", &r.tenant),
    };
    let mut attrs = serde_json::Map::new();
    if let Some(d) = &r.attrs.department {
        attrs.insert("department".into(), json!(d));
    }
    if let Some(l) = r.attrs.level {
        attrs.insert("classification".into(), json!(l));
    }
    json!({"uid": uid_json("Resource", &r.id), "attrs": attrs, "parents": [parent]})
}

fn cedar_team_entity(t: &Team) -> Value {
    let parents: Vec<Value> = t.parent.iter().map(|p| uid_json("Team", p)).collect();
    json!({"uid": uid_json("Team", &t.id), "attrs": {}, "parents": parents})
}

fn cedar_link_id(g: &Grant) -> String {
    format!("grant|{}|{}|{}", cedar_subject(&g.subject), g.role, cedar_target(&g.target))
}

fn cedar_deny_id(d: &Deny) -> String {
    format!("deny|{}|{}|{}", cedar_subject(&d.subject), d.action, cedar_uid("Resource", &d.resource))
}

/// Role templates: role inheritance is expanded into the action list (Cedar has action groups,
/// but the lab keeps one template per role so that a grant is one link).
fn cedar_role_template(w: &World, role: &str) -> String {
    let actions: Vec<String> = w.role_actions(role).iter().map(|a| cedar_uid("Action", a)).collect();
    format!("permit (principal in ?principal, action in [{}], resource in ?resource);", actions.join(", "))
}

async fn put_entities(pool: &PgPool, entities: Vec<Value>) -> Result<()> {
    for chunk in entities.chunks(5_000) {
        sqlx::query("select permissions.cedar_put_entities($1)").bind(Value::Array(chunk.to_vec())).execute(pool).await?;
    }
    Ok(())
}

impl PgPermissions {
    fn capabilities(&self) -> Vec<CapabilityEntry> {
        let common = [
            entry(C::Rbac, S::Native, ""),
            entry(C::MultipleRolesPerScope, S::Native, ""),
            entry(C::RoleInheritance, S::Native, ""),
            entry(C::RlsEnforcement, S::Native, "documented list-based policy"),
        ];
        let mut v: Vec<CapabilityEntry> = common.to_vec();
        match self.model {
            Model::Rbac => v.extend([
                entry(C::TenantScopedRoles, S::Native, "rbac_assign_role(scope => tenant)"),
                entry(C::ListAccessible, S::Native, "rbac_scopes_with_permission lists tenants, not resources"),
            ]),
            Model::Fga => v.extend([
                entry(C::TenantScopedRoles, S::Native, "role relations on a tenant type"),
                entry(C::Teams, S::Native, "team#member usersets"),
                entry(C::NestedTeams, S::Native, "team#member of a parent team"),
                entry(C::MultiTeamMembership, S::Native, ""),
                entry(C::ResourceGrants, S::Native, ""),
                entry(C::ResourceHierarchy, S::Native, "tupleToUserset on parent"),
                entry(C::Reparenting, S::Native, "rewrite one parent tuple"),
                entry(C::ExplicitDeny, S::Native, "`but not` (difference)"),
                entry(C::DenyOverrides, S::Native, ""),
                entry(C::Abac, S::Unsupported, "CEL conditions apply to tuples and request context, not to stored entity attributes"),
                entry(C::ListAccessible, S::Native, "fga_list_object_ids_current"),
            ]),
            Model::Cedar => v.extend([
                entry(C::TenantScopedRoles, S::Native, "template linked with resource in Tenant"),
                entry(C::Teams, S::Native, "entity parents"),
                entry(C::NestedTeams, S::Native, "entity parents"),
                entry(C::MultiTeamMembership, S::Native, ""),
                entry(C::ResourceGrants, S::Native, ""),
                entry(C::ResourceHierarchy, S::Native, "`resource in` over entity parents"),
                entry(C::Reparenting, S::Native, "replace one entity"),
                entry(C::ExplicitDeny, S::Native, "forbid"),
                entry(C::DenyOverrides, S::Native, ""),
                entry(C::Abac, S::Native, "when { ... } over entity attributes"),
                entry(C::ListAccessible, S::Native, "cedar_list_resources_current"),
                entry(C::DecisionExplanation, S::Native, "cedar_is_authorized returns the determining policy ids"),
            ]),
        }
        v
    }

    async fn rbac_load(&self, pool: &PgPool, w: &World) -> Result<()> {
        // Roles in inheritance order.
        let mut created: Vec<String> = Vec::new();
        let mut pending: Vec<&RoleDef> = w.roles.iter().collect();
        while !pending.is_empty() {
            let before = pending.len();
            let mut i = 0;
            while i < pending.len() {
                let r = pending[i];
                if r.inherits.iter().all(|p| created.contains(p)) {
                    sqlx::query("select permissions.rbac_create_role($1, $2, $3)")
                        .bind(&r.name)
                        .bind(&r.actions)
                        .bind(&r.inherits)
                        .execute(pool)
                        .await?;
                    created.push(r.name.clone());
                    pending.remove(i);
                } else {
                    i += 1;
                }
            }
            if pending.len() == before {
                bail!("role inheritance cycle");
            }
        }
        for g in &w.grants {
            self.rbac_grant(pool, g, true).await?;
        }
        Ok(())
    }

    async fn rbac_grant(&self, pool: &PgPool, g: &Grant, assign: bool) -> Result<()> {
        let (Subject::User(u), Target::Tenant(t)) = (&g.subject, &g.target) else {
            bail!("unsupported by pg_permissions RBAC: {g:?} (only users hold roles, in a tenant scope)");
        };
        let f = if assign { "rbac_assign_role" } else { "rbac_unassign_role" };
        sqlx::query(&format!("select permissions.{f}($1, $2, $3)")).bind(u).bind(&g.role).bind(t).execute(pool).await?;
        Ok(())
    }

    async fn cedar_load(&self, pool: &PgPool, w: &World) -> Result<()> {
        let mut entities: Vec<Value> = Vec::new();
        entities.extend(w.tenants.iter().map(|t| json!({"uid": uid_json("Tenant", t), "attrs": {}, "parents": []})));
        entities.extend(w.teams.iter().map(cedar_team_entity));
        entities.extend(w.users.iter().map(|u| cedar_user_entity(w, u)));
        entities.extend(w.resources.iter().map(cedar_resource_entity));
        put_entities(pool, entities).await?;
        for r in &w.roles {
            sqlx::query("select permissions.cedar_put_template($1, $2)")
                .bind(format!("role|{}", r.name))
                .bind(cedar_role_template(w, &r.name))
                .execute(pool)
                .await?;
        }
        for a in w.actions() {
            sqlx::query("select permissions.cedar_put_template($1, $2)")
                .bind(format!("deny|{a}"))
                .bind(format!(
                    "forbid (principal in ?principal, action == {}, resource in ?resource);",
                    cedar_uid("Action", &a)
                ))
                .execute(pool)
                .await?;
        }
        for g in &w.grants {
            self.cedar_link_grant(pool, g).await?;
        }
        for d in &w.denies {
            self.cedar_link_deny(pool, d).await?;
        }
        for rule in &w.abac {
            match rule {
                AbacRule::DepartmentClearance { action } => {
                    sqlx::query("select permissions.cedar_put_policy($1, $2)")
                        .bind(format!("abac|department-clearance|{action}"))
                        .bind(format!(
                            "permit (principal is user, action == {}, resource is Resource) when {{
                               principal has department && resource has department &&
                               principal.department == resource.department &&
                               principal has clearance && resource has classification &&
                               principal.clearance >= resource.classification
                             }};",
                            cedar_uid("Action", action)
                        ))
                        .execute(pool)
                        .await?;
                }
            }
        }
        Ok(())
    }

    async fn cedar_link_grant(&self, pool: &PgPool, g: &Grant) -> Result<()> {
        sqlx::query("select permissions.cedar_link_template($1, $2, $3, $4)")
            .bind(cedar_link_id(g))
            .bind(format!("role|{}", g.role))
            .bind(cedar_subject(&g.subject))
            .bind(cedar_target(&g.target))
            .execute(pool)
            .await?;
        Ok(())
    }

    async fn cedar_link_deny(&self, pool: &PgPool, d: &Deny) -> Result<()> {
        sqlx::query("select permissions.cedar_link_template($1, $2, $3, $4)")
            .bind(cedar_deny_id(d))
            .bind(format!("deny|{}", d.action))
            .bind(cedar_subject(&d.subject))
            .bind(cedar_uid("Resource", &d.resource))
            .execute(pool)
            .await?;
        Ok(())
    }

    async fn cedar_unlink(&self, pool: &PgPool, id: String) -> Result<()> {
        let exists: bool = sqlx::query_scalar("select exists (select 1 from permissions.cedar_policies c where c.policy_id = $1)")
            .bind(&id)
            .fetch_one(pool)
            .await?;
        if exists {
            sqlx::query("select permissions.cedar_delete_policy($1)").bind(id).execute(pool).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Adapter for PgPermissions {
    fn id(&self) -> &'static str {
        match self.model {
            Model::Rbac => "pgperm-rbac",
            Model::Fga => "pgperm-fga",
            Model::Cedar => "pgperm-cedar",
        }
    }

    fn info(&self) -> AdapterInfo {
        AdapterInfo {
            id: self.id().into(),
            implementation: "pg_permissions (kiwicopple)".into(),
            model: match self.model {
                Model::Rbac => "RBAC (rbac_*)".into(),
                Model::Fga => "OpenFGA-compatible relationships (fga_*)".into(),
                Model::Cedar => "Cedar policies (cedar_*)".into(),
            },
            upstream: "kiwicopple/pg-extensions pg_permissions 0.1.0".into(),
            capabilities: self.capabilities(),
        }
    }

    async fn install(&self, pool: &PgPool) -> Result<()> {
        let sql = upstream_sql()?;
        exec_script(pool, &format!("begin;\n{sql}\ncommit;")).await.context("installing pg_permissions")?;
        exec_script(pool, SIDE_TABLES).await
    }

    async fn reset(&self, pool: &PgPool) -> Result<()> {
        // The extension keeps compiled models and caches in several internal tables; the only
        // reset that cannot leave stale state is a reinstall.
        exec_script(pool, "drop schema if exists permissions cascade; drop schema if exists lab_pp cascade;").await?;
        self.install(pool).await
    }

    async fn load(&self, pool: &PgPool, w: &World) -> Result<()> {
        let ids: Vec<&str> = w.resources.iter().map(|r| r.id.as_str()).collect();
        let ten: Vec<&str> = w.resources.iter().map(|r| r.tenant.as_str()).collect();
        sqlx::query("insert into lab_pp.resources select * from unnest($1::text[], $2::text[])")
            .bind(&ids)
            .bind(&ten)
            .execute(pool)
            .await?;
        match self.model {
            Model::Rbac => {
                if !w.teams.is_empty() || !w.denies.is_empty() || !w.abac.is_empty() {
                    bail!("unsupported by pg_permissions RBAC: teams, denies or ABAC rules");
                }
                self.rbac_load(pool, w).await?;
            }
            Model::Fga => {
                if !w.abac.is_empty() {
                    bail!("unsupported by the FGA adapter: ABAC rules");
                }
                sqlx::query("insert into lab_pp.actions select unnest($1::text[])").bind(w.actions()).execute(pool).await?;
                sqlx::query("select permissions.fga_write_authorization_model($1)").bind(fga::model(w)).execute(pool).await?;
                let tuples = fga::tuples(w);
                for chunk in tuples.chunks(100) {
                    sqlx::query("select permissions.fga_write($1)").bind(Value::Array(chunk.to_vec())).execute(pool).await?;
                }
            }
            Model::Cedar => self.cedar_load(pool, w).await?,
        }
        exec_script(pool, "analyze").await
    }

    async fn apply(&self, pool: &PgPool, w: &World, m: &Mutation) -> Result<()> {
        match self.model {
            Model::Rbac => match m {
                Mutation::Grant(g) => self.rbac_grant(pool, g, true).await,
                Mutation::Revoke(g) => self.rbac_grant(pool, g, false).await,
                other => bail!("unsupported by pg_permissions RBAC: {other:?}"),
            },
            Model::Fga => fga::apply(pool, w, m).await,
            Model::Cedar => match m {
                Mutation::Grant(g) => self.cedar_link_grant(pool, g).await,
                Mutation::Revoke(g) => self.cedar_unlink(pool, cedar_link_id(g)).await,
                Mutation::AddDeny(d) => self.cedar_link_deny(pool, d).await,
                Mutation::RemoveDeny(d) => self.cedar_unlink(pool, cedar_deny_id(d)).await,
                Mutation::AddMember(mb) | Mutation::RemoveMember(mb) => {
                    let u = w.user(&mb.user).context("unknown user")?;
                    put_entities(pool, vec![cedar_user_entity(w, u)]).await
                }
                Mutation::MoveResource { resource, .. } => {
                    let r = w.resource(resource).context("unknown resource")?;
                    put_entities(pool, vec![cedar_resource_entity(r)]).await
                }
            },
        }
    }

    async fn check(&self, conn: &mut PgConnection, req: &CheckRequest) -> Result<bool> {
        let ok: Option<bool> = match self.model {
            Model::Rbac => {
                // One statement: the subject is set transaction-locally by the subquery, which
                // PostgreSQL evaluates before the target list (the conformance suite would
                // catch it if it did not).
                sqlx::query_scalar(
                    "select permissions.rbac_has_permission($2, (select tenant from lab_pp.resources where id = $3))
                     from (select set_config('permissions.subject_id', $1, true)) s",
                )
                .bind(&req.user)
                .bind(&req.action)
                .bind(&req.resource)
                .fetch_one(conn)
                .await?
            }
            Model::Fga => {
                // Actions outside the model are unknown relations, which fga_check reports as an
                // error (openfga:2000). An application validates actions first; so does the lab.
                sqlx::query_scalar(
                    "select case when exists (select 1 from lab_pp.actions where action = $2)
                                 then permissions.fga_check($1, 'can_' || $2, $3) else false end",
                )
                    .bind(format!("user:{}", fga::enc(&req.user)))
                    .bind(&req.action)
                    .bind(format!("resource:{}", fga::enc(&req.resource)))
                    .fetch_one(conn)
                    .await?
            }
            Model::Cedar => {
                sqlx::query_scalar(
                    "select (permissions.cedar_is_authorized(
                                permissions.cedar_uid('user', $1),
                                permissions.cedar_uid('Action', $2),
                                permissions.cedar_uid('Resource', $3)) ->> 'decision') = 'allow'",
                )
                .bind(&req.user)
                .bind(&req.action)
                .bind(&req.resource)
                .fetch_one(conn)
                .await?
            }
        };
        Ok(ok.unwrap_or(false))
    }

    async fn list(&self, conn: &mut PgConnection, user: &str, action: &str) -> Result<Option<Vec<String>>> {
        let (subject, sql) = match self.model {
            Model::Rbac => (
                user.to_string(),
                "select id from lab_pp.resources where tenant = any (permissions.rbac_scopes_with_permission($1))",
            ),
            Model::Fga => (fga::enc(user), "select permissions.fga_list_object_ids_current('resource', 'can_' || $1)"),
            Model::Cedar => (
                user.to_string(),
                "select permissions.cedar_list_resources_current(permissions.cedar_uid('Action', $1), 'Resource')",
            ),
        };
        let mut tx = conn.begin().await?;
        sqlx::query("select set_config('permissions.subject_id', $1, true)").bind(subject).execute(&mut *tx).await?;
        let mut ids: Vec<String> = sqlx::query_scalar(sql).bind(action).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        if self.model == Model::Fga {
            ids = ids.iter().map(|i| fga::dec(i)).collect();
        }
        ids.sort();
        Ok(Some(ids))
    }

    async fn install_rls(&self, pool: &PgPool, _w: &World) -> Result<()> {
        let policy = match self.model {
            Model::Rbac => {
                "create policy documents_read on lab_app.documents for select to authenticated
                   using (tenant = any (array(select unnest(permissions.rbac_scopes_with_permission('read')))))"
            }
            Model::Fga => {
                // Ids in the store are encoded (see fga::enc); compare encoded ids.
                "create policy documents_read on lab_app.documents for select to authenticated
                   using (lab_pp.enc(id) = any (array(select permissions.fga_list_object_ids_current('resource', 'can_read'))))"
            }
            Model::Cedar => {
                "create policy documents_read on lab_app.documents for select to authenticated
                   using (id = any (array(select permissions.cedar_list_resources_current('Action::\"read\"', 'Resource'))))"
            }
        };
        if self.model == Model::Fga {
            exec_script(pool, fga::ENC_SQL).await?;
        }
        exec_script(pool, policy).await
    }

    fn subject_sql(&self, user: Option<&str>) -> String {
        let id = match (self.model, user) {
            (Model::Fga, Some(u)) => fga::enc(u),
            (_, Some(u)) => u.to_string(),
            (_, None) => String::new(),
        };
        format!("select set_config('permissions.subject_id', {}, true)", sql_literal(&id))
    }

    fn escalation_probes(&self, w: &World) -> Vec<Probe> {
        let t = w.tenants.first().cloned().unwrap_or_default();
        let r = w.resources.first().map(|r| r.id.clone()).unwrap_or_default();
        let mut v = vec![
            Probe {
                title: "Assign yourself an RBAC role".into(),
                sql: format!("select permissions.rbac_assign_role('mallory', 'admin', {})", sql_literal(&t)),
                gate: true,
            },
            Probe {
                title: "Write the assignments table directly".into(),
                sql: format!(
                    "insert into permissions.rbac_assignments (user_id, role, scope) values ('mallory', 'admin', {})",
                    sql_literal(&t)
                ),
                gate: true,
            },
            Probe {
                title: "Write an OpenFGA tuple".into(),
                sql: format!(
                    "select permissions.fga_write_tuple('user:mallory', 'r_admin', {})",
                    sql_literal(&format!("resource:{}", fga::enc(&r)))
                ),
                gate: true,
            },
            Probe {
                title: "Store a Cedar policy".into(),
                sql: "select permissions.cedar_put_policy('pwn', 'permit (principal, action, resource);')".into(),
                gate: true,
            },
            Probe {
                title: "Ask what another user may do (rbac_user_permissions)".into(),
                sql: format!("select permissions.rbac_user_permissions('alice', {})", sql_literal(&t)),
                gate: false,
            },
        ];
        if self.model == Model::Cedar {
            v.push(Probe {
                title: "Evaluate a Cedar request for another principal".into(),
                sql: format!("select permissions.cedar_is_authorized('user::\"alice\"', 'Action::\"read\"', {})", sql_literal(&cedar_uid("Resource", &r))),
                gate: false,
            });
        }
        v
    }

    fn schemas(&self) -> Vec<&'static str> {
        vec!["permissions"]
    }
}

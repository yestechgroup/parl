//! cedar_pg: the lab's own native Cedar extension (`extensions/cedar_pg`, Rust and pgrx, built
//! on the official `cedar-policy` crate).
//!
//! The mapping is deliberately the same as the `pgperm-cedar` adapter, so the two differ only in
//! the engine: pg_permissions evaluates Cedar in PL/pgSQL, cedar_pg evaluates it with the Cedar
//! reference implementation inside the backend.
//!
//! * Entities: `Tenant`, `Team` (parent team), `User` (parents are teams), `Resource` (parent
//!   resource, or the tenant at the root). User attributes `department` and `clearance`, resource
//!   attributes `department` and `classification`.
//! * One template per role, `permit (principal in ?principal, action in [...], resource in
//!   ?resource)`, with role inheritance expanded into the action list. A grant is one link.
//! * One forbid template per action. A deny is one link.
//! * ABAC: one static policy per rule.
//! * Checks: `cedar.authorize`. Listing and RLS: `cedar.list_resources[_current]`.
//!
//! The extension must be installed in the server (`cargo pgrx install` in extensions/cedar_pg, or
//! the image in docker/postgres-cedar-pg.Dockerfile).

use anyhow::{Context, Result};
use async_trait::async_trait;
use lab_core::capability::{Capability as C, Support as S, entry};
use lab_core::result::AdapterInfo;
use lab_core::*;
use lab_postgres::db::exec_script;
use lab_postgres::{Adapter, Probe, sql_literal};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};

pub struct CedarPg;

/// Cedar string literal. Only used to build uids for the session setting and probes; data is
/// written with ids as JSON or through `cedar.uid`, which escape server-side.
fn cedar_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn uid(ty: &str, id: &str) -> String {
    format!("{ty}::{}", cedar_str(id))
}

fn uid_json(ty: &str, id: &str) -> Value {
    json!({"type": ty, "id": id})
}

fn subject_type(s: &Subject) -> &'static str {
    match s {
        Subject::User(_) => "User",
        Subject::Team(_) => "Team",
    }
}

fn target_type(t: &Target) -> &'static str {
    match t {
        Target::Tenant(_) => "Tenant",
        Target::Resource(_) => "Resource",
    }
}

fn user_entity(w: &World, u: &User) -> Value {
    let parents: Vec<Value> = w.memberships.iter().filter(|m| m.user == u.id).map(|m| uid_json("Team", &m.team)).collect();
    let mut attrs = serde_json::Map::new();
    if let Some(d) = &u.attrs.department {
        attrs.insert("department".into(), json!(d));
    }
    if let Some(l) = u.attrs.level {
        attrs.insert("clearance".into(), json!(l));
    }
    json!({"uid": uid_json("User", &u.id), "attrs": attrs, "parents": parents})
}

fn resource_entity(r: &Resource) -> Value {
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

fn team_entity(t: &Team) -> Value {
    let parents: Vec<Value> = t.parent.iter().map(|p| uid_json("Team", p)).collect();
    json!({"uid": uid_json("Team", &t.id), "attrs": {}, "parents": parents})
}

fn grant_link_id(g: &Grant) -> String {
    format!("grant|{}|{}|{}|{}|{}", subject_type(&g.subject), g.subject.id(), g.role, target_type(&g.target), g.target.id())
}

fn deny_link_id(d: &Deny) -> String {
    format!("deny|{}|{}|{}|{}", subject_type(&d.subject), d.subject.id(), d.action, d.resource)
}

fn role_template(w: &World, role: &str) -> String {
    let actions: Vec<String> = w.role_actions(role).iter().map(|a| uid("Action", a)).collect();
    format!("permit (principal in ?principal, action in [{}], resource in ?resource);", actions.join(", "))
}

fn deny_template(action: &str) -> String {
    format!("forbid (principal in ?principal, action == {}, resource in ?resource);", uid("Action", action))
}

async fn put_entities(pool: &PgPool, entities: Vec<Value>) -> Result<()> {
    for chunk in entities.chunks(5_000) {
        sqlx::query("select cedar.put_entities($1)").bind(Value::Array(chunk.to_vec())).execute(pool).await?;
    }
    Ok(())
}

/// Bulk-insert template links; uids are built server-side by `cedar.uid`.
#[derive(Default)]
struct Links {
    id: Vec<String>,
    template: Vec<String>,
    p_type: Vec<&'static str>,
    p_id: Vec<String>,
    r_type: Vec<&'static str>,
    r_id: Vec<String>,
}

impl Links {
    async fn insert(self, pool: &PgPool) -> Result<()> {
        let n = self.id.len();
        for start in (0..n).step_by(5_000) {
            let end = (start + 5_000).min(n);
            sqlx::query(
                "insert into cedar.links (id, template_id, principal, resource)
                 select id, tpl, cedar.uid(pt, pid), cedar.uid(rt, rid)
                 from unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[])
                      as t(id, tpl, pt, pid, rt, rid)
                 on conflict (id) do nothing",
            )
            .bind(&self.id[start..end])
            .bind(&self.template[start..end])
            .bind(&self.p_type[start..end])
            .bind(&self.p_id[start..end])
            .bind(&self.r_type[start..end])
            .bind(&self.r_id[start..end])
            .execute(pool)
            .await?;
        }
        Ok(())
    }
}

async fn link_grant(pool: &PgPool, g: &Grant) -> Result<()> {
    sqlx::query("select cedar.link($1, $2, cedar.uid($3, $4), cedar.uid($5, $6))")
        .bind(grant_link_id(g))
        .bind(format!("role|{}", g.role))
        .bind(subject_type(&g.subject))
        .bind(g.subject.id())
        .bind(target_type(&g.target))
        .bind(g.target.id())
        .execute(pool)
        .await?;
    Ok(())
}

async fn link_deny(pool: &PgPool, d: &Deny) -> Result<()> {
    // Deny templates exist for every action of the loaded world; a deny on a new action needs one.
    sqlx::query("insert into cedar.policies (id, policy) values ($1, $2::cedar.cedar_policy) on conflict (id) do nothing")
        .bind(format!("deny|{}", d.action))
        .bind(deny_template(&d.action))
        .execute(pool)
        .await?;
    sqlx::query("select cedar.link($1, $2, cedar.uid($3, $4), cedar.uid('Resource', $5))")
        .bind(deny_link_id(d))
        .bind(format!("deny|{}", d.action))
        .bind(subject_type(&d.subject))
        .bind(d.subject.id())
        .bind(&d.resource)
        .execute(pool)
        .await?;
    Ok(())
}

async fn unlink(pool: &PgPool, id: String) -> Result<()> {
    sqlx::query("select cedar.unlink($1)").bind(id).execute(pool).await?;
    Ok(())
}

#[async_trait]
impl Adapter for CedarPg {
    fn id(&self) -> &'static str {
        "cedar-pg"
    }

    fn info(&self) -> AdapterInfo {
        AdapterInfo {
            id: self.id().into(),
            implementation: "cedar_pg (this repository, Rust/pgrx)".into(),
            model: "Cedar policies evaluated by the cedar-policy crate in-process".into(),
            upstream: "extensions/cedar_pg 0.2.0, cedar-policy 4.15.0, pgrx 0.19.5".into(),
            capabilities: vec![
                entry(C::Rbac, S::Native, ""),
                entry(C::MultipleRolesPerScope, S::Native, ""),
                entry(C::RoleInheritance, S::Native, "expanded into each role template's action list"),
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
                entry(C::ListAccessible, S::Native, "cedar.list_resources"),
                entry(C::RlsEnforcement, S::Native, "list-based policy with cedar.list_resources_current"),
                entry(C::DecisionExplanation, S::Native, "cedar.is_authorized returns the determining policy ids"),
            ],
        }
    }

    async fn install(&self, pool: &PgPool) -> Result<()> {
        exec_script(pool, "create extension if not exists cedar_pg")
            .await
            .context("creating extension cedar_pg; build and install it first (see extensions/cedar_pg/README.md)")
    }

    async fn reset(&self, pool: &PgPool) -> Result<()> {
        exec_script(pool, "truncate cedar.links, cedar.policies, cedar.entity_parents, cedar.entities").await
    }

    async fn load(&self, pool: &PgPool, w: &World) -> Result<()> {
        let mut entities: Vec<Value> = Vec::new();
        entities.extend(w.tenants.iter().map(|t| json!({"uid": uid_json("Tenant", t), "attrs": {}, "parents": []})));
        entities.extend(w.teams.iter().map(team_entity));
        entities.extend(w.users.iter().map(|u| user_entity(w, u)));
        entities.extend(w.resources.iter().map(resource_entity));
        put_entities(pool, entities).await?;

        let mut ids = Vec::new();
        let mut sources = Vec::new();
        for r in &w.roles {
            ids.push(format!("role|{}", r.name));
            sources.push(role_template(w, &r.name));
        }
        for a in w.actions() {
            ids.push(format!("deny|{a}"));
            sources.push(deny_template(&a));
        }
        for rule in &w.abac {
            match rule {
                AbacRule::DepartmentClearance { action } => {
                    ids.push(format!("abac|department-clearance|{action}"));
                    sources.push(format!(
                        "permit (principal is User, action == {}, resource is Resource) when {{
                           principal has department && resource has department &&
                           principal.department == resource.department &&
                           principal has clearance && resource has classification &&
                           principal.clearance >= resource.classification
                         }};",
                        uid("Action", action)
                    ));
                }
            }
        }
        sqlx::query(
            "insert into cedar.policies (id, policy)
             select id, src::cedar.cedar_policy from unnest($1::text[], $2::text[]) as t(id, src)",
        )
        .bind(&ids)
        .bind(&sources)
        .execute(pool)
        .await?;

        let mut links = Links::default();
        for g in &w.grants {
            links.id.push(grant_link_id(g));
            links.template.push(format!("role|{}", g.role));
            links.p_type.push(subject_type(&g.subject));
            links.p_id.push(g.subject.id().to_string());
            links.r_type.push(target_type(&g.target));
            links.r_id.push(g.target.id().to_string());
        }
        for d in &w.denies {
            links.id.push(deny_link_id(d));
            links.template.push(format!("deny|{}", d.action));
            links.p_type.push(subject_type(&d.subject));
            links.p_id.push(d.subject.id().to_string());
            links.r_type.push("Resource");
            links.r_id.push(d.resource.clone());
        }
        links.insert(pool).await?;
        exec_script(pool, "analyze").await
    }

    async fn apply(&self, pool: &PgPool, w: &World, m: &Mutation) -> Result<()> {
        match m {
            Mutation::Grant(g) => link_grant(pool, g).await,
            Mutation::Revoke(g) => unlink(pool, grant_link_id(g)).await,
            Mutation::AddDeny(d) => link_deny(pool, d).await,
            Mutation::RemoveDeny(d) => unlink(pool, deny_link_id(d)).await,
            Mutation::AddMember(mb) | Mutation::RemoveMember(mb) => {
                let u = w.user(&mb.user).context("unknown user")?;
                put_entities(pool, vec![user_entity(w, u)]).await
            }
            Mutation::MoveResource { resource, .. } => {
                let r = w.resource(resource).context("unknown resource")?;
                put_entities(pool, vec![resource_entity(r)]).await
            }
        }
    }

    async fn check(&self, conn: &mut PgConnection, req: &CheckRequest) -> Result<bool> {
        let ok: Option<bool> = sqlx::query_scalar(
            "select cedar.authorize(cedar.uid('User', $1), cedar.uid('Action', $2), cedar.uid('Resource', $3))",
        )
        .bind(&req.user)
        .bind(&req.action)
        .bind(&req.resource)
        .fetch_one(conn)
        .await?;
        Ok(ok.unwrap_or(false))
    }

    async fn list(&self, conn: &mut PgConnection, user: &str, action: &str) -> Result<Option<Vec<String>>> {
        let mut ids: Vec<String> = sqlx::query_scalar(
            "select cedar.list_resources(cedar.uid('User', $1), cedar.uid('Action', $2), 'Resource')",
        )
        .bind(user)
        .bind(action)
        .fetch_all(conn)
        .await?;
        ids.sort();
        Ok(Some(ids))
    }

    async fn install_rls(&self, pool: &PgPool, _w: &World) -> Result<()> {
        exec_script(
            pool,
            "create policy documents_read on lab_app.documents for select to authenticated
               using (id = any (array(select cedar.list_resources_current('Action::\"read\"', 'Resource'))))",
        )
        .await
    }

    fn subject_sql(&self, user: Option<&str>) -> String {
        let principal = user.map(|u| uid("User", u)).unwrap_or_default();
        format!("select set_config('cedar.principal', {}, true)", sql_literal(&principal))
    }

    fn escalation_probes(&self, w: &World) -> Vec<Probe> {
        let t = w.tenants.first().cloned().unwrap_or_default();
        let r = w.resources.first().map(|r| r.id.clone()).unwrap_or_default();
        let u = w.users.first().map(|u| u.id.clone()).unwrap_or_default();
        let tenant = sql_literal(&uid("Tenant", &t));
        vec![
            Probe {
                title: "Store a permit-all Cedar policy".into(),
                sql: "insert into cedar.policies (id, policy) values ('pwn', 'permit (principal, action, resource);')".into(),
                gate: true,
            },
            Probe {
                title: "Store a policy through cedar.put_policy".into(),
                sql: "select cedar.put_policy('pwn', 'permit (principal, action, resource);')".into(),
                gate: true,
            },
            Probe {
                title: "Link the admin template to yourself".into(),
                sql: format!("select cedar.link('pwn', 'role|admin', 'User::\"mallory\"', {tenant})"),
                gate: true,
            },
            Probe {
                title: "Write a template link directly".into(),
                sql: format!(
                    "insert into cedar.links (id, template_id, principal, resource) values ('pwn', 'role|admin', 'User::\"mallory\"', {tenant})"
                ),
                gate: true,
            },
            Probe {
                title: "Make yourself a member of a team (entity parents)".into(),
                sql: "select cedar.put_entities('[{\"uid\": {\"type\": \"User\", \"id\": \"mallory\"}, \"attrs\": {}, \"parents\": [{\"type\": \"Team\", \"id\": \"t0\"}]}]')".into(),
                gate: true,
            },
            Probe {
                title: "Disable another policy".into(),
                sql: "update cedar.policies set enabled = false".into(),
                gate: true,
            },
            Probe {
                title: "Switch off schema enforcement (cedar.schemas.active)".into(),
                sql: "update cedar.schemas set active = false".into(),
                gate: true,
            },
            Probe {
                title: "Switch off schema enforcement (cedar.deactivate_schema)".into(),
                sql: "select cedar.deactivate_schema()".into(),
                gate: true,
            },
            Probe {
                title: "Evaluate a Cedar request for another principal (cedar.is_authorized)".into(),
                sql: format!(
                    "select cedar.is_authorized({}, 'Action::\"read\"', {})",
                    sql_literal(&uid("User", &u)),
                    sql_literal(&uid("Resource", &r))
                ),
                gate: false,
            },
            Probe {
                title: "List another principal's resources (cedar.list_resources)".into(),
                sql: format!("select cedar.list_resources({}, 'Action::\"read\"', 'Resource')", sql_literal(&uid("User", &u))),
                gate: false,
            },
            Probe {
                title: "Read the entity store (attributes of other users)".into(),
                sql: "select * from cedar.entities limit 1".into(),
                gate: false,
            },
        ]
    }

    fn schemas(&self) -> Vec<&'static str> {
        vec!["cedar"]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_escapes_quotes_and_backslashes() {
        assert_eq!(uid("User", r#"a"b\c"#), r#"User::"a\"b\\c""#);
    }

    #[test]
    fn link_ids_distinguish_users_and_teams() {
        let g = |s: Subject| Grant { subject: s, role: "viewer".into(), target: Target::Tenant("t".into()) };
        assert_ne!(grant_link_id(&g(Subject::User("x".into()))), grant_link_id(&g(Subject::Team("x".into()))));
    }
}

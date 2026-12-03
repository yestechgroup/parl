//! Small hand-written worlds shared by scenarios and tests.

use crate::model::*;

pub fn standard_roles() -> Vec<RoleDef> {
    vec![
        RoleDef { name: "viewer".into(), actions: vec!["read".into()], inherits: vec![] },
        RoleDef { name: "editor".into(), actions: vec!["write".into()], inherits: vec!["viewer".into()] },
        RoleDef { name: "admin".into(), actions: vec!["delete".into(), "share".into()], inherits: vec!["editor".into()] },
    ]
}

pub fn user(id: &str) -> User {
    User { id: id.into(), attrs: Attrs::default() }
}

pub fn res(id: &str, tenant: &str, parent: Option<&str>) -> Resource {
    Resource { id: id.into(), kind: "document".into(), tenant: tenant.into(), parent: parent.map(Into::into), attrs: Attrs::default() }
}

pub fn grant_user_tenant(user: &str, role: &str, tenant: &str) -> Grant {
    Grant { subject: Subject::User(user.into()), role: role.into(), target: Target::Tenant(tenant.into()) }
}

pub fn grant_user_res(user: &str, role: &str, resource: &str) -> Grant {
    Grant { subject: Subject::User(user.into()), role: role.into(), target: Target::Resource(resource.into()) }
}

pub fn grant_team_res(team: &str, role: &str, resource: &str) -> Grant {
    Grant { subject: Subject::Team(team.into()), role: role.into(), target: Target::Resource(resource.into()) }
}

pub fn grant_team_tenant(team: &str, role: &str, tenant: &str) -> Grant {
    Grant { subject: Subject::Team(team.into()), role: role.into(), target: Target::Tenant(tenant.into()) }
}

/// Two tenants, three users, tenant-wide roles only.
///
/// * acme: alice (admin), bob (viewer); documents `doc-roadmap`, `doc-plan`
/// * globex: carol (editor); document `doc-budget`
pub fn acme_world() -> World {
    World {
        tenants: vec!["acme".into(), "globex".into()],
        users: vec![user("alice"), user("bob"), user("carol"), user("dave")],
        roles: standard_roles(),
        resources: vec![
            res("doc-roadmap", "acme", None),
            res("doc-plan", "acme", None),
            res("doc-budget", "globex", None),
        ],
        grants: vec![
            grant_user_tenant("alice", "admin", "acme"),
            grant_user_tenant("bob", "viewer", "acme"),
            grant_user_tenant("carol", "editor", "globex"),
        ],
        ..Default::default()
    }
}

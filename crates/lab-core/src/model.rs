//! The implementation-neutral authorization world.
//!
//! A [`World`] is a complete description of who exists, what exists and who was granted what.
//! Scenarios, random conformance cases and benchmark datasets are all worlds. Adapters translate
//! a world into each implementation's own storage; the [`crate::oracle`] answers the same
//! questions in memory so every decision an implementation makes can be checked.
//!
//! The vocabulary is deliberately small:
//!
//! * **Tenants** are the top of every resource tree and the scope of tenant-wide grants.
//! * **Users** are the only principals that make requests.
//! * **Teams** are group principals. A team may have a parent team; members of a child team are
//!   members of the parent (as with OpenFGA `team#member` usersets, Cedar entity parents and
//!   pgho_permissions principal parents).
//! * **Roles** name a set of actions and may inherit other roles (`editor` inherits `viewer`).
//! * **Resources** live in one tenant and may have a parent resource.
//! * **Grants** give a subject (user or team) a role on a tenant or on a resource subtree.
//! * **Denies** take one action away from a subject on a resource subtree.
//! * **ABAC rules** allow an action when user and resource attributes match.

use serde::{Deserialize, Serialize};

pub type Id = String;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attrs {
    /// Department of a user or the owning department of a resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub department: Option<String>,
    /// Clearance of a user, or classification of a resource (higher is more sensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<i64>,
}

impl Attrs {
    pub fn is_empty(&self) -> bool {
        self.department.is_none() && self.level.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: Id,
    #[serde(default, skip_serializing_if = "Attrs::is_empty")]
    pub attrs: Attrs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Team {
    pub id: Id,
    pub tenant: Id,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Id>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Membership {
    pub user: Id,
    pub team: Id,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleDef {
    pub name: String,
    /// Actions this role grants directly.
    pub actions: Vec<String>,
    /// Roles whose actions this role also grants.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inherits: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub id: Id,
    pub kind: String,
    pub tenant: Id,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Id>,
    #[serde(default, skip_serializing_if = "Attrs::is_empty")]
    pub attrs: Attrs,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum Subject {
    User(Id),
    Team(Id),
}

impl Subject {
    pub fn id(&self) -> &str {
        match self {
            Subject::User(id) | Subject::Team(id) => id,
        }
    }
    pub fn is_team(&self) -> bool {
        matches!(self, Subject::Team(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum Target {
    Tenant(Id),
    Resource(Id),
}

impl Target {
    pub fn id(&self) -> &str {
        match self {
            Target::Tenant(id) | Target::Resource(id) => id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Grant {
    pub subject: Subject,
    pub role: String,
    pub target: Target,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Deny {
    pub subject: Subject,
    pub action: String,
    pub resource: Id,
}

/// Attribute rules. Each variant is a fixed, named policy so that every implementation can be
/// asked for exactly the same rule, natively (Cedar) or hand-written (SQL).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum AbacRule {
    /// Allow `action` when the user's department equals the resource's department and the user's
    /// clearance is at least the resource's classification. Missing attributes never match.
    DepartmentClearance { action: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct World {
    pub tenants: Vec<Id>,
    pub users: Vec<User>,
    #[serde(default)]
    pub teams: Vec<Team>,
    #[serde(default)]
    pub memberships: Vec<Membership>,
    pub roles: Vec<RoleDef>,
    pub resources: Vec<Resource>,
    #[serde(default)]
    pub grants: Vec<Grant>,
    #[serde(default)]
    pub denies: Vec<Deny>,
    #[serde(default)]
    pub abac: Vec<AbacRule>,
}

/// One authorization question.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CheckRequest {
    pub user: Id,
    pub action: String,
    pub resource: Id,
}

impl CheckRequest {
    pub fn new(user: impl Into<Id>, action: impl Into<String>, resource: impl Into<Id>) -> Self {
        Self { user: user.into(), action: action.into(), resource: resource.into() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
}

impl From<bool> for Decision {
    fn from(b: bool) -> Self {
        if b { Decision::Allow } else { Decision::Deny }
    }
}

/// A change applied to a loaded world.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Mutation {
    Grant(Grant),
    Revoke(Grant),
    AddMember(Membership),
    RemoveMember(Membership),
    AddDeny(Deny),
    RemoveDeny(Deny),
    /// Move a resource (and its subtree) under another parent in the same tenant, or to the
    /// tenant root when `parent` is `None`.
    MoveResource { resource: Id, parent: Option<Id> },
}

impl World {
    pub fn user(&self, id: &str) -> Option<&User> {
        self.users.iter().find(|u| u.id == id)
    }
    pub fn team(&self, id: &str) -> Option<&Team> {
        self.teams.iter().find(|t| t.id == id)
    }
    pub fn resource(&self, id: &str) -> Option<&Resource> {
        self.resources.iter().find(|r| r.id == id)
    }
    pub fn role(&self, name: &str) -> Option<&RoleDef> {
        self.roles.iter().find(|r| r.name == name)
    }

    /// Every action any role mentions, sorted.
    pub fn actions(&self) -> Vec<String> {
        let mut out: Vec<String> = self.roles.iter().flat_map(|r| r.actions.iter().cloned()).collect();
        for rule in &self.abac {
            match rule {
                AbacRule::DepartmentClearance { action } => out.push(action.clone()),
            }
        }
        for d in &self.denies {
            out.push(d.action.clone());
        }
        out.sort();
        out.dedup();
        out
    }

    /// The actions a role grants, including everything it inherits. Cycles are ignored.
    pub fn role_actions(&self, role: &str) -> Vec<String> {
        let mut seen = vec![role.to_string()];
        let mut stack = vec![role.to_string()];
        let mut actions = Vec::new();
        while let Some(r) = stack.pop() {
            if let Some(def) = self.role(&r) {
                actions.extend(def.actions.iter().cloned());
                for p in &def.inherits {
                    if !seen.contains(p) {
                        seen.push(p.clone());
                        stack.push(p.clone());
                    }
                }
            }
        }
        actions.sort();
        actions.dedup();
        actions
    }

    /// Roles (by name) whose effective actions include `action`.
    pub fn roles_granting(&self, action: &str) -> Vec<String> {
        self.roles
            .iter()
            .filter(|r| self.role_actions(&r.name).iter().any(|a| a == action))
            .map(|r| r.name.clone())
            .collect()
    }

    /// Apply a mutation to the in-memory world, mirroring what an adapter must do.
    pub fn apply(&mut self, m: &Mutation) {
        match m {
            Mutation::Grant(g) => {
                if !self.grants.contains(g) {
                    self.grants.push(g.clone())
                }
            }
            Mutation::Revoke(g) => self.grants.retain(|x| x != g),
            Mutation::AddMember(mb) => {
                if !self.memberships.contains(mb) {
                    self.memberships.push(mb.clone())
                }
            }
            Mutation::RemoveMember(mb) => self.memberships.retain(|x| x != mb),
            Mutation::AddDeny(d) => {
                if !self.denies.contains(d) {
                    self.denies.push(d.clone())
                }
            }
            Mutation::RemoveDeny(d) => self.denies.retain(|x| x != d),
            Mutation::MoveResource { resource, parent } => {
                if let Some(r) = self.resources.iter_mut().find(|r| &r.id == resource) {
                    r.parent = parent.clone();
                }
            }
        }
    }

    /// Resources ordered so that every parent precedes its children.
    pub fn resources_topological(&self) -> Vec<&Resource> {
        let mut out: Vec<&Resource> = Vec::with_capacity(self.resources.len());
        let mut placed = std::collections::HashSet::new();
        let mut remaining: Vec<&Resource> = self.resources.iter().collect();
        while !remaining.is_empty() {
            let before = remaining.len();
            remaining.retain(|r| {
                let ready = r.parent.as_ref().is_none_or(|p| placed.contains(p.as_str()));
                if ready {
                    placed.insert(r.id.as_str());
                    out.push(*r);
                }
                !ready
            });
            if remaining.len() == before {
                // Cycle or dangling parent: emit the rest as-is; validation reports it.
                out.extend(remaining.drain(..));
            }
        }
        out
    }

    /// Teams ordered so that every parent precedes its children.
    pub fn teams_topological(&self) -> Vec<&Team> {
        let mut out: Vec<&Team> = Vec::with_capacity(self.teams.len());
        let mut placed = std::collections::HashSet::new();
        let mut remaining: Vec<&Team> = self.teams.iter().collect();
        while !remaining.is_empty() {
            let before = remaining.len();
            remaining.retain(|t| {
                let ready = t.parent.as_ref().is_none_or(|p| placed.contains(p.as_str()));
                if ready {
                    placed.insert(t.id.as_str());
                    out.push(*t);
                }
                !ready
            });
            if remaining.len() == before {
                out.extend(remaining.drain(..));
            }
        }
        out
    }

    /// Basic structural validation: references resolve and hierarchies are acyclic.
    pub fn validate(&self) -> Result<(), String> {
        let has_tenant = |t: &str| self.tenants.iter().any(|x| x == t);
        for t in &self.teams {
            if !has_tenant(&t.tenant) {
                return Err(format!("team {} references unknown tenant {}", t.id, t.tenant));
            }
            if let Some(p) = &t.parent {
                if self.team(p).is_none() {
                    return Err(format!("team {} references unknown parent {p}", t.id));
                }
            }
        }
        for r in &self.resources {
            if !has_tenant(&r.tenant) {
                return Err(format!("resource {} references unknown tenant {}", r.id, r.tenant));
            }
            if let Some(p) = &r.parent {
                match self.resource(p) {
                    None => return Err(format!("resource {} references unknown parent {p}", r.id)),
                    Some(pr) if pr.tenant != r.tenant => {
                        return Err(format!("resource {} has parent {p} in another tenant", r.id));
                    }
                    _ => {}
                }
            }
        }
        for m in &self.memberships {
            if self.user(&m.user).is_none() || self.team(&m.team).is_none() {
                return Err(format!("membership {m:?} references unknown user or team"));
            }
        }
        for g in &self.grants {
            if self.role(&g.role).is_none() {
                return Err(format!("grant {g:?} references unknown role"));
            }
        }
        // Acyclic hierarchies.
        for r in &self.resources {
            let mut cur = r.parent.clone();
            let mut steps = 0;
            while let Some(p) = cur {
                steps += 1;
                if steps > self.resources.len() {
                    return Err(format!("resource hierarchy cycle through {}", r.id));
                }
                cur = self.resource(&p).and_then(|x| x.parent.clone());
            }
        }
        for t in &self.teams {
            let mut cur = t.parent.clone();
            let mut steps = 0;
            while let Some(p) = cur {
                steps += 1;
                if steps > self.teams.len() {
                    return Err(format!("team hierarchy cycle through {}", t.id));
                }
                cur = self.team(&p).and_then(|x| x.parent.clone());
            }
        }
        Ok(())
    }
}

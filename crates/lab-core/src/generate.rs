//! Seeded generators for random conformance worlds and benchmark datasets.
//!
//! Everything is driven by a `u64` seed through ChaCha8, so a failing case or a benchmark
//! dataset can be regenerated exactly from the seed recorded in the results.

use rand::prelude::*;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};

use crate::capability::{Capability, CapabilityEntry, Support, support_of};
use crate::fixtures::standard_roles;
use crate::model::*;
use crate::oracle::{Oracle, Precedence};

/// Which features a generated world may use. Derived from an adapter's capabilities so that a
/// random world only contains what the implementation claims to express.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shape {
    pub teams: bool,
    pub nested_teams: bool,
    pub multi_team: bool,
    pub resource_grants: bool,
    pub hierarchy: bool,
    pub deny: bool,
    pub abac: bool,
    pub multi_roles_per_scope: bool,
    pub role_inheritance: bool,
}

impl Shape {
    pub fn full() -> Self {
        Shape {
            teams: true,
            nested_teams: true,
            multi_team: true,
            resource_grants: true,
            hierarchy: true,
            deny: true,
            abac: true,
            multi_roles_per_scope: true,
            role_inheritance: true,
        }
    }

    pub fn from_capabilities(caps: &[CapabilityEntry]) -> Self {
        let s = |c| support_of(caps, c).runs();
        Shape {
            teams: s(Capability::Teams),
            nested_teams: s(Capability::NestedTeams),
            multi_team: s(Capability::MultiTeamMembership),
            resource_grants: s(Capability::ResourceGrants),
            hierarchy: s(Capability::ResourceHierarchy),
            deny: s(Capability::ExplicitDeny),
            abac: s(Capability::Abac),
            multi_roles_per_scope: s(Capability::MultipleRolesPerScope),
            role_inheritance: s(Capability::RoleInheritance),
        }
    }

    pub fn precedence(caps: &[CapabilityEntry]) -> Precedence {
        if support_of(caps, Capability::MostSpecificWins) != Support::Unsupported {
            Precedence::MostSpecificWins
        } else {
            Precedence::DenyOverrides
        }
    }
}

fn roles_for(shape: &Shape) -> Vec<RoleDef> {
    if shape.role_inheritance {
        standard_roles()
    } else {
        vec![
            RoleDef { name: "viewer".into(), actions: vec!["read".into()], inherits: vec![] },
            RoleDef { name: "editor".into(), actions: vec!["read".into(), "write".into()], inherits: vec![] },
            RoleDef {
                name: "admin".into(),
                actions: vec!["read".into(), "write".into(), "delete".into(), "share".into()],
                inherits: vec![],
            },
        ]
    }
}

const DEPARTMENTS: &[&str] = &["finance", "legal", "eng"];

/// A small random world for conformance testing: 2 tenants, a handful of users, teams and
/// resources, and grants drawn only from what `shape` allows.
pub fn random_world(seed: u64, shape: &Shape) -> World {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let tenants: Vec<String> = vec!["ta".into(), "tb".into()];
    let roles = roles_for(shape);
    let role_names: Vec<String> = roles.iter().map(|r| r.name.clone()).collect();

    let n_users = rng.random_range(3..=6);
    let users: Vec<User> = (0..n_users)
        .map(|i| User {
            id: format!("u{i}"),
            attrs: if shape.abac && rng.random_bool(0.8) {
                Attrs {
                    department: Some(DEPARTMENTS.choose(&mut rng).unwrap().to_string()),
                    level: Some(rng.random_range(0..=3)),
                }
            } else {
                Attrs::default()
            },
        })
        .collect();

    // Teams.
    let mut teams: Vec<Team> = Vec::new();
    if shape.teams {
        for (ti, t) in tenants.iter().enumerate() {
            let n = rng.random_range(0..=3);
            for j in 0..n {
                let id = format!("g{ti}{j}");
                let parent = if shape.nested_teams && j > 0 && rng.random_bool(0.5) {
                    Some(format!("g{ti}{}", rng.random_range(0..j)))
                } else {
                    None
                };
                teams.push(Team { id, tenant: t.clone(), parent });
            }
        }
    }
    let mut memberships: Vec<Membership> = Vec::new();
    if !teams.is_empty() {
        for u in &users {
            let max = if shape.multi_team { 2 } else { 1 };
            let k = rng.random_range(0..=max);
            let mut picked: Vec<&Team> = teams.choose_multiple(&mut rng, k).collect();
            picked.dedup_by_key(|t| t.id.clone());
            for t in picked {
                memberships.push(Membership { user: u.id.clone(), team: t.id.clone() });
            }
        }
    }

    // Resources.
    let mut resources: Vec<Resource> = Vec::new();
    for (ti, t) in tenants.iter().enumerate() {
        let n = rng.random_range(2..=5);
        for j in 0..n {
            let id = format!("r{ti}{j}");
            let parent = if shape.hierarchy && j > 0 && rng.random_bool(0.7) {
                Some(format!("r{ti}{}", rng.random_range(0..j)))
            } else {
                None
            };
            let attrs = if shape.abac {
                Attrs {
                    department: Some(DEPARTMENTS.choose(&mut rng).unwrap().to_string()),
                    level: Some(rng.random_range(0..=3)),
                }
            } else {
                Attrs::default()
            };
            resources.push(Resource { id, kind: "document".into(), tenant: t.clone(), parent, attrs });
        }
    }

    // Grants.
    let mut grants: Vec<Grant> = Vec::new();
    let n_grants = rng.random_range(2..=8);
    for _ in 0..n_grants {
        let subject = if !teams.is_empty() && rng.random_bool(0.35) {
            Subject::Team(teams.choose(&mut rng).unwrap().id.clone())
        } else {
            Subject::User(users.choose(&mut rng).unwrap().id.clone())
        };
        let target = if shape.resource_grants && rng.random_bool(0.5) {
            Target::Resource(resources.choose(&mut rng).unwrap().id.clone())
        } else {
            Target::Tenant(tenants.choose(&mut rng).unwrap().clone())
        };
        let role = role_names.choose(&mut rng).unwrap().clone();
        let g = Grant { subject, role, target };
        if !shape.multi_roles_per_scope && grants.iter().any(|x| x.subject == g.subject && x.target == g.target) {
            continue;
        }
        if !grants.contains(&g) {
            grants.push(g);
        }
    }

    // Denies.
    let mut denies: Vec<Deny> = Vec::new();
    if shape.deny {
        for _ in 0..rng.random_range(0..=3) {
            let subject = if !teams.is_empty() && rng.random_bool(0.3) {
                Subject::Team(teams.choose(&mut rng).unwrap().id.clone())
            } else {
                Subject::User(users.choose(&mut rng).unwrap().id.clone())
            };
            let action = ["read", "write", "delete"].choose(&mut rng).unwrap().to_string();
            let d = Deny { subject, action, resource: resources.choose(&mut rng).unwrap().id.clone() };
            if !denies.contains(&d) {
                denies.push(d);
            }
        }
    }

    let abac = if shape.abac && rng.random_bool(0.6) {
        vec![AbacRule::DepartmentClearance { action: "read".into() }]
    } else {
        vec![]
    };

    World { tenants, users, teams, memberships, roles, resources, grants, denies, abac }
}

/// A random mutation valid for `world` under `shape`.
pub fn random_mutation(rng: &mut ChaCha8Rng, world: &World, shape: &Shape) -> Option<Mutation> {
    for _ in 0..20 {
        let pick = rng.random_range(0..7);
        let m = match pick {
            0 if !world.grants.is_empty() => Mutation::Revoke(world.grants.choose(rng).unwrap().clone()),
            1 => {
                let user = world.users.choose(rng)?.id.clone();
                let target = if shape.resource_grants && rng.random_bool(0.5) {
                    Target::Resource(world.resources.choose(rng)?.id.clone())
                } else {
                    Target::Tenant(world.tenants.choose(rng)?.clone())
                };
                let g = Grant { subject: Subject::User(user), role: world.roles.choose(rng)?.name.clone(), target };
                if world.grants.contains(&g)
                    || (!shape.multi_roles_per_scope
                        && world.grants.iter().any(|x| x.subject == g.subject && x.target == g.target))
                {
                    continue;
                }
                Mutation::Grant(g)
            }
            2 if shape.teams && !world.teams.is_empty() => {
                let user = world.users.choose(rng)?.id.clone();
                let team = world.teams.choose(rng)?.id.clone();
                let mb = Membership { user: user.clone(), team };
                let current = world.memberships.iter().filter(|m| m.user == user).count();
                if world.memberships.contains(&mb) || (!shape.multi_team && current >= 1) {
                    continue;
                }
                Mutation::AddMember(mb)
            }
            3 if !world.memberships.is_empty() => {
                Mutation::RemoveMember(world.memberships.choose(rng).unwrap().clone())
            }
            4 if shape.deny => {
                let d = Deny {
                    subject: Subject::User(world.users.choose(rng)?.id.clone()),
                    action: ["read", "write"].choose(rng)?.to_string(),
                    resource: world.resources.choose(rng)?.id.clone(),
                };
                if world.denies.contains(&d) {
                    continue;
                }
                Mutation::AddDeny(d)
            }
            5 if shape.deny && !world.denies.is_empty() => Mutation::RemoveDeny(world.denies.choose(rng).unwrap().clone()),
            6 if shape.hierarchy => {
                let r = world.resources.choose(rng)?;
                // New parent: a resource in the same tenant that is not r or one of its descendants.
                let candidates: Vec<&Resource> = world
                    .resources
                    .iter()
                    .filter(|c| c.tenant == r.tenant && c.id != r.id && !is_descendant(world, &c.id, &r.id))
                    .collect();
                let parent = if candidates.is_empty() || rng.random_bool(0.25) {
                    None
                } else {
                    Some(candidates.choose(rng).unwrap().id.clone())
                };
                if parent == r.parent {
                    continue;
                }
                Mutation::MoveResource { resource: r.id.clone(), parent }
            }
            _ => continue,
        };
        return Some(m);
    }
    None
}

/// Is `node` equal to or below `ancestor`?
pub fn is_descendant(world: &World, node: &str, ancestor: &str) -> bool {
    let mut cur = Some(node.to_string());
    let mut guard = 0;
    while let Some(c) = cur {
        if c == ancestor {
            return true;
        }
        cur = world.resource(&c).and_then(|r| r.parent.clone());
        guard += 1;
        if guard > world.resources.len() + 1 {
            return false;
        }
    }
    false
}

/// Benchmark dataset shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DatasetKind {
    /// Tenant-wide roles only: the common denominator every implementation supports.
    TenantRbac,
    /// Teams, a resource tree per tenant, resource-level grants and denies.
    Hierarchy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatasetSpec {
    pub kind: DatasetKind,
    pub tenants: usize,
    pub users_per_tenant: usize,
    pub resources_per_tenant: usize,
    /// Hierarchy only: folder levels above the documents.
    pub depth: usize,
    /// Hierarchy only: teams per tenant (each user is in exactly one).
    pub teams_per_tenant: usize,
    pub seed: u64,
}

impl DatasetSpec {
    pub fn preset(kind: DatasetKind, size: &str) -> Option<Self> {
        let (tenants, users, resources) = match size {
            "tiny" => (3, 10, 30),
            "small" => (10, 10, 100),
            "medium" => (100, 100, 1_000),
            "large" => (1_000, 100, 1_000),
            _ => return None,
        };
        Some(DatasetSpec {
            kind,
            tenants,
            users_per_tenant: users,
            resources_per_tenant: resources,
            depth: 3,
            teams_per_tenant: 4,
            seed: 42,
        })
    }

    pub fn label(&self) -> String {
        let kind = match self.kind {
            DatasetKind::TenantRbac => "tenant-rbac",
            DatasetKind::Hierarchy => "hierarchy",
        };
        format!("{kind}-{}t-{}u-{}r", self.tenants, self.tenants * self.users_per_tenant, self.tenants * self.resources_per_tenant)
    }
}

/// Generate a benchmark dataset.
pub fn dataset(spec: &DatasetSpec) -> World {
    let mut rng = ChaCha8Rng::seed_from_u64(spec.seed);
    let roles = standard_roles();
    let role_names = ["viewer", "viewer", "viewer", "editor", "editor", "admin"];
    let mut w = World { roles, ..Default::default() };
    for t in 0..spec.tenants {
        let tenant = format!("t{t}");
        w.tenants.push(tenant.clone());
        // Teams (hierarchy datasets): one root team and children.
        let mut tenant_teams = Vec::new();
        if spec.kind == DatasetKind::Hierarchy {
            for k in 0..spec.teams_per_tenant {
                let id = format!("t{t}-g{k}");
                let parent = if k == 0 { None } else { Some(format!("t{t}-g0")) };
                w.teams.push(Team { id: id.clone(), tenant: tenant.clone(), parent });
                tenant_teams.push(id);
            }
        }
        // Resources.
        let mut folders: Vec<String> = Vec::new();
        let mut docs: Vec<String> = Vec::new();
        match spec.kind {
            DatasetKind::TenantRbac => {
                for r in 0..spec.resources_per_tenant {
                    let id = format!("t{t}-r{r}");
                    w.resources.push(Resource {
                        id: id.clone(),
                        kind: "document".into(),
                        tenant: tenant.clone(),
                        parent: None,
                        attrs: Attrs::default(),
                    });
                    docs.push(id);
                }
            }
            DatasetKind::Hierarchy => {
                // A chain of folder levels with branching 3, then documents spread over the
                // deepest folders.
                let mut level: Vec<Option<String>> = vec![None];
                let mut n = 0;
                for d in 0..spec.depth {
                    let mut next = Vec::new();
                    for parent in &level {
                        for b in 0..3 {
                            let id = format!("t{t}-f{d}-{n}-{b}");
                            n += 1;
                            w.resources.push(Resource {
                                id: id.clone(),
                                kind: "folder".into(),
                                tenant: tenant.clone(),
                                parent: parent.clone(),
                                attrs: Attrs::default(),
                            });
                            folders.push(id.clone());
                            next.push(Some(id));
                        }
                    }
                    level = next;
                }
                let leaves: Vec<String> = level.into_iter().flatten().collect();
                let n_docs = spec.resources_per_tenant.saturating_sub(folders.len()).max(1);
                for r in 0..n_docs {
                    let id = format!("t{t}-d{r}");
                    let parent = leaves.choose(&mut rng).cloned();
                    w.resources.push(Resource {
                        id: id.clone(),
                        kind: "document".into(),
                        tenant: tenant.clone(),
                        parent,
                        attrs: Attrs::default(),
                    });
                    docs.push(id);
                }
            }
        }
        // Users and grants.
        for u in 0..spec.users_per_tenant {
            let user = format!("t{t}-u{u}");
            w.users.push(User { id: user.clone(), attrs: Attrs::default() });
            match spec.kind {
                DatasetKind::TenantRbac => {
                    w.grants.push(Grant {
                        subject: Subject::User(user.clone()),
                        role: role_names.choose(&mut rng).unwrap().to_string(),
                        target: Target::Tenant(tenant.clone()),
                    });
                }
                DatasetKind::Hierarchy => {
                    if let Some(team) = tenant_teams.choose(&mut rng) {
                        w.memberships.push(Membership { user: user.clone(), team: team.clone() });
                    }
                    // Most users get a direct grant on a couple of documents.
                    for _ in 0..2 {
                        if let Some(doc) = docs.choose(&mut rng) {
                            let g = Grant {
                                subject: Subject::User(user.clone()),
                                role: role_names.choose(&mut rng).unwrap().to_string(),
                                target: Target::Resource(doc.clone()),
                            };
                            if !w.grants.contains(&g) {
                                w.grants.push(g);
                            }
                        }
                    }
                }
            }
        }
        if spec.kind == DatasetKind::Hierarchy {
            // The root team views the whole tenant; each child team edits one top-level folder.
            w.grants.push(Grant {
                subject: Subject::Team(tenant_teams[0].clone()),
                role: "viewer".into(),
                target: Target::Tenant(tenant.clone()),
            });
            let top: Vec<&String> = folders.iter().take(3).collect();
            for (k, team) in tenant_teams.iter().enumerate().skip(1) {
                let folder = top[k % top.len()].clone();
                w.grants.push(Grant {
                    subject: Subject::Team(team.clone()),
                    role: "editor".into(),
                    target: Target::Resource(folder.clone()),
                });
                // And a deny on one of that folder's subfolders.
                if let Some(sub) = w.resources.iter().find(|r| r.parent.as_deref() == Some(folder.as_str())) {
                    w.denies.push(Deny { subject: Subject::Team(team.clone()), action: "write".into(), resource: sub.id.clone() });
                }
            }
        }
    }
    // A few users also work in a second tenant (cross-tenant membership).
    if spec.kind == DatasetKind::TenantRbac && spec.tenants > 1 {
        let n = (w.users.len() / 10).max(1);
        for _ in 0..n {
            let u = w.users.choose(&mut rng).unwrap().id.clone();
            let t = w.tenants.choose(&mut rng).unwrap().clone();
            if w.grants.iter().any(|g| g.subject == Subject::User(u.clone()) && g.target == Target::Tenant(t.clone())) {
                continue;
            }
            w.grants.push(Grant { subject: Subject::User(u), role: "viewer".into(), target: Target::Tenant(t) });
        }
    }
    w
}

/// A sample of check requests with oracle-computed expectations. Half target the user's own
/// tenant, half any resource (mostly cross-tenant, so mostly denies).
pub fn check_sample(world: &World, n: usize, seed: u64, precedence: Precedence) -> Vec<(CheckRequest, Decision)> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x5eed);
    let oracle = Oracle::new(world, precedence);
    let actions = ["read", "read", "read", "write", "delete"];
    let mut by_tenant: std::collections::HashMap<&str, Vec<&Resource>> = std::collections::HashMap::new();
    for r in &world.resources {
        by_tenant.entry(r.tenant.as_str()).or_default().push(r);
    }
    (0..n)
        .map(|_| {
            let user = world.users.choose(&mut rng).unwrap();
            let own_tenant = user.id.split('-').next().unwrap_or("");
            let resource = if rng.random_bool(0.5) {
                by_tenant
                    .get(own_tenant)
                    .and_then(|v| v.choose(&mut rng).copied())
                    .unwrap_or_else(|| world.resources.choose(&mut rng).unwrap())
            } else {
                world.resources.choose(&mut rng).unwrap()
            };
            let req = CheckRequest::new(user.id.clone(), *actions.choose(&mut rng).unwrap(), resource.id.clone());
            let d = oracle.check(&req);
            (req, d)
        })
        .collect()
}

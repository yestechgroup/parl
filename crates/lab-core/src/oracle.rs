//! The reference oracle: an in-memory, obviously-correct evaluator for a [`World`].
//!
//! The oracle is the specification the implementations are tested against. It supports both
//! precedence models seen in the implementations:
//!
//! * [`Precedence::DenyOverrides`]: any applicable deny wins (Cedar `forbid`, OpenFGA
//!   `but not`, the native SQL baseline).
//! * [`Precedence::MostSpecificWins`]: walk principals from the user outwards (user, team,
//!   parent team, ...) and, for each, resources from the target upwards (resource, parent, ...,
//!   tenant). The first node pair with a rule decides (pgho_permissions). At one node pair a deny
//!   beats an allow. This model needs every user to be in at most one team.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::model::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Precedence {
    DenyOverrides,
    MostSpecificWins,
}

/// Why the oracle decided what it did. Used to explain mismatches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reason {
    Grant(Grant),
    Abac(AbacRule),
    Deny(Deny),
    NoApplicableRule,
}

pub struct Oracle<'w> {
    world: &'w World,
    precedence: Precedence,
    role_actions: HashMap<&'w str, HashSet<String>>,
    resource_parent: HashMap<&'w str, Option<&'w str>>,
    resource_tenant: HashMap<&'w str, &'w str>,
    team_parent: HashMap<&'w str, Option<&'w str>>,
    user_teams: HashMap<&'w str, Vec<&'w str>>,
    tenant_grants: HashMap<&'w str, Vec<&'w Grant>>,
    resource_grants: HashMap<&'w str, Vec<&'w Grant>>,
    denies_by_resource: HashMap<&'w str, Vec<&'w Deny>>,
    users: HashMap<&'w str, &'w User>,
    resources: HashMap<&'w str, &'w Resource>,
}

impl<'w> Oracle<'w> {
    pub fn new(world: &'w World, precedence: Precedence) -> Self {
        let role_actions =
            world.roles.iter().map(|r| (r.name.as_str(), world.role_actions(&r.name).into_iter().collect())).collect();
        let resource_parent = world.resources.iter().map(|r| (r.id.as_str(), r.parent.as_deref())).collect();
        let resource_tenant = world.resources.iter().map(|r| (r.id.as_str(), r.tenant.as_str())).collect();
        let team_parent = world.teams.iter().map(|t| (t.id.as_str(), t.parent.as_deref())).collect();
        let mut user_teams: HashMap<&str, Vec<&str>> = HashMap::new();
        for m in &world.memberships {
            user_teams.entry(m.user.as_str()).or_default().push(m.team.as_str());
        }
        let mut tenant_grants: HashMap<&str, Vec<&Grant>> = HashMap::new();
        let mut resource_grants: HashMap<&str, Vec<&Grant>> = HashMap::new();
        for g in &world.grants {
            match &g.target {
                Target::Tenant(t) => tenant_grants.entry(t.as_str()).or_default().push(g),
                Target::Resource(r) => resource_grants.entry(r.as_str()).or_default().push(g),
            }
        }
        let mut denies_by_resource: HashMap<&str, Vec<&Deny>> = HashMap::new();
        for d in &world.denies {
            denies_by_resource.entry(d.resource.as_str()).or_default().push(d);
        }
        Self {
            world,
            precedence,
            role_actions,
            resource_parent,
            resource_tenant,
            team_parent,
            user_teams,
            tenant_grants,
            resource_grants,
            denies_by_resource,
            users: world.users.iter().map(|u| (u.id.as_str(), u)).collect(),
            resources: world.resources.iter().map(|r| (r.id.as_str(), r)).collect(),
        }
    }

    /// The principals a user acts as, closest first: the user, then direct teams, then their
    /// ancestors (breadth-first).
    fn principal_chain(&self, user: &'w str) -> Vec<Subject> {
        let mut out = vec![Subject::User(user.to_string())];
        let mut seen: HashSet<&str> = HashSet::new();
        let mut frontier: Vec<&str> = self.user_teams.get(user).cloned().unwrap_or_default();
        while !frontier.is_empty() {
            let mut next = Vec::new();
            for t in frontier {
                if seen.insert(t) {
                    out.push(Subject::Team(t.to_string()));
                    if let Some(Some(p)) = self.team_parent.get(t) {
                        next.push(*p);
                    }
                }
            }
            frontier = next;
        }
        out
    }

    /// The resource, its ancestors, then its tenant; closest first.
    fn resource_chain(&self, resource: &str) -> Vec<Target> {
        let mut out = Vec::new();
        let Some((&rid, _)) = self.resource_parent.get_key_value(resource) else {
            return out;
        };
        let mut cur = Some(rid);
        let mut guard = 0;
        while let Some(r) = cur {
            out.push(Target::Resource(r.to_string()));
            cur = self.resource_parent.get(r).copied().flatten();
            guard += 1;
            if guard > self.resource_parent.len() {
                break;
            }
        }
        if let Some(t) = self.resource_tenant.get(rid) {
            out.push(Target::Tenant(t.to_string()));
        }
        out
    }

    fn grants_at(&self, target: &Target) -> &[&'w Grant] {
        let found = match target {
            Target::Tenant(t) => self.tenant_grants.get(t.as_str()),
            Target::Resource(r) => self.resource_grants.get(r.as_str()),
        };
        found.map(|v| v.as_slice()).unwrap_or(&[])
    }

    fn grant_gives(&self, g: &Grant, action: &str) -> bool {
        self.role_actions.get(g.role.as_str()).is_some_and(|a| a.contains(action))
    }

    fn abac_allows(&self, req: &CheckRequest) -> Option<&'w AbacRule> {
        let user = *self.users.get(req.user.as_str())?;
        let res = *self.resources.get(req.resource.as_str())?;
        self.world.abac.iter().find(|rule| match rule {
            AbacRule::DepartmentClearance { action } => {
                action == &req.action
                    && matches!((&user.attrs.department, &res.attrs.department), (Some(a), Some(b)) if a == b)
                    && matches!((user.attrs.level, res.attrs.level), (Some(a), Some(b)) if a >= b)
            }
        })
    }

    pub fn decide(&self, req: &CheckRequest) -> (Decision, Reason) {
        if !self.resource_parent.contains_key(req.resource.as_str()) {
            return (Decision::Deny, Reason::NoApplicableRule);
        }
        let Some(user) = self.users.get(req.user.as_str()).copied() else {
            return (Decision::Deny, Reason::NoApplicableRule);
        };
        let principals = self.principal_chain(user.id.as_str());
        let resources = self.resource_chain(&req.resource);
        match self.precedence {
            Precedence::DenyOverrides => {
                for r in &resources {
                    if let Target::Resource(rid) = r {
                        for d in self.denies_by_resource.get(rid.as_str()).into_iter().flatten() {
                            if d.action == req.action && principals.contains(&d.subject) {
                                return (Decision::Deny, Reason::Deny((*d).clone()));
                            }
                        }
                    }
                }
                for r in &resources {
                    for g in self.grants_at(r) {
                        if principals.contains(&g.subject) && self.grant_gives(g, &req.action) {
                            return (Decision::Allow, Reason::Grant((*g).clone()));
                        }
                    }
                }
                if let Some(rule) = self.abac_allows(req) {
                    return (Decision::Allow, Reason::Abac(rule.clone()));
                }
                (Decision::Deny, Reason::NoApplicableRule)
            }
            Precedence::MostSpecificWins => {
                for p in &principals {
                    for r in &resources {
                        if let Target::Resource(rid) = r {
                            if let Some(d) = self
                                .denies_by_resource
                                .get(rid.as_str())
                                .into_iter()
                                .flatten()
                                .find(|d| d.action == req.action && &d.subject == p)
                            {
                                return (Decision::Deny, Reason::Deny((*d).clone()));
                            }
                        }
                        if let Some(g) =
                            self.grants_at(r).iter().find(|g| &g.subject == p && self.grant_gives(g, &req.action))
                        {
                            return (Decision::Allow, Reason::Grant((*g).clone()));
                        }
                    }
                }
                if let Some(rule) = self.abac_allows(req) {
                    return (Decision::Allow, Reason::Abac(rule.clone()));
                }
                (Decision::Deny, Reason::NoApplicableRule)
            }
        }
    }

    pub fn check(&self, req: &CheckRequest) -> Decision {
        self.decide(req).0
    }

    /// Every resource the user may perform `action` on, sorted.
    pub fn accessible(&self, user: &str, action: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .world
            .resources
            .iter()
            .filter(|r| self.check(&CheckRequest::new(user, action, r.id.clone())) == Decision::Allow)
            .map(|r| r.id.clone())
            .collect();
        out.sort();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::acme_world;

    #[test]
    fn default_deny_for_unknown_user_and_resource() {
        let w = acme_world();
        let o = Oracle::new(&w, Precedence::DenyOverrides);
        assert_eq!(o.check(&CheckRequest::new("nobody", "read", "doc-roadmap")), Decision::Deny);
        assert_eq!(o.check(&CheckRequest::new("alice", "read", "nothing")), Decision::Deny);
    }

    #[test]
    fn role_inheritance_and_tenant_scope() {
        let w = acme_world();
        let o = Oracle::new(&w, Precedence::DenyOverrides);
        // alice is admin in acme: admin inherits editor inherits viewer.
        assert_eq!(o.check(&CheckRequest::new("alice", "read", "doc-roadmap")), Decision::Allow);
        assert_eq!(o.check(&CheckRequest::new("alice", "delete", "doc-roadmap")), Decision::Allow);
        // ... but nothing in globex.
        assert_eq!(o.check(&CheckRequest::new("alice", "read", "doc-budget")), Decision::Deny);
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use crate::generate::{Shape, random_mutation, random_world};
    use proptest::prelude::*;
    use rand::SeedableRng;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Generated worlds are structurally valid.
        #[test]
        fn generated_worlds_validate(seed in any::<u64>()) {
            let w = random_world(seed, &Shape::full());
            prop_assert!(w.validate().is_ok(), "{:?}", w.validate());
        }

        /// Default deny: a user with no grants, teams or ABAC match is denied everywhere.
        #[test]
        fn default_deny(seed in any::<u64>()) {
            let mut w = random_world(seed, &Shape::full());
            w.users.push(User { id: "stranger".into(), attrs: Attrs::default() });
            for p in [Precedence::DenyOverrides, Precedence::MostSpecificWins] {
                let o = Oracle::new(&w, p);
                for r in &w.resources {
                    prop_assert_eq!(o.check(&CheckRequest::new("stranger", "read", r.id.clone())), Decision::Deny);
                }
            }
        }

        /// Tenant isolation: with tenant-scoped grants only and no teams, a user granted nothing
        /// in tenant B is denied every resource in tenant B.
        #[test]
        fn tenant_isolation(seed in any::<u64>()) {
            let shape = Shape { teams: false, nested_teams: false, multi_team: false, resource_grants: false,
                                hierarchy: true, deny: true, abac: false, multi_roles_per_scope: true, role_inheritance: true };
            let w = random_world(seed, &shape);
            let o = Oracle::new(&w, Precedence::DenyOverrides);
            for u in &w.users {
                for r in &w.resources {
                    let has_grant = w.grants.iter().any(|g| g.subject == Subject::User(u.id.clone()) && g.target == Target::Tenant(r.tenant.clone()));
                    if !has_grant {
                        prop_assert_eq!(o.check(&CheckRequest::new(u.id.clone(), "read", r.id.clone())), Decision::Deny);
                    }
                }
            }
        }

        /// Revocation: after revoking every grant (and with no ABAC), everything is denied.
        #[test]
        fn revoke_all(seed in any::<u64>()) {
            let mut w = random_world(seed, &Shape::full());
            w.abac.clear();
            for g in w.grants.clone() { w.apply(&Mutation::Revoke(g)); }
            let o = Oracle::new(&w, Precedence::DenyOverrides);
            for u in &w.users { for r in &w.resources {
                prop_assert_eq!(o.check(&CheckRequest::new(u.id.clone(), "read", r.id.clone())), Decision::Deny);
            }}
        }

        /// Hierarchy: under deny-overrides, with no denies, a tenant-wide allow covers
        /// every resource in the tenant, at any depth.
        #[test]
        fn hierarchy_inheritance(seed in any::<u64>()) {
            let mut w = random_world(seed, &Shape::full());
            w.denies.clear();
            let o = Oracle::new(&w, Precedence::DenyOverrides);
            for g in &w.grants {
                if let (Subject::User(u), Target::Tenant(t)) = (&g.subject, &g.target) {
                    for r in w.resources.iter().filter(|r| &r.tenant == t) {
                        prop_assert_eq!(o.check(&CheckRequest::new(u.clone(), "read", r.id.clone())), Decision::Allow);
                    }
                }
            }
        }

        /// Mutations keep worlds valid.
        #[test]
        fn mutations_keep_worlds_valid(seed in any::<u64>()) {
            let shape = Shape::full();
            let mut w = random_world(seed, &shape);
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            for _ in 0..10 {
                if let Some(m) = random_mutation(&mut rng, &w, &shape) { w.apply(&m); }
            }
            prop_assert!(w.validate().is_ok());
        }

        /// The two precedence models agree whenever there are no denies.
        #[test]
        fn precedences_agree_without_denies(seed in any::<u64>()) {
            let shape = Shape { multi_team: false, deny: false, ..Shape::full() };
            let w = random_world(seed, &shape);
            let a = Oracle::new(&w, Precedence::DenyOverrides);
            let b = Oracle::new(&w, Precedence::MostSpecificWins);
            for u in &w.users { for r in &w.resources { for act in ["read", "write", "delete"] {
                let req = CheckRequest::new(u.id.clone(), act, r.id.clone());
                prop_assert_eq!(a.check(&req), b.check(&req));
            }}}
        }
    }
}

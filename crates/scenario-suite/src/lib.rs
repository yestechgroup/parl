//! The authorization conformance suite.
//!
//! Each scenario is an implementation-neutral specification: a world, a script of mutations and
//! the decisions every implementation supporting the listed capabilities must return. The suite
//! is meant to outlive the comparison: any future implementation can be run against it.

use lab_core::Capability as C;
use lab_core::fixtures::*;
use lab_core::scenario::{Category, Scenario, ScenarioBuilder as B};
use lab_core::*;

mod worlds;
pub mod run;
pub use worlds::*;

pub fn all() -> Vec<Scenario> {
    let mut v = Vec::new();
    v.extend(rbac());
    v.extend(multitenancy());
    v.extend(hierarchy());
    v.extend(teams());
    v.extend(explicit_deny());
    v.extend(abac());
    v.extend(rebac());
    v.extend(edge_cases());
    v
}

pub fn rbac() -> Vec<Scenario> {
    vec![
        B::new("rbac.basic", Category::Rbac, "Roles grant actions in a tenant")
            .describe("alice is admin and bob is viewer in acme; dave has no role.")
            .requires(&[C::Rbac, C::TenantScopedRoles])
            .world(acme_world())
            .allow("alice", "read", "doc-roadmap", "admin grants read")
            .allow("alice", "delete", "doc-roadmap", "admin grants delete")
            .allow("bob", "read", "doc-roadmap", "viewer grants read")
            .deny("bob", "write", "doc-roadmap", "viewer does not grant write")
            .deny("bob", "delete", "doc-plan", "viewer does not grant delete")
            .deny("dave", "read", "doc-roadmap", "no role: default deny")
            .build(),
        B::new("rbac.inheritance", Category::Rbac, "Inherited role actions")
            .describe("editor inherits viewer; admin inherits editor.")
            .requires(&[C::Rbac, C::TenantScopedRoles, C::RoleInheritance])
            .world(acme_world())
            .allow("carol", "read", "doc-budget", "editor inherits read from viewer")
            .allow("carol", "write", "doc-budget", "editor grants write")
            .deny("carol", "delete", "doc-budget", "editor does not inherit from admin")
            .allow("alice", "write", "doc-plan", "admin inherits editor")
            .build(),
        B::new("rbac.grant-and-revoke", Category::Rbac, "Grants and revocations take effect immediately")
            .requires(&[C::Rbac, C::TenantScopedRoles])
            .world(acme_world())
            .deny("dave", "read", "doc-plan", "no role yet")
            .mutate(Mutation::Grant(grant_user_tenant("dave", "viewer", "acme")))
            .allow("dave", "read", "doc-plan", "viewer granted")
            .mutate(Mutation::Revoke(grant_user_tenant("dave", "viewer", "acme")))
            .deny("dave", "read", "doc-plan", "viewer revoked")
            .mutate(Mutation::Revoke(grant_user_tenant("alice", "admin", "acme")))
            .deny("alice", "read", "doc-roadmap", "admin revoked: nothing left")
            .build(),
        B::new("rbac.multiple-roles", Category::Rbac, "Several roles in one tenant")
            .describe("bob holds viewer and then also editor in acme.")
            .requires(&[C::Rbac, C::TenantScopedRoles, C::MultipleRolesPerScope])
            .world(acme_world())
            .deny("bob", "write", "doc-plan", "viewer only")
            .mutate(Mutation::Grant(grant_user_tenant("bob", "editor", "acme")))
            .allow("bob", "write", "doc-plan", "editor added")
            .mutate(Mutation::Revoke(grant_user_tenant("bob", "editor", "acme")))
            .deny("bob", "write", "doc-plan", "editor removed")
            .allow("bob", "read", "doc-plan", "viewer still held")
            .build(),
        B::new("rbac.overlapping-revoke", Category::Rbac, "Revoking one of two overlapping roles keeps the other")
            .describe(
                "bob holds viewer and editor in acme, both of which grant read. Revoking editor must \
                 not remove read. Implementations that expand roles into per-action rows can get this wrong.",
            )
            .requires(&[C::Rbac, C::TenantScopedRoles, C::MultipleRolesPerScope])
            .world(acme_world())
            .mutate(Mutation::Grant(grant_user_tenant("bob", "editor", "acme")))
            .mutate(Mutation::Revoke(grant_user_tenant("bob", "editor", "acme")))
            .allow("bob", "read", "doc-roadmap", "viewer still grants read")
            .mutate(Mutation::Grant(grant_user_tenant("bob", "editor", "acme")))
            .mutate(Mutation::Revoke(grant_user_tenant("bob", "viewer", "acme")))
            .allow("bob", "read", "doc-roadmap", "editor inherits read")
            .build(),
    ]
}

pub fn multitenancy() -> Vec<Scenario> {
    vec![
        B::new("tenancy.isolation", Category::MultiTenancy, "No access across tenants")
            .describe("alice is admin in acme and must be denied everything in globex, and vice versa for carol.")
            .requires(&[C::Rbac, C::TenantScopedRoles])
            .world(acme_world())
            .deny("alice", "read", "doc-budget", "acme admin, globex resource")
            .deny("alice", "delete", "doc-budget", "acme admin, globex resource")
            .deny("carol", "read", "doc-roadmap", "globex editor, acme resource")
            .allow("carol", "read", "doc-budget", "own tenant")
            .build(),
        B::new("tenancy.two-tenants", Category::MultiTenancy, "One user, different roles in different tenants")
            .requires(&[C::Rbac, C::TenantScopedRoles])
            .world(acme_world())
            .mutate(Mutation::Grant(grant_user_tenant("bob", "editor", "globex")))
            .allow("bob", "write", "doc-budget", "editor in globex")
            .deny("bob", "write", "doc-roadmap", "only viewer in acme")
            .allow("bob", "read", "doc-roadmap", "viewer in acme")
            .mutate(Mutation::Revoke(grant_user_tenant("bob", "editor", "globex")))
            .deny("bob", "read", "doc-budget", "membership of globex removed")
            .allow("bob", "read", "doc-roadmap", "acme membership untouched")
            .build(),
    ]
}

pub fn hierarchy() -> Vec<Scenario> {
    vec![
        B::new("hierarchy.inherit-down", Category::Hierarchy, "Grants flow down the resource tree, not up")
            .requires(&[C::ResourceGrants, C::ResourceHierarchy])
            .world(org_world())
            .mutate(Mutation::Grant(grant_user_res("alice", "viewer", "f-finance")))
            .allow("alice", "read", "f-finance", "granted here")
            .allow("alice", "read", "p-q3", "child of f-finance")
            .allow("alice", "read", "doc-q3-report", "grandchild of f-finance")
            .deny("alice", "read", "f-root", "grants do not flow upwards")
            .deny("alice", "read", "doc-arch", "sibling branch")
            .deny("alice", "write", "doc-q3-report", "viewer only")
            .build(),
        B::new("hierarchy.exact-resource", Category::Hierarchy, "Grant on a single resource")
            .requires(&[C::ResourceGrants])
            .world(org_world())
            .mutate(Mutation::Grant(grant_user_res("bob", "editor", "doc-arch")))
            .allow("bob", "write", "doc-arch", "editor on the document")
            .deny("bob", "read", "f-eng", "no upward inheritance")
            .deny("bob", "read", "doc-q3-report", "other document")
            .build(),
        B::new("hierarchy.tenant-root", Category::Hierarchy, "A tenant-wide grant covers every depth")
            .requires(&[C::TenantScopedRoles, C::ResourceHierarchy])
            .world(org_world())
            .mutate(Mutation::Grant(grant_user_tenant("carol", "viewer", "acme")))
            .allow("carol", "read", "doc-q3-report", "depth 4 below the tenant")
            .allow("carol", "read", "f-root", "top folder")
            .deny("carol", "read", "doc-globex", "other tenant")
            .build(),
        B::new("hierarchy.deep-chain", Category::Hierarchy, "Inheritance through a 25-level chain")
            .requires(&[C::ResourceGrants, C::ResourceHierarchy])
            .world(chain_world(25))
            .mutate(Mutation::Grant(grant_user_res("alice", "editor", "n0")))
            .allow("alice", "write", "n24", "24 levels below the grant")
            .allow("alice", "read", "n12", "middle of the chain")
            .mutate(Mutation::Revoke(grant_user_res("alice", "editor", "n0")))
            .mutate(Mutation::Grant(grant_user_res("alice", "editor", "n12")))
            .deny("alice", "write", "n11", "above the grant")
            .allow("alice", "write", "n24", "below the grant")
            .build(),
        B::new("hierarchy.very-deep-chain", Category::Hierarchy, "Inheritance through a 60-level chain")
            .describe(
                "Probes resolution-depth limits. OpenFGA (and pg_permissions' compatible engine) stop at 25 \
                 levels of rewrite resolution; closure tables and recursive CTEs have no such limit.",
            )
            .requires(&[C::ResourceGrants, C::ResourceHierarchy])
            .world(chain_world(60))
            .mutate(Mutation::Grant(grant_user_res("alice", "viewer", "n0")))
            .allow("alice", "read", "n59", "59 levels below the grant")
            .deny("alice", "write", "n59", "viewer only")
            .build(),
        B::new("hierarchy.reparent", Category::Hierarchy, "Moving a subtree changes what it inherits")
            .requires(&[C::ResourceGrants, C::ResourceHierarchy, C::Reparenting])
            .world(org_world())
            .mutate(Mutation::Grant(grant_user_res("alice", "viewer", "f-finance")))
            .allow("alice", "read", "doc-q3-report", "under f-finance")
            .mutate(Mutation::MoveResource { resource: "p-q3".into(), parent: Some("f-eng".into()) })
            .deny("alice", "read", "p-q3", "moved out of f-finance")
            .deny("alice", "read", "doc-q3-report", "child moved with it")
            .mutate(Mutation::MoveResource { resource: "p-q3".into(), parent: Some("f-finance".into()) })
            .allow("alice", "read", "doc-q3-report", "moved back")
            .mutate(Mutation::MoveResource { resource: "f-finance".into(), parent: None })
            .allow("alice", "read", "doc-q3-report", "grant moves with the subtree")
            .build(),
    ]
}

pub fn teams() -> Vec<Scenario> {
    vec![
        B::new("teams.grant-to-team", Category::Teams, "Team grants apply to members")
            .requires(&[C::Teams, C::ResourceGrants, C::ResourceHierarchy])
            .world(org_world())
            .mutate(Mutation::Grant(grant_team_res("finance-team", "viewer", "f-finance")))
            .deny("alice", "read", "doc-q3-report", "not a member yet")
            .mutate(Mutation::AddMember(Membership { user: "alice".into(), team: "finance-team".into() }))
            .allow("alice", "read", "doc-q3-report", "member of finance-team")
            .mutate(Mutation::RemoveMember(Membership { user: "alice".into(), team: "finance-team".into() }))
            .deny("alice", "read", "doc-q3-report", "membership removed")
            .build(),
        B::new("teams.nested", Category::Teams, "Members of a child team inherit the parent team's grants")
            .requires(&[C::Teams, C::NestedTeams, C::TenantScopedRoles])
            .world(org_world())
            .mutate(Mutation::Grant(grant_team_tenant("all-staff", "viewer", "acme")))
            .mutate(Mutation::AddMember(Membership { user: "alice".into(), team: "finance-team".into() }))
            .allow("alice", "read", "doc-arch", "finance-team is a child of all-staff")
            .deny("alice", "write", "doc-arch", "viewer only")
            .deny("alice", "read", "doc-globex", "all-staff is acme only")
            .build(),
        B::new("teams.multiple", Category::Teams, "A user in two teams gets both teams' grants")
            .requires(&[C::Teams, C::MultiTeamMembership, C::ResourceGrants])
            .world(org_world())
            .mutate(Mutation::Grant(grant_team_res("finance-team", "viewer", "f-finance")))
            .mutate(Mutation::Grant(grant_team_res("eng-team", "editor", "f-eng")))
            .mutate(Mutation::AddMember(Membership { user: "bob".into(), team: "finance-team".into() }))
            .mutate(Mutation::AddMember(Membership { user: "bob".into(), team: "eng-team".into() }))
            .allow("bob", "read", "f-finance", "via finance-team")
            .allow("bob", "write", "f-eng", "via eng-team")
            .deny("bob", "write", "f-finance", "finance-team is viewer only")
            .build(),
    ]
}

pub fn explicit_deny() -> Vec<Scenario> {
    vec![
        B::new("deny.specific-resource", Category::ExplicitDeny, "A deny on a child overrides an inherited allow")
            .describe("Both precedence models agree here: the deny is on a more specific resource for the same user.")
            .requires(&[C::ResourceGrants, C::ResourceHierarchy, C::ExplicitDeny])
            .world(org_world())
            .mutate(Mutation::Grant(grant_user_res("alice", "editor", "f-finance")))
            .mutate(Mutation::AddDeny(Deny { subject: Subject::User("alice".into()), action: "write".into(), resource: "p-q3".into() }))
            .deny("alice", "write", "doc-q3-report", "denied below p-q3")
            .deny("alice", "write", "p-q3", "denied here")
            .allow("alice", "read", "doc-q3-report", "only write is denied")
            .allow("alice", "write", "f-finance", "above the deny")
            .mutate(Mutation::RemoveDeny(Deny { subject: Subject::User("alice".into()), action: "write".into(), resource: "p-q3".into() }))
            .allow("alice", "write", "doc-q3-report", "deny removed")
            .build(),
        B::new("deny.user-over-team", Category::ExplicitDeny, "A user deny overrides a team allow")
            .describe("Both precedence models agree: the deny is attached to a more specific principal.")
            .requires(&[C::Teams, C::TenantScopedRoles, C::ResourceHierarchy, C::ExplicitDeny])
            .world(org_world())
            .mutate(Mutation::Grant(grant_team_tenant("finance-team", "viewer", "acme")))
            .mutate(Mutation::AddMember(Membership { user: "alice".into(), team: "finance-team".into() }))
            .mutate(Mutation::AddDeny(Deny { subject: Subject::User("alice".into()), action: "read".into(), resource: "doc-q3-report".into() }))
            .deny("alice", "read", "doc-q3-report", "user-level deny")
            .allow("alice", "read", "doc-arch", "deny is on another document")
            .build(),
        B::new("deny.precedence.deny-overrides", Category::ExplicitDeny, "Deny-overrides: a deny on an ancestor beats an exact allow")
            .describe("alice is granted viewer on doc-q3-report itself but denied read on f-finance above it.")
            .requires(&[C::ResourceGrants, C::ResourceHierarchy, C::ExplicitDeny, C::DenyOverrides])
            .world(org_world())
            .mutate(Mutation::Grant(grant_user_res("alice", "viewer", "doc-q3-report")))
            .mutate(Mutation::AddDeny(Deny { subject: Subject::User("alice".into()), action: "read".into(), resource: "f-finance".into() }))
            .deny("alice", "read", "doc-q3-report", "any applicable deny wins")
            .build(),
        B::new("deny.precedence.most-specific", Category::ExplicitDeny, "Most-specific-wins: an exact allow beats a deny on an ancestor")
            .describe("Same world as deny.precedence.deny-overrides; the opposite answer is correct under this model.")
            .requires(&[C::ResourceGrants, C::ResourceHierarchy, C::ExplicitDeny, C::MostSpecificWins])
            .world(org_world())
            .mutate(Mutation::Grant(grant_user_res("alice", "viewer", "doc-q3-report")))
            .mutate(Mutation::AddDeny(Deny { subject: Subject::User("alice".into()), action: "read".into(), resource: "f-finance".into() }))
            .allow("alice", "read", "doc-q3-report", "the exact-resource allow is more specific")
            .build(),
        B::new("deny.precedence.team-deny.deny-overrides", Category::ExplicitDeny, "Deny-overrides: a team deny beats a user allow")
            .requires(&[C::Teams, C::TenantScopedRoles, C::ResourceHierarchy, C::ExplicitDeny, C::DenyOverrides])
            .world(org_world())
            .mutate(Mutation::Grant(grant_user_tenant("alice", "editor", "acme")))
            .mutate(Mutation::AddMember(Membership { user: "alice".into(), team: "finance-team".into() }))
            .mutate(Mutation::AddDeny(Deny { subject: Subject::Team("finance-team".into()), action: "write".into(), resource: "f-eng".into() }))
            .deny("alice", "write", "doc-arch", "the team deny applies to members")
            .allow("alice", "write", "doc-q3-report", "outside the denied subtree")
            .build(),
        B::new("deny.precedence.team-deny.most-specific", Category::ExplicitDeny, "Most-specific-wins: a user allow beats a team deny")
            .requires(&[C::Teams, C::TenantScopedRoles, C::ResourceHierarchy, C::ExplicitDeny, C::MostSpecificWins])
            .world(org_world())
            .mutate(Mutation::Grant(grant_user_tenant("alice", "editor", "acme")))
            .mutate(Mutation::AddMember(Membership { user: "alice".into(), team: "finance-team".into() }))
            .mutate(Mutation::AddDeny(Deny { subject: Subject::Team("finance-team".into()), action: "write".into(), resource: "f-eng".into() }))
            .allow("alice", "write", "doc-arch", "the user principal is more specific than the team")
            .build(),
    ]
}

pub fn abac() -> Vec<Scenario> {
    vec![
        B::new("abac.department-clearance", Category::Abac, "Department and clearance decide read access")
            .describe("read is allowed when user.department = resource.department and user.clearance >= resource.classification.")
            .requires(&[C::Abac])
            .world(abac_world())
            .allow("alice", "read", "doc-ledger", "finance, clearance 3 >= 2")
            .deny("bob", "read", "doc-ledger", "finance, clearance 1 < 2")
            .deny("carol", "read", "doc-ledger", "legal, not finance")
            .deny("dave", "read", "doc-ledger", "no attributes: missing attributes never match")
            .deny("alice", "write", "doc-ledger", "the rule only covers read")
            .allow("bob", "read", "doc-memo", "finance, clearance 1 >= 0")
            .deny("alice", "read", "doc-unlabelled", "resource without attributes")
            .build(),
        B::new("abac.deny-overrides-attributes", Category::Abac, "An explicit deny beats an attribute allow")
            .requires(&[C::Abac, C::ExplicitDeny, C::DenyOverrides])
            .world(abac_world())
            .mutate(Mutation::AddDeny(Deny { subject: Subject::User("alice".into()), action: "read".into(), resource: "doc-ledger".into() }))
            .deny("alice", "read", "doc-ledger", "deny overrides the ABAC allow")
            .build(),
    ]
}

pub fn rebac() -> Vec<Scenario> {
    vec![
        B::new("rebac.share-across-tenants", Category::Rebac, "Share one document with an outside user")
            .describe("carol (globex) is given viewer on acme's doc-arch only.")
            .requires(&[C::ResourceGrants])
            .world(org_world())
            .mutate(Mutation::Grant(grant_user_res("carol", "viewer", "doc-arch")))
            .allow("carol", "read", "doc-arch", "shared directly")
            .deny("carol", "read", "doc-q3-report", "not shared")
            .deny("carol", "write", "doc-arch", "viewer only")
            .build(),
        B::new("rebac.membership-chain", Category::Rebac, "Access through a chain of relationships")
            .describe("alice is in finance-team; finance-team edits f-finance; f-finance contains p-q3 which contains doc-q3-report.")
            .requires(&[C::Teams, C::ResourceGrants, C::ResourceHierarchy])
            .world(org_world())
            .mutate(Mutation::AddMember(Membership { user: "alice".into(), team: "finance-team".into() }))
            .mutate(Mutation::Grant(grant_team_res("finance-team", "editor", "f-finance")))
            .allow("alice", "write", "doc-q3-report", "user -> team -> folder -> project -> document")
            .mutate(Mutation::RemoveMember(Membership { user: "alice".into(), team: "finance-team".into() }))
            .deny("alice", "write", "doc-q3-report", "the first link was removed")
            .build(),
        B::new("rebac.list-accessible", Category::Rebac, "List what a user can read")
            .requires(&[C::ResourceGrants, C::ResourceHierarchy, C::ListAccessible])
            .world(org_world())
            .mutate(Mutation::Grant(grant_user_res("alice", "viewer", "f-finance")))
            .mutate(Mutation::Grant(grant_user_res("alice", "viewer", "doc-arch")))
            .list("alice", "read", &["doc-arch", "doc-q3-report", "f-finance", "p-q3"])
            .list("dave", "read", &[])
            .build(),
    ]
}

pub fn edge_cases() -> Vec<Scenario> {
    vec![
        B::new("edge.unknowns", Category::EdgeCases, "Unknown users, resources and actions are denied")
            .requires(&[C::Rbac, C::TenantScopedRoles])
            .world(acme_world())
            .deny("nobody", "read", "doc-roadmap", "unknown user")
            .deny("alice", "read", "doc-missing", "unknown resource")
            .deny("alice", "frobnicate", "doc-roadmap", "unknown action")
            .deny("Alice", "read", "doc-roadmap", "ids are case-sensitive")
            .deny("", "read", "doc-roadmap", "empty user id")
            .build(),
        B::new("edge.quoting", Category::EdgeCases, "Identifiers with quotes and separators")
            .describe("Ids containing quotes, colons, hashes and spaces must not break or confuse an implementation.")
            .requires(&[C::Rbac, C::TenantScopedRoles])
            .world(quoting_world())
            .allow("o'brien", "read", "doc \"q\"", "quote in user id, double quotes in resource id")
            .deny("o'brien", "read", "doc:other#viewer", "separator characters in resource id")
            .allow("eve#member", "read", "doc:other#viewer", "separator characters in both")
            .deny("eve#member", "read", "doc \"q\"", "no grant")
            .build(),
        B::new("edge.idempotent-grant", Category::EdgeCases, "Granting twice and revoking once removes the grant")
            .requires(&[C::Rbac, C::TenantScopedRoles])
            .world(acme_world())
            .mutate(Mutation::Grant(grant_user_tenant("dave", "viewer", "acme")))
            .mutate(Mutation::Grant(grant_user_tenant("dave", "viewer", "acme")))
            .allow("dave", "read", "doc-plan", "granted")
            .mutate(Mutation::Revoke(grant_user_tenant("dave", "viewer", "acme")))
            .deny("dave", "read", "doc-plan", "a grant is a fact, not a counter")
            .build(),
    ]
}

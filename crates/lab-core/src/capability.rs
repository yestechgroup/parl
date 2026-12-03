//! Capabilities: what an implementation can express, and how.
//!
//! Every scenario lists the capabilities it needs; an adapter declares, for each capability,
//! whether the implementation supports it natively, only through code the adapter (that is, the
//! application) has to write, or not at all. Scenarios run only where every requirement is
//! supported, and the capability matrix in the report comes straight from these declarations.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Users hold roles that grant actions.
    Rbac,
    /// A role can be held in one tenant only.
    TenantScopedRoles,
    /// A user can hold more than one role in the same tenant.
    MultipleRolesPerScope,
    /// Roles inherit other roles.
    RoleInheritance,
    /// Grants to a group principal (team) apply to its members.
    Teams,
    /// Teams nest; members of a child team are members of the parent.
    NestedTeams,
    /// A user can belong to more than one team at once.
    MultiTeamMembership,
    /// A grant can target one resource rather than a whole tenant.
    ResourceGrants,
    /// Grants on a resource apply to its descendants.
    ResourceHierarchy,
    /// Moving a resource to a new parent changes what it inherits.
    Reparenting,
    /// An explicit deny removes an action that a grant would otherwise allow.
    ExplicitDeny,
    /// Deny wins over every allow, whatever the specificity (Cedar `forbid`, OpenFGA `but not`).
    DenyOverrides,
    /// The most specific rule wins: a closer principal beats a farther one, then a closer
    /// resource beats a farther one (pgho_permissions).
    MostSpecificWins,
    /// Decisions can depend on user and resource attributes.
    Abac,
    /// List the resources a user may act on.
    ListAccessible,
    /// Enforce decisions with PostgreSQL row level security.
    RlsEnforcement,
    /// Explain why a decision was made (which grant or policy applied).
    DecisionExplanation,
    /// Account, membership and invitation management for SaaS applications.
    AccountManagement,
}

impl Capability {
    pub const ALL: &'static [Capability] = &[
        Capability::Rbac,
        Capability::TenantScopedRoles,
        Capability::MultipleRolesPerScope,
        Capability::RoleInheritance,
        Capability::Teams,
        Capability::NestedTeams,
        Capability::MultiTeamMembership,
        Capability::ResourceGrants,
        Capability::ResourceHierarchy,
        Capability::Reparenting,
        Capability::ExplicitDeny,
        Capability::DenyOverrides,
        Capability::MostSpecificWins,
        Capability::Abac,
        Capability::ListAccessible,
        Capability::RlsEnforcement,
        Capability::DecisionExplanation,
        Capability::AccountManagement,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Capability::Rbac => "RBAC",
            Capability::TenantScopedRoles => "Tenant-scoped roles",
            Capability::MultipleRolesPerScope => "Several roles per user and tenant",
            Capability::RoleInheritance => "Role inheritance",
            Capability::Teams => "Group principals (teams)",
            Capability::NestedTeams => "Nested teams",
            Capability::MultiTeamMembership => "User in several teams",
            Capability::ResourceGrants => "Resource-level grants",
            Capability::ResourceHierarchy => "Resource hierarchy inheritance",
            Capability::Reparenting => "Reparenting resources",
            Capability::ExplicitDeny => "Explicit deny",
            Capability::DenyOverrides => "Deny-overrides precedence",
            Capability::MostSpecificWins => "Most-specific-wins precedence",
            Capability::Abac => "Attribute conditions (ABAC)",
            Capability::ListAccessible => "List accessible resources",
            Capability::RlsEnforcement => "RLS enforcement",
            Capability::DecisionExplanation => "Decision explanation",
            Capability::AccountManagement => "Accounts and invitations",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    /// The implementation provides it.
    Native,
    /// Possible, but only with semantics or code the application (here, the adapter) supplies.
    Emulated,
    /// Not expressible.
    Unsupported,
}

impl Support {
    pub fn symbol(self) -> &'static str {
        match self {
            Support::Native => "●",
            Support::Emulated => "◐",
            Support::Unsupported => "○",
        }
    }
    pub fn runs(self) -> bool {
        !matches!(self, Support::Unsupported)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityEntry {
    pub capability: Capability,
    pub support: Support,
    pub note: String,
}

pub fn entry(capability: Capability, support: Support, note: &str) -> CapabilityEntry {
    CapabilityEntry { capability, support, note: note.to_string() }
}

/// The support an adapter declares for a capability; undeclared means unsupported.
pub fn support_of(entries: &[CapabilityEntry], cap: Capability) -> Support {
    entries.iter().find(|e| e.capability == cap).map(|e| e.support).unwrap_or(Support::Unsupported)
}

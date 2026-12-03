//! Fixture worlds used by the scenarios.

use lab_core::fixtures::*;
use lab_core::*;

/// An organisation with a folder tree and a team tree. No grants: scenarios add them.
///
/// ```text
/// acme                                 teams (acme)
/// └── f-root                           all-staff
///     ├── f-finance                    ├── finance-team
///     │   └── p-q3                     └── eng-team
///     │       └── doc-q3-report
///     └── f-eng
///         └── doc-arch
/// globex
/// └── doc-globex
/// ```
pub fn org_world() -> World {
    World {
        tenants: vec!["acme".into(), "globex".into()],
        users: vec![user("alice"), user("bob"), user("carol"), user("dave")],
        teams: vec![
            Team { id: "all-staff".into(), tenant: "acme".into(), parent: None },
            Team { id: "finance-team".into(), tenant: "acme".into(), parent: Some("all-staff".into()) },
            Team { id: "eng-team".into(), tenant: "acme".into(), parent: Some("all-staff".into()) },
        ],
        roles: standard_roles(),
        resources: vec![
            res("f-root", "acme", None),
            res("f-finance", "acme", Some("f-root")),
            res("p-q3", "acme", Some("f-finance")),
            res("doc-q3-report", "acme", Some("p-q3")),
            res("f-eng", "acme", Some("f-root")),
            res("doc-arch", "acme", Some("f-eng")),
            res("doc-globex", "globex", None),
        ],
        ..Default::default()
    }
}

/// A single chain `n0 -> n1 -> ... -> n{depth-1}` in one tenant.
pub fn chain_world(depth: usize) -> World {
    World {
        tenants: vec!["acme".into()],
        users: vec![user("alice")],
        roles: standard_roles(),
        resources: (0..depth)
            .map(|i| Resource { parent: (i > 0).then(|| format!("n{}", i - 1)), ..res(&format!("n{i}"), "acme", None) })
            .collect(),
        ..Default::default()
    }
}

/// Users and documents with department/clearance attributes and the department-clearance rule.
pub fn abac_world() -> World {
    let u = |id: &str, dep: Option<&str>, level: Option<i64>| User {
        id: id.into(),
        attrs: Attrs { department: dep.map(Into::into), level },
    };
    let r = |id: &str, dep: Option<&str>, level: Option<i64>| Resource {
        id: id.into(),
        kind: "document".into(),
        tenant: "acme".into(),
        parent: None,
        attrs: Attrs { department: dep.map(Into::into), level },
    };
    World {
        tenants: vec!["acme".into()],
        users: vec![
            u("alice", Some("finance"), Some(3)),
            u("bob", Some("finance"), Some(1)),
            u("carol", Some("legal"), Some(5)),
            u("dave", None, None),
        ],
        roles: standard_roles(),
        resources: vec![
            r("doc-ledger", Some("finance"), Some(2)),
            r("doc-memo", Some("finance"), Some(0)),
            r("doc-unlabelled", None, None),
        ],
        abac: vec![AbacRule::DepartmentClearance { action: "read".into() }],
        ..Default::default()
    }
}

/// Identifiers with characters that tend to break string-built queries and `type:id#relation`
/// encodings.
pub fn quoting_world() -> World {
    World {
        tenants: vec!["t'1".into(), "t:2".into()],
        users: vec![user("o'brien"), user("eve#member")],
        roles: standard_roles(),
        resources: vec![res("doc \"q\"", "t'1", None), res("doc:other#viewer", "t:2", None)],
        grants: vec![grant_user_tenant("o'brien", "viewer", "t'1"), grant_user_tenant("eve#member", "viewer", "t:2")],
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use lab_core::scenario::Step;
    use lab_core::{Oracle, Precedence};

    /// Every expectation in the suite agrees with the oracle under the precedence model the
    /// scenario requires. This keeps the hand-written specification and the oracle honest.
    #[test]
    fn scenarios_agree_with_oracle() {
        for s in crate::all() {
            assert!(s.world.validate().is_ok(), "{}: {:?}", s.id, s.world.validate());
            let precedence = if s.requires.contains(&lab_core::Capability::MostSpecificWins) {
                Precedence::MostSpecificWins
            } else {
                Precedence::DenyOverrides
            };
            let mut w = s.world.clone();
            for (i, step) in s.steps.iter().enumerate() {
                match step {
                    Step::Mutate { mutation } => w.apply(mutation),
                    Step::Expect { request, expect, why } => {
                        let got = Oracle::new(&w, precedence).check(request);
                        assert_eq!(got, *expect, "{} step {i}: {why}", s.id);
                    }
                    Step::ExpectList { user, action, expect } => {
                        assert_eq!(&Oracle::new(&w, precedence).accessible(user, action), expect, "{} step {i}", s.id);
                    }
                }
            }
        }
    }

    #[test]
    fn scenario_ids_are_unique() {
        let all = crate::all();
        let mut ids: Vec<&str> = all.iter().map(|s| s.id.as_str()).collect();
        ids.sort();
        let n = ids.len();
        ids.dedup();
        assert_eq!(n, ids.len());
    }
}

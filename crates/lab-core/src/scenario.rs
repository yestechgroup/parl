//! Scenarios: implementation-neutral specifications of authorization behaviour.
//!
//! A scenario is a world plus a script of steps. `Expect` steps state the decision every
//! implementation that supports the scenario's capabilities must return; `Mutate` steps change the
//! world between expectations. Scenarios contain no SQL: adapters do the translation.

use serde::{Deserialize, Serialize};

use crate::capability::Capability;
use crate::model::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Rbac,
    MultiTenancy,
    Hierarchy,
    Teams,
    ExplicitDeny,
    Abac,
    Rebac,
    Rls,
    EdgeCases,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Rbac => "RBAC",
            Category::MultiTenancy => "Multi-tenancy",
            Category::Hierarchy => "Hierarchy",
            Category::Teams => "Teams",
            Category::ExplicitDeny => "Explicit deny",
            Category::Abac => "ABAC",
            Category::Rebac => "Relationships",
            Category::Rls => "RLS",
            Category::EdgeCases => "Edge cases",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum Step {
    Expect { request: CheckRequest, expect: Decision, why: String },
    Mutate { mutation: Mutation },
    /// The sorted list of resources `user` may perform `action` on.
    ExpectList { user: Id, action: String, expect: Vec<Id> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scenario {
    pub id: String,
    pub category: Category,
    pub title: String,
    pub description: String,
    pub requires: Vec<Capability>,
    pub world: World,
    pub steps: Vec<Step>,
}

/// Small builder so scenario definitions read like a script.
pub struct ScenarioBuilder {
    s: Scenario,
}

impl ScenarioBuilder {
    pub fn new(id: &str, category: Category, title: &str) -> Self {
        Self {
            s: Scenario {
                id: id.into(),
                category,
                title: title.into(),
                description: String::new(),
                requires: vec![],
                world: World::default(),
                steps: vec![],
            },
        }
    }
    pub fn describe(mut self, d: &str) -> Self {
        self.s.description = d.into();
        self
    }
    pub fn requires(mut self, caps: &[Capability]) -> Self {
        self.s.requires.extend_from_slice(caps);
        self
    }
    pub fn world(mut self, w: World) -> Self {
        self.s.world = w;
        self
    }
    pub fn allow(mut self, user: &str, action: &str, resource: &str, why: &str) -> Self {
        self.s.steps.push(Step::Expect {
            request: CheckRequest::new(user, action, resource),
            expect: Decision::Allow,
            why: why.into(),
        });
        self
    }
    pub fn deny(mut self, user: &str, action: &str, resource: &str, why: &str) -> Self {
        self.s.steps.push(Step::Expect {
            request: CheckRequest::new(user, action, resource),
            expect: Decision::Deny,
            why: why.into(),
        });
        self
    }
    pub fn mutate(mut self, m: Mutation) -> Self {
        self.s.steps.push(Step::Mutate { mutation: m });
        self
    }
    pub fn list(mut self, user: &str, action: &str, expect: &[&str]) -> Self {
        let mut e: Vec<Id> = expect.iter().map(|s| s.to_string()).collect();
        e.sort();
        self.s.steps.push(Step::ExpectList { user: user.into(), action: action.into(), expect: e });
        self
    }
    pub fn build(self) -> Scenario {
        self.s
    }
}

//! `cedar_policy` and `cedar_schema`: Cedar artefacts as PostgreSQL values.
//!
//! A `cedar_policy` is parsed on input, so a malformed policy can never be stored. Its durable
//! form is versioned and has two parts: Cedar's JSON policy format (the EST, a structured AST that
//! Cedar promises to keep stable) and the source text as written, kept for comments, formatting
//! and review diffs. Every function that needs the AST rebuilds it from the EST, never from raw
//! Rust memory, so a Cedar or extension upgrade cannot make stored policies unreadable.
//!
//! A `cedar_schema` is stored the same way: the source text (Cedar schema syntax or JSON) and the
//! format it was written in. It is validated on input.

use std::collections::BTreeSet;
use std::ffi::CStr;

use cedar::{
    ActionConstraint, Effect, Policy, PolicyId, PolicySet, Schema, SchemaFragment, Template, TemplatePrincipalConstraint,
    TemplateResourceConstraint, ValidationMode, Validator,
};
use pgrx::prelude::*;
use pgrx::{InOutFuncs, JsonB, StringInfo};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Storage format version of `cedar_policy` values.
pub const POLICY_FORMAT: u8 = 1;
/// Storage format version of `cedar_schema` values.
pub const SCHEMA_FORMAT: u8 = 1;

/// A Cedar policy or policy template.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Serialize, Deserialize, PostgresType)]
#[inoutfuncs]
pub struct cedar_policy {
    /// Storage format version.
    pub v: u8,
    /// True when the policy has `?principal` or `?resource` slots.
    pub template: bool,
    /// Cedar's JSON policy format (EST).
    pub est: Value,
    /// The source text as written.
    pub src: String,
}

/// Either a static policy or a template, parsed.
pub enum Parsed {
    Static(Policy),
    Template(Template),
}

impl Parsed {
    pub fn effect(&self) -> Effect {
        match self {
            Parsed::Static(p) => p.effect(),
            Parsed::Template(t) => t.effect(),
        }
    }

    pub fn principal(&self) -> TemplatePrincipalConstraint {
        match self {
            Parsed::Template(t) => t.principal_constraint(),
            Parsed::Static(p) => match p.principal_constraint() {
                cedar::PrincipalConstraint::Any => TemplatePrincipalConstraint::Any,
                cedar::PrincipalConstraint::In(u) => TemplatePrincipalConstraint::In(Some(u)),
                cedar::PrincipalConstraint::Eq(u) => TemplatePrincipalConstraint::Eq(Some(u)),
                cedar::PrincipalConstraint::Is(t) => TemplatePrincipalConstraint::Is(t),
                cedar::PrincipalConstraint::IsIn(t, u) => TemplatePrincipalConstraint::IsIn(t, Some(u)),
            },
        }
    }

    pub fn action(&self) -> ActionConstraint {
        match self {
            Parsed::Static(p) => p.action_constraint(),
            Parsed::Template(t) => t.action_constraint(),
        }
    }

    pub fn resource(&self) -> TemplateResourceConstraint {
        match self {
            Parsed::Template(t) => t.resource_constraint(),
            Parsed::Static(p) => match p.resource_constraint() {
                cedar::ResourceConstraint::Any => TemplateResourceConstraint::Any,
                cedar::ResourceConstraint::In(u) => TemplateResourceConstraint::In(Some(u)),
                cedar::ResourceConstraint::Eq(u) => TemplateResourceConstraint::Eq(Some(u)),
                cedar::ResourceConstraint::Is(t) => TemplateResourceConstraint::Is(t),
                cedar::ResourceConstraint::IsIn(t, u) => TemplateResourceConstraint::IsIn(t, Some(u)),
            },
        }
    }
}

fn join_errors<E: std::fmt::Display>(items: impl IntoIterator<Item = E>) -> String {
    items.into_iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ")
}

fn invalid_input(what: &str, detail: String) -> ! {
    ereport!(
        PgLogLevel::ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_TEXT_REPRESENTATION,
        format!("invalid {what}: {detail}")
    );
    unreachable!()
}

impl cedar_policy {
    /// Parse Cedar source. A source with slots becomes a template.
    pub fn from_source(src: &str) -> Result<Self, String> {
        let (template, est) = match Policy::parse(None, src) {
            Ok(p) => (false, p.to_json().map_err(|e| e.to_string())?),
            Err(static_err) => match Template::parse(None, src).map(|t| t.to_json()) {
                Ok(Ok(est)) if est_has_slots(&est) => (true, est),
                _ => return Err(join_errors(static_err.iter())),
            },
        };
        Ok(Self { v: POLICY_FORMAT, template, est, src: src.trim().to_string() })
    }

    /// Build from Cedar's JSON policy format. The source text is Cedar's rendering of it.
    pub fn from_est(est: Value) -> Result<Self, String> {
        let is_template = est_has_slots(&est);
        let src = if is_template {
            Template::from_json(None, est.clone()).map_err(|e| e.to_string())?.to_string()
        } else {
            Policy::from_json(None, est.clone()).map_err(|e| e.to_string())?.to_string()
        };
        Ok(Self { v: POLICY_FORMAT, template: is_template, est, src })
    }

    /// A value read back from storage through `policy_json` (SPI cannot decode the type by name
    /// outside the `cedar` schema). The source text is not needed for evaluation.
    pub fn stored(est: Value, template: bool) -> Self {
        Self { v: POLICY_FORMAT, template, est, src: String::new() }
    }

    fn check_version(&self) {
        if self.v != POLICY_FORMAT {
            error!("cedar_policy storage format {} is not supported by this version of cedar_pg", self.v);
        }
    }

    /// Rebuild the AST under `id`.
    pub fn parse_as(&self, id: &str) -> Result<Parsed, String> {
        self.check_version();
        let id = Some(PolicyId::new(id));
        if self.template {
            Template::from_json(id, self.est.clone()).map(Parsed::Template).map_err(|e| e.to_string())
        } else {
            Policy::from_json(id, self.est.clone()).map(Parsed::Static).map_err(|e| e.to_string())
        }
    }

    pub fn parsed(&self) -> Parsed {
        self.parse_as("policy").unwrap_or_else(|e| error!("stored cedar_policy is unreadable: {e}"))
    }

    /// True when the policy has no `when` or `unless` clauses: its scope alone decides.
    pub fn unconditional(&self) -> bool {
        self.est.get("conditions").and_then(Value::as_array).is_none_or(|c| c.is_empty())
    }
}

fn est_has_slots(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.iter().any(|(k, x)| k == "slot" || est_has_slots(x)),
        Value::Array(a) => a.iter().any(est_has_slots),
        _ => false,
    }
}

impl InOutFuncs for cedar_policy {
    fn input(input: &CStr) -> Self {
        let src = input.to_str().unwrap_or_else(|_| invalid_input("cedar_policy", "not UTF-8".into()));
        cedar_policy::from_source(src).unwrap_or_else(|e| invalid_input("cedar_policy", e))
    }

    fn output(&self, buffer: &mut StringInfo) {
        buffer.push_str(&self.src);
    }
}

/// A Cedar schema, in Cedar schema syntax or JSON.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Serialize, Deserialize, PostgresType)]
#[inoutfuncs]
pub struct cedar_schema {
    pub v: u8,
    /// `cedar` or `json`.
    pub format: String,
    pub src: String,
}

impl cedar_schema {
    pub fn from_source(src: &str) -> Result<Self, String> {
        let trimmed = src.trim();
        let format = if trimmed.starts_with('{') { "json" } else { "cedar" };
        let s = Self { v: SCHEMA_FORMAT, format: format.into(), src: trimmed.to_string() };
        s.schema()?;
        Ok(s)
    }

    pub fn schema(&self) -> Result<Schema, String> {
        if self.v != SCHEMA_FORMAT {
            return Err(format!("cedar_schema storage format {} is not supported", self.v));
        }
        if self.format == "json" {
            Schema::from_json_str(&self.src).map_err(|e| e.to_string())
        } else {
            Schema::from_cedarschema_str(&self.src).map(|(s, _)| s).map_err(|e| e.to_string())
        }
    }

    fn fragment(&self) -> Result<SchemaFragment, String> {
        if self.format == "json" {
            SchemaFragment::from_json_str(&self.src).map_err(|e| e.to_string())
        } else {
            SchemaFragment::from_cedarschema_str(&self.src).map(|(s, _)| s).map_err(|e| e.to_string())
        }
    }

    pub fn checked(&self) -> Schema {
        self.schema().unwrap_or_else(|e| error!("stored cedar_schema is unreadable: {e}"))
    }
}

impl InOutFuncs for cedar_schema {
    fn input(input: &CStr) -> Self {
        let src = input.to_str().unwrap_or_else(|_| invalid_input("cedar_schema", "not UTF-8".into()));
        cedar_schema::from_source(src).unwrap_or_else(|e| invalid_input("cedar_schema", e))
    }

    fn output(&self, buffer: &mut StringInfo) {
        buffer.push_str(&self.src);
    }
}

// ---------------------------------------------------------------------------------------------
// Policy introspection
// ---------------------------------------------------------------------------------------------

/// Cedar's JSON policy format (EST) for the policy.
#[pg_extern(immutable, parallel_safe)]
fn policy_json(policy: cedar_policy) -> JsonB {
    policy.check_version();
    JsonB(policy.est)
}

/// Build a policy from Cedar's JSON policy format.
#[pg_extern(immutable, parallel_safe)]
fn policy_from_json(est: JsonB) -> cedar_policy {
    cedar_policy::from_est(est.0).unwrap_or_else(|e| invalid_input("cedar_policy JSON", e))
}

/// The policy as Cedar prints it (canonical formatting, comments dropped).
#[pg_extern(immutable, parallel_safe)]
fn policy_canonical(policy: cedar_policy) -> String {
    match policy.parsed() {
        Parsed::Static(p) => p.to_string(),
        Parsed::Template(t) => t.to_string(),
    }
}

/// `permit` or `forbid`.
#[pg_extern(immutable, parallel_safe)]
fn policy_effect(policy: cedar_policy) -> &'static str {
    match policy.parsed().effect() {
        Effect::Permit => "permit",
        Effect::Forbid => "forbid",
    }
}

/// True when the policy has `?principal` or `?resource` slots.
#[pg_extern(immutable, parallel_safe)]
fn policy_is_template(policy: cedar_policy) -> bool {
    policy.check_version();
    policy.template
}

/// True when the policy has no `when` or `unless` clause.
#[pg_extern(immutable, parallel_safe)]
fn policy_is_unconditional(policy: cedar_policy) -> bool {
    policy.check_version();
    policy.unconditional()
}

fn uid_opt(u: Option<cedar::EntityUid>, slot: &str) -> String {
    u.map(|u| u.to_string()).unwrap_or_else(|| format!("?{slot}"))
}

/// The principal scope: `any`, `== E`, `in E`, `is T` or `is T in E` (`?principal` for a slot).
#[pg_extern(immutable, parallel_safe)]
fn policy_principal_scope(policy: cedar_policy) -> String {
    match policy.parsed().principal() {
        TemplatePrincipalConstraint::Any => "any".into(),
        TemplatePrincipalConstraint::Eq(u) => format!("== {}", uid_opt(u, "principal")),
        TemplatePrincipalConstraint::In(u) => format!("in {}", uid_opt(u, "principal")),
        TemplatePrincipalConstraint::Is(t) => format!("is {t}"),
        TemplatePrincipalConstraint::IsIn(t, u) => format!("is {t} in {}", uid_opt(u, "principal")),
    }
}

/// The resource scope, in the same notation as `policy_principal_scope`.
#[pg_extern(immutable, parallel_safe)]
fn policy_resource_scope(policy: cedar_policy) -> String {
    match policy.parsed().resource() {
        TemplateResourceConstraint::Any => "any".into(),
        TemplateResourceConstraint::Eq(u) => format!("== {}", uid_opt(u, "resource")),
        TemplateResourceConstraint::In(u) => format!("in {}", uid_opt(u, "resource")),
        TemplateResourceConstraint::Is(t) => format!("is {t}"),
        TemplateResourceConstraint::IsIn(t, u) => format!("is {t} in {}", uid_opt(u, "resource")),
    }
}

/// The actions named in the action scope, or NULL when the policy applies to every action.
#[pg_extern(immutable, parallel_safe)]
fn policy_actions(policy: cedar_policy) -> Option<Vec<String>> {
    match policy.parsed().action() {
        ActionConstraint::Any => None,
        ActionConstraint::Eq(a) => Some(vec![a.to_string()]),
        ActionConstraint::In(v) => Some(v.iter().map(|a| a.to_string()).collect()),
    }
}

fn walk_est(v: &Value, parent_key: &str, types: &mut BTreeSet<String>, attrs: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            if let (Some(Value::String(t)), Some(Value::String(_))) = (m.get("type"), m.get("id")) {
                types.insert(t.clone());
            }
            if let Some(Value::String(t)) = m.get("entity_type") {
                types.insert(t.clone());
            }
            if parent_key == "." || parent_key == "has" {
                if let Some(Value::String(a)) = m.get("attr") {
                    let base = match m.get("left") {
                        Some(Value::Object(l)) => match l.get("Var") {
                            Some(Value::String(var)) => var.clone(),
                            _ => String::new(),
                        },
                        _ => String::new(),
                    };
                    attrs.insert(if base.is_empty() { format!(".{a}") } else { format!("{base}.{a}") });
                }
            }
            for (k, x) in m {
                walk_est(x, k, types, attrs);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| walk_est(x, parent_key, types, attrs)),
        _ => {}
    }
}

/// Every entity type the policy names, in its scope or its conditions.
#[pg_extern(immutable, parallel_safe)]
fn policy_entity_types(policy: cedar_policy) -> Vec<String> {
    policy.check_version();
    let (mut types, mut attrs) = (BTreeSet::new(), BTreeSet::new());
    walk_est(&policy.est, "", &mut types, &mut attrs);
    types.into_iter().collect()
}

/// Every attribute the policy reads or tests with `has`, as `principal.department`,
/// `resource.classification`, `context.ip` (or `.attr` when the base is not a variable).
#[pg_extern(immutable, parallel_safe)]
fn policy_attributes(policy: cedar_policy) -> Vec<String> {
    policy.check_version();
    let (mut types, mut attrs) = (BTreeSet::new(), BTreeSet::new());
    walk_est(&policy.est, "", &mut types, &mut attrs);
    attrs.into_iter().collect()
}

/// The policy's annotations (`@id("...")` and so on) as a JSON object.
#[pg_extern(immutable, parallel_safe)]
fn policy_annotations(policy: cedar_policy) -> JsonB {
    policy.check_version();
    JsonB(policy.est.get("annotations").cloned().unwrap_or_else(|| Value::Object(Default::default())))
}

/// Same policy, ignoring formatting and comments.
#[pg_extern(immutable, parallel_safe)]
fn policy_equivalent(a: cedar_policy, b: cedar_policy) -> bool {
    a.check_version();
    b.check_version();
    a.est == b.est
}

// ---------------------------------------------------------------------------------------------
// Storage format migration
// ---------------------------------------------------------------------------------------------

/// The storage format version of a stored policy value (`v`). Does not reject unknown versions,
/// so it can be used to find values that need `policy_reencode`.
#[pg_extern(immutable, parallel_safe)]
fn policy_format_version(policy: cedar_policy) -> i32 {
    i32::from(policy.v)
}

/// The policy in the current storage format: the AST is rebuilt from the stored EST by the
/// Cedar crate this library was built with (so an unreadable policy raises an error) and the EST
/// is re-emitted from it. The source text is kept. A new storage format version converts older
/// values here. `cedar.reencode_policies()` applies it to the policy store.
#[pg_extern(immutable, parallel_safe)]
fn policy_reencode(policy: cedar_policy) -> cedar_policy {
    let est = match policy.parsed() {
        Parsed::Static(p) => p.to_json(),
        Parsed::Template(t) => t.to_json(),
    }
    .unwrap_or_else(|e| error!("cannot re-emit the policy as JSON: {e}"));
    cedar_policy { v: POLICY_FORMAT, template: est_has_slots(&est), est, src: policy.src }
}

// ---------------------------------------------------------------------------------------------
// Schemas and validation
// ---------------------------------------------------------------------------------------------

/// The schema in Cedar's JSON schema format.
#[pg_extern(immutable, parallel_safe)]
fn schema_json(schema: cedar_schema) -> JsonB {
    let frag = schema.fragment().unwrap_or_else(|e| error!("stored cedar_schema is unreadable: {e}"));
    JsonB(frag.to_json_value().unwrap_or_else(|e| error!("{e}")))
}

/// The schema in Cedar schema syntax.
#[pg_extern(immutable, parallel_safe)]
fn schema_text(schema: cedar_schema) -> String {
    let frag = schema.fragment().unwrap_or_else(|e| error!("stored cedar_schema is unreadable: {e}"));
    frag.to_cedarschema().unwrap_or_else(|e| error!("{e}"))
}

/// Entity types the schema declares.
#[pg_extern(immutable, parallel_safe)]
fn schema_entity_types(schema: cedar_schema) -> Vec<String> {
    let s = schema.checked();
    let mut v: Vec<String> = s.entity_types().map(|t| t.to_string()).collect();
    v.sort();
    v
}

/// Actions the schema declares.
#[pg_extern(immutable, parallel_safe)]
fn schema_actions(schema: cedar_schema) -> Vec<String> {
    let s = schema.checked();
    let mut v: Vec<String> = s.actions().map(|a| a.to_string()).collect();
    v.sort();
    v
}

/// Validate a policy against a schema (strict mode). Returns the validation errors; an empty
/// array means the policy is valid for the schema.
#[pg_extern(immutable, parallel_safe)]
fn validate(policy: cedar_policy, schema: cedar_schema) -> Vec<String> {
    let mut set = PolicySet::new();
    let added = match policy.parsed() {
        Parsed::Static(p) => set.add(p),
        Parsed::Template(t) => set.add_template(t),
    };
    if let Err(e) = added {
        return vec![e.to_string()];
    }
    validate_set(&set, &schema.checked())
}

pub fn validate_set(set: &PolicySet, schema: &Schema) -> Vec<String> {
    let result = Validator::new(schema.clone()).validate(set, ValidationMode::Strict);
    result.validation_errors().map(|e| e.to_string()).collect()
}

/// True when the policy is valid for the schema.
#[pg_extern(immutable, parallel_safe)]
fn is_valid(policy: cedar_policy, schema: cedar_schema) -> bool {
    validate(policy, schema).is_empty()
}

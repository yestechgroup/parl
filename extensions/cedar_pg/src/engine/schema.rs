//! Schema enforcement.
//!
//! At most one row of `cedar.schemas` is `active`. While one is, statement triggers on
//! `cedar.policies`, `cedar.links`, `cedar.entities` and `cedar.entity_parents` call
//! `cedar.enforce_schema`, which validates the rows the statement wrote (enabled policies and
//! templates in strict mode, template links, entities with their current parents) and raises if
//! any do not conform. Activating a schema (inserting or updating a row so that it is active)
//! validates the whole store first, under SHARE locks on those tables, and refuses if anything
//! does not conform; `cedar.schema_violations(schema)` reports what would block it.
//!
//! The active schema is a stored flag, not a setting, so a session cannot switch enforcement off;
//! only a role that can update `cedar.schemas` can. A setting, `cedar.validate_requests`, opts a
//! session into also checking each request (types, context) and the entities it loads against
//! the active schema at evaluation time.
//!
//! The parsed active schema is cached per backend, tagged with `cedar.state.generation`, which
//! statement triggers on `cedar.schemas` bump like those on policies and links.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use cedar::{Context, Entities, EntityUid, PolicyId, PolicySet, Request, Schema, SlotId, ValidationMode, Validator};
use pgrx::guc::{GucContext, GucFlags, GucRegistry, GucSetting};
use pgrx::prelude::*;
use pgrx::{JsonB, spi};
use serde_json::Value;

use super::{LinkRow, current_generation, load_links, load_policies, parse_uid, spi_err};
use crate::types::{Parsed, cedar_policy, cedar_schema};

pub static VALIDATE_REQUESTS: GucSetting<bool> = GucSetting::<bool>::new(false);

pub fn init() {
    GucRegistry::define_bool_guc(
        c"cedar.validate_requests",
        c"Validate requests and entities against the active Cedar schema when evaluating them.",
        c"When on and a schema is active, cedar.authorize and cedar.is_authorized deny a request whose \
principal, action, resource or context, or whose entities, do not conform to the active schema.",
        &VALIDATE_REQUESTS,
        GucContext::Userset,
        GucFlags::default(),
    );
}

struct Active {
    generation: i64,
    /// (row version key, parsed schema), or None when no schema is active.
    schema: Option<(String, Rc<Schema>)>,
}

thread_local! {
    static ACTIVE: RefCell<Option<Active>> = const { RefCell::new(None) };
}

const HAS_ACTIVE_COLUMN: &str = "select exists (select 1 from pg_attribute
    where attrelid = to_regclass('cedar.schemas') and attname = 'active' and not attisdropped)";
/// The row version (xmin and ctid) identifies the stored value, so an unchanged schema is not
/// parsed again when the generation moves for a policy write.
const ACTIVE_SCHEMA: &str =
    "select xmin::text || '/' || ctid::text || '/' || id, schema::text from cedar.schemas where active";

fn load_active() -> Option<(String, String)> {
    Spi::connect(|c| {
        // A database still on 0.1.0 SQL (before ALTER EXTENSION UPDATE) has no `active` column.
        if !c.select(HAS_ACTIVE_COLUMN, Some(1), &[])?.first().get_one::<bool>()?.unwrap_or(false) {
            return Ok(None);
        }
        let t = c.select(ACTIVE_SCHEMA, Some(1), &[])?;
        if t.is_empty() {
            return Ok(None);
        }
        let row = t.first();
        Ok::<_, spi::SpiError>(Some((row.get::<String>(1)?.unwrap_or_default(), row.get::<String>(2)?.unwrap_or_default())))
    })
    .unwrap_or_else(|e| spi_err(e))
}

/// The active schema for the caller's snapshot, if any.
pub fn active() -> Option<Rc<Schema>> {
    let generation = current_generation();
    let cached = ACTIVE.with(|a| {
        a.borrow().as_ref().map(|a| (a.generation == generation, a.schema.clone()))
    });
    if let Some((true, s)) = &cached {
        return s.as_ref().map(|(_, s)| s.clone());
    }
    let previous = cached.and_then(|(_, s)| s);
    let schema = load_active().map(|(key, src)| match previous {
        Some((k, s)) if k == key => (k, s),
        _ => {
            let s = cedar_schema::from_source(&src)
                .and_then(|s| s.schema())
                .unwrap_or_else(|e| error!("cedar_pg: the active schema is unreadable: {e}"));
            (key, Rc::new(s))
        }
    });
    let out = schema.as_ref().map(|(_, s)| s.clone());
    ACTIVE.with(|a| *a.borrow_mut() = Some(Active { generation, schema }));
    out
}

/// The schema to evaluate requests against: the active one when `cedar.validate_requests` is on.
pub fn for_evaluation() -> Option<Rc<Schema>> {
    if VALIDATE_REQUESTS.get() { active() } else { None }
}

/// Entities parsed and checked against the schema (which also adds its action entities).
pub fn entities(json_entities: Vec<Value>, schema: &Schema) -> Result<Entities, String> {
    Entities::from_json_value(Value::Array(json_entities), Some(schema))
        .map_err(|e| format!("entities do not conform to the active schema: {e}"))
}

/// A request checked against the schema: entity types, the action, and the context.
pub fn request(p: EntityUid, a: EntityUid, r: EntityUid, ctx: Value, schema: &Schema) -> Result<Request, String> {
    // Parsing with the schema lets entity references and extension values be implicit. When it
    // fails, parse without it and let Request::new say what is wrong (an unknown action, a
    // principal or resource type, or the context).
    let context = match Context::from_json_value(ctx.clone(), Some((schema, &a))) {
        Ok(c) => c,
        Err(e) => Context::from_json_value(ctx, None)
            .map_err(|_| format!("context does not conform to the active schema: {e}"))?,
    };
    Request::new(p, a, r, context, Some(schema)).map_err(|e| format!("request does not conform to the active schema: {e}"))
}

// ---------------------------------------------------------------------------------------------
// Validating the store
// ---------------------------------------------------------------------------------------------

struct Violation {
    kind: &'static str,
    id: String,
    message: String,
}

/// Strict validation of the given policies and templates and links. A link's template is loaded
/// when it is not among `policies`.
fn policy_violations(schema: &Schema, mut policies: Vec<(String, cedar_policy)>, links: Vec<LinkRow>) -> Vec<Violation> {
    let have: HashSet<String> = policies.iter().map(|(id, _)| id.clone()).collect();
    let missing: Vec<String> = links
        .iter()
        .map(|(_, t, _, _)| t.clone())
        .filter(|t| !have.contains(t))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    if !missing.is_empty() {
        policies.extend(load_policies(Some(&missing)));
    }
    let mut out = Vec::new();
    let mut set = PolicySet::new();
    for (id, p) in &policies {
        let added = match p.parse_as(id) {
            Ok(Parsed::Static(x)) => set.add(x).map_err(|e| e.to_string()),
            Ok(Parsed::Template(t)) => set.add_template(t).map_err(|e| e.to_string()),
            Err(e) => Err(e),
        };
        if let Err(message) = added {
            out.push(Violation { kind: "policy", id: id.clone(), message });
        }
    }
    let mut link_ids = HashSet::new();
    for (id, template, principal, resource) in links {
        let mut slots = HashMap::new();
        if let Some(p) = principal {
            slots.insert(SlotId::principal(), parse_uid(&p));
        }
        if let Some(r) = resource {
            slots.insert(SlotId::resource(), parse_uid(&r));
        }
        match set.link(PolicyId::new(&template), PolicyId::new(&id), slots) {
            Ok(()) => {
                link_ids.insert(id);
            }
            Err(e) => out.push(Violation { kind: "link", id, message: e.to_string() }),
        }
    }
    let result = Validator::new(schema.clone()).validate(&set, ValidationMode::Strict);
    for e in result.validation_errors() {
        let id = e.policy_id().to_string();
        let kind = if link_ids.contains(&id) { "link" } else { "policy" };
        out.push(Violation { kind, id, message: e.to_string() });
    }
    out
}

const LINKS_OF: &str = "select id from cedar.links where template_id = any($1)";

/// Stored entities (all, or those with the given uids) in Cedar's entity JSON format, with their
/// current parents.
const ENTITIES: &str = "
select e.uid, e.attrs, array(select p.parent from cedar.entity_parents p where p.child = e.uid order by 1)
  from cedar.entities e
 where $1::text[] is null or e.uid = any($1)
 order by e.uid";

fn load_entities(uids: Option<&[String]>) -> Vec<(String, Value)> {
    Spi::connect(|c| {
        let mut v = Vec::new();
        for row in c.select(ENTITIES, None, &[uids.map(|u| u.to_vec()).into()])? {
            let uid = row.get::<String>(1)?.unwrap_or_default();
            let attrs = row.get::<JsonB>(2)?.map(|j| j.0).unwrap_or(Value::Null);
            let parents = row.get::<Vec<String>>(3)?.unwrap_or_default();
            let u = parse_uid(&uid);
            let json = serde_json::json!({
                "uid": super::uid_json(&u),
                "attrs": if attrs.is_object() { attrs } else { serde_json::json!({}) },
                "parents": parents.iter().map(|p| super::uid_json(&parse_uid(p))).collect::<Vec<_>>(),
            });
            v.push((uid, json));
        }
        Ok::<_, spi::SpiError>(v)
    })
    .unwrap_or_else(|e| spi_err(e))
}

fn entity_violations(schema: &Schema, entities: Vec<(String, Value)>) -> Vec<Violation> {
    if entities.is_empty() {
        return vec![];
    }
    let all: Vec<Value> = entities.iter().map(|(_, v)| v.clone()).collect();
    if Entities::from_json_value(Value::Array(all), Some(schema)).is_ok() {
        return vec![];
    }
    // Something does not conform: check one at a time to say which.
    entities
        .into_iter()
        .filter_map(|(uid, v)| {
            Entities::from_json_value(Value::Array(vec![v]), Some(schema))
                .err()
                .map(|e| Violation { kind: "entity", id: uid, message: e.to_string() })
        })
        .collect()
}

fn store_violations(schema: &Schema) -> Vec<Violation> {
    let mut v = policy_violations(schema, load_policies(None), load_links(None));
    v.extend(entity_violations(schema, load_entities(None)));
    v
}

fn raise(violations: Vec<Violation>, what: &str) {
    if violations.is_empty() {
        return;
    }
    let n = violations.len();
    let mut detail: Vec<String> =
        violations.iter().take(10).map(|v| format!("{} {}: {}", v.kind, v.id, v.message)).collect();
    if n > 10 {
        detail.push(format!("... and {} more", n - 10));
    }
    ereport!(
        PgLogLevel::ERROR,
        PgSqlErrorCode::ERRCODE_CHECK_VIOLATION,
        format!("cedar_pg: {what}: {n} {} not conform to the active schema", if n == 1 { "item does" } else { "items do" }),
        detail.join("\n")
    );
}

/// Everything in the store that does not conform to `schema`: enabled policies and templates
/// (strict validation), template links, and entities. One row per error. Use it before
/// activating a schema.
#[pg_extern(stable)]
fn schema_violations(
    schema: cedar_schema,
) -> TableIterator<'static, (name!(kind, String), name!(id, String), name!(message, String))> {
    let s = schema.checked();
    TableIterator::new(store_violations(&s).into_iter().map(|v| (v.kind.to_string(), v.id, v.message)))
}

/// Called by the schema enforcement triggers: raise if the given rows do not conform to the
/// active schema. `kind` is `policy`, `link`, `entity` (uids) or `entity_parent` (child uids),
/// or `all` (`ids` ignored) to check the whole store.
#[pg_extern]
fn enforce_schema(kind: &str, ids: Option<Vec<String>>) {
    let Some(schema) = active() else { return };
    let ids = ids.unwrap_or_default();
    match kind {
        "all" => raise(store_violations(&schema), "cannot activate the schema"),
        "policy" => {
            let policies = load_policies(Some(&ids));
            let templates: Vec<String> =
                policies.iter().filter(|(_, p)| p.template).map(|(id, _)| id.clone()).collect();
            let links = if templates.is_empty() { vec![] } else { load_links(Some(&links_of(templates))) };
            raise(policy_violations(&schema, policies, links), "policy write rejected");
        }
        "link" => raise(policy_violations(&schema, vec![], load_links(Some(&ids))), "link write rejected"),
        "entity" | "entity_parent" => {
            raise(entity_violations(&schema, load_entities(Some(&ids))), "entity write rejected")
        }
        _ => error!("cedar_pg: enforce_schema: unknown kind {kind:?}"),
    }
}

fn links_of(templates: Vec<String>) -> Vec<String> {
    Spi::connect(|c| {
        let mut v = Vec::new();
        for row in c.select(LINKS_OF, None, &[templates.into()])? {
            v.push(row.get::<String>(1)?.unwrap_or_default());
        }
        Ok::<_, spi::SpiError>(v)
    })
    .unwrap_or_else(|e| spi_err(e))
}

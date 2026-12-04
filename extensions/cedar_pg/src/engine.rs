//! The authorization engine: a per-backend policy cache, principal-indexed policy slicing,
//! entity loading and the check and list entry points.
//!
//! # Cache
//!
//! Parsing policies and building a policy set must not happen per row or per check. Each backend
//! keeps one parsed copy of the enabled policies and template links, tagged with the value of
//! `cedar.state.generation`. Statement triggers on `cedar.policies` and `cedar.links` set that
//! value from a sequence, so it is read through the caller's snapshot (a transaction sees its own
//! policy changes, and never sees uncommitted ones from others) and a rolled-back change can
//! never leave a generation number behind that a later commit reuses.
//!
//! # Slicing
//!
//! Cedar's authorizer evaluates every policy in the set it is given. With one template link per
//! grant, that is tens of thousands of policies. Instead the cache indexes policies by the entity
//! named in their principal scope. A request is evaluated against the slice of policies whose
//! principal and action scopes can match it: the policies keyed by the principal or one of its
//! ancestors, plus those with no principal entity (`principal`, `principal is T`). Policies
//! outside the slice cannot apply, so the decision is the same as against the whole set.
//!
//! # Listing
//!
//! `list_resources` turns the resource scopes of the permits in the slice into candidates (the
//! scope entity and its descendants, or every entity of the type for an unscoped permit). A
//! candidate reached through a permit without conditions, and outside the resource scope of every
//! forbid in the slice, is allowed by construction. Every other candidate is evaluated by Cedar.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::str::FromStr as _;

use cedar::{
    ActionConstraint, Authorizer, Context, Decision, Effect, Entities, EntityTypeName, EntityUid, Policy, PolicyId,
    PolicySet, Request, SlotId, Template, TemplatePrincipalConstraint, TemplateResourceConstraint,
};
use pgrx::prelude::*;
use pgrx::{JsonB, spi};
use serde_json::{Value, json};

use crate::types::{Parsed, cedar_policy};

/// A principal or resource scope after slots are filled in.
#[derive(Debug, Clone)]
enum Scope {
    Any,
    Is(EntityTypeName),
    Eq(EntityUid),
    In(EntityUid),
    IsIn(EntityTypeName, EntityUid),
}

impl Scope {
    fn key(&self) -> Option<&EntityUid> {
        match self {
            Scope::Eq(u) | Scope::In(u) | Scope::IsIn(_, u) => Some(u),
            Scope::Any | Scope::Is(_) => None,
        }
    }

    /// Does `uid`, with ancestors `anc` (including itself), satisfy the scope?
    fn admits(&self, uid: &EntityUid, anc: &HashSet<EntityUid>) -> bool {
        match self {
            Scope::Any => true,
            Scope::Is(t) => uid.type_name() == t,
            Scope::Eq(u) => u == uid,
            Scope::In(u) => anc.contains(u),
            Scope::IsIn(t, u) => uid.type_name() == t && anc.contains(u),
        }
    }

    fn from_principal(c: TemplatePrincipalConstraint, slot: Option<&EntityUid>) -> Result<Scope, String> {
        let fill = |u: Option<EntityUid>| u.or_else(|| slot.cloned()).ok_or_else(|| "missing ?principal".to_string());
        Ok(match c {
            TemplatePrincipalConstraint::Any => Scope::Any,
            TemplatePrincipalConstraint::Is(t) => Scope::Is(t),
            TemplatePrincipalConstraint::Eq(u) => Scope::Eq(fill(u)?),
            TemplatePrincipalConstraint::In(u) => Scope::In(fill(u)?),
            TemplatePrincipalConstraint::IsIn(t, u) => Scope::IsIn(t, fill(u)?),
        })
    }

    fn from_resource(c: TemplateResourceConstraint, slot: Option<&EntityUid>) -> Result<Scope, String> {
        let fill = |u: Option<EntityUid>| u.or_else(|| slot.cloned()).ok_or_else(|| "missing ?resource".to_string());
        Ok(match c {
            TemplateResourceConstraint::Any => Scope::Any,
            TemplateResourceConstraint::Is(t) => Scope::Is(t),
            TemplateResourceConstraint::Eq(u) => Scope::Eq(fill(u)?),
            TemplateResourceConstraint::In(u) => Scope::In(fill(u)?),
            TemplateResourceConstraint::IsIn(t, u) => Scope::IsIn(t, fill(u)?),
        })
    }
}

fn action_admits(c: &ActionConstraint, action: &EntityUid, anc: &HashSet<EntityUid>) -> bool {
    match c {
        ActionConstraint::Any => true,
        ActionConstraint::Eq(a) => a == action,
        ActionConstraint::In(v) => v.iter().any(|a| anc.contains(a)),
    }
}

enum Source {
    Static(Policy),
    Link { template: PolicyId, slots: HashMap<SlotId, EntityUid> },
}

struct Entry {
    id: PolicyId,
    source: Source,
    effect: Effect,
    principal: Scope,
    action: ActionConstraint,
    resource: Scope,
    unconditional: bool,
}

struct Cache {
    generation: i64,
    templates: HashMap<PolicyId, Template>,
    entries: Vec<Entry>,
    by_principal: HashMap<EntityUid, Vec<usize>>,
    unindexed: Vec<usize>,
}

thread_local! {
    static CACHE: RefCell<Option<Rc<Cache>>> = const { RefCell::new(None) };
}

fn spi_err(e: spi::SpiError) -> ! {
    error!("cedar_pg: SPI error: {e}")
}

pub fn parse_uid(s: &str) -> EntityUid {
    EntityUid::from_str(s.trim()).unwrap_or_else(|e| {
        ereport!(
            PgLogLevel::ERROR,
            PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
            format!("invalid Cedar entity uid {s:?}: {e}")
        );
        unreachable!()
    })
}

fn current_generation() -> i64 {
    crate::graph::generation()
}

fn cache() -> Rc<Cache> {
    let generation = current_generation();
    if let Some(c) = CACHE.with(|c| c.borrow().clone()) {
        if c.generation == generation {
            return c;
        }
    }
    let built = Rc::new(build_cache(generation).unwrap_or_else(|e| error!("cedar_pg: cannot load policies: {e}")));
    CACHE.with(|c| *c.borrow_mut() = Some(built.clone()));
    built
}

/// Drop this backend's policy cache (it is rebuilt on next use). For tests and benchmarks.
#[pg_extern]
fn reset_cache() {
    CACHE.with(|c| *c.borrow_mut() = None);
}

fn build_cache(generation: i64) -> Result<Cache, String> {
    let mut templates: HashMap<PolicyId, Template> = HashMap::new();
    let mut template_meta: HashMap<PolicyId, (bool, Parsed)> = HashMap::new();
    let mut entries: Vec<Entry> = Vec::new();

    let policies: Vec<(String, cedar_policy)> = Spi::connect(|c| {
        let t = c.select(
            "select id, cedar.policy_json(policy), cedar.policy_is_template(policy)
               from cedar.policies where enabled order by id",
            None,
            &[],
        )?;
        let mut v = Vec::new();
        for row in t {
            let est = row.get::<JsonB>(2)?.map(|j| j.0).unwrap_or(Value::Null);
            let template = row.get::<bool>(3)?.unwrap_or(false);
            v.push((row.get::<String>(1)?.unwrap_or_default(), cedar_policy::stored(est, template)));
        }
        Ok::<_, spi::SpiError>(v)
    })
    .unwrap_or_else(|e| spi_err(e));

    for (id, p) in policies {
        let unconditional = p.unconditional();
        let parsed = p.parse_as(&id).map_err(|e| format!("policy {id}: {e}"))?;
        match parsed {
            Parsed::Template(t) => {
                templates.insert(PolicyId::new(&id), t.clone());
                template_meta.insert(PolicyId::new(&id), (unconditional, Parsed::Template(t)));
            }
            Parsed::Static(pol) => {
                let principal = Scope::from_principal(Parsed::Static(pol.clone()).principal(), None)?;
                let resource = Scope::from_resource(Parsed::Static(pol.clone()).resource(), None)?;
                entries.push(Entry {
                    id: PolicyId::new(&id),
                    effect: pol.effect(),
                    action: pol.action_constraint(),
                    principal,
                    resource,
                    unconditional,
                    source: Source::Static(pol),
                });
            }
        }
    }

    let links: Vec<(String, String, Option<String>, Option<String>)> = Spi::connect(|c| {
        let t = c.select(
            "select l.id, l.template_id, l.principal, l.resource
               from cedar.links l join cedar.policies p on p.id = l.template_id
              where p.enabled order by l.id",
            None,
            &[],
        )?;
        let mut v = Vec::new();
        for row in t {
            v.push((
                row.get::<String>(1)?.unwrap_or_default(),
                row.get::<String>(2)?.unwrap_or_default(),
                row.get::<String>(3)?,
                row.get::<String>(4)?,
            ));
        }
        Ok::<_, spi::SpiError>(v)
    })
    .unwrap_or_else(|e| spi_err(e));

    for (id, template_id, principal, resource) in links {
        let tid = PolicyId::new(&template_id);
        let (unconditional, parsed) =
            template_meta.get(&tid).ok_or_else(|| format!("link {id}: {template_id} is not a template"))?;
        let p_uid = principal.as_deref().map(parse_uid);
        let r_uid = resource.as_deref().map(parse_uid);
        let pc = parsed.principal();
        let rc = parsed.resource();
        let mut slots = HashMap::new();
        if pc.has_slot() {
            slots.insert(SlotId::principal(), p_uid.clone().ok_or_else(|| format!("link {id}: ?principal not given"))?);
        } else if p_uid.is_some() {
            return Err(format!("link {id}: template {template_id} has no ?principal slot"));
        }
        if rc.has_slot() {
            slots.insert(SlotId::resource(), r_uid.clone().ok_or_else(|| format!("link {id}: ?resource not given"))?);
        } else if r_uid.is_some() {
            return Err(format!("link {id}: template {template_id} has no ?resource slot"));
        }
        entries.push(Entry {
            id: PolicyId::new(&id),
            effect: parsed.effect(),
            action: parsed.action(),
            principal: Scope::from_principal(pc, p_uid.as_ref())?,
            resource: Scope::from_resource(rc, r_uid.as_ref())?,
            unconditional: *unconditional,
            source: Source::Link { template: tid, slots },
        });
    }

    let mut by_principal: HashMap<EntityUid, Vec<usize>> = HashMap::new();
    let mut unindexed = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        match e.principal.key() {
            Some(k) => by_principal.entry(k.clone()).or_default().push(i),
            None => unindexed.push(i),
        }
    }
    Ok(Cache { generation, templates, entries, by_principal, unindexed })
}

impl Cache {
    /// Entries whose principal and action scopes match the request.
    fn slice(&self, principal: &EntityUid, p_anc: &HashSet<EntityUid>, action: &EntityUid, a_anc: &HashSet<EntityUid>) -> Vec<usize> {
        let mut out: Vec<usize> = Vec::new();
        let keyed = p_anc.iter().filter_map(|a| self.by_principal.get(a)).flatten();
        for &i in self.unindexed.iter().chain(keyed) {
            let e = &self.entries[i];
            if e.principal.admits(principal, p_anc) && action_admits(&e.action, action, a_anc) {
                out.push(i);
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    fn policy_set(&self, slice: &[usize]) -> PolicySet {
        let mut set = PolicySet::new();
        let mut added: HashSet<&PolicyId> = HashSet::new();
        for &i in slice {
            let e = &self.entries[i];
            let r = match &e.source {
                Source::Static(p) => set.add(p.clone()),
                Source::Link { template, slots } => {
                    if added.insert(template) {
                        if let Err(err) = set.add_template(self.templates[template].clone()) {
                            error!("cedar_pg: {err}");
                        }
                    }
                    set.link(template.clone(), e.id.clone(), slots.clone())
                }
            };
            if let Err(err) = r {
                error!("cedar_pg: policy {}: {err}", e.id);
            }
        }
        set
    }
}

/// The entities a request reads, loaded in two steps. First the seeds (principal, action,
/// resources) with their attributes and, from `cedar.entity_ancestors`, all their ancestors: that
/// is enough to slice the policies. Then, once the policy set is known, the ancestors that the
/// evaluation can reach as values.
///
/// Cedar reads an entity's data (attributes, ancestors) only when the entity is a value: one of
/// the seeds, an entity literal or template slot value in a policy, or an entity reference in the
/// context or in the attributes of an entity that is read. Every other ancestor of a seed only
/// matters on the right of an `in`, and the right of an `in` is itself always such a value. So an
/// ancestor is loaded only when it is referenced, and each loaded entity is given to Cedar with,
/// as parents, those of its ancestors that can be values. That gives the same decisions as
/// loading every ancestor (which the 0.1.0 schema still does), without Cedar computing the
/// transitive closure of a whole chain on every request.
struct Graph {
    nodes: HashMap<String, crate::graph::Node>,
    /// Every ancestor of the seeds is loaded (0.1.0 schema, or a cycle somewhere in the store).
    complete: bool,
}

impl Graph {
    fn load(seeds: &[String]) -> Graph {
        let mut uniq: Vec<String> = seeds.to_vec();
        uniq.sort_unstable();
        uniq.dedup();
        let Some((nodes, cyclic)) = crate::graph::closure_nodes(&uniq) else {
            return Graph { nodes: crate::graph::legacy_nodes(&uniq).into_iter().collect(), complete: true };
        };
        let mut g = Graph { nodes: nodes.into_iter().collect(), complete: false };
        if cyclic {
            // Load everything, so that Cedar sees (and rejects) a cycle exactly where it would
            // with every ancestor loaded.
            let rest: HashSet<String> =
                g.nodes.values().flat_map(|n| n.parents.iter()).filter(|u| !g.nodes.contains_key(*u)).cloned().collect();
            g.add(rest.into_iter().collect());
            g.complete = true;
        }
        g
    }

    fn add(&mut self, uids: Vec<String>) {
        if uids.is_empty() {
            return;
        }
        let (nodes, _) = crate::graph::closure_nodes(&uids).unwrap_or_else(|| error!("cedar_pg: entity graph changed"));
        self.nodes.extend(nodes);
    }

    /// The entity itself and all of its ancestors.
    fn ancestors(&self, uid: &EntityUid) -> HashSet<EntityUid> {
        let mut out = HashSet::new();
        let mut seen = HashSet::new();
        let mut queue = VecDeque::from([uid.to_string()]);
        while let Some(u) = queue.pop_front() {
            if !seen.insert(u.clone()) {
                continue;
            }
            if let Ok(parsed) = EntityUid::from_str(&u) {
                out.insert(parsed);
            }
            if let Some(n) = self.nodes.get(&u) {
                queue.extend(n.parents.iter().cloned());
            }
        }
        out
    }

    /// The Cedar entity store for evaluating against `set` with context `ctx`.
    fn entities(mut self, set: &PolicySet, ctx: &Value) -> Entities {
        if !self.complete {
            // Every entity that can be a value during evaluation, other than the seeds.
            let mut wanted: HashSet<String> = HashSet::new();
            for p in set.policies() {
                wanted.extend(p.entity_literals().iter().map(|u| u.to_string()));
                wanted.extend(p.template_links().into_iter().flat_map(|l| l.into_values()).map(|u| u.to_string()));
            }
            entity_refs(ctx, &mut wanted);
            let mut scanned: HashSet<String> = HashSet::new();
            loop {
                for (uid, n) in &self.nodes {
                    if scanned.insert(uid.clone()) {
                        if let Some(attrs) = &n.attrs {
                            entity_refs(attrs, &mut wanted);
                        }
                    }
                }
                let reachable: HashSet<&String> = self.nodes.values().flat_map(|n| n.parents.iter()).collect();
                let need: Vec<String> =
                    wanted.iter().filter(|u| reachable.contains(u) && !self.nodes.contains_key(*u)).cloned().collect();
                if need.is_empty() {
                    break;
                }
                self.add(need);
            }
            // The right of an `in` is always in `wanted` or loaded; other ancestors can go.
            wanted.extend(self.nodes.keys().cloned());
            for n in self.nodes.values_mut() {
                n.parents.retain(|p| wanted.contains(p));
            }
        }
        let mut json_entities = Vec::with_capacity(self.nodes.len());
        for (uid, n) in self.nodes {
            let Some(attrs) = n.attrs else { continue };
            let attrs = if attrs.is_object() { attrs } else { json!({}) };
            json_entities.push(json!({
                "uid": stored_uid_json(&uid),
                "attrs": attrs,
                "parents": n.parents.iter().map(|p| stored_uid_json(p)).collect::<Vec<_>>(),
            }));
        }
        Entities::from_json_value(Value::Array(json_entities), None)
            .unwrap_or_else(|e| error!("cedar_pg: stored entities are invalid: {e}"))
    }
}

/// Add every entity reference in a Cedar JSON value (`{"__entity": {"type": T, "id": I}}`, and
/// for good measure any `{"type": T, "id": I}` record) to `out`, as uids.
fn entity_refs(v: &Value, out: &mut HashSet<String>) {
    match v {
        Value::Array(items) => items.iter().for_each(|i| entity_refs(i, out)),
        Value::Object(m) => {
            let as_uid = |r: &Value| EntityUid::from_json(r.clone()).ok().map(|u| u.to_string());
            if let Some(u) = m.get("__entity").and_then(as_uid) {
                out.insert(u);
            } else if m.len() == 2 && m.contains_key("type") && m.contains_key("id") {
                if let Some(u) = as_uid(v) {
                    out.insert(u);
                }
            }
            m.values().for_each(|i| entity_refs(i, out));
        }
        _ => {}
    }
}

/// `uid_json` for a uid as the extension stores it, without running Cedar's parser: a stored uid
/// is in the canonical form `Type::"id"`, with the id escaped as Rust's `escape_debug` does
/// (Cedar's `Display`). Cedar still checks the type name when it reads the JSON. Anything
/// unexpected goes through the parser.
fn stored_uid_json(s: &str) -> Value {
    fn unescape(esc: &str) -> Option<String> {
        let mut out = String::with_capacity(esc.len());
        let mut chars = esc.chars();
        while let Some(c) = chars.next() {
            if c == '"' {
                return None;
            }
            if c != '\\' {
                out.push(c);
                continue;
            }
            out.push(match chars.next()? {
                't' => '\t',
                'r' => '\r',
                'n' => '\n',
                '0' => '\0',
                '\\' => '\\',
                '"' => '"',
                '\'' => '\'',
                'u' => {
                    let rest = chars.as_str();
                    let end = rest.find('}')?;
                    let hex = rest.strip_prefix('{')?.get(..end - 1)?;
                    let c = char::from_u32(u32::from_str_radix(hex, 16).ok()?)?;
                    chars = rest[end + 1..].chars();
                    c
                }
                _ => return None,
            });
        }
        Some(out)
    }
    let fast = s.split_once("::\"").and_then(|(t, rest)| {
        let id = unescape(rest.strip_suffix('"')?)?;
        let plain = !t.is_empty() && t.split("::").all(|p| {
            p.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        plain.then(|| json!({"type": t, "id": id}))
    });
    fast.unwrap_or_else(|| uid_json(&parse_uid(s)))
}

pub fn uid_json(u: &EntityUid) -> Value {
    json!({"type": u.type_name().to_string(), "id": u.id().unescaped()})
}

fn context_from(ctx: Value) -> Context {
    Context::from_json_value(ctx, None).unwrap_or_else(|e| {
        ereport!(PgLogLevel::ERROR, PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE, format!("invalid Cedar context: {e}"));
        unreachable!()
    })
}

struct Evaluated {
    decision: Decision,
    reasons: Vec<String>,
    errors: Vec<String>,
}

fn evaluate(principal: &str, action: &str, resource: &str, ctx: Value) -> Evaluated {
    let (p, a, r) = (parse_uid(principal), parse_uid(action), parse_uid(resource));
    let cache = cache();
    let graph = Graph::load(&[p.to_string(), a.to_string(), r.to_string()]);
    let p_anc = graph.ancestors(&p);
    let a_anc = graph.ancestors(&a);
    let slice = cache.slice(&p, &p_anc, &a, &a_anc);
    let set = cache.policy_set(&slice);
    let entities = graph.entities(&set, &ctx);
    let request = Request::new(p, a, r, context_from(ctx), None)
        .unwrap_or_else(|e| error!("cedar_pg: invalid request: {e}"));
    let response = Authorizer::new().is_authorized(&request, &set, &entities);
    let mut reasons: Vec<String> = response.diagnostics().reason().map(|id| id.to_string()).collect();
    reasons.sort();
    Evaluated {
        decision: response.decision(),
        reasons,
        errors: response.diagnostics().errors().map(|e| e.to_string()).collect(),
    }
}

/// Is `principal` allowed to perform `action` on `resource`? Arguments are Cedar entity uids
/// such as `User::"alice"`. Fails closed: an error in a policy means that policy is skipped,
/// as in Cedar, and an error loading policies or entities raises.
#[pg_extern(stable)]
fn authorize(principal: &str, action: &str, resource: &str, context: default!(JsonB, "'{}'")) -> bool {
    evaluate(principal, action, resource, context.0).decision == Decision::Allow
}

/// The full decision: `{"decision": "allow"|"deny", "reasons": [policy ids], "errors": [...]}`.
/// `reasons` are the determining policies (the permits that allowed, or the forbids that denied).
#[pg_extern(stable)]
fn is_authorized(principal: &str, action: &str, resource: &str, context: default!(JsonB, "'{}'")) -> JsonB {
    let ev = evaluate(principal, action, resource, context.0);
    JsonB(json!({
        "decision": if ev.decision == Decision::Allow { "allow" } else { "deny" },
        "reasons": ev.reasons,
        "errors": ev.errors,
    }))
}

/// Ids (not uids) of the entities of type `resource_type` that `principal` may perform
/// `action` on.
#[pg_extern(stable)]
fn list_resources(
    principal: &str,
    action: &str,
    resource_type: &str,
    context: default!(JsonB, "'{}'"),
) -> SetOfIterator<'static, String> {
    SetOfIterator::new(list_inner(principal, action, resource_type, context.0))
}

fn list_inner(principal: &str, action: &str, resource_type: &str, ctx: Value) -> Vec<String> {
    let (p, a) = (parse_uid(principal), parse_uid(action));
    let rtype = EntityTypeName::from_str(resource_type.trim()).unwrap_or_else(|e| {
        ereport!(PgLogLevel::ERROR, PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE, format!("invalid entity type: {e}"));
        unreachable!()
    });
    let cache = cache();
    let graph = Graph::load(&[p.to_string(), a.to_string()]);
    let p_anc = graph.ancestors(&p);
    let a_anc = graph.ancestors(&a);
    drop(graph);
    let slice = cache.slice(&p, &p_anc, &a, &a_anc);

    // Candidate roots from permits, and the scope of forbids.
    let (mut in_roots, mut in_fast, mut eq_roots, mut eq_fast) = (vec![], vec![], vec![], vec![]);
    let (mut scan, mut scan_fast) = (false, true);
    let mut forbid_in: Vec<String> = vec![];
    let mut forbid_eq: Vec<String> = vec![];
    let mut forbid_all = false;
    for &i in &slice {
        let e = &cache.entries[i];
        let type_ok = |t: &EntityTypeName| *t == rtype;
        match e.effect {
            Effect::Permit => match &e.resource {
                Scope::In(u) => {
                    in_roots.push(u.to_string());
                    in_fast.push(e.unconditional);
                }
                Scope::IsIn(t, u) if type_ok(t) => {
                    in_roots.push(u.to_string());
                    in_fast.push(e.unconditional);
                }
                Scope::Eq(u) => {
                    eq_roots.push(u.to_string());
                    eq_fast.push(e.unconditional);
                }
                Scope::Any => {
                    scan = true;
                    scan_fast &= e.unconditional;
                }
                Scope::Is(t) if type_ok(t) => {
                    scan = true;
                    scan_fast &= e.unconditional;
                }
                Scope::IsIn(..) | Scope::Is(_) => {}
            },
            Effect::Forbid => match &e.resource {
                Scope::In(u) | Scope::IsIn(_, u) => forbid_in.push(u.to_string()),
                Scope::Eq(u) => forbid_eq.push(u.to_string()),
                Scope::Any | Scope::Is(_) => forbid_all = true,
            },
        }
    }
    if in_roots.is_empty() && eq_roots.is_empty() && !scan {
        return vec![];
    }

    // Candidates, by id: entities of the resource type, each with whether an unconditional permit
    // reaches it. Only stored entities are listed; roots and `==` targets need not be stored.
    let rt = rtype.to_string();
    let split = |roots: &[String], fast: &[bool], want: bool| -> Vec<String> {
        roots.iter().zip(fast).filter(|(_, f)| **f == want).map(|(r, _)| r.clone()).collect()
    };
    let mut cand: HashMap<String, bool> = HashMap::new();
    for id in crate::graph::descendant_ids(&split(&in_roots, &in_fast, true), &rt) {
        cand.insert(id, true);
    }
    for id in crate::graph::stored_ids(&split(&eq_roots, &eq_fast, true), &rt) {
        cand.insert(id, true);
    }
    for id in crate::graph::descendant_ids(&split(&in_roots, &in_fast, false), &rt) {
        cand.entry(id).or_insert(false);
    }
    for id in crate::graph::stored_ids(&split(&eq_roots, &eq_fast, false), &rt) {
        cand.entry(id).or_insert(false);
    }
    if scan {
        for id in crate::graph::of_type(&rt) {
            let e = cand.entry(id).or_insert(scan_fast);
            *e |= scan_fast;
        }
    }
    // With a forbid on every resource, every candidate is evaluated anyway.
    let forbidden: HashSet<String> = if forbid_all {
        HashSet::new()
    } else {
        let mut f: HashSet<String> = crate::graph::descendant_ids(&forbid_in, &rt).into_iter().collect();
        f.extend(crate::graph::stored_ids(&forbid_eq, &rt));
        f
    };

    let mut allowed: Vec<String> = Vec::new();
    let mut to_evaluate: Vec<EntityUid> = Vec::new();
    for (id, fast) in cand {
        if fast && !forbid_all && !forbidden.contains(&id) {
            allowed.push(id);
        } else {
            to_evaluate.push(EntityUid::from_type_name_and_id(rtype.clone(), cedar::EntityId::new(&id)));
        }
    }

    if !to_evaluate.is_empty() {
        let mut seeds: Vec<String> = vec![p.to_string(), a.to_string()];
        seeds.extend(to_evaluate.iter().map(|u| u.to_string()));
        let set = cache.policy_set(&slice);
        let entities = Graph::load(&seeds).entities(&set, &ctx);
        let authorizer = Authorizer::new();
        let context = context_from(ctx);
        for r in to_evaluate {
            let id = r.id().unescaped().to_string();
            let request = Request::new(p.clone(), a.clone(), r, context.clone(), None)
                .unwrap_or_else(|e| error!("cedar_pg: invalid request: {e}"));
            if authorizer.is_authorized(&request, &set, &entities).decision() == Decision::Allow {
                allowed.push(id);
            }
        }
    }
    allowed.sort();
    allowed
}

/// Normalise a Cedar entity uid to the form the extension stores (`Type::"id"`).
#[pg_extern(immutable, parallel_safe)]
fn canonical_uid(uid: &str) -> String {
    parse_uid(uid).to_string()
}

/// Build a uid from a type and an id, escaping the id.
#[pg_extern(immutable, parallel_safe)]
fn uid(entity_type: &str, id: &str) -> String {
    let t = EntityTypeName::from_str(entity_type.trim()).unwrap_or_else(|e| {
        ereport!(PgLogLevel::ERROR, PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE, format!("invalid entity type: {e}"));
        unreachable!()
    });
    EntityUid::from_type_name_and_id(t, cedar::EntityId::new(id)).to_string()
}

/// The id part of a uid, unescaped.
#[pg_extern(immutable, parallel_safe)]
fn uid_id(uid: &str) -> String {
    parse_uid(uid).id().unescaped().to_string()
}

/// The type part of a uid.
#[pg_extern(immutable, parallel_safe)]
fn uid_type(uid: &str) -> String {
    parse_uid(uid).type_name().to_string()
}

/// Insert or replace entities given in Cedar's entity JSON format
/// (`[{"uid": {"type": "User", "id": "alice"}, "attrs": {...}, "parents": [...]}]`).
/// Each entity's parents are replaced. Returns the number of entities written.
#[pg_extern]
fn put_entities(entities: JsonB) -> i64 {
    let Value::Array(list) = entities.0 else {
        error!("cedar_pg: put_entities expects a JSON array");
    };
    let mut uids = Vec::with_capacity(list.len());
    let mut types = Vec::with_capacity(list.len());
    let mut attrs = Vec::with_capacity(list.len());
    let mut edge_child = Vec::new();
    let mut edge_parent = Vec::new();
    for v in &list {
        let ent = cedar::Entity::from_json_value(v.clone(), None).unwrap_or_else(|e| {
            ereport!(PgLogLevel::ERROR, PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE, format!("invalid Cedar entity {v}: {e}"));
            unreachable!()
        });
        let uid = ent.uid();
        let canonical = uid.to_string();
        if let Some(Value::Array(ps)) = v.get("parents") {
            for p in ps {
                let pu = EntityUid::from_json(p.clone()).unwrap_or_else(|e| error!("cedar_pg: invalid parent {p}: {e}"));
                edge_child.push(canonical.clone());
                edge_parent.push(pu.to_string());
            }
        }
        types.push(uid.type_name().to_string());
        attrs.push(JsonB(v.get("attrs").cloned().unwrap_or_else(|| json!({}))));
        uids.push(canonical);
    }
    let n = uids.len() as i64;
    Spi::connect_mut(|c| {
        // Only edges that change are written, so that cedar.entity_ancestors (maintained by
        // triggers on cedar.entity_parents) is recomputed only for entities whose parents change.
        c.update(
            "delete from cedar.entity_parents p
              where p.child = any ($1)
                and not exists (select from unnest($2::text[], $3::text[]) as n (child, parent)
                                 where n.child = p.child and n.parent = p.parent)",
            None,
            &[uids.clone().into(), edge_child.clone().into(), edge_parent.clone().into()],
        )?;
        c.update(
            "insert into cedar.entities (uid, type, attrs)
             select * from unnest($1::text[], $2::text[], $3::jsonb[])
             on conflict (uid) do update set type = excluded.type, attrs = excluded.attrs",
            None,
            &[uids.into(), types.into(), attrs.into()],
        )?;
        c.update(
            "insert into cedar.entity_parents (child, parent)
             select * from unnest($1::text[], $2::text[]) on conflict do nothing",
            None,
            &[edge_child.into(), edge_parent.into()],
        )?;
        Ok::<_, spi::SpiError>(())
    })
    .unwrap_or_else(|e| spi_err(e));
    n
}

/// Link a template: `principal` and `resource` fill `?principal` and `?resource` (pass NULL for
/// a slot the template does not have). Replaces an existing link with the same id.
#[pg_extern]
fn link(id: &str, template_id: &str, principal: Option<&str>, resource: Option<&str>) {
    let tpl: Option<cedar_policy> = Spi::connect(|c| {
        let t = c.select(
            "select cedar.policy_json(policy), cedar.policy_is_template(policy) from cedar.policies where id = $1",
            Some(1),
            &[template_id.into()],
        )?;
        if t.is_empty() {
            return Ok(None);
        }
        let row = t.first();
        let est = row.get::<JsonB>(1)?.map(|j| j.0).unwrap_or(Value::Null);
        Ok(Some(cedar_policy::stored(est, row.get::<bool>(2)?.unwrap_or(false))))
    })
    .unwrap_or_else(|e| spi_err(e));
    let tpl = tpl.unwrap_or_else(|| error!("cedar_pg: no policy {template_id:?}"));
    let parsed = tpl.parsed();
    let Parsed::Template(_) = parsed else { error!("cedar_pg: {template_id:?} is a static policy, not a template") };
    let (pc, rc) = (parsed.principal(), parsed.resource());
    if pc.has_slot() != principal.is_some() || rc.has_slot() != resource.is_some() {
        error!(
            "cedar_pg: template {template_id:?} takes {}{}",
            if pc.has_slot() { "?principal " } else { "" },
            if rc.has_slot() { "?resource" } else { "" }
        );
    }
    let p = principal.map(|s| parse_uid(s).to_string());
    let r = resource.map(|s| parse_uid(s).to_string());
    Spi::connect_mut(|c| {
        c.update(
            "insert into cedar.links (id, template_id, principal, resource) values ($1, $2, $3, $4)
             on conflict (id) do update set template_id = excluded.template_id,
                 principal = excluded.principal, resource = excluded.resource",
            None,
            &[id.into(), template_id.into(), p.into(), r.into()],
        )
        .map(|_| ())
    })
    .unwrap_or_else(|e| spi_err(e));
}

/// Validate every enabled policy and template against a schema. Returns one row per error.
#[pg_extern(stable)]
fn validate_policies(
    schema: crate::types::cedar_schema,
) -> TableIterator<'static, (name!(policy_id, String), name!(message, String))> {
    let s = schema.checked();
    let cache = cache();
    let all: Vec<usize> = (0..cache.entries.len()).collect();
    let mut set = cache.policy_set(&all);
    for (id, t) in &cache.templates {
        if set.template(id).is_none() {
            let _ = set.add_template(t.clone());
        }
    }
    let result = cedar::Validator::new(s).validate(&set, cedar::ValidationMode::Strict);
    let rows: Vec<(String, String)> =
        result.validation_errors().map(|e| (e.policy_id().to_string(), e.to_string())).collect();
    TableIterator::new(rows)
}

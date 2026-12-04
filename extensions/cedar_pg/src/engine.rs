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

#[derive(Clone)]
enum Source {
    Static(Policy),
    Link { template: PolicyId, slots: HashMap<SlotId, EntityUid> },
}

#[derive(Clone)]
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
    /// Templates by id with whether they are unconditional, for linking.
    template_meta: HashMap<PolicyId, bool>,
    /// Position in `entries` of each static policy (false) and link (true) by id.
    positions: HashMap<(bool, String), usize>,
    /// The snapshot the cache was loaded under, for incremental maintenance (see `delta`).
    sync: delta::Sync,
}

mod delta;
mod impact;
pub mod schema;

thread_local! {
    static CACHE: RefCell<Option<Rc<Cache>>> = const { RefCell::new(None) };
}

/// Register the extension's settings. Called from `_PG_init`.
pub fn init() {
    schema::init();
    impact::init();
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

/// The policy cache for the caller's snapshot. Unchanged generation: the cached copy. Otherwise
/// the cached copy brought up to date from `cedar.policy_changes` when that is known to be safe,
/// else a full rebuild.
fn cache() -> Rc<Cache> {
    let generation = current_generation();
    if let Some(c) = CACHE.with(|c| c.borrow().clone()) {
        if c.generation == generation {
            return c;
        }
    }
    // Take the cache out first: if anything below raises, the backend is left with no cache
    // (rebuilt on next use), never with a half-updated one.
    let old = CACHE.with(|c| c.borrow_mut().take()).and_then(|c| Rc::try_unwrap(c).ok());
    let updated = old.and_then(|mut c| delta::refresh(&mut c, generation).then_some(c));
    delta::count(updated.is_some());
    let built = Rc::new(match updated {
        Some(c) => c,
        None => build_cache(generation).unwrap_or_else(|e| error!("cedar_pg: cannot load policies: {e}")),
    });
    CACHE.with(|c| *c.borrow_mut() = Some(built.clone()));
    built
}

/// Drop this backend's policy cache (it is rebuilt on next use). For tests and benchmarks.
#[pg_extern]
fn reset_cache() {
    CACHE.with(|c| *c.borrow_mut() = None);
}

/// Enabled policies (all, or those with the given ids) as stored.
fn load_policies(ids: Option<&[String]>) -> Vec<(String, cedar_policy)> {
    Spi::connect(|c| {
        let t = c.select(
            "select id, cedar.policy_json(policy), cedar.policy_is_template(policy)
               from cedar.policies where enabled and ($1::text[] is null or id = any($1)) order by id",
            None,
            &[ids.map(|v| v.to_vec()).into()],
        )?;
        let mut v = Vec::new();
        for row in t {
            let est = row.get::<JsonB>(2)?.map(|j| j.0).unwrap_or(Value::Null);
            let template = row.get::<bool>(3)?.unwrap_or(false);
            v.push((row.get::<String>(1)?.unwrap_or_default(), cedar_policy::stored(est, template)));
        }
        Ok::<_, spi::SpiError>(v)
    })
    .unwrap_or_else(|e| spi_err(e))
}

type LinkRow = (String, String, Option<String>, Option<String>);

/// Links of enabled templates (all, or those with the given ids).
fn load_links(ids: Option<&[String]>) -> Vec<LinkRow> {
    Spi::connect(|c| {
        let t = c.select(
            "select l.id, l.template_id, l.principal, l.resource
               from cedar.links l join cedar.policies p on p.id = l.template_id
              where p.enabled and ($1::text[] is null or l.id = any($1)) order by l.id",
            None,
            &[ids.map(|v| v.to_vec()).into()],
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
    .unwrap_or_else(|e| spi_err(e))
}

fn build_cache(generation: i64) -> Result<Cache, String> {
    // The snapshot is taken before anything is loaded: what is loaded can only be newer.
    let sync = delta::Sync::capture();
    let mut cache = Cache {
        generation,
        templates: HashMap::new(),
        entries: Vec::new(),
        by_principal: HashMap::new(),
        unindexed: Vec::new(),
        template_meta: HashMap::new(),
        positions: HashMap::new(),
        sync,
    };
    for (id, p) in load_policies(None) {
        cache.add_policy(&id, &p)?;
    }
    for link in load_links(None) {
        cache.add_link(link)?;
    }
    Ok(cache)
}

impl Cache {
    /// A copy of the policies and links, detached from the store (no change tracking). For
    /// evaluating a candidate change (`impact`).
    fn fork(&self) -> Cache {
        Cache {
            generation: self.generation,
            templates: self.templates.clone(),
            entries: self.entries.clone(),
            by_principal: self.by_principal.clone(),
            unindexed: self.unindexed.clone(),
            template_meta: self.template_meta.clone(),
            positions: self.positions.clone(),
            sync: delta::Sync::default(),
        }
    }

    fn add_policy(&mut self, id: &str, p: &cedar_policy) -> Result<(), String> {
        let unconditional = p.unconditional();
        match p.parse_as(id).map_err(|e| format!("policy {id}: {e}"))? {
            Parsed::Template(t) => {
                self.templates.insert(PolicyId::new(id), t);
                self.template_meta.insert(PolicyId::new(id), unconditional);
            }
            Parsed::Static(pol) => {
                let principal = Scope::from_principal(Parsed::Static(pol.clone()).principal(), None)?;
                let resource = Scope::from_resource(Parsed::Static(pol.clone()).resource(), None)?;
                self.push(Entry {
                    id: PolicyId::new(id),
                    effect: pol.effect(),
                    action: pol.action_constraint(),
                    principal,
                    resource,
                    unconditional,
                    source: Source::Static(pol),
                });
            }
        }
        Ok(())
    }

    fn add_link(&mut self, (id, template_id, principal, resource): LinkRow) -> Result<(), String> {
        let tid = PolicyId::new(&template_id);
        let unconditional =
            *self.template_meta.get(&tid).ok_or_else(|| format!("link {id}: {template_id} is not a template"))?;
        let parsed = Parsed::Template(self.templates[&tid].clone());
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
        self.push(Entry {
            id: PolicyId::new(&id),
            effect: parsed.effect(),
            action: parsed.action(),
            principal: Scope::from_principal(pc, p_uid.as_ref())?,
            resource: Scope::from_resource(rc, r_uid.as_ref())?,
            unconditional,
            source: Source::Link { template: tid, slots },
        });
        Ok(())
    }

    fn position_key(e: &Entry) -> (bool, String) {
        (matches!(e.source, Source::Link { .. }), AsRef::<str>::as_ref(&e.id).to_string())
    }

    fn push(&mut self, e: Entry) {
        let i = self.entries.len();
        match e.principal.key() {
            Some(k) => self.by_principal.entry(k.clone()).or_default().push(i),
            None => self.unindexed.push(i),
        }
        self.positions.insert(Self::position_key(&e), i);
        self.entries.push(e);
    }

    /// Remove the static policy (`link == false`) or link with this id, if cached.
    fn remove(&mut self, link: bool, id: &str) {
        let Some(i) = self.positions.remove(&(link, id.to_string())) else { return };
        // Unindex entry i, then move the last entry into its place.
        Self::unindex(&mut self.by_principal, &mut self.unindexed, &self.entries[i], i);
        let last = self.entries.len() - 1;
        if i != last {
            let moved = &self.entries[last];
            Self::unindex(&mut self.by_principal, &mut self.unindexed, moved, last);
            match moved.principal.key() {
                Some(k) => self.by_principal.entry(k.clone()).or_default().push(i),
                None => self.unindexed.push(i),
            }
            self.positions.insert(Self::position_key(moved), i);
        }
        self.entries.swap_remove(i);
    }

    fn unindex(by_principal: &mut HashMap<EntityUid, Vec<usize>>, unindexed: &mut Vec<usize>, e: &Entry, i: usize) {
        let list = match e.principal.key() {
            Some(k) => match by_principal.get_mut(k) {
                Some(l) => l,
                None => return,
            },
            None => unindexed,
        };
        if let Some(at) = list.iter().position(|&x| x == i) {
            list.swap_remove(at);
        }
        if let Some(k) = e.principal.key() {
            if by_principal.get(k).is_some_and(Vec::is_empty) {
                by_principal.remove(k);
            }
        }
    }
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
#[derive(Clone)]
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

    /// Every ancestor of `seeds`, each with its parents as stored (no closure involved).
    fn load_all(seeds: &[String]) -> Graph {
        let mut uniq: Vec<String> = seeds.to_vec();
        uniq.sort_unstable();
        uniq.dedup();
        Graph { nodes: crate::graph::legacy_nodes(&uniq).into_iter().collect(), complete: true }
    }

    /// The Cedar entity store for evaluating against `set` with context `ctx`.
    fn entities(&self, set: &PolicySet, ctx: &Value) -> Entities {
        self.clone().into_entities(set, ctx)
    }

    fn into_entities(mut self, set: &PolicySet, ctx: &Value) -> Entities {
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
        Entities::from_json_value(Value::Array(self.json()), None)
            .unwrap_or_else(|e| error!("cedar_pg: stored entities are invalid: {e}"))
    }

    /// The stored entities, in Cedar's entity JSON format.
    fn json(self) -> Vec<Value> {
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
        json_entities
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

/// A request with its entities loaded, ready to be decided against one or more policy caches.
/// With `cedar.validate_requests` on and an active schema, the request, its context and the
/// entities are checked against the schema; `invalid` then holds the error and every decision
/// is a deny.
struct Prepared {
    principal: EntityUid,
    action: EntityUid,
    p_anc: HashSet<EntityUid>,
    a_anc: HashSet<EntityUid>,
    request: Option<Request>,
    entities: Store,
    invalid: Option<String>,
}

/// The entity store of a prepared request: built already (schema-checked), or built per policy
/// set (it depends on the entities the policies can reach; see `Graph`).
enum Store {
    Ready(Entities),
    Lazy { graph: Graph, ctx: Value },
}

fn prepare(principal: &str, action: &str, resource: &str, ctx: Value) -> Prepared {
    let (p, a, r) = (parse_uid(principal), parse_uid(action), parse_uid(resource));
    let seeds = [p.to_string(), a.to_string(), r.to_string()];
    let Some(s) = schema::for_evaluation() else {
        let graph = Graph::load(&seeds);
        let p_anc = graph.ancestors(&p);
        let a_anc = graph.ancestors(&a);
        let request = Request::new(p.clone(), a.clone(), r, context_from(ctx.clone()), None)
            .unwrap_or_else(|e| error!("cedar_pg: invalid request: {e}"));
        let entities = Store::Lazy { graph, ctx };
        return Prepared { principal: p, action: a, p_anc, a_anc, request: Some(request), entities, invalid: None };
    };
    // Schema validation checks every entity with its own parents, so load them all, with the
    // edges as stored (as without the closure).
    let graph = Graph::load_all(&seeds);
    let p_anc = graph.ancestors(&p);
    let mut a_anc = graph.ancestors(&a);
    let checked = schema::entities(graph.json(), &s).and_then(|entities| {
        // The schema's action hierarchy (action groups) applies too: widen the action's ancestors
        // so the slice keeps the policies scoped to its groups.
        if let Some(anc) = entities.ancestors(&a) {
            a_anc.extend(anc.cloned());
        }
        let request = schema::request(p.clone(), a.clone(), r, ctx, &s)?;
        Ok((entities, request))
    });
    match checked {
        Ok((entities, request)) => Prepared {
            principal: p,
            action: a,
            p_anc,
            a_anc,
            request: Some(request),
            entities: Store::Ready(entities),
            invalid: None,
        },
        Err(e) => Prepared {
            principal: p,
            action: a,
            p_anc,
            a_anc,
            request: None,
            entities: Store::Ready(Entities::empty()),
            invalid: Some(e),
        },
    }
}

fn decide(cache: &Cache, pr: &Prepared) -> Evaluated {
    let Some(request) = &pr.request else {
        return Evaluated { decision: Decision::Deny, reasons: vec![], errors: pr.invalid.iter().cloned().collect() };
    };
    let slice = cache.slice(&pr.principal, &pr.p_anc, &pr.action, &pr.a_anc);
    let set = cache.policy_set(&slice);
    let built;
    let entities = match &pr.entities {
        Store::Ready(e) => e,
        Store::Lazy { graph, ctx } => {
            built = graph.entities(&set, ctx);
            &built
        }
    };
    let response = Authorizer::new().is_authorized(request, &set, entities);
    let mut reasons: Vec<String> = response.diagnostics().reason().map(|id| id.to_string()).collect();
    reasons.sort();
    Evaluated {
        decision: response.decision(),
        reasons,
        errors: response.diagnostics().errors().map(|e| e.to_string()).collect(),
    }
}

fn evaluate(principal: &str, action: &str, resource: &str, ctx: Value) -> Evaluated {
    let record = impact::sampled().then(|| ctx.clone());
    let cache = cache();
    let ev = decide(&cache, &prepare(principal, action, resource, ctx));
    if let Some(ctx) = record {
        impact::record(principal, action, resource, &ctx);
    }
    ev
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
    // With `cedar.validate_requests` on, listing checks what `authorize` checks: the request and
    // the entities against the active schema. Nothing is listed for an invalid request, a
    // resource whose entities do not conform is left out, and every candidate is evaluated.
    let schema = schema::for_evaluation();
    let pa = [p.to_string(), a.to_string()];
    let graph = if schema.is_some() { Graph::load_all(&pa) } else { Graph::load(&pa) };
    let p_anc = graph.ancestors(&p);
    let mut a_anc = graph.ancestors(&a);
    if let Some(s) = &schema {
        match schema::entities(graph.json(), s) {
            Ok(entities) => a_anc.extend(entities.ancestors(&a).into_iter().flatten().cloned()),
            Err(_) => return vec![],
        }
        let any = EntityUid::from_type_name_and_id(rtype.clone(), cedar::EntityId::new(""));
        if schema::request(p.clone(), a.clone(), any, ctx.clone(), s).is_err() {
            return vec![];
        }
    } else {
        drop(graph);
    }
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
        if fast && schema.is_none() && !forbid_all && !forbidden.contains(&id) {
            allowed.push(id);
        } else {
            to_evaluate.push(EntityUid::from_type_name_and_id(rtype.clone(), cedar::EntityId::new(&id)));
        }
    }

    if !to_evaluate.is_empty() {
        let mut seeds: Vec<String> = vec![p.to_string(), a.to_string()];
        seeds.extend(to_evaluate.iter().map(|u| u.to_string()));
        let set = cache.policy_set(&slice);
        if let Some(s) = &schema {
            list_checked(&p, &a, to_evaluate, seeds, &set, ctx, s, &mut allowed);
            allowed.sort();
            return allowed;
        }
        let entities = Graph::load(&seeds).into_entities(&set, &ctx);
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

/// Listing's evaluation under an active schema: as `authorize` would decide each candidate.
/// The entities are checked together; if they do not conform, each candidate is checked with
/// only its own entities, so one bad resource does not hide the others.
#[allow(clippy::too_many_arguments)]
fn list_checked(
    p: &EntityUid,
    a: &EntityUid,
    to_evaluate: Vec<EntityUid>,
    seeds: Vec<String>,
    set: &PolicySet,
    ctx: Value,
    s: &cedar::Schema,
    allowed: &mut Vec<String>,
) {
    let authorizer = Authorizer::new();
    let all = schema::entities(Graph::load_all(&seeds).json(), s).ok();
    for r in to_evaluate {
        let own;
        let entities = match &all {
            Some(e) => e,
            None => match schema::entities(Graph::load_all(&[p.to_string(), a.to_string(), r.to_string()]).json(), s) {
                Ok(e) => {
                    own = e;
                    &own
                }
                Err(_) => continue,
            },
        };
        let id = r.id().unescaped().to_string();
        let Ok(request) = schema::request(p.clone(), a.clone(), r, ctx.clone(), s) else { continue };
        if authorizer.is_authorized(&request, set, entities).decision() == Decision::Allow {
            allowed.push(id);
        }
    }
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

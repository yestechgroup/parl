//! Policy change impact analysis: request recording and `cedar.policy_impact`.
//!
//! Requests are recorded into `cedar.requests`, either explicitly (`cedar.record_request`) or by
//! sampling decisions: with `cedar.record_requests` (a fraction, settable only by superusers, or
//! per database or role through ALTER DATABASE/ROLE ... SET) above 0, `cedar.authorize` and
//! `cedar.is_authorized` (and their `*_current` wrappers) insert that fraction of the requests
//! they decide. The insert runs as the owner of `cedar.requests`, so callers need no privilege on
//! it. It is skipped in read-only transactions, on standbys and in parallel mode, where writing
//! is not possible; listing (`list_resources`) is never recorded.
//!
//! `cedar.policy_impact` forks the backend's policy cache, applies a candidate change to the copy
//! (policies added, replaced or removed, links added, replaced or removed), and decides every
//! request under both, against the same entities. It returns the requests whose decision differs.
//! Nothing is written.

use std::cell::Cell;

use cedar::{Decision, PolicyId, SlotId};
use pgrx::guc::{GucContext, GucFlags, GucRegistry, GucSetting};
use pgrx::prelude::*;
use pgrx::{JsonB, pg_sys, spi};
use serde_json::Value;

use super::{Cache, LinkRow, Source, cache, context_from, decide, parse_uid, prepare, spi_err};
use crate::types::cedar_policy;

pub static RECORD_REQUESTS: GucSetting<f64> = GucSetting::<f64>::new(0.0);

pub fn init() {
    GucRegistry::define_float_guc(
        c"cedar.record_requests",
        c"Fraction of cedar.authorize and cedar.is_authorized requests to record in cedar.requests.",
        c"0 (the default) records nothing, 1 records every request. Recorded requests feed \
cedar.policy_impact. Only superusers can change it (or ALTER DATABASE/ROLE ... SET).",
        &RECORD_REQUESTS,
        0.0,
        1.0,
        GucContext::Suset,
        GucFlags::default(),
    );
}

thread_local! {
    static RNG: Cell<u64> = const { Cell::new(0) };
    static OWNER: Cell<Option<pg_sys::Oid>> = const { Cell::new(None) };
}

/// xorshift64*, seeded per backend. Sampling only needs to be cheap and roughly uniform.
fn uniform() -> f64 {
    RNG.with(|r| {
        let mut x = r.get();
        if x == 0 {
            let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(1);
            x = t ^ ((unsafe { pg_sys::MyProcPid } as u64) << 32) | 1;
        }
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        r.set(x);
        (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64 / (1u64 << 53) as f64
    })
}

/// Should this decision be recorded?
pub fn sampled() -> bool {
    let rate = RECORD_REQUESTS.get();
    if rate <= 0.0 || (rate < 1.0 && uniform() >= rate) {
        return false;
    }
    unsafe { !pg_sys::XactReadOnly && !pg_sys::RecoveryInProgress() && !pg_sys::IsInParallelMode() }
}

/// Owner of `cedar.requests`, or None before the table exists (0.1.0 SQL).
fn owner() -> Option<pg_sys::Oid> {
    if let Some(o) = OWNER.with(Cell::get) {
        return Some(o);
    }
    let o = Spi::get_one::<pg_sys::Oid>("select relowner from pg_class where oid = to_regclass('cedar.requests')")
        .unwrap_or_else(|e| spi_err(e));
    OWNER.with(|c| c.set(o));
    o
}

fn insert(principal: &str, action: &str, resource: &str, context: &Value) {
    let (p, a, r) = (parse_uid(principal).to_string(), parse_uid(action).to_string(), parse_uid(resource).to_string());
    Spi::connect_mut(|c| {
        c.update(
            "insert into cedar.requests (principal, action, resource, context) values ($1, $2, $3, $4)",
            None,
            &[p.into(), a.into(), r.into(), JsonB(context.clone()).into()],
        )
        .map(|_| ())
    })
    .unwrap_or_else(|e| spi_err(e));
}

/// Record a sampled request, as the owner of `cedar.requests` (like a SECURITY DEFINER
/// function). An error aborts the transaction, which also restores the user id.
pub fn record(principal: &str, action: &str, resource: &str, context: &Value) {
    let Some(owner) = owner() else { return };
    let (mut user, mut sec) = (pg_sys::Oid::INVALID, 0);
    unsafe {
        pg_sys::GetUserIdAndSecContext(&mut user, &mut sec);
        pg_sys::SetUserIdAndSecContext(owner, sec | pg_sys::SECURITY_LOCAL_USERID_CHANGE as i32);
    }
    insert(principal, action, resource, context);
    unsafe { pg_sys::SetUserIdAndSecContext(user, sec) };
}

/// Record a request in `cedar.requests` for `policy_impact`.
#[pg_extern]
fn record_request(principal: &str, action: &str, resource: &str, context: default!(JsonB, "'{}'")) {
    // Reject a context Cedar would not accept, as a decision would.
    let _ = context_from(context.0.clone());
    insert(principal, action, resource, &context.0);
}

// ---------------------------------------------------------------------------------------------
// Impact
// ---------------------------------------------------------------------------------------------

fn links_of(cache: &Cache, template: &PolicyId) -> Vec<LinkRow> {
    cache
        .entries
        .iter()
        .filter_map(|e| match &e.source {
            Source::Link { template: t, slots } if t == template => Some((
                AsRef::<str>::as_ref(&e.id).to_string(),
                AsRef::<str>::as_ref(t).to_string(),
                slots.get(&SlotId::principal()).map(|u| u.to_string()),
                slots.get(&SlotId::resource()).map(|u| u.to_string()),
            )),
            _ => None,
        })
        .collect()
}

/// Remove a policy or template; a template's links go with it (as the foreign key cascades).
/// Returns the removed links.
fn remove_policy(cache: &mut Cache, id: &str) -> Vec<LinkRow> {
    cache.remove(false, id);
    let pid = PolicyId::new(id);
    if cache.template_meta.remove(&pid).is_none() {
        return vec![];
    }
    let links = links_of(cache, &pid);
    for l in &links {
        cache.remove(true, &l.0);
    }
    cache.templates.remove(&pid);
    links
}

fn parse_policy(id: &str, v: &Value) -> Result<cedar_policy, String> {
    match v {
        Value::String(src) => cedar_policy::from_source(src),
        Value::Object(_) => cedar_policy::from_est(v.clone()),
        _ => Err("expected Cedar source text or a JSON (EST) policy".into()),
    }
    .map_err(|e| format!("policy {id}: {e}"))
}

fn opt_uid(v: Option<&Value>) -> Result<Option<String>, String> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(parse_uid(s).to_string())),
        Some(other) => Err(format!("expected a uid string, got {other}")),
    }
}

struct Change {
    put_policies: serde_json::Map<String, Value>,
    delete_policies: Vec<String>,
    put_links: Vec<Value>,
    delete_links: Vec<String>,
}

/// Apply a candidate change to a forked cache: policy removals, then policy puts (an existing id
/// is replaced, and a replaced template keeps its links), then link removals, then link puts.
fn apply(cache: &mut Cache, ch: Change) -> Result<(), String> {
    for id in &ch.delete_policies {
        remove_policy(cache, id);
    }
    for (id, v) in &ch.put_policies {
        let p = parse_policy(id, v)?;
        let links = remove_policy(cache, id);
        cache.add_policy(id, &p)?;
        if !links.is_empty() && !p.template {
            return Err(format!("policy {id}: replaces a template that has links; remove the links too"));
        }
        for l in links {
            cache.add_link(l)?;
        }
    }
    for id in &ch.delete_links {
        cache.remove(true, id);
    }
    for l in &ch.put_links {
        let field = |k: &str| l.get(k).and_then(Value::as_str).map(str::to_string);
        let id = field("id").ok_or_else(|| format!("put_links: {l} has no \"id\""))?;
        let template = field("template").ok_or_else(|| format!("put_links: {l} has no \"template\""))?;
        let principal = opt_uid(l.get("principal"))?;
        let resource = opt_uid(l.get("resource"))?;
        cache.remove(true, &id);
        cache.add_link((id, template, principal, resource))?;
    }
    Ok(())
}

type Req = (String, String, String, Value);

fn recorded() -> Vec<Req> {
    Spi::connect(|c| {
        let mut v = Vec::new();
        let t = c.select(
            "select distinct principal, action, resource, context from cedar.requests order by 1, 2, 3",
            None,
            &[],
        )?;
        for row in t {
            v.push((
                row.get::<String>(1)?.unwrap_or_default(),
                row.get::<String>(2)?.unwrap_or_default(),
                row.get::<String>(3)?.unwrap_or_default(),
                row.get::<JsonB>(4)?.map(|j| j.0).unwrap_or_else(|| serde_json::json!({})),
            ));
        }
        Ok::<_, spi::SpiError>(v)
    })
    .unwrap_or_else(|e| spi_err(e))
}

fn given(requests: Value) -> Result<Vec<Req>, String> {
    let Value::Array(list) = requests else { return Err("requests must be a JSON array".into()) };
    list.into_iter()
        .map(|r| {
            let field = |k: &str| {
                r.get(k).and_then(Value::as_str).map(str::to_string).ok_or_else(|| format!("request {r} has no \"{k}\""))
            };
            Ok((field("principal")?, field("action")?, field("resource")?, r.get("context").cloned().unwrap_or_else(|| serde_json::json!({}))))
        })
        .collect()
}

fn bad_input(e: String) -> ! {
    ereport!(PgLogLevel::ERROR, PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE, format!("cedar_pg: policy_impact: {e}"));
    unreachable!()
}

fn decision(d: Decision) -> String {
    if d == Decision::Allow { "allow" } else { "deny" }.to_string()
}

/// Requests whose decision would change under a candidate policy change. The candidate is the
/// current enabled policies and links with `delete_policies` removed (with their links, for
/// templates), `put_policies` (`{"id": "Cedar source" or EST object}`) added or replaced,
/// `delete_links` removed and `put_links` (`[{"id", "template", "principal", "resource"}]`)
/// added or replaced. The requests are `requests` (`[{"principal", "action", "resource",
/// "context"}]`) or, when NULL, the distinct requests recorded in `cedar.requests`. Nothing is
/// written.
#[pg_extern(stable)]
#[allow(clippy::type_complexity)]
fn policy_impact(
    put_policies: default!(JsonB, "'{}'"),
    delete_policies: default!(Vec<String>, "'{}'"),
    put_links: default!(JsonB, "'[]'"),
    delete_links: default!(Vec<String>, "'{}'"),
    requests: default!(Option<JsonB>, "NULL"),
) -> TableIterator<
    'static,
    (
        name!(principal, String),
        name!(action, String),
        name!(resource, String),
        name!(context, JsonB),
        name!(before, String),
        name!(after, String),
        name!(before_reasons, Vec<String>),
        name!(after_reasons, Vec<String>),
    ),
> {
    let Value::Object(put_policies) = put_policies.0 else { bad_input("put_policies must be a JSON object".into()) };
    let Value::Array(put_links) = put_links.0 else { bad_input("put_links must be a JSON array".into()) };
    let current = cache();
    let mut candidate = current.fork();
    apply(&mut candidate, Change { put_policies, delete_policies, put_links, delete_links }).unwrap_or_else(|e| bad_input(e));
    let requests = match requests {
        Some(r) => given(r.0).unwrap_or_else(|e| bad_input(e)),
        None => recorded(),
    };
    let mut rows = Vec::new();
    for (p, a, r, ctx) in requests {
        let pr = prepare(&p, &a, &r, ctx.clone());
        let before = decide(&current, &pr);
        let after = decide(&candidate, &pr);
        if before.decision != after.decision {
            rows.push((
                parse_uid(&p).to_string(),
                parse_uid(&a).to_string(),
                parse_uid(&r).to_string(),
                JsonB(ctx),
                decision(before.decision),
                decision(after.decision),
                before.reasons,
                after.reasons,
            ));
        }
    }
    TableIterator::new(rows)
}

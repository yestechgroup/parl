//! Entity graph access through kept (per-backend) prepared statements.
//!
//! Ancestors and descendants come from `cedar.entity_ancestors`, the transitive closure of
//! `cedar.entity_parents` that triggers keep up to date, so a walk is one indexed lookup whatever
//! the depth. (Walking the edges level by level costs one query per level; a generic plan for a
//! recursive CTE over an array parameter tends to become a hash join that scans the whole edge
//! table on every call.)
//!
//! Every statement is prepared once per backend with `CURSOR_OPT_GENERIC_PLAN` and kept. Left to
//! the default plan cache mode, PostgreSQL re-plans an `= any($1)` lookup on every execution:
//! the custom plan for a known short array always looks cheaper than the generic plan, so the
//! plan cache never switches to the generic one, and planning costs more than running the query.
//! pgrx does not expose the cursor options, so this module talks to SPI directly.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};

use pgrx::prelude::*;
use pgrx::{FromDatum, IntoDatum, JsonB};
use serde_json::Value;

const GENERATION: &str = "select generation from cedar.state";
/// Each of $1 with its stored attributes (NULL when it is not stored) and all its ancestors; and
/// whether the store has a cycle anywhere (one probe of a normally empty partial index).
const NODES: &str = "select s.uid, e.attrs,
           array(select a.ancestor from cedar.entity_ancestors a where a.entity = s.uid),
           (select exists (select from cedar.entity_ancestors c where c.entity = c.ancestor))
      from unnest($1::text[]) as s (uid) left join cedar.entities e on e.uid = s.uid";
/// Ids of the stored entities of type $2 among $1 and their descendants.
/// (The lateral subquery, kept apart by OFFSET 0, makes the generic plan probe the primary key
/// per descendant instead of hashing every entity of the type.)
const DESCENDANT_IDS: &str = "select e.eid from cedar.entities e where e.uid = any ($1) and e.type = $2
    union all
    select x.eid
      from cedar.entity_ancestors a,
           lateral (select e.eid from cedar.entities e where e.uid = a.entity and e.type = $2 offset 0) x
     where a.ancestor = any ($1)";
/// Ids of the stored entities of type $2 among $1.
const IDS: &str = "select eid from cedar.entities where uid = any ($1) and type = $2";
/// Ids of every stored entity of type $1.
const OF_TYPE: &str = "select eid from cedar.entities where type = $1";

// The 0.1.0 schema (no closure, no eid column), served until ALTER EXTENSION cedar_pg UPDATE:
// level-by-level walks, and ids parsed out of uids.
const V1_PARENTS: &str = "select child, parent from cedar.entity_parents where child = any($1)";
const V1_CHILDREN: &str = "select child from cedar.entity_parents where parent = any($1)";
const V1_ENTITIES: &str = "select uid, attrs from cedar.entities where uid = any($1)";
const V1_EXISTING: &str = "select uid from cedar.entities where uid = any($1)";
const V1_OF_TYPE: &str = "select uid from cedar.entities where type = $1";

thread_local! {
    /// Kept plans, by statement text. A kept plan lives until the backend exits; the plan cache
    /// revalidates it when the tables it reads change.
    static PLANS: RefCell<HashMap<&'static str, pg_sys::SPIPlanPtr>> = RefCell::new(HashMap::new());
}

/// A row of the current SPI result.
struct Row {
    tuple: pg_sys::HeapTuple,
    desc: pg_sys::TupleDesc,
}

impl Row {
    fn datum(&self, col: i32) -> Option<pg_sys::Datum> {
        let mut isnull = false;
        // SAFETY: tuple and desc come from SPI_tuptable, which is valid until the next SPI call.
        let d = unsafe { pg_sys::SPI_getbinval(self.tuple, self.desc, col, &mut isnull) };
        (!isnull).then_some(d)
    }

    fn text(&self, col: i32) -> String {
        // SAFETY: the column is of type text.
        self.datum(col).and_then(|d| unsafe { String::from_datum(d, false) }).unwrap_or_default()
    }

    fn json(&self, col: i32) -> Value {
        // SAFETY: the column is of type jsonb.
        self.datum(col).and_then(|d| unsafe { JsonB::from_datum(d, false) }).map(|j| j.0).unwrap_or(Value::Null)
    }
}

fn spi_failed(what: &str, code: i32) -> ! {
    // SAFETY: SPI_result_code_string returns a static string for any code.
    let msg = unsafe { CStr::from_ptr(pg_sys::SPI_result_code_string(code)) };
    error!("cedar_pg: {what} failed: {}", msg.to_string_lossy())
}

/// The kept generic plan for `sql`. Must be called while connected to SPI.
fn plan(sql: &'static str, types: &[pg_sys::Oid]) -> pg_sys::SPIPlanPtr {
    if let Some(p) = PLANS.with(|p| p.borrow().get(sql).copied()) {
        return p;
    }
    let c = CString::new(sql).expect("statement text contains a NUL byte");
    let mut types = types.to_vec();
    // SAFETY: connected to SPI; the argument types outlive the call.
    let p = unsafe {
        pg_sys::SPI_prepare_cursor(
            c.as_ptr(),
            types.len() as i32,
            types.as_mut_ptr(),
            pg_sys::CURSOR_OPT_GENERIC_PLAN as i32,
        )
    };
    if p.is_null() {
        spi_failed("SPI_prepare_cursor", unsafe { pg_sys::SPI_result });
    }
    // SAFETY: p is a fresh, unsaved plan.
    let rc = unsafe { pg_sys::SPI_keepplan(p) };
    if rc != 0 {
        spi_failed("SPI_keepplan", rc);
    }
    PLANS.with(|m| m.borrow_mut().insert(sql, p));
    p
}

/// Has this transaction written anything yet? Until it has, reads can run with
/// `read_only = true` (no command counter increment, no new snapshot), as pgrx does.
fn read_only() -> bool {
    // SAFETY: always valid inside a transaction.
    unsafe { pg_sys::GetCurrentTransactionIdIfAny() == pg_sys::InvalidTransactionId }
}

/// Run the kept statement `sql` with `args` (built by `args` once connected) and hand each row
/// to `row`.
fn query(
    sql: &'static str,
    types: &[pg_sys::Oid],
    args: impl FnOnce() -> Vec<Option<pg_sys::Datum>>,
    mut row: impl FnMut(&Row),
) {
    Spi::connect(|_| {
        let p = plan(sql, types);
        let args = args();
        let mut values: Vec<pg_sys::Datum> = args.iter().map(|a| a.unwrap_or(pg_sys::Datum::from(0usize))).collect();
        let nulls: Vec<std::os::raw::c_char> = args.iter().map(|a| if a.is_some() { b' ' } else { b'n' } as _).collect();
        // SAFETY: connected to SPI; values and nulls match the plan's argument count.
        unsafe {
            pg_sys::SPI_tuptable = std::ptr::null_mut();
            let rc = pg_sys::SPI_execute_plan(p, values.as_mut_ptr(), nulls.as_ptr(), read_only(), 0);
            if rc != pg_sys::SPI_OK_SELECT as i32 {
                spi_failed("SPI_execute_plan", rc);
            }
            let table = pg_sys::SPI_tuptable;
            if !table.is_null() {
                let desc = (*table).tupdesc;
                for i in 0..pg_sys::SPI_processed as usize {
                    row(&Row { tuple: *(*table).vals.add(i), desc });
                }
            }
        }
        Ok::<_, pgrx::spi::SpiError>(())
    })
    .unwrap_or_else(|e| error!("cedar_pg: SPI error: {e}"))
}

fn text_array(v: &[String]) -> Option<pg_sys::Datum> {
    v.to_vec().into_datum()
}

const TEXT: pg_sys::Oid = pg_sys::TEXTOID;
const TEXT_ARRAY: pg_sys::Oid = pg_sys::TEXTARRAYOID;

pub fn generation() -> i64 {
    let mut g = None;
    // SAFETY: the column is bigint.
    query(GENERATION, &[], Vec::new, |r| g = r.datum(1).and_then(|d| unsafe { i64::from_datum(d, false) }));
    g.unwrap_or_else(|| error!("cedar_pg: cedar.state is empty"))
}

/// Does this database have the 0.2.0 entity graph (`cedar.entity_ancestors`, `entities.eid`)?
/// A new library is installed before `ALTER EXTENSION cedar_pg UPDATE` runs, and must keep
/// serving the older schema until then. Two syscache lookups.
fn has_closure() -> bool {
    // SAFETY: plain catalog lookups; missing_ok.
    unsafe {
        let nsp = pg_sys::get_namespace_oid(c"cedar".as_ptr(), true);
        nsp != pg_sys::InvalidOid && pg_sys::get_relname_relid(c"entity_ancestors".as_ptr(), nsp) != pg_sys::InvalidOid
    }
}

/// An entity as loaded for evaluation.
#[derive(Clone)]
pub struct Node {
    /// Stored attributes; `None` when the entity is not stored.
    pub attrs: Option<Value>,
    /// With the closure, every ancestor; on the 0.1.0 schema, the direct parents.
    pub parents: Vec<String>,
}

/// The 0.2.0 schema: `uids` with their attributes and all their ancestors (one lookup each in
/// the closure, whatever the depth), and whether the store has a cycle. `None` on the 0.1.0
/// schema.
pub fn closure_nodes(uids: &[String]) -> Option<(Vec<(String, Node)>, bool)> {
    if !has_closure() {
        return None;
    }
    let mut nodes = Vec::with_capacity(uids.len());
    let mut cyclic = false;
    query(NODES, &[TEXT_ARRAY], || vec![text_array(uids)], |r| {
        let attrs = r.datum(2).is_some().then(|| r.json(2));
        // SAFETY: the column is text[].
        let parents = r.datum(3).and_then(|d| unsafe { Vec::<String>::from_datum(d, false) }).unwrap_or_default();
        // SAFETY: the column is boolean.
        cyclic |= r.datum(4).and_then(|d| unsafe { bool::from_datum(d, false) }).unwrap_or(false);
        nodes.push((r.text(1), Node { attrs, parents }));
    });
    Some((nodes, cyclic))
}

/// The 0.1.0 schema: `seeds` and every entity reachable upwards from them, with direct parents.
pub fn legacy_nodes(seeds: &[String]) -> Vec<(String, Node)> {
    let mut parents = v1_ancestry(seeds);
    let uids: Vec<String> = parents.keys().cloned().collect();
    let mut attrs: HashMap<String, Value> = HashMap::new();
    query(V1_ENTITIES, &[TEXT_ARRAY], || vec![text_array(&uids)], |r| {
        attrs.insert(r.text(1), r.json(2));
    });
    uids.into_iter()
        .map(|u| {
            let node = Node { attrs: attrs.remove(&u), parents: parents.remove(&u).unwrap_or_default() };
            (u, node)
        })
        .collect()
}

/// Ids of the stored entities of `entity_type` among `roots` and everything below them.
pub fn descendant_ids(roots: &[String], entity_type: &str) -> Vec<String> {
    if roots.is_empty() {
        return Vec::new();
    }
    if !has_closure() {
        // Roots need not be stored; descendants always are (edges are written with their child).
        let stored = v1_existing(roots);
        let below = v1_descendants(roots).into_iter().filter(|u| stored.contains(u) || !roots.contains(u));
        return v1_ids_of_type(below, entity_type);
    }
    ids(DESCENDANT_IDS, roots, entity_type)
}

/// Ids of the stored entities of `entity_type` among `uids`.
pub fn stored_ids(uids: &[String], entity_type: &str) -> Vec<String> {
    if uids.is_empty() {
        return Vec::new();
    }
    if !has_closure() {
        return v1_ids_of_type(v1_existing(uids), entity_type);
    }
    ids(IDS, uids, entity_type)
}

fn ids(sql: &'static str, uids: &[String], entity_type: &str) -> Vec<String> {
    let mut v = Vec::new();
    query(sql, &[TEXT_ARRAY, TEXT], || vec![text_array(uids), entity_type.into_datum()], |r| v.push(r.text(1)));
    v
}

/// Ids of every stored entity of a type.
pub fn of_type(entity_type: &str) -> Vec<String> {
    let sql = if has_closure() { OF_TYPE } else { V1_OF_TYPE };
    let mut v = Vec::new();
    query(sql, &[TEXT], || vec![entity_type.into_datum()], |r| v.push(r.text(1)));
    if sql == V1_OF_TYPE {
        return v1_ids_of_type(v, entity_type);
    }
    v
}

// ---- 0.1.0 schema -------------------------------------------------------------------------

fn v1_ids_of_type(uids: impl IntoIterator<Item = String>, entity_type: &str) -> Vec<String> {
    uids.into_iter()
        .filter_map(|u| {
            let u = crate::engine::parse_uid(&u);
            (u.type_name().to_string() == entity_type).then(|| u.id().unescaped().to_string())
        })
        .collect()
}

fn v1_ancestry(seeds: &[String]) -> HashMap<String, Vec<String>> {
    let mut parents: HashMap<String, Vec<String>> = HashMap::new();
    let mut seen: HashSet<String> = seeds.iter().cloned().collect();
    let mut frontier: Vec<String> = seen.iter().cloned().collect();
    while !frontier.is_empty() {
        let mut rows: Vec<(String, String)> = Vec::new();
        query(V1_PARENTS, &[TEXT_ARRAY], || vec![text_array(&frontier)], |r| rows.push((r.text(1), r.text(2))));
        let mut next = Vec::new();
        for (child, parent) in rows {
            if seen.insert(parent.clone()) {
                next.push(parent.clone());
            }
            parents.entry(child).or_default().push(parent);
        }
        frontier = next;
    }
    for s in seen {
        parents.entry(s).or_default();
    }
    parents
}

fn v1_descendants(roots: &[String]) -> HashSet<String> {
    let mut seen: HashSet<String> = roots.iter().cloned().collect();
    let mut frontier: Vec<String> = seen.iter().cloned().collect();
    while !frontier.is_empty() {
        let mut children: Vec<String> = Vec::new();
        query(V1_CHILDREN, &[TEXT_ARRAY], || vec![text_array(&frontier)], |r| children.push(r.text(1)));
        frontier = children.into_iter().filter(|c| seen.insert(c.clone())).collect();
    }
    seen
}

fn v1_existing(uids: &[String]) -> HashSet<String> {
    let mut v = HashSet::new();
    query(V1_EXISTING, &[TEXT_ARRAY], || vec![text_array(uids)], |r| {
        v.insert(r.text(1));
    });
    v
}

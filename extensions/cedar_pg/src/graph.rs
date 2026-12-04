//! Entity graph access through kept (per-backend) prepared statements.
//!
//! Walks go level by level with `= any($1)` lookups on the primary key and the parent index,
//! instead of recursive CTEs: a generic plan for a recursive CTE over an array parameter tends to
//! become a hash join that scans the whole edge table on every call.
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
const PARENTS: &str = "select child, parent from cedar.entity_parents where child = any($1)";
const CHILDREN: &str = "select child from cedar.entity_parents where parent = any($1)";
const ENTITIES: &str = "select uid, attrs from cedar.entities where uid = any($1)";
const EXISTING: &str = "select uid from cedar.entities where uid = any($1)";
const OF_TYPE: &str = "select uid from cedar.entities where type = $1";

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

/// Parent edges of every entity reachable upwards from `seeds` (seeds included).
pub fn ancestry(seeds: &[String]) -> HashMap<String, Vec<String>> {
    let mut parents: HashMap<String, Vec<String>> = HashMap::new();
    let mut seen: HashSet<String> = seeds.iter().cloned().collect();
    let mut frontier: Vec<String> = seen.iter().cloned().collect();
    while !frontier.is_empty() {
        let mut rows: Vec<(String, String)> = Vec::new();
        query(PARENTS, &[TEXT_ARRAY], || vec![text_array(&frontier)], |r| rows.push((r.text(1), r.text(2))));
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

/// `roots` and everything below them.
pub fn descendants(roots: &[String]) -> HashSet<String> {
    let mut seen: HashSet<String> = roots.iter().cloned().collect();
    let mut frontier: Vec<String> = seen.iter().cloned().collect();
    while !frontier.is_empty() {
        let mut children: Vec<String> = Vec::new();
        query(CHILDREN, &[TEXT_ARRAY], || vec![text_array(&frontier)], |r| children.push(r.text(1)));
        frontier = children.into_iter().filter(|c| seen.insert(c.clone())).collect();
    }
    seen
}

/// Stored attributes of the given entities (missing entities are left out).
pub fn attributes(uids: &[String]) -> Vec<(String, Value)> {
    let mut v = Vec::new();
    query(ENTITIES, &[TEXT_ARRAY], || vec![text_array(uids)], |r| v.push((r.text(1), r.json(2))));
    v
}

/// The subset of `uids` that is stored.
pub fn existing(uids: &[String]) -> HashSet<String> {
    let mut v = HashSet::new();
    if !uids.is_empty() {
        query(EXISTING, &[TEXT_ARRAY], || vec![text_array(uids)], |r| {
            v.insert(r.text(1));
        });
    }
    v
}

/// Every stored entity of a type.
pub fn of_type(entity_type: &str) -> Vec<String> {
    let mut v = Vec::new();
    query(OF_TYPE, &[TEXT], || vec![entity_type.into_datum()], |r| v.push(r.text(1)));
    v
}

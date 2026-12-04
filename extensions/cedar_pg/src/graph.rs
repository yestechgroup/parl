//! Entity graph access through kept (per-backend) prepared statements.
//!
//! Walks go level by level with `= any($1)` lookups on the primary key and the parent index,
//! instead of recursive CTEs: a generic plan for a recursive CTE over an array parameter tends to
//! become a hash join that scans the whole edge table on every call.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use pgrx::prelude::*;
use pgrx::spi::{OwnedPreparedStatement, SpiClient, SpiResult};
use pgrx::{JsonB, PgBuiltInOids, PgOid};
use serde_json::Value;

const GENERATION: &str = "select generation from cedar.state";
const PARENTS: &str = "select child, parent from cedar.entity_parents where child = any($1)";
const CHILDREN: &str = "select child from cedar.entity_parents where parent = any($1)";
const ENTITIES: &str = "select uid, attrs from cedar.entities where uid = any($1)";
const EXISTING: &str = "select uid from cedar.entities where uid = any($1)";
const OF_TYPE: &str = "select uid from cedar.entities where type = $1";

thread_local! {
    static STATEMENTS: RefCell<HashMap<&'static str, Rc<OwnedPreparedStatement>>> = RefCell::new(HashMap::new());
}

fn text_array() -> PgOid {
    PgOid::BuiltIn(PgBuiltInOids::TEXTARRAYOID)
}

fn text() -> PgOid {
    PgOid::BuiltIn(PgBuiltInOids::TEXTOID)
}

fn run<R>(sql: &'static str, types: &[PgOid], f: impl FnOnce(&SpiClient<'_>, &OwnedPreparedStatement) -> SpiResult<R>) -> R {
    Spi::connect(|c| {
        let cached = STATEMENTS.with(|s| s.borrow().get(sql).cloned());
        let stmt = match cached {
            Some(s) => s,
            None => {
                let s = Rc::new(c.prepare(sql, types)?.keep());
                STATEMENTS.with(|m| m.borrow_mut().insert(sql, s.clone()));
                s
            }
        };
        f(c, &stmt)
    })
    .unwrap_or_else(|e| error!("cedar_pg: SPI error: {e}"))
}

pub fn generation() -> i64 {
    run(GENERATION, &[], |c, s| c.select(s, Some(1), &[])?.first().get_one::<i64>())
        .unwrap_or_else(|| error!("cedar_pg: cedar.state is empty"))
}

/// Parent edges of every entity reachable upwards from `seeds` (seeds included).
pub fn ancestry(seeds: &[String]) -> HashMap<String, Vec<String>> {
    let mut parents: HashMap<String, Vec<String>> = HashMap::new();
    let mut seen: HashSet<String> = seeds.iter().cloned().collect();
    let mut frontier: Vec<String> = seen.iter().cloned().collect();
    while !frontier.is_empty() {
        let rows: Vec<(String, String)> = run(PARENTS, &[text_array()], |c, s| {
            let mut v = Vec::new();
            for row in c.select(s, None, &[frontier.clone().into()])? {
                v.push((row.get::<String>(1)?.unwrap_or_default(), row.get::<String>(2)?.unwrap_or_default()));
            }
            Ok(v)
        });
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
        let children: Vec<String> = run(CHILDREN, &[text_array()], |c, s| {
            let mut v = Vec::new();
            for row in c.select(s, None, &[frontier.clone().into()])? {
                v.push(row.get::<String>(1)?.unwrap_or_default());
            }
            Ok(v)
        });
        frontier = children.into_iter().filter(|c| seen.insert(c.clone())).collect();
    }
    seen
}

/// Stored attributes of the given entities (missing entities are left out).
pub fn attributes(uids: &[String]) -> Vec<(String, Value)> {
    run(ENTITIES, &[text_array()], |c, s| {
        let mut v = Vec::new();
        for row in c.select(s, None, &[uids.to_vec().into()])? {
            v.push((row.get::<String>(1)?.unwrap_or_default(), row.get::<JsonB>(2)?.map(|j| j.0).unwrap_or(Value::Null)));
        }
        Ok(v)
    })
}

/// The subset of `uids` that is stored.
pub fn existing(uids: &[String]) -> HashSet<String> {
    if uids.is_empty() {
        return HashSet::new();
    }
    run(EXISTING, &[text_array()], |c, s| {
        let mut v = HashSet::new();
        for row in c.select(s, None, &[uids.to_vec().into()])? {
            v.insert(row.get::<String>(1)?.unwrap_or_default());
        }
        Ok(v)
    })
}

/// Every stored entity of a type.
pub fn of_type(entity_type: &str) -> Vec<String> {
    run(OF_TYPE, &[text()], |c, s| {
        let mut v = Vec::new();
        for row in c.select(s, None, &[entity_type.into()])? {
            v.push(row.get::<String>(1)?.unwrap_or_default());
        }
        Ok(v)
    })
}

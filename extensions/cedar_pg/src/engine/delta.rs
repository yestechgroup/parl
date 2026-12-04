//! Incremental maintenance of the per-backend policy cache.
//!
//! Every write to `cedar.policies` or `cedar.links` logs the ids it touched in
//! `cedar.policy_changes`, tagged with the writing transaction's id (`xid8`). A cache remembers
//! the snapshot it was loaded under, `S`. When the generation changes, the changes the cache is
//! missing are exactly those made by transactions that are visible to the caller's snapshot but
//! were not visible to `S`: log rows visible now whose `xid` is not visible in `S`
//! (`pg_visible_in_snapshot`). That is commit visibility, not commit order, so a writer that
//! took its generation first but committed last is still found, and a rolled-back writer's log
//! rows are never visible, so nothing of it is applied. For each logged id the cache drops what
//! it holds and re-reads the row through the caller's snapshot; re-reading an id that did not
//! change is harmless, so the scheme only has to never miss one.
//!
//! The caller's own transaction is the exception: `S` may have been taken by it, so its own
//! writes are always included, and they can still be rolled back (or rolled back to a savepoint)
//! after the cache has served them. Their ids are remembered and re-read at the next refresh,
//! whatever happened to the writes. Everything else falls back to a full rebuild: a cache
//! without a snapshot (the log tables do not exist yet, before `ALTER EXTENSION UPDATE`), a
//! TRUNCATE or a statement that changed more than 1,000 rows (logged as a NULL id), more than
//! `MAX_DELTA` ids to re-read, or log rows pruned that `S` had not seen.
//!
//! The snapshot is captured before anything is loaded, in the same statement as the log rows it
//! is compared with. A transaction that has written runs every SPI statement in a fresh snapshot,
//! so what is loaded afterwards can only be newer than `S`, which at worst makes the next refresh
//! re-read a few ids again.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;

use cedar::PolicyId;
use pgrx::prelude::*;
use pgrx::spi::OwnedPreparedStatement;
use pgrx::{JsonB, PgBuiltInOids, PgOid};
use serde_json::json;

use super::{Cache, Source, load_links, load_policies, spi_err};

/// Above this many ids to re-read, a full rebuild is cheaper.
const MAX_DELTA: usize = 1000;

const LOG_EXISTS: &str = "select to_regclass('cedar.policy_changes') is not null
                                and to_regclass('cedar.policy_changes_horizon') is not null";

/// With `$1` NULL: the current snapshot and this transaction's own log rows. With `$1` a snapshot:
/// also the rows of transactions not visible in it, and whether rows it had not seen were pruned.
/// One statement, so one snapshot.
const CHANGES: &str = "
select s.snap::text, s.pruned, c.kind, c.id, c.own
  from (select pg_current_snapshot() as snap,
               coalesce((select h.pruned_xid from cedar.policy_changes_horizon h)
                        >= pg_snapshot_xmin($1::pg_snapshot), true) as pruned) s
  left join (
      select kind, id, false as own from cedar.policy_changes
       where xid >= pg_snapshot_xmin($1::pg_snapshot) and not pg_visible_in_snapshot(xid, $1::pg_snapshot)
      union all
      select kind, id, true from cedar.policy_changes where xid = pg_current_xact_id_if_assigned()
  ) c on true";

const LINKS_OF: &str = "select id from cedar.links where template_id = any($1)";

thread_local! {
    static CHANGES_STMT: RefCell<Option<Rc<OwnedPreparedStatement>>> = const { RefCell::new(None) };
    static FULL_BUILDS: Cell<u64> = const { Cell::new(0) };
    static INCREMENTAL: Cell<u64> = const { Cell::new(0) };
}

/// Count a cache load, for `policy_cache_stats`.
pub fn count(incremental: bool) {
    let c = if incremental { &INCREMENTAL } else { &FULL_BUILDS };
    c.with(|c| c.set(c.get() + 1));
}

/// This backend's policy cache: `{"loaded", "generation", "entries", "templates",
/// "incremental" (whether it can be brought up to date from the change log), "full_builds",
/// "incremental_updates"}`. The counters cover the backend's lifetime. For tests and monitoring.
#[pg_extern]
fn policy_cache_stats() -> JsonB {
    let c = super::CACHE.with(|c| c.borrow().clone());
    JsonB(json!({
        "loaded": c.is_some(),
        "generation": c.as_ref().map(|c| c.generation),
        "entries": c.as_ref().map(|c| c.entries.len()),
        "templates": c.as_ref().map(|c| c.templates.len()),
        "incremental": c.as_ref().is_some_and(|c| c.sync.snapshot.is_some() && !c.sync.own_all),
        "full_builds": FULL_BUILDS.with(Cell::get),
        "incremental_updates": INCREMENTAL.with(Cell::get),
    }))
}

/// What a cache knows about the snapshot it reflects.
#[derive(Default)]
pub struct Sync {
    /// `pg_current_snapshot()` when the cache was last loaded or brought up to date. `None`: no
    /// change log, always rebuild.
    snapshot: Option<String>,
    /// Ids of the loading transaction's own writes reflected in the cache. They may still be
    /// rolled back, so they are re-read at the next refresh.
    own_policies: HashSet<String>,
    own_links: HashSet<String>,
    /// The loading transaction truncated or bulk-changed a table: rebuild at the next refresh.
    own_all: bool,
}

#[derive(Default)]
struct Changes {
    snapshot: String,
    pruned: bool,
    all: bool,
    policies: HashSet<String>,
    links: HashSet<String>,
    own: Sync,
}

fn log_exists() -> bool {
    Spi::get_one::<bool>(LOG_EXISTS).unwrap_or_else(|e| spi_err(e)).unwrap_or(false)
}

fn read(since: Option<&str>) -> Changes {
    Spi::connect(|c| {
        let cached = CHANGES_STMT.with(|s| s.borrow().clone());
        let stmt = match cached {
            Some(s) => s,
            None => {
                let s = Rc::new(c.prepare(CHANGES, &[PgOid::BuiltIn(PgBuiltInOids::TEXTOID)])?.keep());
                CHANGES_STMT.with(|m| *m.borrow_mut() = Some(s.clone()));
                s
            }
        };
        let mut out = Changes::default();
        for row in c.select(&*stmt, None, &[since.map(str::to_string).into()])? {
            out.snapshot = row.get::<String>(1)?.unwrap_or_default();
            out.pruned = row.get::<bool>(2)?.unwrap_or(true);
            let Some(kind) = row.get::<String>(3)? else { continue };
            let id = row.get::<String>(4)?;
            let own = row.get::<bool>(5)?.unwrap_or(false);
            let link = kind == "link";
            match id {
                None => {
                    out.all = true;
                    out.own.own_all |= own;
                }
                Some(id) => {
                    if own {
                        if link { &mut out.own.own_links } else { &mut out.own.own_policies }.insert(id.clone());
                    }
                    if link { &mut out.links } else { &mut out.policies }.insert(id);
                }
            }
        }
        Ok::<_, pgrx::spi::SpiError>(out)
    })
    .unwrap_or_else(|e| spi_err(e))
}

impl Sync {
    /// The state to record for a cache about to be fully loaded. Call it before loading.
    pub fn capture() -> Sync {
        if !log_exists() {
            return Sync::default();
        }
        let ch = read(None);
        Sync { snapshot: Some(ch.snapshot), ..ch.own }
    }
}

/// Bring `cache` up to date for the caller's snapshot, which sees `generation`. Returns false
/// when it could not be done incrementally: the caller rebuilds and discards `cache`, which may
/// then be half-updated.
pub fn refresh(cache: &mut Cache, generation: i64) -> bool {
    let Some(since) = cache.sync.snapshot.take() else { return false };
    if cache.sync.own_all {
        return false;
    }
    let ch = read(Some(&since));
    if ch.pruned || ch.all {
        return false;
    }
    let mut policies = ch.policies;
    let mut links = ch.links;
    policies.extend(cache.sync.own_policies.drain());
    links.extend(cache.sync.own_links.drain());
    if policies.len() + links.len() > MAX_DELTA {
        return false;
    }
    if apply(cache, policies, links).is_err() {
        // Let the full rebuild report the error.
        return false;
    }
    cache.generation = generation;
    cache.sync = Sync { snapshot: Some(ch.snapshot), ..ch.own };
    true
}

/// Drop and re-read the given policies and links. A template that changed (edited, enabled,
/// disabled, removed or turned into a static policy) re-reads all of its links.
fn apply(cache: &mut Cache, policies: HashSet<String>, mut links: HashSet<String>) -> Result<(), String> {
    let mut retemplated: HashSet<PolicyId> = HashSet::new();
    for id in &policies {
        cache.remove(false, id);
        let pid = PolicyId::new(id);
        if cache.template_meta.remove(&pid).is_some() {
            cache.templates.remove(&pid);
            retemplated.insert(pid);
        }
    }
    if !policies.is_empty() {
        let ids: Vec<String> = policies.into_iter().collect();
        for (id, p) in load_policies(Some(&ids)) {
            if p.template {
                retemplated.insert(PolicyId::new(&id));
            }
            cache.add_policy(&id, &p)?;
        }
    }
    if !retemplated.is_empty() {
        for e in &cache.entries {
            if let Source::Link { template, .. } = &e.source {
                if retemplated.contains(template) {
                    links.insert(AsRef::<str>::as_ref(&e.id).to_string());
                }
            }
        }
        let tids: Vec<String> = retemplated.iter().map(|t| AsRef::<str>::as_ref(t).to_string()).collect();
        links.extend(links_of(tids));
        if links.len() > MAX_DELTA {
            return Err("too many links to re-read".into());
        }
    }
    for id in &links {
        cache.remove(true, id);
    }
    if !links.is_empty() {
        let ids: Vec<String> = links.into_iter().collect();
        for row in load_links(Some(&ids)) {
            cache.add_link(row)?;
        }
    }
    Ok(())
}

fn links_of(templates: Vec<String>) -> Vec<String> {
    Spi::connect(|c| {
        let mut v = Vec::new();
        for row in c.select(LINKS_OF, None, &[templates.into()])? {
            v.push(row.get::<String>(1)?.unwrap_or_default());
        }
        Ok::<_, pgrx::spi::SpiError>(v)
    })
    .unwrap_or_else(|e| spi_err(e))
}

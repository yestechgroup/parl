//! Performance experiments.
//!
//! * `load`      — bulk-load time and on-disk size per dataset.
//! * `checks`    — native check latency/throughput at several concurrency levels. Every answer is
//!                 compared with the oracle; disagreements are counted as `wrong`.
//! * `rls`       — application-level reads: one transaction per request (set role, set subject,
//!                 `select count(*)` from the RLS-protected table), counts checked against the oracle.
//! * `depth`     — check latency against a single chain of increasing depth.
//! * `mutations` — grant/revoke latency, and reparenting a subtree (hierarchy datasets).
//! * `after_write` — decision latency on an already-warm connection right after another
//!                 connection committed a grant or a revoke (`after_write.grant`,
//!                 `after_write.revoke`), against the same check repeated once more
//!                 (`after_write.steady`). Shows what a policy write costs the next reader, such
//!                 as a policy cache rebuilt on the first read after a change.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Args;
use hdrhistogram::Histogram;
use lab_core::capability::{Capability, support_of};
use lab_core::generate::{DatasetKind, DatasetSpec, Shape, check_sample, dataset};
use lab_core::result::*;
use lab_core::*;
use lab_postgres::db::create_app_documents;
use lab_postgres::{Adapter, Lab};
use rand::prelude::*;
use sqlx::{Connection, PgPool};

#[derive(Args, Clone)]
pub struct BenchArgs {
    /// Dataset kinds (tenant-rbac, hierarchy).
    #[arg(long, value_delimiter = ',', default_value = "tenant-rbac,hierarchy")]
    pub datasets: Vec<String>,
    /// Dataset sizes (tiny, small, medium, large).
    #[arg(long, value_delimiter = ',', default_value = "small")]
    pub sizes: Vec<String>,
    /// Concurrent connections for the checks experiment.
    #[arg(long, value_delimiter = ',', default_value = "1,4,16")]
    pub concurrency: Vec<usize>,
    /// Measured seconds per run.
    #[arg(long, default_value_t = 8.0)]
    pub duration: f64,
    /// Warm-up seconds per run (not measured).
    #[arg(long, default_value_t = 2.0)]
    pub warmup: f64,
    /// Experiments to run.
    #[arg(long, value_delimiter = ',', default_value = "load,checks,rls,depth,mutations,after_write")]
    pub experiments: Vec<String>,
    /// Check requests in the sample replayed by the checks experiment.
    #[arg(long, default_value_t = 20_000)]
    pub sample: usize,
    /// Chain depths for the depth experiment.
    #[arg(long, value_delimiter = ',', default_value = "1,2,5,10,25,50")]
    pub depths: Vec<usize>,
    /// Output file name inside results/raw/.
    #[arg(long, default_value = "bench.json")]
    pub out: String,
}

fn hist() -> Histogram<u64> {
    Histogram::new_with_bounds(1, 120_000_000, 3).expect("histogram bounds")
}

fn latency(h: &Histogram<u64>) -> Latency {
    Latency {
        p50_us: h.value_at_quantile(0.50) as f64,
        p90_us: h.value_at_quantile(0.90) as f64,
        p95_us: h.value_at_quantile(0.95) as f64,
        p99_us: h.value_at_quantile(0.99) as f64,
        max_us: h.max() as f64,
        mean_us: h.mean(),
    }
}

fn kind_of(name: &str) -> Result<DatasetKind> {
    match name {
        "tenant-rbac" => Ok(DatasetKind::TenantRbac),
        "hierarchy" => Ok(DatasetKind::Hierarchy),
        other => anyhow::bail!("unknown dataset kind {other}"),
    }
}

/// Can this adapter load this dataset kind?
fn supports(adapter: &dyn Adapter, kind: DatasetKind) -> bool {
    let caps = adapter.info().capabilities;
    let s = |c| support_of(&caps, c).runs();
    match kind {
        DatasetKind::TenantRbac => s(Capability::TenantScopedRoles),
        DatasetKind::Hierarchy => {
            s(Capability::Teams)
                && s(Capability::NestedTeams)
                && s(Capability::ResourceGrants)
                && s(Capability::ResourceHierarchy)
                && s(Capability::ExplicitDeny)
        }
    }
}

struct Ctx<'a> {
    lab: &'a Lab,
    args: &'a BenchArgs,
    results: Vec<BenchResult>,
}

pub async fn run(lab: &Lab, root: &Path, adapters: &[Arc<dyn Adapter>], args: &BenchArgs) -> Result<BenchReport> {
    let mut metadata = lab_postgres::metadata::collect(lab.admin(), root).await?;
    metadata.notes.push(format!(
        "duration {}s, warm-up {}s, concurrency {:?}, sample {} requests; client and server share the host",
        args.duration, args.warmup, args.concurrency, args.sample
    ));
    let mut ctx = Ctx { lab, args, results: Vec::new() };
    let wants = |e: &str| args.experiments.iter().any(|x| x == e);

    for kind_name in &args.datasets {
        let kind = kind_of(kind_name)?;
        for size in &args.sizes {
            let spec = DatasetSpec::preset(kind, size).with_context(|| format!("unknown size {size}"))?;
            let world = dataset(&spec);
            world.validate().map_err(anyhow::Error::msg)?;
            let label = spec.label();
            eprintln!(
                "== dataset {label}: {} users, {} teams, {} resources, {} grants, {} denies",
                world.users.len(),
                world.teams.len(),
                world.resources.len(),
                world.grants.len(),
                world.denies.len()
            );
            for a in adapters {
                if !supports(a.as_ref(), kind) {
                    eprintln!("   {:<14} skipped (dataset needs capabilities it lacks)", a.id());
                    continue;
                }
                if let Err(e) = bench_adapter_dataset(&mut ctx, a.as_ref(), &world, &label, &wants).await {
                    eprintln!("   {:<14} FAILED: {e:#}", a.id());
                    ctx.results.push(BenchResult {
                        experiment: "error".into(),
                        adapter: a.id().into(),
                        dataset: label.clone(),
                        param_name: "".into(),
                        param: 0.0,
                        duration_s: 0.0,
                        ops: 0,
                        errors: 1,
                        wrong: 0,
                        throughput: 0.0,
                        latency: Latency::default(),
                        extra: Default::default(),
                    });
                }
            }
        }
    }

    if wants("depth") {
        for a in adapters {
            let caps = a.info().capabilities;
            if !(support_of(&caps, Capability::ResourceGrants).runs() && support_of(&caps, Capability::ResourceHierarchy).runs()) {
                continue;
            }
            bench_depth(&mut ctx, a.as_ref()).await?;
        }
    }
    Ok(BenchReport { metadata, results: ctx.results })
}

async fn fresh(ctx: &Ctx<'_>, adapter: &dyn Adapter, max_conns: u32) -> Result<PgPool> {
    let db = crate::database_for(adapter);
    let pool = ctx.lab.fresh_database(&db, max_conns).await?;
    sqlx::raw_sql("create extension if not exists pg_stat_statements").execute(&pool).await.ok();
    adapter.install(&pool).await?;
    Ok(pool)
}

async fn bench_adapter_dataset(
    ctx: &mut Ctx<'_>,
    adapter: &dyn Adapter,
    world: &World,
    label: &str,
    wants: &dyn Fn(&str) -> bool,
) -> Result<()> {
    let max_c = ctx.args.concurrency.iter().copied().max().unwrap_or(1).max(1) as u32;
    let pool = fresh(ctx, adapter, max_c + 1).await?;
    let t = Instant::now();
    adapter.load(&pool, world).await.context("load")?;
    let load_s = t.elapsed().as_secs_f64();
    let db_bytes: i64 = sqlx::query_scalar("select pg_database_size(current_database())").fetch_one(&pool).await?;
    eprintln!("   {:<14} loaded in {load_s:.1}s, database {:.1} MB", adapter.id(), db_bytes as f64 / 1e6);
    if wants("load") {
        ctx.results.push(BenchResult {
            experiment: "load".into(),
            adapter: adapter.id().into(),
            dataset: label.into(),
            param_name: "resources".into(),
            param: world.resources.len() as f64,
            duration_s: load_s,
            ops: 1,
            errors: 0,
            wrong: 0,
            throughput: 0.0,
            latency: Latency::default(),
            extra: [("load_s".to_string(), load_s), ("db_mb".to_string(), db_bytes as f64 / 1e6)].into_iter().collect(),
        });
    }

    let precedence = Shape::precedence(&adapter.info().capabilities);
    let sample = Arc::new(check_sample(world, ctx.args.sample, 7, precedence));
    let allow_share = sample.iter().filter(|(_, d)| *d == Decision::Allow).count() as f64 / sample.len().max(1) as f64;

    if wants("checks") {
        for &c in &ctx.args.concurrency {
            let mut r = measure_checks(adapter, &pool, sample.clone(), c, ctx.args.warmup, ctx.args.duration).await?;
            r.dataset = label.into();
            r.extra.insert("allow_share".into(), allow_share);
            eprintln!(
                "   {:<14} checks c={c:<3} {:>9.0} ops/s  p50 {:>7.0}µs  p99 {:>8.0}µs  wrong {} errors {}",
                adapter.id(),
                r.throughput,
                r.latency.p50_us,
                r.latency.p99_us,
                r.wrong,
                r.errors
            );
            ctx.results.push(r);
        }
    }

    if wants("rls") && support_of(&adapter.info().capabilities, Capability::RlsEnforcement).runs() {
        create_app_documents(&pool, world).await?;
        adapter.install_rls(&pool, world).await?;
        for &c in [1usize, max_c as usize].iter().collect::<std::collections::BTreeSet<_>>() {
            let mut r = measure_rls(adapter, &pool, world, precedence, c, ctx.args.warmup, ctx.args.duration).await?;
            r.dataset = label.into();
            eprintln!(
                "   {:<14} rls    c={c:<3} {:>9.1} req/s  p50 {:>7.0}µs  p99 {:>8.0}µs  wrong {} errors {}",
                adapter.id(),
                r.throughput,
                r.latency.p50_us,
                r.latency.p99_us,
                r.wrong,
                r.errors
            );
            ctx.results.push(r);
        }
    }

    if wants("mutations") {
        for r in measure_mutations(adapter, &pool, world, label).await? {
            eprintln!(
                "   {:<14} {:<22} p50 {:>7.0}µs  p99 {:>8.0}µs  errors {}",
                adapter.id(),
                r.experiment,
                r.latency.p50_us,
                r.latency.p99_us,
                r.errors
            );
            ctx.results.push(r);
        }
    }
    if wants("after_write") {
        for r in measure_after_write(adapter, &pool, world, label).await? {
            eprintln!(
                "   {:<14} {:<22} p50 {:>7.0}µs  p95 {:>8.0}µs  errors {}",
                adapter.id(),
                r.experiment,
                r.latency.p50_us,
                r.latency.p95_us,
                r.errors
            );
            ctx.results.push(r);
        }
    }
    pool.close().await;
    Ok(())
}

async fn statement_stats_reset(pool: &PgPool) {
    let _ = sqlx::raw_sql(
        "select pg_stat_statements_reset(0, (select oid from pg_database where datname = current_database()), 0)",
    )
    .execute(pool)
    .await;
}

/// Server-side cost per call of the statements run since the last reset in this database.
async fn statement_stats(pool: &PgPool) -> Option<(f64, f64, f64)> {
    sqlx::query_as::<_, (Option<f64>, Option<f64>, Option<f64>)>(
        "select sum(total_exec_time) / nullif(sum(calls), 0),
                sum(shared_blks_hit)::float8 / nullif(sum(calls), 0),
                sum(shared_blks_read)::float8 / nullif(sum(calls), 0)
         from pg_stat_statements
         where dbid = (select oid from pg_database where datname = current_database())
           and query not ilike '%pg_stat_statements%'
           and calls > 100",
    )
    .fetch_one(pool)
    .await
    .ok()
    .and_then(|(a, b, c)| Some((a?, b?, c?)))
}

async fn measure_checks(
    adapter: &dyn Adapter,
    pool: &PgPool,
    sample: Arc<Vec<(CheckRequest, Decision)>>,
    concurrency: usize,
    warmup: f64,
    duration: f64,
) -> Result<BenchResult> {
    let start = Instant::now();
    let measure_from = start + Duration::from_secs_f64(warmup);
    let end = measure_from + Duration::from_secs_f64(duration);
    let wrong = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    // Workers borrow the adapter; scoped via join_all on futures in this task.
    let mut futs = Vec::new();
    for w in 0..concurrency {
        let sample = sample.clone();
        let wrong = wrong.clone();
        let errors = errors.clone();
        let pool = pool.clone();
        futs.push(async move {
            let mut conn = pool.acquire().await?;
            let mut h = hist();
            let mut i = w * sample.len() / concurrency.max(1);
            loop {
                let now = Instant::now();
                if now >= end {
                    break;
                }
                let (req, expected) = &sample[i % sample.len()];
                i += 1;
                let t = Instant::now();
                let res = adapter.check(&mut conn, req).await;
                let el = t.elapsed();
                if t >= measure_from {
                    match res {
                        Ok(got) => {
                            h.record(el.as_micros().max(1) as u64).ok();
                            if Decision::from(got) != *expected {
                                wrong.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
            anyhow::Ok(h)
        });
    }
    // Reset statement statistics when the warm-up ends.
    let reset = async {
        tokio::time::sleep_until(tokio::time::Instant::from_std(measure_from)).await;
        statement_stats_reset(pool).await;
    };
    let (hs, _) = tokio::join!(futures_join_all(futs), reset);
    let mut total = hist();
    for h in hs {
        total.add(h?).ok();
    }
    let mut extra = std::collections::BTreeMap::new();
    if let Some((ms, hit, read)) = statement_stats(pool).await {
        extra.insert("server_ms_per_call".into(), ms);
        extra.insert("shared_blks_hit_per_call".into(), hit);
        extra.insert("shared_blks_read_per_call".into(), read);
    }
    Ok(BenchResult {
        experiment: "checks".into(),
        adapter: adapter.id().into(),
        dataset: String::new(),
        param_name: "concurrency".into(),
        param: concurrency as f64,
        duration_s: duration,
        ops: total.len(),
        errors: errors.load(Ordering::Relaxed),
        wrong: wrong.load(Ordering::Relaxed),
        throughput: total.len() as f64 / duration,
        latency: latency(&total),
        extra,
    })
}

use futures::future::join_all as futures_join_all;

async fn measure_rls(
    adapter: &dyn Adapter,
    pool: &PgPool,
    world: &World,
    precedence: Precedence,
    concurrency: usize,
    warmup: f64,
    duration: f64,
) -> Result<BenchResult> {
    let oracle = Oracle::new(world, precedence);
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(11);
    let users: Vec<(String, i64)> = world
        .users
        .choose_multiple(&mut rng, 200.min(world.users.len()))
        .map(|u| (u.id.clone(), oracle.accessible(&u.id, "read").len() as i64))
        .collect();
    let users = Arc::new(users);
    let start = Instant::now();
    let measure_from = start + Duration::from_secs_f64(warmup);
    let end = measure_from + Duration::from_secs_f64(duration);
    let wrong = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let mut futs = Vec::new();
    for w in 0..concurrency {
        let users = users.clone();
        let wrong = wrong.clone();
        let errors = errors.clone();
        let pool = pool.clone();
        futs.push(async move {
            let mut conn = pool.acquire().await?;
            let mut h = hist();
            let mut i = w;
            let mut consecutive_errors = 0;
            while Instant::now() < end && consecutive_errors < 3 {
                let (user, expected) = &users[i % users.len()];
                i += 1;
                let t = Instant::now();
                let res: Result<i64> = async {
                    let mut tx = conn.begin().await?;
                    // Per-row policies over large tables can take minutes; a timeout is an error.
                    sqlx::raw_sql("set local statement_timeout = '5s'; set local role authenticated").execute(&mut *tx).await?;
                    sqlx::raw_sql(&adapter.subject_sql(Some(user))).execute(&mut *tx).await?;
                    let n: i64 = sqlx::query_scalar("select count(*) from lab_app.documents").fetch_one(&mut *tx).await?;
                    tx.commit().await?;
                    Ok(n)
                }
                .await;
                let el = t.elapsed();
                if t >= measure_from {
                    match res {
                        Ok(n) => {
                            consecutive_errors = 0;
                            h.record(el.as_micros().max(1) as u64).ok();
                            if n != *expected {
                                wrong.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            consecutive_errors += 1;
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                } else if res.is_err() {
                    consecutive_errors += 1;
                }
            }
            anyhow::Ok(h)
        });
    }
    let hs = futures_join_all(futs).await;
    let mut total = hist();
    for h in hs {
        total.add(h?).ok();
    }
    let avg_visible = users.iter().map(|u| u.1 as f64).sum::<f64>() / users.len().max(1) as f64;
    Ok(BenchResult {
        experiment: "rls".into(),
        adapter: adapter.id().into(),
        dataset: String::new(),
        param_name: "concurrency".into(),
        param: concurrency as f64,
        duration_s: duration,
        ops: total.len(),
        errors: errors.load(Ordering::Relaxed),
        wrong: wrong.load(Ordering::Relaxed),
        throughput: total.len() as f64 / duration,
        latency: latency(&total),
        extra: [
            ("table_rows".to_string(), world.resources.len() as f64),
            ("avg_visible_rows".to_string(), avg_visible),
        ]
        .into_iter()
        .collect(),
    })
}

async fn measure_mutations(adapter: &dyn Adapter, pool: &PgPool, world: &World, label: &str) -> Result<Vec<BenchResult>> {
    let caps = adapter.info().capabilities;
    let mut out = Vec::new();
    let mut w = world.clone();
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(5);
    let iterations = 200;

    // Grant then revoke a role, for users who do not already hold one in that scope.
    let resource_grants = support_of(&caps, Capability::ResourceGrants).runs();
    let mut hg = hist();
    let mut hr = hist();
    let mut errors = 0u64;
    for _ in 0..iterations {
        let user = w.users.choose(&mut rng).unwrap().id.clone();
        let target = if resource_grants {
            Target::Resource(w.resources.choose(&mut rng).unwrap().id.clone())
        } else {
            Target::Tenant(w.tenants.choose(&mut rng).unwrap().clone())
        };
        let g = Grant { subject: Subject::User(user), role: "editor".into(), target };
        if w.grants.iter().any(|x| x.subject == g.subject && x.target == g.target) {
            continue;
        }
        let m = Mutation::Grant(g.clone());
        w.apply(&m);
        let t = Instant::now();
        match adapter.apply(pool, &w, &m).await {
            Ok(()) => {
                hg.record(t.elapsed().as_micros().max(1) as u64).ok();
            }
            Err(_) => errors += 1,
        }
        let m = Mutation::Revoke(g);
        w.apply(&m);
        let t = Instant::now();
        match adapter.apply(pool, &w, &m).await {
            Ok(()) => {
                hr.record(t.elapsed().as_micros().max(1) as u64).ok();
            }
            Err(_) => errors += 1,
        }
    }
    for (name, h) in [("mutation.grant", &hg), ("mutation.revoke", &hr)] {
        out.push(BenchResult {
            experiment: name.into(),
            adapter: adapter.id().into(),
            dataset: label.into(),
            param_name: "ops".into(),
            param: h.len() as f64,
            duration_s: 0.0,
            ops: h.len(),
            errors,
            wrong: 0,
            throughput: 0.0,
            latency: latency(h),
            extra: Default::default(),
        });
    }

    // Reparent a second-level folder (with its subtree) to another top-level folder, and back.
    if support_of(&caps, Capability::Reparenting).runs() && w.resources.iter().any(|r| r.kind == "folder") {
        let mut h = hist();
        let mut errors = 0u64;
        let mut subtree_sizes = Vec::new();
        let tenants: Vec<String> = w.tenants.iter().take(20).cloned().collect();
        for t in &tenants {
            let tops: Vec<String> =
                w.resources.iter().filter(|r| &r.tenant == t && r.parent.is_none() && r.kind == "folder").map(|r| r.id.clone()).collect();
            if tops.len() < 2 {
                continue;
            }
            let Some(child) = w.resources.iter().find(|r| r.parent.as_deref() == Some(tops[0].as_str())).map(|r| r.id.clone()) else {
                continue;
            };
            let size = {
                // Subtree size via a children index (is_descendant is O(n) per call).
                let mut children: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
                for r in &w.resources {
                    if let Some(p) = r.parent.as_deref() {
                        children.entry(p).or_default().push(r.id.as_str());
                    }
                }
                let mut stack = vec![child.as_str()];
                let mut n = 0usize;
                while let Some(x) = stack.pop() {
                    n += 1;
                    stack.extend(children.get(x).into_iter().flatten().copied());
                }
                n
            };
            subtree_sizes.push(size as f64);
            for parent in [tops[1].clone(), tops[0].clone()] {
                let m = Mutation::MoveResource { resource: child.clone(), parent: Some(parent) };
                w.apply(&m);
                let t0 = Instant::now();
                match adapter.apply(pool, &w, &m).await {
                    Ok(()) => {
                        h.record(t0.elapsed().as_micros().max(1) as u64).ok();
                    }
                    Err(_) => errors += 1,
                }
            }
        }
        // Verify the world still agrees after moving everything back.
        let precedence = Shape::precedence(&caps);
        let sample = check_sample(&w, 500, 3, precedence);
        let mut conn = pool.acquire().await?;
        let mut wrong = 0;
        for (req, exp) in &sample {
            if Decision::from(adapter.check(&mut conn, req).await?) != *exp {
                wrong += 1;
            }
        }
        let avg = subtree_sizes.iter().sum::<f64>() / subtree_sizes.len().max(1) as f64;
        out.push(BenchResult {
            experiment: "mutation.reparent".into(),
            adapter: adapter.id().into(),
            dataset: label.into(),
            param_name: "subtree_size".into(),
            param: avg,
            duration_s: 0.0,
            ops: h.len(),
            errors,
            wrong,
            throughput: 0.0,
            latency: latency(&h),
            extra: [("avg_subtree_resources".to_string(), avg)].into_iter().collect(),
        });
    }
    Ok(out)
}

/// First decision after a write: one connection commits a grant (then a revoke), and another,
/// already-warm connection immediately checks the granted user on the target. The same check is
/// then repeated on the reader for the steady-state latency.
async fn measure_after_write(adapter: &dyn Adapter, pool: &PgPool, world: &World, label: &str) -> Result<Vec<BenchResult>> {
    let caps = adapter.info().capabilities;
    let resource_grants = support_of(&caps, Capability::ResourceGrants).runs();
    let mut w = world.clone();
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(13);
    let iterations = 200;
    let mut reader = pool.acquire().await?;
    let (mut h_grant, mut h_revoke, mut h_steady) = (hist(), hist(), hist());
    let mut errors = 0u64;

    // Warm the reader (caches, prepared statements) before the first write.
    let precedence = Shape::precedence(&caps);
    for (req, _) in check_sample(&w, 50, 17, precedence) {
        if adapter.check(&mut reader, &req).await.is_err() {
            errors += 1;
        }
    }

    let timed = |h: &mut Histogram<u64>, res: Result<bool>, t: Instant, errors: &mut u64| match res {
        Ok(_) => {
            h.record(t.elapsed().as_micros().max(1) as u64).ok();
        }
        Err(_) => *errors += 1,
    };
    for _ in 0..iterations {
        let user = w.users.choose(&mut rng).unwrap().id.clone();
        let (target, resource) = if resource_grants {
            let r = w.resources.choose(&mut rng).unwrap();
            (Target::Resource(r.id.clone()), r.id.clone())
        } else {
            let tenant = w.tenants.choose(&mut rng).unwrap().clone();
            let Some(r) = w.resources.iter().find(|r| r.tenant == tenant) else { continue };
            (Target::Tenant(tenant), r.id.clone())
        };
        let g = Grant { subject: Subject::User(user.clone()), role: "editor".into(), target };
        if w.grants.iter().any(|x| x.subject == g.subject && x.target == g.target) {
            continue;
        }
        let req = CheckRequest::new(user.as_str(), "read", resource.as_str());
        for (m, h) in [(Mutation::Grant(g.clone()), &mut h_grant), (Mutation::Revoke(g.clone()), &mut h_revoke)] {
            w.apply(&m);
            if adapter.apply(pool, &w, &m).await.is_err() {
                errors += 1;
                continue;
            }
            let t = Instant::now();
            let res = adapter.check(&mut reader, &req).await;
            timed(h, res, t, &mut errors);
            let t = Instant::now();
            let res = adapter.check(&mut reader, &req).await;
            timed(&mut h_steady, res, t, &mut errors);
        }
    }
    drop(reader);
    let row = |name: &str, h: &Histogram<u64>| BenchResult {
        experiment: name.into(),
        adapter: adapter.id().into(),
        dataset: label.into(),
        param_name: "ops".into(),
        param: h.len() as f64,
        duration_s: 0.0,
        ops: h.len(),
        errors,
        wrong: 0,
        throughput: 0.0,
        latency: latency(h),
        extra: Default::default(),
    };
    Ok(vec![
        row("after_write.grant", &h_grant),
        row("after_write.revoke", &h_revoke),
        row("after_write.steady", &h_steady),
    ])
}

async fn bench_depth(ctx: &mut Ctx<'_>, adapter: &dyn Adapter) -> Result<()> {
    let pool = fresh(ctx, adapter, 2).await?;
    for &d in &ctx.args.depths {
        let mut w = scenario_suite::chain_world(d);
        w.grants.push(Grant { subject: Subject::User("alice".into()), role: "viewer".into(), target: Target::Resource("n0".into()) });
        adapter.reset(&pool).await?;
        adapter.load(&pool, &w).await?;
        let leaf = CheckRequest::new("alice", "read", format!("n{}", d - 1));
        let mut conn = pool.acquire().await?;
        let mut h = hist();
        let (mut errors, mut wrong) = (0u64, 0u64);
        let deadline = Instant::now() + Duration::from_secs_f64((ctx.args.duration / 4.0).max(1.0));
        let mut i = 0;
        while Instant::now() < deadline || i < 50 {
            let t = Instant::now();
            match adapter.check(&mut conn, &leaf).await {
                Ok(ok) => {
                    if i >= 20 {
                        h.record(t.elapsed().as_micros().max(1) as u64).ok();
                    }
                    if !ok {
                        wrong += 1;
                    }
                }
                Err(_) => errors += 1,
            }
            i += 1;
            if errors > 20 {
                break;
            }
        }
        drop(conn);
        eprintln!(
            "   {:<14} depth {d:<3} p50 {:>7.0}µs  p99 {:>8.0}µs  wrong {wrong} errors {errors}",
            adapter.id(),
            latency(&h).p50_us,
            latency(&h).p99_us
        );
        ctx.results.push(BenchResult {
            experiment: "depth".into(),
            adapter: adapter.id().into(),
            dataset: "chain".into(),
            param_name: "depth".into(),
            param: d as f64,
            duration_s: 0.0,
            ops: h.len(),
            errors,
            wrong,
            throughput: 0.0,
            latency: latency(&h),
            extra: Default::default(),
        });
    }
    pool.close().await;
    Ok(())
}

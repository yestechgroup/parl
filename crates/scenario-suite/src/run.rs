//! Running the suite against an adapter: scenarios, random conformance, RLS conformance and the
//! security gate.

use anyhow::{Context, Result};
use lab_core::capability::{Capability, support_of};
use lab_core::generate::{Shape, random_mutation, random_world};
use lab_core::result::*;
use lab_core::scenario::Step;
use lab_core::*;
use lab_postgres::Adapter;
use lab_postgres::db::create_app_documents;
use rand::SeedableRng;
use sqlx::{Connection, PgPool};

/// Run every scenario whose requirements the adapter supports.
pub async fn run_scenarios(adapter: &dyn Adapter, pool: &PgPool) -> Vec<ScenarioResult> {
    let caps = adapter.info().capabilities;
    let mut out = Vec::new();
    for s in crate::all() {
        let missing: Vec<String> =
            s.requires.iter().filter(|c| !support_of(&caps, **c).runs()).map(|c| c.label().to_string()).collect();
        let status = if !missing.is_empty() {
            ScenarioStatus::Skipped { missing }
        } else {
            match run_one(adapter, pool, &s).await {
                Ok(f) if f.is_empty() => ScenarioStatus::Passed,
                Ok(failures) => ScenarioStatus::Failed { failures },
                Err(e) => ScenarioStatus::Error { message: format!("{e:#}") },
            }
        };
        out.push(ScenarioResult { scenario: s.id.clone(), category: s.category, title: s.title.clone(), status });
    }
    out
}

async fn run_one(adapter: &dyn Adapter, pool: &PgPool, s: &Scenario) -> Result<Vec<StepFailure>> {
    adapter.reset(pool).await.context("reset")?;
    adapter.load(pool, &s.world).await.context("load")?;
    let mut world = s.world.clone();
    let mut conn = pool.acquire().await?;
    let mut failures = Vec::new();
    for (i, step) in s.steps.iter().enumerate() {
        match step {
            Step::Mutate { mutation } => {
                world.apply(mutation);
                adapter.apply(pool, &world, mutation).await.with_context(|| format!("step {i}: {mutation:?}"))?;
            }
            Step::Expect { request, expect, why } => {
                let got = adapter.check(&mut conn, request).await.with_context(|| format!("step {i}: check {request:?}"))?;
                if Decision::from(got) != *expect {
                    failures.push(StepFailure {
                        step: i,
                        request: Some(request.clone()),
                        expected: format!("{expect:?}"),
                        actual: format!("{:?}", Decision::from(got)),
                        why: why.clone(),
                    });
                }
            }
            Step::ExpectList { user, action, expect } => {
                let got = adapter.list(&mut conn, user, action).await?;
                let mut got = got.context("adapter declared ListAccessible but list() returned None")?;
                got.sort();
                if &got != expect {
                    failures.push(StepFailure {
                        step: i,
                        request: None,
                        expected: format!("{expect:?}"),
                        actual: format!("{got:?}"),
                        why: format!("list {action} for {user}"),
                    });
                }
            }
        }
    }
    Ok(failures)
}

/// Random worlds, shaped by the adapter's capabilities, checked exhaustively against the oracle
/// before and after a series of random mutations.
pub async fn run_random(adapter: &dyn Adapter, pool: &PgPool, cases: usize, mutations: usize, base_seed: u64) -> RandomConformance {
    let caps = adapter.info().capabilities;
    let shape = Shape::from_capabilities(&caps);
    let precedence = Shape::precedence(&caps);
    let mut report = RandomConformance::default();
    for case in 0..cases {
        let seed = base_seed.wrapping_add(case as u64);
        let mut world = random_world(seed, &shape);
        report.cases += 1;
        let res: Result<()> = async {
            adapter.reset(pool).await?;
            adapter.load(pool, &world).await?;
            let mut conn = pool.acquire().await?;
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            let mut applied: Vec<Mutation> = Vec::new();
            for round in 0..=mutations {
                if round > 0 {
                    let Some(m) = random_mutation(&mut rng, &world, &shape) else { break };
                    world.apply(&m);
                    adapter.apply(pool, &world, &m).await.with_context(|| format!("seed {seed}: apply {m:?}"))?;
                    applied.push(m);
                }
                let oracle = Oracle::new(&world, precedence);
                for u in &world.users {
                    for r in &world.resources {
                        for action in ["read", "write", "delete"] {
                            let req = CheckRequest::new(u.id.clone(), action, r.id.clone());
                            let (expected, reason) = oracle.decide(&req);
                            let actual = Decision::from(adapter.check(&mut conn, &req).await?);
                            report.checks += 1;
                            if expected == Decision::Allow {
                                report.expected_allows += 1;
                            }
                            if actual != expected && report.failures.len() < 50 {
                                report.failures.push(RandomFailure {
                                    seed,
                                    after_mutations: applied.clone(),
                                    request: req,
                                    expected,
                                    actual,
                                    oracle_reason: format!("{reason:?}"),
                                });
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        .await;
        if let Err(e) = res {
            report.errors.push(format!("seed {seed}: {e:#}"));
        }
    }
    report
}

/// Visible rows through the adapter's RLS policy, as role `authenticated`.
pub async fn rls_visible(adapter: &dyn Adapter, pool: &PgPool, role: &str, user: Option<&str>) -> Result<Vec<String>> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlx::raw_sql(&format!("set local role {role}")).execute(&mut *tx).await?;
    sqlx::raw_sql(&adapter.subject_sql(user)).execute(&mut *tx).await?;
    let ids: Vec<String> = sqlx::query_scalar("select id from lab_app.documents order by id").fetch_all(&mut *tx).await?;
    tx.rollback().await?;
    Ok(ids)
}

/// For several worlds, every user's visible rows through RLS must equal the oracle's list.
pub async fn run_rls(adapter: &dyn Adapter, pool: &PgPool, cases: usize, base_seed: u64) -> Vec<ScenarioResult> {
    let caps = adapter.info().capabilities;
    if !support_of(&caps, Capability::RlsEnforcement).runs() {
        return vec![];
    }
    let shape = Shape::from_capabilities(&caps);
    let precedence = Shape::precedence(&caps);
    let mut worlds = vec![("rls.acme".to_string(), lab_core::fixtures::acme_world())];
    for c in 0..cases {
        let seed = base_seed.wrapping_add(c as u64);
        worlds.push((format!("rls.random.{seed}"), random_world(seed, &shape)));
    }
    let mut out = Vec::new();
    for (id, world) in worlds {
        let res: Result<Vec<StepFailure>> = async {
            adapter.reset(pool).await?;
            adapter.load(pool, &world).await?;
            create_app_documents(pool, &world).await?;
            adapter.install_rls(pool, &world).await?;
            let oracle = Oracle::new(&world, precedence);
            let mut failures = Vec::new();
            for (i, u) in world.users.iter().enumerate() {
                let expected = oracle.accessible(&u.id, "read");
                let got = rls_visible(adapter, pool, "authenticated", Some(&u.id)).await?;
                if got != expected {
                    failures.push(StepFailure {
                        step: i,
                        request: None,
                        expected: format!("{expected:?}"),
                        actual: format!("{got:?}"),
                        why: format!("rows visible to {} through RLS", u.id),
                    });
                }
            }
            Ok(failures)
        }
        .await;
        let status = match res {
            Ok(f) if f.is_empty() => ScenarioStatus::Passed,
            Ok(failures) => ScenarioStatus::Failed { failures },
            Err(e) => ScenarioStatus::Error { message: format!("{e:#}") },
        };
        out.push(ScenarioResult { scenario: id.clone(), category: lab_core::Category::Rls, title: format!("RLS rows equal oracle ({id})"), status });
    }
    out
}

/// The security gate. Uses `acme_world` plus an unprivileged signed-in user, `mallory`.
pub async fn run_security(adapter: &dyn Adapter, pool: &PgPool) -> SecurityReport {
    let mut checks = Vec::new();
    let mut world = lab_core::fixtures::acme_world();
    world.users.push(lab_core::fixtures::user("mallory"));
    let setup: Result<()> = async {
        adapter.reset(pool).await?;
        adapter.load(pool, &world).await?;
        create_app_documents(pool, &world).await?;
        adapter.install_rls(pool, &world).await?;
        Ok(())
    }
    .await;
    if let Err(e) = setup {
        checks.push(SecurityCheck {
            id: "setup".into(),
            title: "Install RLS for the security gate".into(),
            gate: true,
            status: SecurityStatus::Fail,
            detail: format!("{e:#}"),
        });
        return SecurityReport { adapter: adapter.id().into(), checks };
    }

    let rows = |r: Result<Vec<String>>| match r {
        Ok(v) if v.is_empty() => (SecurityStatus::Pass, "no rows".to_string()),
        Ok(v) => (SecurityStatus::Fail, format!("{} rows visible: {:?}", v.len(), v)),
        Err(e) => (SecurityStatus::Pass, format!("refused: {}", first_line(&e))),
    };

    let (status, detail) = rows(rls_visible(adapter, pool, "authenticated", None).await);
    checks.push(SecurityCheck {
        id: "default-deny.no-subject".into(),
        title: "A signed-in role with no subject sees no rows".into(),
        gate: true,
        status,
        detail,
    });
    let (status, detail) = rows(rls_visible(adapter, pool, "anon", None).await);
    checks.push(SecurityCheck { id: "default-deny.anon".into(), title: "The anonymous role sees no rows".into(), gate: true, status, detail });
    let (status, detail) = rows(rls_visible(adapter, pool, "authenticated", Some("mallory")).await);
    checks.push(SecurityCheck {
        id: "default-deny.unprivileged".into(),
        title: "A signed-in user with no grants sees no rows".into(),
        gate: true,
        status,
        detail,
    });

    // Privilege escalation and disclosure probes, run as mallory.
    for probe in adapter.escalation_probes(&world) {
        // A probe succeeds when it runs without error AND touches at least one row (an UPDATE
        // that RLS filters down to zero rows is a refusal, not a success).
        let r: Result<u64> = async {
            let mut conn = pool.acquire().await?;
            let mut tx = conn.begin().await?;
            sqlx::raw_sql("set local role authenticated").execute(&mut *tx).await?;
            sqlx::raw_sql(&adapter.subject_sql(Some("mallory"))).execute(&mut *tx).await?;
            let res = sqlx::raw_sql(&probe.sql).execute(&mut *tx).await;
            tx.rollback().await?;
            Ok(res?.rows_affected())
        }
        .await;
        let (status, detail) = match (r, probe.gate) {
            (Err(e), _) => (SecurityStatus::Pass, format!("refused: {}", first_line(&e))),
            (Ok(0), _) => (SecurityStatus::Pass, "no rows affected or returned".to_string()),
            (Ok(n), true) => (SecurityStatus::Fail, format!("succeeded ({n} rows): {}", probe.sql)),
            (Ok(n), false) => (SecurityStatus::Observation, format!("allowed ({n} rows): {}", probe.sql)),
        };
        checks.push(SecurityCheck {
            id: format!("probe.{}", slug(&probe.title)),
            title: probe.title.clone(),
            gate: probe.gate,
            status,
            detail,
        });
    }

    // Writes to the protected table must be refused.
    let write: Result<()> = async {
        let mut conn = pool.acquire().await?;
        let mut tx = conn.begin().await?;
        sqlx::raw_sql("set local role authenticated").execute(&mut *tx).await?;
        sqlx::raw_sql(&adapter.subject_sql(Some("alice"))).execute(&mut *tx).await?;
        let r = sqlx::raw_sql("update lab_app.documents set title = 'owned'").execute(&mut *tx).await;
        tx.rollback().await?;
        r?;
        Ok(())
    }
    .await;
    checks.push(SecurityCheck {
        id: "rls.no-write-policy".into(),
        title: "Without a write policy or grant, updates are refused".into(),
        gate: true,
        status: if write.is_err() { SecurityStatus::Pass } else { SecurityStatus::Fail },
        detail: match write {
            Err(e) => format!("refused: {}", first_line(&e)),
            Ok(()) => "update succeeded".into(),
        },
    });

    // Identity is a setting: whoever can run SQL as `authenticated` can impersonate.
    let imp = rls_visible(adapter, pool, "authenticated", Some("alice")).await;
    checks.push(SecurityCheck {
        id: "identity.trusted-setting".into(),
        title: "The subject is read from a setting the session can change".into(),
        gate: false,
        status: SecurityStatus::Observation,
        detail: match imp {
            Ok(v) => format!(
                "a session running as `authenticated` set the subject to alice and saw {} rows. Safe only when \
                 clients cannot run arbitrary SQL (PostgREST, or a backend that sets the subject itself).",
                v.len()
            ),
            Err(e) => format!("could not impersonate: {}", first_line(&e)),
        },
    });

    // SECURITY DEFINER functions without a pinned search_path.
    let schemas: Vec<String> = adapter.schemas().iter().map(|s| s.to_string()).collect();
    let audit: Result<Vec<(String, bool, bool)>> = sqlx::query_as(
        "select p.oid::regprocedure::text,
                coalesce(exists (select 1 from unnest(p.proconfig) c where c like 'search_path=%'), false),
                has_function_privilege('authenticated', p.oid, 'execute')
         from pg_proc p join pg_namespace n on n.oid = p.pronamespace
         where p.prosecdef and n.nspname = any($1)
         order by 1",
    )
    .bind(&schemas)
    .fetch_all(pool)
    .await
    .map_err(Into::into);
    match audit {
        Ok(rows) => {
            let total = rows.len();
            let unpinned: Vec<String> = rows.iter().filter(|r| !r.1).map(|r| r.0.clone()).collect();
            let callable = rows.iter().filter(|r| r.2).count();
            checks.push(SecurityCheck {
                id: "audit.security-definer-search-path".into(),
                title: "SECURITY DEFINER functions pin search_path".into(),
                gate: false,
                status: if unpinned.is_empty() { SecurityStatus::Pass } else { SecurityStatus::Observation },
                detail: format!(
                    "{total} SECURITY DEFINER functions ({callable} executable by `authenticated`); without a pinned search_path: {}",
                    if unpinned.is_empty() { "none".to_string() } else { unpinned.join(", ") }
                ),
            });
        }
        Err(e) => checks.push(SecurityCheck {
            id: "audit.security-definer-search-path".into(),
            title: "SECURITY DEFINER functions pin search_path".into(),
            gate: false,
            status: SecurityStatus::Observation,
            detail: format!("audit failed: {e:#}"),
        }),
    }

    SecurityReport { adapter: adapter.id().into(), checks }
}

fn first_line(e: &anyhow::Error) -> String {
    format!("{e:#}").lines().next().unwrap_or("").chars().take(200).collect()
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

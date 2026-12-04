//! `lab`: the PostgreSQL Authorization Research Lab command.
//!
//! ```text
//! lab conformance [--adapter ID ...]      scenarios, random conformance, RLS conformance, security gate
//! lab bench [--adapter ID ...] ...        latency/throughput, hierarchy depth, mutations, RLS reads
//! lab report                              results/raw/*.json -> results/reports/
//! lab adapters                            list adapters and their capabilities
//! ```

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use lab_core::result::*;
use lab_postgres::{Adapter, Lab};

mod bench;

#[derive(Parser)]
#[command(name = "lab", about = "PostgreSQL Authorization Research Lab")]
struct Cli {
    /// Admin connection to the lab's PostgreSQL server. Each adapter gets its own database.
    #[arg(long, env = "LAB_DATABASE_URL", default_value = "postgres://postgres:postgres@localhost:5432/postgres", global = true)]
    database_url: String,

    /// Repository root (for upstream/ and results/).
    #[arg(long, env = "LAB_ROOT", default_value = ".", global = true)]
    root: PathBuf,

    /// Restrict to these adapters (repeatable). Default: all.
    #[arg(long = "adapter", global = true)]
    adapters: Vec<String>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List adapters and their declared capabilities.
    Adapters,
    /// Scenarios, random conformance against the oracle, RLS conformance and the security gate.
    Conformance {
        /// Random worlds per adapter.
        #[arg(long, default_value_t = 25)]
        random_cases: usize,
        /// Random mutations per random world.
        #[arg(long, default_value_t = 6)]
        mutations: usize,
        /// Random worlds checked through RLS.
        #[arg(long, default_value_t = 8)]
        rls_cases: usize,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Output file name inside results/raw/.
        #[arg(long, default_value = "conformance.json")]
        out: String,
    },
    /// Performance experiments.
    Bench(bench::BenchArgs),
    /// Generate reports from results/raw/.
    Report,
}

pub fn all_adapters() -> Vec<Arc<dyn Adapter>> {
    vec![
        Arc::new(adapter_native::NativeSql),
        Arc::new(adapter_pg_permissions::PgPermissions::rbac()),
        Arc::new(adapter_pg_permissions::PgPermissions::fga()),
        Arc::new(adapter_pg_permissions::PgPermissions::cedar()),
        Arc::new(adapter_pgho_permissions::PghoPermissions),
        Arc::new(adapter_basejump::Basejump),
        Arc::new(adapter_cedar_pg::CedarPg),
    ]
}

fn selected(filter: &[String]) -> Result<Vec<Arc<dyn Adapter>>> {
    let all = all_adapters();
    if filter.is_empty() {
        return Ok(all);
    }
    let mut out = Vec::new();
    for f in filter {
        match all.iter().find(|a| a.id() == f) {
            Some(a) => out.push(a.clone()),
            None => bail!("unknown adapter {f}; known: {}", all.iter().map(|a| a.id()).collect::<Vec<_>>().join(", ")),
        }
    }
    Ok(out)
}

pub fn database_for(adapter: &dyn Adapter) -> String {
    format!("lab_{}", adapter.id().replace('-', "_"))
}

fn check_upstream(root: &Path) -> Result<()> {
    let missing: Vec<_> = ["pg_permissions", "pgho_permissions", "basejump-setup"]
        .iter()
        .filter(|n| !root.join("upstream").join(format!("{n}.sql")).exists())
        .collect();
    if !missing.is_empty() {
        bail!("upstream SQL missing ({missing:?}); run scripts/fetch-upstream.sh first");
    }
    Ok(())
}

fn write_json<T: serde::Serialize>(root: &Path, name: &str, value: &T) -> Result<PathBuf> {
    let dir = root.join("results/raw");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(name);
    std::fs::write(&path, serde_json::to_string_pretty(value)?)?;
    Ok(path)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // Adapters read upstream SQL relative to LAB_ROOT.
    // SAFETY: single-threaded at this point; nothing else reads the environment concurrently.
    unsafe { std::env::set_var("LAB_ROOT", &cli.root) };
    match &cli.cmd {
        Cmd::Adapters => {
            for a in selected(&cli.adapters)? {
                let info = a.info();
                println!("{:<16} {} — {}", info.id, info.implementation, info.model);
                for c in &info.capabilities {
                    println!("    {} {:<34} {}", c.support.symbol(), c.capability.label(), c.note);
                }
            }
        }
        Cmd::Conformance { random_cases, mutations, rls_cases, seed, out } => {
            check_upstream(&cli.root)?;
            let lab = Lab::connect(&cli.database_url).await?;
            let metadata = lab_postgres::metadata::collect(lab.admin(), &cli.root).await?;
            let mut conformance = Vec::new();
            let mut security = Vec::new();
            for a in selected(&cli.adapters)? {
                let db = database_for(a.as_ref());
                eprintln!("== {} ({db})", a.id());
                let pool = lab.fresh_database(&db, 4).await?;
                let t = std::time::Instant::now();
                a.install(&pool).await.with_context(|| format!("installing {}", a.id()))?;
                eprintln!("   installed in {:.2}s", t.elapsed().as_secs_f64());
                let mut scenarios = scenario_suite::run::run_scenarios(a.as_ref(), &pool).await;
                summarize("scenarios", &scenarios);
                let rls = scenario_suite::run::run_rls(a.as_ref(), &pool, *rls_cases, *seed).await;
                summarize("rls", &rls);
                scenarios.extend(rls);
                let random = scenario_suite::run::run_random(a.as_ref(), &pool, *random_cases, *mutations, *seed).await;
                eprintln!(
                    "   random: {} cases, {} checks ({} expected allows), {} mismatches, {} errors",
                    random.cases,
                    random.checks,
                    random.expected_allows,
                    random.failures.len(),
                    random.errors.len()
                );
                for f in random.failures.iter().take(3) {
                    eprintln!("     mismatch seed {} {:?}: expected {:?}, got {:?} ({})", f.seed, f.request, f.expected, f.actual, f.oracle_reason);
                }
                for e in random.errors.iter().take(3) {
                    eprintln!("     error {e}");
                }
                let sec = scenario_suite::run::run_security(a.as_ref(), &pool).await;
                for c in &sec.checks {
                    eprintln!("   security {:?}{} {} — {}", c.status, if c.gate { " [gate]" } else { "" }, c.id, c.detail);
                }
                conformance.push(ConformanceReport { adapter: a.info(), scenarios, random });
                security.push(sec);
                pool.close().await;
            }
            let report = LabReport { metadata, conformance, security };
            let path = write_json(&cli.root, out, &report)?;
            eprintln!("wrote {}", path.display());
        }
        Cmd::Bench(args) => {
            check_upstream(&cli.root)?;
            let lab = Lab::connect(&cli.database_url).await?;
            let adapters = selected(&cli.adapters)?;
            let report = bench::run(&lab, &cli.root, &adapters, args).await?;
            let path = write_json(&cli.root, &args.out, &report)?;
            eprintln!("wrote {}", path.display());
        }
        Cmd::Report => {
            let written = report_generator::generate(&cli.root)?;
            for p in written {
                eprintln!("wrote {}", p.display());
            }
        }
    }
    Ok(())
}

fn summarize(label: &str, results: &[ScenarioResult]) {
    let (mut pass, mut fail, mut skip, mut err) = (0, 0, 0, 0);
    for r in results {
        match &r.status {
            ScenarioStatus::Passed => pass += 1,
            ScenarioStatus::Failed { failures } => {
                fail += 1;
                for f in failures.iter().take(3) {
                    eprintln!("     FAIL {} step {}: {:?} expected {} got {} ({})", r.scenario, f.step, f.request, f.expected, f.actual, f.why);
                }
            }
            ScenarioStatus::Skipped { .. } => skip += 1,
            ScenarioStatus::Error { message } => {
                err += 1;
                eprintln!("     ERROR {}: {}", r.scenario, message.lines().next().unwrap_or(""));
            }
        }
    }
    eprintln!("   {label}: {pass} passed, {fail} failed, {err} errors, {skip} skipped");
}

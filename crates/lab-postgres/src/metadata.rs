//! Run metadata: everything needed to know what a result was measured against.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use lab_core::result::RunMetadata;
use sqlx::PgPool;

const SETTINGS: &[&str] = &[
    "server_version",
    "shared_buffers",
    "work_mem",
    "effective_cache_size",
    "max_connections",
    "fsync",
    "synchronous_commit",
    "full_page_writes",
    "jit",
    "random_page_cost",
    "shared_preload_libraries",
    "track_io_timing",
];

pub async fn collect(admin: &PgPool, repo_root: &Path) -> Result<RunMetadata> {
    let version: String = sqlx::query_scalar("select version()").fetch_one(admin).await?;
    let mut settings = BTreeMap::new();
    for name in SETTINGS {
        let v: Option<String> = sqlx::query_scalar("select current_setting($1, true)").bind(name).fetch_one(admin).await?;
        if let Some(v) = v {
            settings.insert(name.to_string(), v);
        }
    }
    let mut upstream = BTreeMap::new();
    if let Ok(lock) = std::fs::read_to_string(repo_root.join("upstream.lock")) {
        for line in lock.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() >= 4 {
                upstream.insert(parts[0].to_string(), format!("{}@{} ({})", parts[1], &parts[2][..12.min(parts[2].len())], parts[3]));
            }
        }
    }
    let commit = std::process::Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .current_dir(repo_root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    Ok(RunMetadata {
        started_at: chrono::Utc::now().to_rfc3339(),
        lab_git_commit: commit,
        postgres_version: version,
        settings,
        upstream,
        host_cpus: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
        notes: vec![],
    })
}

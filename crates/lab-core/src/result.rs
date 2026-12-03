//! Result records. Everything the runner measures is written as JSON in `results/raw/` using
//! these types, and the report generator reads only these files.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::capability::CapabilityEntry;
use crate::model::{CheckRequest, Decision, Mutation};
use crate::scenario::Category;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunMetadata {
    pub started_at: String,
    pub lab_git_commit: Option<String>,
    pub postgres_version: String,
    /// Selected server settings (fsync, shared_buffers, jit, ...).
    pub settings: BTreeMap<String, String>,
    /// Pinned upstream sources: name -> "repo@commit".
    pub upstream: BTreeMap<String, String>,
    pub host_cpus: usize,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub id: String,
    pub implementation: String,
    pub model: String,
    pub upstream: String,
    pub capabilities: Vec<CapabilityEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ScenarioStatus {
    Passed,
    Failed { failures: Vec<StepFailure> },
    Skipped { missing: Vec<String> },
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepFailure {
    pub step: usize,
    pub request: Option<CheckRequest>,
    pub expected: String,
    pub actual: String,
    pub why: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioResult {
    pub scenario: String,
    pub category: Category,
    pub title: String,
    #[serde(flatten)]
    pub status: ScenarioStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RandomFailure {
    pub seed: u64,
    pub after_mutations: Vec<Mutation>,
    pub request: CheckRequest,
    pub expected: Decision,
    pub actual: Decision,
    pub oracle_reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RandomConformance {
    pub cases: usize,
    pub checks: usize,
    /// Checks the oracle expected to be allowed (coverage: a suite of only denies proves little).
    #[serde(default)]
    pub expected_allows: usize,
    pub failures: Vec<RandomFailure>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConformanceReport {
    pub adapter: AdapterInfo,
    pub scenarios: Vec<ScenarioResult>,
    pub random: RandomConformance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityStatus {
    Pass,
    Fail,
    /// Not a pass/fail property, but something a deployment must know about.
    Observation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityCheck {
    pub id: String,
    pub title: String,
    /// Gate checks must pass for an implementation to be ranked at all.
    pub gate: bool,
    pub status: SecurityStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub adapter: String,
    pub checks: Vec<SecurityCheck>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Latency {
    pub p50_us: f64,
    pub p90_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
    pub mean_us: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchResult {
    pub experiment: String,
    pub adapter: String,
    pub dataset: String,
    /// Experiment parameter (concurrency, depth, subtree size, ...).
    pub param_name: String,
    pub param: f64,
    pub duration_s: f64,
    pub ops: u64,
    pub errors: u64,
    /// Decisions that disagreed with the oracle during the benchmark.
    pub wrong: u64,
    pub throughput: f64,
    pub latency: Latency,
    #[serde(default)]
    pub extra: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub metadata: RunMetadata,
    pub results: Vec<BenchResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabReport {
    pub metadata: RunMetadata,
    pub conformance: Vec<ConformanceReport>,
    pub security: Vec<SecurityReport>,
}

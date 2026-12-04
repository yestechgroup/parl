//! The weighted assessment.
//!
//! | Category | Weight | Source |
//! |---|---:|---|
//! | Functional capabilities | 25% | measured: declared + exercised capabilities |
//! | Security and correctness | 25% | measured: security gate, scenarios, random conformance |
//! | Performance | 20% | measured: tenant-RBAC checks and RLS reads, relative to the best |
//! | Developer experience | 15% | judged: `docs/judgement.json` |
//! | Maintainability and extensibility | 10% | judged |
//! | Operational complexity | 5% | judged |
//!
//! Judged scores are labelled as such everywhere they appear.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use lab_core::capability::{Capability, Support, support_of};
use lab_core::result::*;
use serde::{Deserialize, Serialize};

use crate::adapter_rank;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Judged {
    pub developer_experience: f64,
    pub maintainability: f64,
    pub operations: f64,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Judgement {
    pub assessed_by: String,
    pub adapters: BTreeMap<String, Judged>,
}

const WEIGHTS: [(&str, f64); 6] = [
    ("Functional", 0.25),
    ("Security & correctness", 0.25),
    ("Performance", 0.20),
    ("Developer experience (judged)", 0.15),
    ("Maintainability (judged)", 0.10),
    ("Operations (judged)", 0.05),
];

fn functional(caps: &[lab_core::CapabilityEntry]) -> f64 {
    let v = |s: Support| -> f64 { match s {
        Support::Native => 1.0,
        Support::Emulated => 0.5,
        Support::Unsupported => 0.0,
    } };
    let mut total = 0.0;
    let mut n = 0.0;
    for c in Capability::ALL {
        if matches!(c, Capability::DenyOverrides | Capability::MostSpecificWins) {
            continue;
        }
        total += v(support_of(caps, *c));
        n += 1.0;
    }
    // Precedence counts once: having either well-defined model is the capability.
    total += v(support_of(caps, Capability::DenyOverrides)).max(v(support_of(caps, Capability::MostSpecificWins)));
    n += 1.0;
    10.0 * total / n
}

fn security(c: &ConformanceReport, sec: Option<&SecurityReport>) -> (f64, bool) {
    let gates: Vec<&SecurityCheck> = sec.map(|s| s.checks.iter().filter(|c| c.gate).collect()).unwrap_or_default();
    let gate_ok = gates.iter().all(|c| c.status == SecurityStatus::Pass);
    let gate_ratio = if gates.is_empty() { 0.0 } else { gates.iter().filter(|c| c.status == SecurityStatus::Pass).count() as f64 / gates.len() as f64 };
    let ran: Vec<&ScenarioResult> = c.scenarios.iter().filter(|r| !matches!(r.status, ScenarioStatus::Skipped { .. })).collect();
    let passed = ran.iter().filter(|r| matches!(r.status, ScenarioStatus::Passed)).count() as f64;
    let scen = if ran.is_empty() { 0.0 } else { passed / ran.len() as f64 };
    let random = if c.random.checks == 0 { 0.0 } else { 1.0 - (c.random.failures.len() + c.random.errors.len()) as f64 / c.random.checks as f64 };
    (10.0 * gate_ratio * scen * random, gate_ok)
}

/// Performance: log-scaled geometric mean of (value / best) over the tenant-RBAC check throughput at the
/// highest concurrency and the RLS read throughput at one connection, on the largest tenant-RBAC
/// dataset every adapter ran.
fn performance(rows: &[&BenchResult]) -> (BTreeMap<String, f64>, String) {
    let mut out = BTreeMap::new();
    let datasets: Vec<String> = {
        let mut d: Vec<String> = rows.iter().filter(|r| r.dataset.starts_with("tenant-rbac") && r.experiment == "checks").map(|r| r.dataset.clone()).collect();
        d.sort_by_key(|x| rows.iter().find(|r| &r.dataset == x && r.experiment == "load").map(|r| r.param as i64).unwrap_or(0));
        d.dedup();
        d
    };
    let Some(dataset) = datasets.last().cloned() else {
        return (out, "no tenant-rbac benchmark".into());
    };
    let max_c = rows.iter().filter(|r| r.dataset == dataset && r.experiment == "checks").map(|r| r.param as i64).max().unwrap_or(1);
    let metric = |exp: &str, c: i64| -> BTreeMap<String, f64> {
        rows.iter()
            .filter(|r| r.dataset == dataset && r.experiment == exp && r.param as i64 == c && r.wrong == 0)
            .map(|r| (r.adapter.clone(), r.throughput))
            .collect()
    };
    let checks = metric("checks", max_c);
    let rls = metric("rls", 1);
    let best_c = checks.values().copied().fold(0.0, f64::max);
    let best_r = rls.values().copied().fold(0.0, f64::max);
    for (a, c) in &checks {
        let r = rls.get(a).copied();
        let ratio = match r {
            Some(r) if best_r > 0.0 => ((c / best_c) * (r / best_r)).sqrt(),
            _ => c / best_c,
        };
        // Log scale: equal to the best = 10, 10x slower = 5, 100x slower or worse = 0.
        let score = (10.0 * (1.0 + ratio.log10() / 2.0)).clamp(0.0, 10.0);
        out.insert(a.clone(), score);
    }
    (out, format!("{dataset}: checks at {max_c} connections and RLS reads at 1 connection"))
}

/// One adapter's row of the weighted assessment.
#[derive(Debug, Clone, Serialize)]
pub struct AdapterScore {
    pub adapter: String,
    /// In the order of `WEIGHTS`; `None` where the input is missing.
    pub scores: Vec<Option<f64>>,
    pub total: f64,
    pub complete: bool,
    pub gate_ok: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Assessment {
    /// (category, weight), in the order of `AdapterScore::scores`.
    pub categories: Vec<(String, f64)>,
    pub performance_basis: String,
    pub assessed_by: Option<String>,
    pub adapters: Vec<AdapterScore>,
    /// Ranked adapters (gate passed and every score present), best first.
    pub order: Vec<(String, f64)>,
}

pub fn assess(lab: &LabReport, rows: &[&BenchResult], judgement: Option<&Judgement>) -> Assessment {
    let (perf, performance_basis) = performance(rows);
    let mut convs: Vec<&ConformanceReport> = lab.conformance.iter().collect();
    convs.sort_by_key(|c| adapter_rank(&c.adapter.id));
    let mut adapters = Vec::new();
    for c in convs {
        let id = &c.adapter.id;
        let sec = lab.security.iter().find(|r| &r.adapter == id);
        let f = functional(&c.adapter.capabilities);
        let (sc, gate_ok) = security(c, sec);
        let p = perf.get(id).copied();
        let j = judgement.and_then(|j| j.adapters.get(id));
        let scores = vec![Some(f), Some(sc), p, j.map(|j| j.developer_experience), j.map(|j| j.maintainability), j.map(|j| j.operations)];
        let total = scores.iter().zip(WEIGHTS).filter_map(|(v, (_, w))| v.map(|v| v * w)).sum();
        let complete = scores.iter().all(Option::is_some);
        adapters.push(AdapterScore { adapter: id.clone(), scores, total, complete, gate_ok });
    }
    let mut order: Vec<(String, f64)> = adapters.iter().filter(|a| a.gate_ok && a.complete).map(|a| (a.adapter.clone(), a.total)).collect();
    order.sort_by(|a, b| b.1.total_cmp(&a.1));
    Assessment {
        categories: WEIGHTS.iter().map(|(k, w)| (k.to_string(), *w)).collect(),
        performance_basis,
        assessed_by: judgement.map(|j| j.assessed_by.clone()),
        adapters,
        order,
    }
}

pub fn section(s: &mut String, lab: &LabReport, rows: &[&BenchResult], judgement: Option<&Judgement>) {
    s.push_str("## Assessment\n\n");
    let a = assess(lab, rows, judgement);
    let perf_basis = &a.performance_basis;
    let _ = writeln!(
        s,
        "Weighted model from the project plan. Functional, security/correctness and performance scores are computed from the results above; \
         the last three are judgements recorded in `docs/judgement.json`{}. Performance basis: {perf_basis}. \
         An adapter that fails any security gate check is not ranked.\n",
        judgement.map(|j| format!(" (assessed by {})", j.assessed_by)).unwrap_or_default()
    );
    s.push_str("| Adapter |");
    for (k, w) in WEIGHTS {
        let _ = write!(s, " {k} ({:.0}%) |", w * 100.0);
    }
    s.push_str(" Weighted total |\n|---|");
    for _ in WEIGHTS {
        s.push_str("---:|");
    }
    s.push_str("---:|\n");
    for row in &a.adapters {
        let _ = write!(s, "| `{}` |", row.adapter);
        for v in &row.scores {
            match v {
                Some(v) => {
                    let _ = write!(s, " {v:.1} |");
                }
                None => s.push_str(" – |"),
            }
        }
        let total = row.total;
        if !row.gate_ok {
            s.push_str(" not ranked (security gate) |\n");
        } else if row.complete {
            let _ = writeln!(s, " **{total:.1}** |");
        } else {
            let _ = writeln!(s, " {total:.1} (partial) |");
        }
    }
    let totals = &a.order;
    if !totals.is_empty() {
        let _ = writeln!(s, "\nOverall order: {}.\n", totals.iter().map(|(a, t)| format!("`{a}` {t:.1}")).collect::<Vec<_>>().join(" › "));
    }
    if let Some(j) = judgement {
        s.push_str("Rationale for the judged scores:\n\n");
        let mut v: Vec<(&String, &Judged)> = j.adapters.iter().collect();
        v.sort_by_key(|(a, _)| adapter_rank(a));
        for (a, jd) in v {
            let _ = writeln!(s, "- `{a}`: {}", jd.rationale);
        }
        s.push('\n');
    }

    // Use-case leaders, derived from data only.
    s.push_str("### Leaders by question (measured)\n\n");
    for l in leaders(lab, rows) {
        let _ = writeln!(s, "- {}", l.markdown);
    }
    s.push('\n');
}

/// One "leader by question" line, derived from measurements only.
#[derive(Debug, Clone, Serialize)]
pub struct Leader {
    pub question: String,
    /// Winning adapters, best first (several for the depth question).
    pub adapters: Vec<String>,
    /// Plain-text answer, e.g. "5,877 checks/s (tenant-rbac-100t-10000u-100000r)".
    pub detail: String,
    #[serde(skip)]
    pub markdown: String,
}

pub fn leaders(lab: &LabReport, rows: &[&BenchResult]) -> Vec<Leader> {
    let mut out = Vec::new();
    let best = |exp: &str, prefix: &str, c: Option<i64>| -> Option<&BenchResult> {
        rows.iter()
            .filter(|r| r.experiment == exp && r.dataset.starts_with(prefix) && r.wrong == 0 && r.errors == 0 && c.is_none_or(|c| r.param as i64 == c))
            .max_by(|a, b| a.throughput.total_cmp(&b.throughput))
            .copied()
    };
    let maxc = rows.iter().filter(|r| r.experiment == "checks").map(|r| r.param as i64).max();
    let throughput = [
        ("checks", "tenant-rbac", maxc, "Highest tenant-RBAC check throughput", "checks/s", ""),
        ("checks", "hierarchy", maxc, "Highest hierarchy check throughput", "checks/s", ""),
        ("rls", "tenant-rbac", Some(1), "Fastest RLS-protected reads, tenant RBAC", "requests/s", " on one connection"),
        ("rls", "hierarchy", Some(1), "Fastest RLS-protected reads, hierarchy", "requests/s", " on one connection"),
    ];
    for (exp, prefix, c, question, unit, suffix) in throughput {
        if let Some(r) = best(exp, prefix, c) {
            let t = r.throughput;
            out.push(Leader {
                question: question.into(),
                adapters: vec![r.adapter.clone()],
                detail: format!("{} {unit}{suffix} ({})", thousands(t), r.dataset),
                markdown: format!("{question}: `{}` ({}), {t:.0} {unit}{suffix}", r.adapter, r.dataset),
            });
        }
    }
    let maxd = rows.iter().filter(|r| r.experiment == "depth").map(|r| r.param as i64).max().unwrap_or(0);
    let mut deep: Vec<&BenchResult> = rows.iter().filter(|r| r.experiment == "depth" && r.param as i64 == maxd && r.errors == 0 && r.wrong == 0).copied().collect();
    deep.sort_by(|a, b| a.latency.p50_us.total_cmp(&b.latency.p50_us));
    if !deep.is_empty() {
        let list = |tick: &str| deep.iter().map(|r| format!("{tick}{}{tick} {:.0} µs", r.adapter, r.latency.p50_us)).collect::<Vec<_>>().join(", ");
        out.push(Leader {
            question: "Deepest chain answered without error, fastest first".into(),
            adapters: deep.iter().map(|r| r.adapter.clone()).collect(),
            detail: list(""),
            markdown: format!("Deepest chain answered without error, fastest first: {}", list("`")),
        });
    }
    let mut widest: Vec<(&ConformanceReport, f64)> = lab.conformance.iter().map(|c| (c, functional(&c.adapter.capabilities))).collect();
    widest.sort_by(|a, b| b.1.total_cmp(&a.1));
    if let Some((c, f)) = widest.first() {
        out.push(Leader {
            question: "Widest authorization model".into(),
            adapters: vec![c.adapter.id.clone()],
            detail: format!("functional score {f:.1}"),
            markdown: format!("Widest authorization model: `{}` (functional score {f:.1})", c.adapter.id),
        });
    }
    let accounts: Vec<String> = lab
        .conformance
        .iter()
        .filter(|c| support_of(&c.adapter.capabilities, Capability::AccountManagement) == Support::Native)
        .map(|c| c.adapter.id.clone())
        .collect();
    if !accounts.is_empty() {
        let question = "Only implementation with SaaS account, membership and invitation management";
        out.push(Leader {
            question: question.into(),
            detail: accounts.join(", "),
            markdown: format!("{question}: {}", accounts.iter().map(|a| format!("`{a}`")).collect::<Vec<_>>().join(", ")),
            adapters: accounts,
        });
    }
    out
}

/// 27146.3 -> "27,146".
fn thousands(v: f64) -> String {
    let digits = v.round().abs().to_string();
    let mut out = String::new();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    if v < 0.0 { format!("-{out}") } else { out }
}

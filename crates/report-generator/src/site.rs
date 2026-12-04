//! `results/reports/site.json`: one data file for the static results website in `site/`.
//!
//! It holds the same numbers as `summary.md`, in a shape a browser can render without parsing
//! Markdown: run metadata, adapters and capabilities, conformance, security, every benchmark row,
//! and the weighted assessment. Colours are the site's own (`site/assets/style.css`); adapters keep
//! the fixed order of [`crate::ADAPTER_ORDER`].

use std::collections::BTreeMap;

use lab_core::capability::{Capability, support_of};
use lab_core::result::*;
use serde_json::{Value, json};

use crate::{Inputs, adapter_rank, scoring};

pub fn data(inputs: &Inputs, rows: &[&BenchResult]) -> Value {
    let mut out = BTreeMap::<&str, Value>::new();
    out.insert("generated_by", json!("lab report"));
    out.insert("capabilities", Value::Array(Capability::ALL.iter().map(|c| json!({"id": c, "label": c.label()})).collect()));
    out.insert("bench_runs", json!(inputs.bench.iter().map(|b| &b.metadata).collect::<Vec<_>>()));
    out.insert("bench", json!(rows));

    let Some(lab) = &inputs.lab else {
        return json!(out);
    };
    out.insert("metadata", json!(lab.metadata));
    let mut convs: Vec<&ConformanceReport> = lab.conformance.iter().collect();
    convs.sort_by_key(|c| adapter_rank(&c.adapter.id));

    let adapters: Vec<Value> = convs
        .iter()
        .map(|c| {
            let a = &c.adapter;
            let caps: Vec<Value> = Capability::ALL
                .iter()
                .map(|cap| {
                    let note = a.capabilities.iter().find(|e| e.capability == *cap).map(|e| e.note.as_str()).unwrap_or("");
                    json!({"capability": cap, "support": support_of(&a.capabilities, *cap), "note": note})
                })
                .collect();
            json!({"id": a.id, "implementation": a.implementation, "model": a.model, "upstream": a.upstream, "capabilities": caps})
        })
        .collect();
    out.insert("adapters", Value::Array(adapters));

    let conformance: Vec<Value> = convs
        .iter()
        .map(|c| {
            // Counts per status, separately for the named scenarios and the RLS worlds.
            let counts = |rls: bool| {
                let mut m = BTreeMap::from([("passed", 0), ("failed", 0), ("error", 0), ("skipped", 0)]);
                for s in c.scenarios.iter().filter(|s| s.scenario.starts_with("rls.") == rls) {
                    *m.get_mut(status_name(&s.status)).unwrap() += 1;
                }
                m
            };
            let results: Vec<Value> = c
                .scenarios
                .iter()
                .map(|s| {
                    let detail = match &s.status {
                        ScenarioStatus::Passed => String::new(),
                        ScenarioStatus::Failed { failures } => failures.iter().map(|f| f.why.clone()).collect::<Vec<_>>().join("; "),
                        ScenarioStatus::Skipped { missing } => format!("needs {}", missing.join(", ")),
                        ScenarioStatus::Error { message } => message.clone(),
                    };
                    json!({"scenario": s.scenario, "title": s.title, "category": s.category, "status": status_name(&s.status), "detail": detail})
                })
                .collect();
            json!({
                "adapter": c.adapter.id,
                "scenarios": counts(false),
                "rls": counts(true),
                "random": {
                    "cases": c.random.cases,
                    "checks": c.random.checks,
                    "expected_allows": c.random.expected_allows,
                    "mismatches": c.random.failures.len(),
                    "errors": c.random.errors.len(),
                },
                "results": results,
            })
        })
        .collect();
    out.insert("conformance", Value::Array(conformance));

    let mut security: Vec<&SecurityReport> = lab.security.iter().collect();
    security.sort_by_key(|s| adapter_rank(&s.adapter));
    out.insert("security", json!(security));

    let judgement = inputs.judgement.as_ref();
    out.insert("assessment", json!(scoring::assess(lab, rows, judgement)));
    out.insert("leaders", json!(scoring::leaders(lab, rows)));
    if let Some(j) = judgement {
        out.insert("judgement", json!(j));
    }
    json!(out)
}

fn status_name(s: &ScenarioStatus) -> &'static str {
    match s {
        ScenarioStatus::Passed => "passed",
        ScenarioStatus::Failed { .. } => "failed",
        ScenarioStatus::Skipped { .. } => "skipped",
        ScenarioStatus::Error { .. } => "error",
    }
}

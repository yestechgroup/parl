//! Interactive charts (Plotly from a CDN). Every number is also in `summary.md` (the table view).
//!
//! Colour follows the adapter, in the fixed order of [`crate::ADAPTER_ORDER`], from a validated
//! categorical palette; each adapter also has its own marker symbol, so identity never depends on
//! colour alone. Several slots are below 3:1 contrast on white, which is why the symbols, the
//! legend and the tables are always present.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use lab_core::result::BenchResult;
use serde_json::{Value, json};

use crate::{ADAPTER_ORDER, adapter_rank};

const COLORS: &[&str] = &["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"];
const SYMBOLS: &[&str] = &["circle", "square", "diamond", "triangle-up", "cross", "x", "star", "hexagon"];

fn style(adapter: &str) -> (String, String) {
    let i = adapter_rank(adapter).min(COLORS.len() - 1);
    (COLORS[i].into(), SYMBOLS[i].into())
}

fn layout(title: &str, x: &str, y: &str, log_x: bool, log_y: bool) -> Value {
    json!({
        "title": {"text": title, "font": {"size": 15, "color": "#191919"}, "x": 0, "xanchor": "left"},
        "paper_bgcolor": "#ffffff",
        "plot_bgcolor": "#ffffff",
        "font": {"family": "system-ui, sans-serif", "color": "#666666", "size": 12},
        "xaxis": {"title": {"text": x}, "type": if log_x {"log"} else {"linear"}, "gridcolor": "#eeeeee", "zeroline": false, "linecolor": "#cccccc"},
        "yaxis": {"title": {"text": y}, "type": if log_y {"log"} else {"linear"}, "gridcolor": "#eeeeee", "zeroline": false, "rangemode": "tozero"},
        "legend": {"orientation": "h", "y": -0.25},
        "margin": {"l": 70, "r": 20, "t": 50, "b": 90},
        "hovermode": "closest",
        "height": 380,
    })
}

fn line_traces(rows: &[&BenchResult], y: impl Fn(&BenchResult) -> Option<f64>, unit: &str) -> Vec<Value> {
    let adapters: BTreeSet<(usize, String)> = rows.iter().map(|r| (adapter_rank(&r.adapter), r.adapter.clone())).collect();
    adapters
        .into_iter()
        .map(|(_, a)| {
            let mut pts: Vec<&&BenchResult> = rows.iter().filter(|r| r.adapter == a).collect();
            pts.sort_by(|x, y| x.param.total_cmp(&y.param));
            let xs: Vec<f64> = pts.iter().map(|r| r.param).collect();
            let ys: Vec<Option<f64>> = pts.iter().map(|r| y(r)).collect();
            let (color, symbol) = style(&a);
            json!({
                "type": "scatter", "mode": "lines+markers", "name": a,
                "x": xs, "y": ys,
                "line": {"color": color, "width": 2},
                "marker": {"color": color, "symbol": symbol, "size": 9, "line": {"color": "#ffffff", "width": 2}},
                "hovertemplate": format!("<b>{a}</b><br>%{{x}}: %{{y:,.0f}} {unit}<extra></extra>"),
            })
        })
        .collect()
}

fn bar_traces(rows: &[&BenchResult], category: impl Fn(&BenchResult) -> String, y: impl Fn(&BenchResult) -> f64, unit: &str) -> Vec<Value> {
    let adapters: BTreeSet<(usize, String)> = rows.iter().map(|r| (adapter_rank(&r.adapter), r.adapter.clone())).collect();
    adapters
        .into_iter()
        .map(|(_, a)| {
            let pts: Vec<&&BenchResult> = rows.iter().filter(|r| r.adapter == a).collect();
            let (color, _) = style(&a);
            json!({
                "type": "bar", "name": a,
                "x": pts.iter().map(|r| category(r)).collect::<Vec<_>>(),
                "y": pts.iter().map(|r| y(r)).collect::<Vec<_>>(),
                "marker": {"color": color, "line": {"color": "#ffffff", "width": 2}},
                "hovertemplate": format!("<b>{a}</b><br>%{{x}}: %{{y:,.0f}} {unit}<extra></extra>"),
            })
        })
        .collect()
}

pub fn html(rows: &[&BenchResult]) -> String {
    let mut charts: Vec<(String, Vec<Value>, Value)> = Vec::new();
    let datasets: BTreeSet<String> = rows.iter().filter(|r| r.experiment == "checks").map(|r| r.dataset.clone()).collect();
    for d in &datasets {
        let rs: Vec<&BenchResult> = rows.iter().filter(|r| r.experiment == "checks" && &r.dataset == d).copied().collect();
        let conc: Vec<i64> = rs.iter().map(|r| r.param as i64).collect::<BTreeSet<_>>().into_iter().collect();
        charts.push((
            format!("Check throughput — {d}"),
            line_traces(&rs, |r| Some(r.throughput), "checks/s"),
            {
                let mut l = layout(&format!("Check throughput by concurrency — {d}"), "concurrent connections", "checks per second", true, false);
                l["xaxis"]["tickvals"] = json!(conc);
                l
            },
        ));
        charts.push((
            format!("Check p99 — {d}"),
            line_traces(&rs, |r| Some(r.latency.p99_us), "µs"),
            {
                let mut l = layout(&format!("Check p99 latency by concurrency — {d}"), "concurrent connections", "p99 latency (µs, log)", true, true);
                l["xaxis"]["tickvals"] = json!(conc);
                l
            },
        ));
    }
    let rls: Vec<&BenchResult> = rows.iter().filter(|r| r.experiment == "rls" && r.param == 1.0 && r.ops > 0).copied().collect();
    if !rls.is_empty() {
        charts.push((
            "RLS read latency".into(),
            bar_traces(&rls, |r| r.dataset.clone(), |r| r.latency.p50_us, "µs"),
            {
                let mut l = layout("RLS-protected read, p50 latency, one connection", "dataset", "p50 latency (µs, log)", false, true);
                l["barmode"] = json!("group");
                l["bargap"] = json!(0.25);
                l["xaxis"]["type"] = json!("category");
                l
            },
        ));
    }
    let depth: Vec<&BenchResult> = rows.iter().filter(|r| r.experiment == "depth").copied().collect();
    if !depth.is_empty() {
        charts.push((
            "Depth".into(),
            line_traces(&depth, |r| if r.ops == 0 { None } else { Some(r.latency.p50_us) }, "µs"),
            layout("Check latency by hierarchy depth (gaps: the check errored)", "chain depth", "p50 latency (µs)", false, false),
        ));
    }
    for op in ["grant", "revoke", "reparent"] {
        let exp = format!("mutation.{op}");
        let rs: Vec<&BenchResult> = rows.iter().filter(|r| r.experiment == exp && r.ops > 0).copied().collect();
        if rs.is_empty() {
            continue;
        }
        let mut l = layout(&format!("{op} latency (p50)"), "dataset", "p50 latency (µs, log)", false, true);
        l["barmode"] = json!("group");
        l["bargap"] = json!(0.25);
        l["xaxis"]["type"] = json!("category");
        charts.push((format!("{op}"), bar_traces(&rs, |r| r.dataset.clone(), |r| r.latency.p50_us, "µs"), l));
    }

    let mut body = String::new();
    for (i, (_, traces, layout)) in charts.iter().enumerate() {
        let _ = writeln!(
            body,
            "<div class=\"chart\" id=\"c{i}\"></div>\n<script>Plotly.newPlot('c{i}', {}, {}, {{displaylogo: false, responsive: true}});</script>",
            serde_json::to_string(traces).unwrap(),
            serde_json::to_string(layout).unwrap()
        );
    }
    let legend: Vec<String> = ADAPTER_ORDER
        .iter()
        .map(|a| {
            let (c, _) = style(a);
            format!("<span class=\"key\"><span class=\"sw\" style=\"background:{c}\"></span>{a}</span>")
        })
        .collect();
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PostgreSQL authorization lab — charts</title>
<script src="https://cdn.plot.ly/plotly-2.35.2.min.js"></script>
<style>
  body {{ font-family: system-ui, sans-serif; color: #191919; background: #ffffff; max-width: 1100px; margin: 2rem auto; padding: 0 1rem; }}
  p {{ color: #666666; }}
  .chart {{ margin: 1.5rem 0; }}
  .key {{ display: inline-flex; align-items: center; margin-right: 1rem; font-size: 0.9rem; }}
  .sw {{ width: 12px; height: 12px; border-radius: 2px; margin-right: 0.35rem; display: inline-block; }}
</style>
</head>
<body>
<h1>PostgreSQL authorization lab — charts</h1>
<p>Every value here is also in <code>summary.md</code> and <code>results/processed/*.csv</code>. Hover a mark for its value.</p>
<p>{legend}</p>
{body}
</body>
</html>
"#,
        legend = legend.join(" ")
    )
}

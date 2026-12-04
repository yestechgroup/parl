// PostgreSQL Authorization Lab: results page.
// Reads data/site.json (main lab), data/cedar-pg.json (cedar-pg experiment) and
// data/cedar-pg-versions.json (cedar-pg 0.1.0 vs 0.2.0), all written by `lab report`, and renders every section. Charts are plain SVG: thin lines, hairline grid,
// legend plus selective direct labels, a crosshair tooltip, and a table view for every chart.

import { initTheme, esc } from "./common.js";

const ORDER = ["native", "pgperm-rbac", "pgperm-fga", "pgperm-cedar", "pgho", "basejump", "cedar-pg", "cedar-pg@0.1.0", "cedar-pg@0.2.0"];
const SHAPES = ["circle", "square", "diamond", "triangle", "triangleDown", "plus", "hexagon", "circle", "hexagon"];
const slot = id => Math.max(0, ORDER.indexOf(id));
const color = id => `var(--s${slot(id) + 1})`;
const rank = id => { const i = ORDER.indexOf(id); return i < 0 ? 99 : i; };

// ---------- formatting ----------
const nf0 = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });
const nf1 = new Intl.NumberFormat("en-US", { maximumFractionDigits: 1 });
const nf2 = new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 });
function num(v) {
  if (v == null || Number.isNaN(v)) return "–";
  const a = Math.abs(v);
  return a >= 100 ? nf0.format(v) : a >= 10 ? nf1.format(v) : nf2.format(v);
}
function compact(v) {
  const a = Math.abs(v);
  if (a >= 1e6) return nf1.format(v / 1e6) + "M";
  if (a >= 1e4) return nf0.format(v / 1e3) + "K";
  if (a >= 1) return nf0.format(v);
  return nf2.format(v);
}
const words = n => (n <= 10 ? ["Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"][n] : String(n));
function ms(us) { return us >= 1000 ? `${nf1.format(us / 1000)} ms` : `${nf0.format(us)} µs`; }
function msTick(us) { return us >= 1000 ? `${nf2.format(us / 1000)} ms` : `${nf0.format(us)} µs`; }

// ---------- marker shapes (identity never depends on colour alone) ----------
function shapePath(shape, x, y, r = 4.5) {
  const p = pts => "M" + pts.map(([a, b]) => `${(x + a).toFixed(2)},${(y + b).toFixed(2)}`).join("L") + "Z";
  switch (shape) {
    case "square": { const s = r * 0.9; return p([[-s, -s], [s, -s], [s, s], [-s, s]]); }
    case "diamond": { const s = r * 1.25; return p([[0, -s], [s, 0], [0, s], [-s, 0]]); }
    case "triangle": { const s = r * 1.25; return p([[0, -s], [s, s * 0.8], [-s, s * 0.8]]); }
    case "triangleDown": { const s = r * 1.25; return p([[0, s], [s, -s * 0.8], [-s, -s * 0.8]]); }
    case "plus": { const a = r * 1.2, b = r * 0.42; return p([[-b, -a], [b, -a], [b, -b], [a, -b], [a, b], [b, b], [b, a], [-b, a], [-b, b], [-a, b], [-a, -b], [-b, -b]]); }
    case "hexagon": return p([...Array(6)].map((_, i) => [r * 1.15 * Math.cos(Math.PI / 3 * i), r * 1.15 * Math.sin(Math.PI / 3 * i)]));
    default: return `M${x - r},${y}a${r},${r} 0 1,0 ${2 * r},0a${r},${r} 0 1,0 ${-2 * r},0`;
  }
}
function swatch(id, size = 14) {
  const h = size / 2;
  return `<span class="sw" aria-hidden="true"><svg width="${size + 8}" height="${size}" viewBox="0 0 ${size + 8} ${size}">` +
    `<line x1="0" x2="${size + 8}" y1="${h}" y2="${h}" stroke="${color(id)}" stroke-width="2"/>` +
    `<path d="${shapePath(SHAPES[slot(id)], (size + 8) / 2, h, 4)}" fill="${color(id)}" class="mk" style="stroke:var(--paper);stroke-width:1.5"/></svg></span>`;
}
function dotSwatch(id) {
  return `<span class="sw" aria-hidden="true"><svg width="12" height="12" viewBox="0 0 12 12"><path d="${shapePath(SHAPES[slot(id)], 6, 6, 4)}" fill="${color(id)}"/></svg></span>`;
}

// ---------- tooltip ----------
const tip = document.getElementById("tip");
function showTip(html, ev) {
  tip.innerHTML = html;
  tip.classList.add("on");
  const pad = 14, w = tip.offsetWidth, h = tip.offsetHeight;
  let x = ev.clientX + pad, y = ev.clientY + pad;
  if (x + w > innerWidth - 8) x = ev.clientX - w - pad;
  if (y + h > innerHeight - 8) y = ev.clientY - h - pad;
  tip.style.left = `${Math.max(8, x)}px`;
  tip.style.top = `${Math.max(8, y)}px`;
}
function hideTip() { tip.classList.remove("on"); }
function attachTip(el, html) {
  el.addEventListener("mousemove", e => showTip(typeof html === "function" ? html() : html, e));
  el.addEventListener("mouseleave", hideTip);
}

// ---------- scales ----------
function niceTicks(min, max, count = 5) {
  const span = max - min || 1;
  const step0 = span / count, mag = 10 ** Math.floor(Math.log10(step0));
  const err = step0 / mag;
  const step = mag * (err >= 7.5 ? 10 : err >= 3.5 ? 5 : err >= 1.5 ? 2 : 1);
  const ticks = [];
  for (let v = Math.ceil(min / step) * step; v <= max + step * 1e-9; v += step) ticks.push(+v.toFixed(10));
  while (ticks.length && ticks.at(-1) < max) ticks.push(+(ticks.at(-1) + step).toFixed(10));
  return ticks;
}
function scaleY(values, log, h, top) {
  const vals = values.filter(v => v != null && (!log || v > 0));
  let lo = Math.min(...vals), hi = Math.max(...vals);
  if (log) {
    const a = Math.floor(Math.log10(lo)), b = Math.ceil(Math.log10(hi));
    const ticks = []; for (let e = a; e <= b; e++) ticks.push(10 ** e);
    const f = v => top + h - ((Math.log10(v) - a) / ((b - a) || 1)) * h;
    return { f, ticks };
  }
  lo = 0;
  const ticks = niceTicks(lo, hi * 1.04);
  const top_ = ticks[ticks.length - 1] || 1;
  return { f: v => top + h - (v / top_) * h, ticks };
}

// ---------- chart shell (title, legend, table toggle) ----------
function chartShell(host, { title, sub, ids, table, note }) {
  const box = document.createElement("div");
  box.className = "chart";
  box.innerHTML = `<div class="chart-head"><div><h4>${esc(title)}</h4>${sub ? `<p>${esc(sub)}</p>` : ""}</div>` +
    `<button type="button" class="linkbtn" aria-pressed="false">Table</button></div>` +
    (ids.length > 1 ? `<div class="legend">${ids.map(id => `<span>${swatch(id)}${esc(id)}</span>`).join("")}</div>` : `<div style="height:16px"></div>`) +
    `<div class="plot"></div><div class="tbl" hidden></div>` + (note ? `<div class="note">${note}</div>` : "");
  host.appendChild(box);
  const btn = box.querySelector(".linkbtn"), plot = box.querySelector(".plot"), tbl = box.querySelector(".tbl");
  tbl.innerHTML = `<div class="table-scroll">${table}</div>`;
  btn.addEventListener("click", () => {
    const on = btn.getAttribute("aria-pressed") !== "true";
    btn.setAttribute("aria-pressed", on);
    btn.textContent = on ? "Chart" : "Table";
    plot.hidden = on; tbl.hidden = !on;
    box.querySelector(".legend")?.toggleAttribute("hidden", on);
  });
  return plot;
}

// Each chart container keeps its own redraw functions, so re-rendering one section never drops another's.
const drawers = new Map(); // host element -> [draw]
function onResize(host, fn) { if (!drawers.has(host)) drawers.set(host, []); drawers.get(host).push(fn); fn(); }
function clearHost(host) { host.innerHTML = ""; drawers.set(host, []); }
let rt;
addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(() => drawers.forEach(fns => fns.forEach(f => f())), 120); });

// ---------- line chart: categorical x, one line per adapter ----------
function lineChart(host, { title, sub, series, xs, xLabel, unit, log = "auto", value = "y", note }) {
  // series: [{ id, pts: Map(x -> {y, row}) }]
  const ids = series.map(s => s.id);
  const all = series.flatMap(s => [...s.pts.values()].map(p => p.y)).filter(v => v != null && v > 0);
  if (!all.length) return;
  const useLog = log === "auto" ? Math.max(...all) / Math.min(...all) > 40 : log;
  const table = `<table class="data"><thead><tr><th>Adapter</th>${xs.map(x => `<th class="n">${esc(x)}</th>`).join("")}</tr></thead><tbody>` +
    series.map(s => `<tr><td><span class="adapter-cell">${dotSwatch(s.id)}${esc(s.id)}</span></td>${xs.map(x => {
      const p = s.pts.get(x); return `<td class="n">${p ? (p.y == null ? `<span class="bad">${esc(p.missing || "–")}</span>` : num(p.y)) : "–"}</td>`;
    }).join("")}</tr>`).join("") + `</tbody></table><p class="note">${esc(xLabel)} across, ${esc(unit)} in cells.</p>`;
  const gaps = series.some(se => [...se.pts.values()].some(p => p.y == null));
  const plot = chartShell(host, { title, sub, ids, table, note: note ?? (gaps ? "A missing point means no request completed in the measured window; the table shows why." : "") });

  const draw = () => {
    const W = Math.max(280, plot.clientWidth || 480), H = Math.round(Math.min(320, Math.max(230, W * 0.58)));
    const m = { l: 48, r: ids.length <= 4 ? 96 : 18, t: 12, b: 40 };
    const iw = W - m.l - m.r, ih = H - m.t - m.b;
    const x = i => m.l + (xs.length === 1 ? iw / 2 : (i / (xs.length - 1)) * iw);
    const { f: y, ticks } = scaleY(all, useLog, ih, m.t);
    let s = `<svg viewBox="0 0 ${W} ${H}" height="${H}" role="img" aria-label="${esc(title)}">`;
    s += `<g class="grid">`;
    for (const t of ticks) s += `<line x1="${m.l}" x2="${W - m.r}" y1="${y(t).toFixed(1)}" y2="${y(t).toFixed(1)}" class="${t === ticks[0] && !useLog ? "base" : ""}"/>`;
    s += `</g>`;
    for (const t of ticks) s += `<text x="${m.l - 10}" y="${y(t) + 4}" text-anchor="end">${compact(t)}</text>`;
    xs.forEach((v, i) => { s += `<text x="${x(i)}" y="${H - m.b + 20}" text-anchor="middle">${esc(v)}</text>`; });
    s += `<text class="axis-title" x="${m.l + iw / 2}" y="${H - 2}" text-anchor="middle">${esc(xLabel)}</text>`;
    s += `<text class="axis-title" x="${m.l - 10}" y="${m.t - 2}" text-anchor="end" style="display:none">${esc(unit)}</text>`;
    const ends = [];
    for (const se of series) {
      const segs = []; let cur = [];
      xs.forEach((xv, i) => {
        const p = se.pts.get(xv);
        if (p && p.y != null && (!useLog || p.y > 0)) cur.push([x(i), y(p.y)]);
        else if (cur.length) { segs.push(cur); cur = []; }
      });
      if (cur.length) segs.push(cur);
      s += `<g class="series" data-id="${esc(se.id)}">`;
      for (const seg of segs) s += `<path class="line" d="M${seg.map(p => p.map(n => n.toFixed(1)).join(",")).join("L")}" stroke="${color(se.id)}"/>`;
      for (const seg of segs) for (const [px, py] of seg) s += `<path class="mk" d="${shapePath(SHAPES[slot(se.id)], px, py)}" fill="${color(se.id)}"/>`;
      s += `</g>`;
      const last = segs.at(-1)?.at(-1);
      if (last) ends.push({ id: se.id, x: last[0], y: last[1] });
    }
    // Direct labels at line ends only when they do not collide (legend carries identity otherwise).
    if (ids.length <= 4) {
      ends.sort((a, b) => a.y - b.y);
      const clear = ends.every((e, i) => i === 0 || e.y - ends[i - 1].y >= 14);
      if (clear) for (const e of ends) s += `<text class="lbl" x="${e.x + 10}" y="${e.y + 4}">${esc(e.id)}</text>`;
    }
    s += `<line class="cross" x1="0" x2="0" y1="${m.t}" y2="${m.t + ih}" style="display:none"/>`;
    s += `<rect x="${m.l - 12}" y="0" width="${iw + 24}" height="${H - m.b + 10}" fill="transparent" class="hit"/>`;
    s += `</svg>`;
    plot.innerHTML = s;
    const svg = plot.querySelector("svg"), cross = svg.querySelector(".cross"), hit = svg.querySelector(".hit");
    hit.addEventListener("mousemove", ev => {
      const r = svg.getBoundingClientRect();
      const px = (ev.clientX - r.left) * (W / r.width);
      let best = 0, bd = Infinity;
      xs.forEach((_, i) => { const d = Math.abs(x(i) - px); if (d < bd) { bd = d; best = i; } });
      cross.setAttribute("x1", x(best)); cross.setAttribute("x2", x(best)); cross.style.display = "";
      const xv = xs[best];
      const rows = series.map(se => ({ id: se.id, p: se.pts.get(xv) })).filter(r => r.p)
        .sort((a, b) => (b.p.y ?? -1) - (a.p.y ?? -1));
      showTip(`<div class="t">${esc(xLabel)} ${esc(xv)}</div>` + rows.map(r =>
        `<div class="r">${dotSwatch(r.id)}<span class="k">${esc(r.id)}</span><span class="v">${r.p.y == null ? `<span class="bad">${esc(r.p.missing || "–")}</span>` : num(r.p.y)}</span></div>`).join("") +
        `<div class="d">${esc(unit)}</div>`, ev);
    });
    hit.addEventListener("mouseleave", () => { cross.style.display = "none"; hideTip(); });
  };
  onResize(host, draw);
}

// ---------- horizontal bar chart: one bar per adapter ----------
function barChart(host, { title, sub, bars, unit, fmt = num, tickFmt = compact, log = false, note, extra }) {
  // bars: [{ id, v, tip }]
  if (!bars.length) return;
  bars.sort((a, b) => rank(a.id) - rank(b.id));
  const table = `<table class="data"><thead><tr><th>Adapter</th><th class="n">${esc(unit)}</th>${extra ? `<th class="n">${esc(extra.label)}</th>` : ""}</tr></thead><tbody>` +
    bars.map(b => `<tr><td><span class="adapter-cell">${dotSwatch(b.id)}${esc(b.id)}</span></td><td class="n">${fmt(b.v)}</td>${extra ? `<td class="n">${extra.fmt(b)}</td>` : ""}</tr>`).join("") + `</tbody></table>`;
  const plot = chartShell(host, { title, sub, ids: [bars[0].id], table, note });
  const draw = () => {
    const W = Math.max(280, plot.clientWidth || 480);
    const row = 30, m = { l: 104, r: 78, t: 4, b: 26 };
    const H = m.t + m.b + bars.length * row;
    const iw = W - m.l - m.r;
    const vals = bars.map(b => b.v).filter(v => v > 0);
    const max = Math.max(...vals);
    let xf, ticks;
    if (log) {
      const a = Math.floor(Math.log10(Math.min(...vals))), b = Math.ceil(Math.log10(max));
      ticks = []; for (let e = a; e <= b; e++) ticks.push(10 ** e);
      xf = v => m.l + ((Math.log10(Math.max(v, 10 ** a)) - a) / ((b - a) || 1)) * iw;
    } else {
      ticks = niceTicks(0, max * 1.02, Math.max(2, Math.min(5, Math.floor(iw / 85))));
      const top = ticks.at(-1);
      xf = v => m.l + (v / top) * iw;
    }
    let s = `<svg viewBox="0 0 ${W} ${H}" height="${H}" role="img" aria-label="${esc(title)}"><g class="grid">`;
    for (const t of ticks) s += `<line x1="${xf(t).toFixed(1)}" x2="${xf(t).toFixed(1)}" y1="${m.t}" y2="${H - m.b}" class="${!log && t === 0 ? "base" : ""}"/>`;
    s += `</g>`;
    for (const t of ticks) s += `<text x="${xf(t)}" y="${H - m.b + 17}" text-anchor="middle">${t === 0 ? "0" : tickFmt(t)}</text>`;
    bars.forEach((b, i) => {
      const cy = m.t + i * row + row / 2;
      const x0 = log ? m.l : xf(0), x1 = xf(b.v);
      const w = Math.max(2, x1 - x0), bh = 12;
      s += `<text class="lbl" x="${m.l - 12}" y="${cy + 4}" text-anchor="end">${esc(b.id)}</text>`;
      // 4px rounded data end, square at the baseline.
      const r = Math.min(4, w / 2);
      s += `<path data-i="${i}" fill="${color(b.id)}" d="M${x0},${cy - bh / 2}H${x0 + w - r}a${r},${r} 0 0 1 ${r},${r}V${cy + bh / 2 - r}a${r},${r} 0 0 1 ${-r},${r}H${x0}Z"/>`;
      s += `<text class="val" x="${x0 + w + 8}" y="${cy + 4}">${fmt(b.v)}</text>`;
      s += `<rect class="hit" data-i="${i}" x="0" y="${cy - row / 2}" width="${W}" height="${row}" fill="transparent"/>`;
    });
    s += `</svg>`;
    plot.innerHTML = s;
    for (const h of plot.querySelectorAll("rect.hit")) {
      const b = bars[+h.dataset.i];
      attachTip(h, `<div class="r">${dotSwatch(b.id)}<span class="k">${esc(b.id)}</span><span class="v">${fmt(b.v)}</span></div>${b.tip ? `<div class="d">${b.tip}</div>` : ""}`);
    }
  };
  onResize(host, draw);
}

// ---------- data helpers ----------
function rowsOf(d, exp, dataset) {
  return d.bench.filter(r => r.experiment === exp && (dataset == null || r.dataset === dataset));
}
function datasetsBySize(d) {
  // Datasets are named <family>-<tenants>t-<users>u-<resources>r; size = resources.
  const ds = [...new Set(d.bench.map(r => r.dataset))].filter(x => /-\d+r$/.test(x));
  const sizes = [...new Set(ds.map(x => +x.match(/-(\d+)r$/)[1]))].sort((a, b) => a - b);
  return { ds, sizes };
}
function describe(dataset) {
  const m = dataset.match(/(\d+)t-(\d+)u-(\d+)r$/);
  return m ? `${nf0.format(+m[1])} tenants · ${nf0.format(+m[2])} users · ${nf0.format(+m[3])} resources` : dataset;
}
function seriesFrom(rows, yOf, missing) {
  const by = new Map();
  for (const r of rows) {
    if (!by.has(r.adapter)) by.set(r.adapter, new Map());
    const failed = r.ops === 0;
    by.get(r.adapter).set(String(r.param), { y: failed ? null : yOf(r), row: r, missing: failed ? (r.errors ? `${r.errors} errors` : missing) : null });
  }
  return [...by.entries()].sort((a, b) => rank(a[0]) - rank(b[0])).map(([id, pts]) => ({ id, pts }));
}
const paramsOf = rows => [...new Set(rows.map(r => r.param))].sort((a, b) => a - b).map(String);

// ---------- sections ----------
function figures(host, items) {
  host.innerHTML = items.map(([v, label, small]) =>
    `<div class="figure"><div class="value">${v}${small ? `<small>${small}</small>` : ""}</div><div class="label">${label}</div></div>`).join("");
}

function renderHero(d, c) {
  const confs = [...(d.conformance || []), ...(c?.conformance || [])];
  const checks = confs.reduce((a, x) => a + x.random.checks, 0);
  const wrong = confs.reduce((a, x) => a + x.random.mismatches, 0) + [...d.bench, ...(c?.bench || [])].reduce((a, r) => a + r.wrong, 0);
  const sec = [...(d.security || []), ...(c?.security || [])];
  const gateOk = sec.filter(s => s.checks.filter(k => k.gate).every(k => k.status === "pass")).length;
  const timed = [...d.bench, ...(c?.bench || [])].reduce((a, r) => a + (r.experiment === "checks" || r.experiment === "rls" ? r.ops : 0), 0);
  figures(document.getElementById("figures"), [
    [confs.length, "implementations compared, each on its own declared capabilities"],
    [compact(checks), "random authorization checks compared with the reference oracle"],
    [wrong, "wrong answers, in conformance and in every timed benchmark decision"],
    [`${gateOk}<small>/ ${sec.length}</small>`, "pass the security gate: no escalation, deny by default"],
  ]);
  document.getElementById("lede").innerHTML =
    `${words(confs.length)} ways to do authorization inside PostgreSQL, run against the same scenarios, the same randomized worlds, the same security probes and the same benchmarks. ` +
    `Every answer is checked against a reference oracle, including ${compact(timed)} timed decisions.`;
}

function renderAdapters(d, c) {
  const list = [...d.adapters, ...(c?.adapters || [])];
  document.getElementById("adapter-cards").innerHTML = list.map(a =>
    `<div class="card${a.id === "cedar-pg" ? " own" : ""}"><div class="id">${dotSwatch(a.id)}${esc(a.id)}</div>` +
    `<div class="impl">${esc(a.implementation)}</div><p class="model">${esc(a.model)}</p><div class="pin">${esc(a.upstream).replace(/\//g, "/<wbr>")}</div></div>`).join("");
}

function renderCapabilities(d, c) {
  const list = [...d.adapters, ...(c?.adapters || [])];
  const caps = d.capabilities;
  const t = document.getElementById("cap-matrix");
  t.innerHTML = `<thead><tr><th>Capability</th>${list.map(a => `<th class="rot"><div>${dotSwatch(a.id)}${esc(a.id)}</div></th>`).join("")}</tr></thead><tbody>` +
    caps.map(cap => `<tr><td>${esc(cap.label)}</td>${list.map(a => {
      const e = a.capabilities.find(x => x.capability === cap.id);
      const sup = e?.support || "unsupported";
      const label = { native: "Native", emulated: "Application-supplied", unsupported: "Not expressible" }[sup];
      return `<td class="c"><i class="dot ${sup}" data-tip="${esc(`<div class='t'>${esc(a.id)} · ${esc(cap.label)}</div><div>${label}</div>${e?.note ? `<div class='d'>${esc(e.note)}</div>` : ""}`)}" aria-label="${label}"></i></td>`;
    }).join("")}</tr>`).join("") + `</tbody>`;
  for (const el of t.querySelectorAll("[data-tip]")) attachTip(el, el.dataset.tip);
}

function renderCorrectness(d, c) {
  const confs = [...d.conformance, ...(c?.conformance || [])];
  const z = v => v === 0 ? `<span class="zero">0</span>` : `<span class="bad">${num(v)}</span>`;
  document.getElementById("conf-table").innerHTML =
    `<thead><tr><th>Adapter</th><th class="n">Scenarios passed</th><th class="n">Failed · error</th><th class="n">Skipped</th><th class="n">RLS worlds</th><th class="n">Random checks</th><th class="n">Expected allows</th><th class="n">Mismatches</th></tr></thead><tbody>` +
    confs.map(x => {
      const s = x.scenarios, ran = s.passed + s.failed + s.error;
      const fe = s.failed + s.error;
      return `<tr><td><span class="adapter-cell">${dotSwatch(x.adapter)}${esc(x.adapter)}</span></td>` +
        `<td class="n">${s.passed}<span class="muted"> / ${ran}</span></td><td class="n">${fe ? `<span class="bad">${fe}</span>` : `<span class="zero">0</span>`}</td>` +
        `<td class="n muted">${s.skipped}</td><td class="n">${x.rls.passed}<span class="muted"> / ${x.rls.passed + x.rls.failed + x.rls.error}</span></td>` +
        `<td class="n">${num(x.random.checks)}</td><td class="n muted">${num(x.random.expected_allows)}</td><td class="n">${z(x.random.mismatches + x.random.errors)}</td></tr>`;
    }).join("") + `</tbody>`;

  // Scenario grid, grouped by category.
  const scen = new Map();
  for (const x of confs) for (const r of x.results) {
    if (!scen.has(r.scenario)) scen.set(r.scenario, { ...r, by: {} });
    scen.get(r.scenario).by[x.adapter] = r;
  }
  const cats = new Map();
  for (const s of scen.values()) { if (!cats.has(s.category)) cats.set(s.category, []); cats.get(s.category).push(s); }
  const catLabel = k => ({ rbac: "RBAC", multi_tenancy: "Multi-tenancy", teams: "Teams", hierarchy: "Resource hierarchy", explicit_deny: "Explicit deny", abac: "Attributes", rebac: "Relationships", edge_cases: "Edge cases", rls: "Row level security" })[k] || k;
  const t = document.getElementById("scen-grid");
  t.innerHTML = `<thead><tr><th>Scenario</th>${confs.map(x => `<th class="c" title="${esc(x.adapter)}">${dotSwatch(x.adapter)}</th>`).join("")}</tr></thead><tbody>` +
    [...cats.entries()].map(([k, list]) => `<tr class="cat"><td colspan="${confs.length + 1}">${esc(catLabel(k))}</td></tr>` +
      list.map(s => `<tr><td class="title">${esc(s.title)}<code>${esc(s.scenario)}</code></td>${confs.map(x => {
        const r = s.by[x.adapter];
        const st = r?.status || "skipped";
        return `<td class="c"><i class="sq ${st}" data-tip="${esc(`<div class='t'>${esc(x.adapter)}</div><div>${esc(s.title)}: ${st}</div>${r?.detail ? `<div class='d'>${esc(r.detail.slice(0, 220))}</div>` : ""}`)}"></i></td>`;
      }).join("")}</tr>`).join("")).join("") + `</tbody>`;
  for (const el of t.querySelectorAll("[data-tip]")) attachTip(el, el.dataset.tip);
  document.querySelector("#scen-details summary span").textContent = `Scenario by scenario · ${scen.size} scenarios × ${confs.length} adapters`;
}

function renderSecurity(d, c) {
  const list = [...d.security, ...(c?.security || [])];
  document.getElementById("sec-grid").innerHTML = list.map(s => {
    const gate = s.checks.filter(k => k.gate), ok = gate.filter(k => k.status === "pass").length;
    const flagged = s.checks.filter(k => k.status !== "pass");
    return `<div class="sec"><div class="head"><span class="adapter-cell" style="display:flex;gap:10px;align-items:center;font-family:var(--mono);font-size:14px">${dotSwatch(s.adapter)}${esc(s.adapter)}</span>` +
      `<span class="pill ${ok === gate.length ? "ok" : "no"}">${ok === gate.length ? "Gate passed" : "Gate failed"}</span></div>` +
      `<div class="gate">${ok}<small>of ${gate.length} gate checks</small></div>` +
      (flagged.length ? `<ul>${flagged.map(k => `<li class="${k.status === "fail" ? "fail" : ""}" data-tip="${esc(`<div class='t'>${esc(k.title)}</div><div class='d'>${esc(k.detail.slice(0, 300))}</div>`)}">${esc(k.title)}</li>`).join("")}</ul>` : "") + `</div>`;
  }).join("");
  for (const el of document.querySelectorAll("#sec-grid [data-tip]")) attachTip(el, el.dataset.tip);
}

// Performance charts for one dataset size (or for the whole cedar-pg experiment).
function perfCharts(host, d, size) {
  clearHost(host);
  const dsFor = fam => d.bench.find(r => r.dataset.startsWith(fam) && (size == null || r.dataset.endsWith(`-${size}r`)))?.dataset;
  const tenant = dsFor("tenant-rbac"), hier = dsFor("hierarchy");
  const fams = [["tenant-rbac", tenant, "tenant RBAC"], ["hierarchy", hier, "resource hierarchy"]].filter(f => f[1]);

  for (const [, ds, name] of fams) {
    const rows = rowsOf(d, "checks", ds);
    if (rows.length) lineChart(host, { title: `Permission checks · ${name}`, sub: "Checks per second by client connections. Higher is better.", series: seriesFrom(rows, r => r.throughput), xs: paramsOf(rows), xLabel: "Connections", unit: "checks per second" });
  }
  for (const [, ds, name] of fams) {
    const rows = rowsOf(d, "rls", ds);
    if (rows.length) lineChart(host, { title: `Reads through RLS · ${name}`, sub: "Application queries per second, row level security on. Higher is better.", series: seriesFrom(rows, r => r.throughput, "no completed reads"), xs: paramsOf(rows), xLabel: "Connections", unit: "requests per second" });
  }
  for (const [, ds, name] of fams) {
    for (const [exp, label] of [["mutation.grant", "Grant"], ["mutation.revoke", "Revoke"], ["mutation.reparent", "Reparent"]]) {
      const rows = rowsOf(d, exp, ds);
      if (!rows.length) continue;
      const vals = rows.map(r => r.latency.p50_us);
      barChart(host, {
        title: `${label} latency · ${name}`,
        sub: `Median time for one ${label.toLowerCase()}${exp.endsWith("reparent") ? ` (subtree of about ${nf0.format(rows[0].param)} resources)` : ""}. Lower is better.`,
        unit: "p50", fmt: ms, tickFmt: msTick, log: Math.max(...vals) / Math.min(...vals) > 40,
        bars: rows.map(r => ({ id: r.adapter, v: r.latency.p50_us, tip: `p95 ${ms(r.latency.p95_us)} · p99 ${ms(r.latency.p99_us)} · ${nf0.format(r.ops)} ops` })),
        extra: { label: "p95", fmt: b => ms(rows.find(r => r.adapter === b.id).latency.p95_us) },
      });
    }
  }
  for (const [, ds, name] of fams) {
    for (const [exp, label] of [["after_write.grant", "First decision after a grant"], ["after_write.revoke", "First decision after a revoke"], ["after_write.steady", "Steady-state decision"]]) {
      const rows = rowsOf(d, exp, ds);
      if (!rows.length) continue;
      barChart(host, {
        title: `${label} · ${name}`,
        sub: exp.endsWith("steady") ? "Median decision on a warm connection with no write in between, for reference. Lower is better."
          : "Median latency of the first decision on another, already-warm connection right after the write commits. Lower is better.",
        unit: "p50", fmt: ms, tickFmt: msTick,
        bars: rows.map(r => ({ id: r.adapter, v: r.latency.p50_us, tip: `p95 ${ms(r.latency.p95_us)} · ${nf0.format(r.ops)} decisions` })),
        extra: { label: "p95", fmt: b => ms(rows.find(r => r.adapter === b.id).latency.p95_us) },
      });
    }
  }
  for (const [, ds, name] of fams) {
    const rows = rowsOf(d, "load", ds);
    if (!rows.length) continue;
    barChart(host, {
      title: `Bulk load · ${name}`,
      sub: `Seconds to load ${describe(ds)}. Lower is better.`,
      unit: "seconds", fmt: v => `${nf1.format(v)} s`, tickFmt: v => `${compact(v)} s`,
      bars: rows.map(r => ({ id: r.adapter, v: r.extra.load_s ?? r.duration_s, tip: r.extra.db_mb != null ? `Database size ${nf0.format(r.extra.db_mb)} MB` : "" })),
      extra: { label: "Database MB", fmt: b => { const r = rows.find(x => x.adapter === b.id); return r.extra.db_mb != null ? nf0.format(r.extra.db_mb) : "–"; } },
    });
  }
}

function depthChart(host, d, sub) {
  const rows = rowsOf(d, "depth");
  if (!rows.length) return;
  lineChart(host, {
    title: "Hierarchy depth", sub: sub || "Median latency of one check on a single chain, grant at the root, check at the leaf. Lower is better.",
    series: seriesFrom(rows, r => r.latency.p50_us, "error"), xs: paramsOf(rows), xLabel: "Chain depth", unit: "µs, median",
    note: rows.some(r => r.ops === 0) ? "A missing point is a depth the engine refused with an error: it failed closed." : "",
  });
}

function renderPerformance(d) {
  const host = document.getElementById("perf-charts");
  const { sizes } = datasetsBySize(d);
  const byName = { [sizes.at(-1)]: "medium", [sizes[0]]: "small" };
  const seg = document.getElementById("size-seg"), hint = document.getElementById("size-hint");
  const runs = d.bench_runs || [];
  const r0 = runs[0];
  if (r0) {
    const note0 = ((r0.notes || [])[0] || "").replace(/;\s*client and server share the host/i, "");
    const pg = (r0.postgres_version || "").split(" (")[0];
    document.getElementById("perf-setup").textContent =
      `${pg}, ${r0.host_cpus} CPUs visible to the client, server limited to 2 CPUs and 4 GB, durability off; client and server share one host. ` +
      `${note0 ? note0[0].toUpperCase() + note0.slice(1) + ". " : ""}Read throughput at 16 connections as saturation, not capacity.`;
  }
  const show = name => {
    const size = +Object.keys(byName).find(k => byName[k] === name);
    for (const b of seg.querySelectorAll("button")) b.setAttribute("aria-pressed", b.dataset.size === name);
    const ds = d.bench.find(r => r.dataset.endsWith(`-${size}r`))?.dataset;
    hint.textContent = ds ? describe(ds) : "";
    perfCharts(host, d, size);
    depthChart(host, d);
  };
  if (sizes.length < 2) seg.hidden = true;
  seg.addEventListener("click", e => { const b = e.target.closest("button"); if (b) show(b.dataset.size); });
  show("medium");
}

function renderAssessment(d) {
  const a = d.assessment;
  if (!a) return;
  const judged = k => /judged/i.test(k);
  const label = k => ({ "Security & correctness": "Security", "Developer experience (judged)": "Dev. experience" })[k] || k.replace(/\s*\(judged\)/i, "");
  const order = new Map(a.order.map(([id], i) => [id, i + 1]));
  const rows = [...a.adapters].sort((x, y) => (order.get(x.adapter) ?? 99) - (order.get(y.adapter) ?? 99));
  const max = 10;
  document.getElementById("assess-table").innerHTML =
    `<thead><tr><th>Adapter</th><th>Weighted total</th>${a.categories.map(([k, w]) =>
      `<th class="n${judged(k) ? " judged" : ""}">${esc(label(k))}<br><span class="w">${Math.round(w * 100)}%${judged(k) ? " · judged" : ""}</span></th>`).join("")}</tr></thead><tbody>` +
    rows.map(r => {
      const rk = order.get(r.adapter);
      return `<tr><td><span class="adapter-cell"><span class="rank${rk === 1 ? " first" : ""}">${rk ?? "–"}</span>${dotSwatch(r.adapter)}${esc(r.adapter)}</span></td>` +
        `<td class="total"><div class="bar-total"><div class="track"><div class="fill" style="width:${(r.total / max) * 100}%"></div></div><span class="num">${r.gate_ok ? r.total.toFixed(1) : "–"}</span></div></td>` +
        r.scores.map(v => `<td class="n score">${v == null ? "–" : v.toFixed(1)}<span class="mini"><i style="width:${((v ?? 0) / 10) * 100}%"></i></span></td>`).join("") + `</tr>`;
    }).join("") + `</tbody>`;
  document.getElementById("assess-intro").textContent =
    `A weighted model. Functional, security and performance scores are computed from the results; the three judged scores are recorded opinions${a.assessed_by ? ` (assessed by ${a.assessed_by})` : ""}. ` +
    `Performance basis: ${a.performance_basis}. An adapter that fails any security gate check is not ranked.`;

  document.getElementById("leaders").innerHTML = (d.leaders || []).map(l =>
    `<div class="leader"><div class="q">${esc(l.question)}</div><div class="a">${l.adapters.map(id => `<span style="display:inline-flex;gap:7px;align-items:center">${dotSwatch(id)}${esc(id)}</span>`).join("<span class='muted'>›</span>")}</div>${l.detail !== l.adapters.join(", ") ? `<div class="d">${esc(l.detail)}</div>` : ""}</div>`).join("");
  const j = d.judgement?.adapters || {};
  document.getElementById("rationale").innerHTML = Object.keys(j).sort((x, y) => rank(x) - rank(y)).map(id =>
    `<li><b>${dotSwatch(id)}${esc(id)}</b>${esc(j[id].rationale)}</li>`).join("");
}

function renderCedar(c) {
  const sec = document.getElementById("cedar-pg");
  if (!c) { sec.hidden = true; return; }
  const x = c.conformance?.[0];
  const pg = (c.metadata?.postgres_version || "").split(" (")[0];
  document.getElementById("cedar-note").textContent =
    `Measured on ${pg || "a different PostgreSQL build"}, not the PostgreSQL 17 server above: the extension must be built into the server. Compare these numbers only with each other.`;
  if (x) {
    const s = x.scenarios;
    const sc = c.security?.[0];
    const gate = sc ? sc.checks.filter(k => k.gate) : [];
    figures(document.getElementById("cedar-figures"), [
      [`${s.passed}<small>/ ${s.passed + s.failed + s.error}</small>`, "named scenarios passed; the rest need a capability Cedar does not have"],
      [compact(x.random.checks), "random checks, before and after random mutations"],
      [x.random.mismatches + x.random.errors, "mismatches against the oracle"],
      [`${gate.filter(k => k.status === "pass").length}<small>/ ${gate.length}</small>`, "security gate checks passed"],
    ]);
  }
  renderCedarAssessment(c);
  const host = document.getElementById("cedar-charts");
  perfCharts(host, c, null);
  depthChart(host, c);
}

// cedar-pg is measured outside the main lab, so its weighted assessment comes from data/cedar-pg.json.
function renderCedarAssessment(c) {
  const host = document.getElementById("cedar-assess");
  const a = c.assessment, j = c.judgement?.adapters?.["cedar-pg"];
  const r = a?.adapters?.find(x => x.adapter === "cedar-pg");
  if (!host || !r) return;
  const judged = k => /judged/i.test(k);
  const label = k => ({ "Security & correctness": "Security", "Developer experience (judged)": "Dev. experience" })[k] || k.replace(/\s*\(judged\)/i, "");
  host.innerHTML = `<h3 class="sub" style="margin-top:72px">Assessment</h3>` +
    `<div class="table-scroll"><table class="data assess"><thead><tr><th>Adapter</th><th>Weighted total</th>${a.categories.map(([k, w]) =>
      `<th class="n${judged(k) ? " judged" : ""}">${esc(label(k))}<br><span class="w">${Math.round(w * 100)}%${judged(k) ? " · judged" : ""}</span></th>`).join("")}</tr></thead><tbody>` +
    `<tr><td><span class="adapter-cell">${dotSwatch("cedar-pg")}cedar-pg</span></td>` +
    `<td class="total"><div class="bar-total"><div class="track"><div class="fill" style="width:${r.total * 10}%"></div></div><span class="num">${r.gate_ok ? r.total.toFixed(1) : "–"}</span></div></td>` +
    r.scores.map(v => `<td class="n score">${v == null ? "–" : v.toFixed(1)}<span class="mini"><i style="width:${(v ?? 0) * 10}%"></i></span></td>`).join("") + `</tr></tbody></table></div>` +
    `<p class="muted" style="font-size:13.5px;max-width:46em">Performance is scored against the adapters in this experiment's own run (${esc(a.performance_basis)}), so this total is not directly comparable with the ranking above. ` +
    `The three judged scores were given by a reviewer independent of the prototype's author (<a href="https://github.com/yestechgroup/parl/issues/12">#12</a>), on the same rubric as every other adapter.</p>` +
    (j ? `<ul class="rationale"><li><b>${dotSwatch("cedar-pg")}cedar-pg</b>${esc(j.rationale)}</li></ul>` : "");
}

// ---------- cedar-pg 0.1.0 vs 0.2.0 ----------
const V0 = "cedar-pg@0.1.0", V1 = "cedar-pg@0.2.0";
function renderCedarVersions(v) {
  const sec = document.getElementById("cedar-pg-020");
  if (!v || !v.bench?.length) { sec.hidden = true; document.querySelector('.nav a[href="#cedar-pg-020"]')?.remove(); return; }
  const run = (v.bench_runs || [])[0] || {};
  const pg = (run.postgres_version || "").split(" (")[0];
  const fam = f => v.bench.find(r => r.dataset.startsWith(f))?.dataset;
  const tenant = fam("tenant-rbac"), hier = fam("hierarchy");
  const get = (exp, ds, param, ver) => v.bench.find(r => r.experiment === exp && (ds == null || r.dataset === ds) && (param == null || String(r.param) === String(param)) && r.adapter === ver);
  const tput = r => r && r.ops ? r.throughput : null;
  const p50 = r => r && r.ops ? r.latency.p50_us : null;
  const loadS = r => r ? (r.extra.load_s ?? r.duration_s) : null;
  const dbMb = r => r?.extra?.db_mb ?? null;
  const depths = [...new Set(v.bench.filter(r => r.experiment === "depth").map(r => r.param))].sort((a, b) => a - b);
  const dMax = depths.at(-1), dMin = depths[0];

  // [label, before, after, higherIsBetter, fmt]
  const qps = x => `${nf0.format(x)}/s`;
  const metrics = [
    ["Checks · tenant RBAC · 1 connection", tput(get("checks", tenant, 1, V0)), tput(get("checks", tenant, 1, V1)), true, qps],
    ["Checks · tenant RBAC · 16 connections", tput(get("checks", tenant, 16, V0)), tput(get("checks", tenant, 16, V1)), true, qps],
    ["Checks · hierarchy · 1 connection", tput(get("checks", hier, 1, V0)), tput(get("checks", hier, 1, V1)), true, qps],
    ["Checks · hierarchy · 16 connections", tput(get("checks", hier, 16, V0)), tput(get("checks", hier, 16, V1)), true, qps],
    ["Check latency p50 · tenant RBAC · 1 connection", p50(get("checks", tenant, 1, V0)), p50(get("checks", tenant, 1, V1)), false, ms],
    ["RLS reads · tenant RBAC · 1 connection", tput(get("rls", tenant, 1, V0)), tput(get("rls", tenant, 1, V1)), true, qps],
    ["RLS reads · tenant RBAC · 16 connections", tput(get("rls", tenant, 16, V0)), tput(get("rls", tenant, 16, V1)), true, qps],
    ["RLS reads · hierarchy · 1 connection", tput(get("rls", hier, 1, V0)), tput(get("rls", hier, 1, V1)), true, qps],
    ["RLS reads · hierarchy · 16 connections", tput(get("rls", hier, 16, V0)), tput(get("rls", hier, 16, V1)), true, qps],
    [`Check at chain depth ${dMin} · p50`, p50(get("depth", null, dMin, V0)), p50(get("depth", null, dMin, V1)), false, ms],
    ...depths.filter(x => x !== dMin && x !== dMax && x >= 25).map(x => [`Check at chain depth ${x} · p50`, p50(get("depth", null, x, V0)), p50(get("depth", null, x, V1)), false, ms]),
    [`Check at chain depth ${dMax} · p50`, p50(get("depth", null, dMax, V0)), p50(get("depth", null, dMax, V1)), false, ms],
    ["First decision after a grant · tenant RBAC", p50(get("after_write.grant", tenant, null, V0)), p50(get("after_write.grant", tenant, null, V1)), false, ms],
    ["First decision after a grant · hierarchy", p50(get("after_write.grant", hier, null, V0)), p50(get("after_write.grant", hier, null, V1)), false, ms],
    ["Grant · tenant RBAC · p50", p50(get("mutation.grant", tenant, null, V0)), p50(get("mutation.grant", tenant, null, V1)), false, ms],
    ["Revoke · tenant RBAC · p50", p50(get("mutation.revoke", tenant, null, V0)), p50(get("mutation.revoke", tenant, null, V1)), false, ms],
    ["Reparent a subtree · hierarchy · p50", p50(get("mutation.reparent", hier, null, V0)), p50(get("mutation.reparent", hier, null, V1)), false, ms],
    ["Bulk load · tenant RBAC", loadS(get("load", tenant, null, V0)), loadS(get("load", tenant, null, V1)), false, x => `${nf1.format(x)} s`],
    ["Bulk load · hierarchy", loadS(get("load", hier, null, V0)), loadS(get("load", hier, null, V1)), false, x => `${nf1.format(x)} s`],
    ["Database size · hierarchy", dbMb(get("load", hier, null, V0)), dbMb(get("load", hier, null, V1)), false, x => `${nf0.format(x)} MB`, "size"],
  ].filter(m => m[1] != null && m[2] != null);

  // Improvement factor (>1 = better), and a phrase.
  const gain = ([, b, a, hi]) => hi ? a / b : b / a;
  const phrase = m => {
    const g = gain(m);
    if (Math.abs(g - 1) < 0.03) return ["level", ""];
    const size = m[5] === "size";
    if (g >= 1.5) return [`${nf1.format(g)}× ${m[3] ? "higher" : size ? "smaller" : "faster"}`, "up"];
    if (g > 1) return [`${nf0.format((g - 1) * 100)}% better`, "up"];
    const w = 1 / g;
    return [w >= 1.5 ? `${nf1.format(w)}× ${m[3] ? "lower" : size ? "larger" : "slower"}` : `${nf0.format((w - 1) * 100)}% ${size ? "larger" : "worse"}`, "down"];
  };
  document.getElementById("ver-table").innerHTML =
    `<thead><tr><th>Metric</th><th class="n">0.1.0</th><th class="n">0.2.0</th><th class="n">Change</th></tr></thead><tbody>` +
    metrics.map(m => { const [t, cls] = phrase(m); return `<tr><td>${esc(m[0])}</td><td class="n muted">${m[4](m[1])}</td><td class="n">${m[4](m[2])}</td><td class="n ${cls}">${t}</td></tr>`; }).join("") +
    `</tbody></table>`;

  const pick = label => metrics.find(m => m[0].startsWith(label));
  const big = m => m ? `${nf1.format(gain(m))}<small>×</small>` : "–";
  const deep = pick(`Check at chain depth ${dMax}`), aw = pick("First decision after a grant · hierarchy") || pick("First decision after a grant"),
    c16 = pick("Checks · tenant RBAC · 16"), rls = pick("RLS reads · tenant RBAC · 16");
  figures(document.getElementById("ver-figures"), [
    [big(aw), `faster first decision after a policy write (${aw ? `${ms(aw[1])} → ${ms(aw[2])}` : ""}): the cache updates incrementally`],
    [big(deep), `faster check at chain depth ${dMax} (${deep ? `${ms(deep[1])} → ${ms(deep[2])}` : ""}): one closure lookup instead of a query per level`],
    [big(c16), `check throughput at 16 connections, tenant RBAC (${c16 ? `${nf0.format(c16[1])} → ${nf0.format(c16[2])}/s` : ""})`],
    [big(rls), `RLS listing at 16 connections, tenant RBAC (${rls ? `${nf0.format(rls[1])} → ${nf0.format(rls[2])}/s` : ""})`],
  ]);
  const wrong = v.bench.reduce((a, r) => a + r.wrong, 0);
  const note0 = ((run.notes || [])[0] || "").replace(/;\s*client and server share the host/i, "");
  document.getElementById("ver-note").textContent =
    `${pg || "PostgreSQL"}, ${run.host_cpus ?? "?"} CPUs, durability off, client and server on one host; ${note0 || "same settings for both runs"}. ` +
    `Both versions were measured on this host one after the other, so differences come from the extension. ${wrong} wrong answers in either run. ` +
    `The costs of 0.2.0 are in the table too: reparenting rewrites the moved subtree's closure, and the closure makes deep hierarchies larger and slower to load.`;

  const host = document.getElementById("ver-charts");
  perfCharts(host, v, null);
  depthChart(host, v, "Median latency of one check on a single chain, grant at the root, check at the leaf. 0.1.0 walked the chain one query per level. Lower is better.");
}

function renderMeta(d) {
  const m = d.metadata;
  if (!m) return;
  const entries = [
    ["Conformance run", (m.started_at || "").replace("T", " ").slice(0, 16) + " UTC"],
    ["Server", (m.postgres_version || "").split(", compiled")[0]],
    ["Settings", Object.entries(m.settings || {}).map(([k, v]) => `${k}=${v}`).join(" · ")],
    ...Object.entries(m.upstream || {}).map(([k, v]) => [`Upstream ${k}`, v]),
  ];
  document.getElementById("meta").innerHTML = entries.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
}

function scrollSpy() {
  const links = [...document.querySelectorAll(".nav a")];
  const map = new Map(links.map(a => [a.getAttribute("href").slice(1), a]));
  const io = new IntersectionObserver(entries => {
    for (const e of entries) if (e.isIntersecting) {
      links.forEach(a => a.classList.remove("active"));
      map.get(e.target.id)?.classList.add("active");
    }
  }, { rootMargin: "-45% 0px -50% 0px" });
  for (const id of map.keys()) { const el = document.getElementById(id); if (el) io.observe(el); }
}

async function main() {
  initTheme();
  const get = url => fetch(url).then(r => (r.ok ? r.json() : null)).catch(() => null);
  const [d, c, v] = await Promise.all([get("data/site.json"), get("data/cedar-pg.json"), get("data/cedar-pg-versions.json")]);
  if (!d) {
    document.querySelector("main").innerHTML = `<div class="wrap"><p class="loading">Could not load data/site.json.</p></div>`;
    return;
  }
  renderHero(d, c);
  renderAdapters(d, c);
  renderCapabilities(d, c);
  renderCorrectness(d, c);
  renderSecurity(d, c);
  renderCedar(c);
  renderCedarVersions(v);
  renderPerformance(d);
  renderAssessment(d);
  renderMeta(d);
  const csv = [...new Set(d.bench.map(r => r.experiment))].sort().map(e => `<a href="data/csv/${e.replace(".", "-")}.csv">${esc(e)}.csv</a>`);
  document.getElementById("csv-links").innerHTML = csv.join(" · ");
  scrollSpy();
}

main();

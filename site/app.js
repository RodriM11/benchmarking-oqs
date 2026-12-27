// SPDX-License-Identifier: Apache-2.0
"use strict";

const DATA = JSON.parse(document.getElementById("data").textContent);
const COLUMNS = ["name", "op", "length", "scenario", "unit", "implementation", "n", "bytes", "failures",
  "median", "mean", "stdev", "p95", "low", "high", "spread"];
const KINDS = {
  multivariate: { title: "Multivariate", families: ["MAYO", "QR-UOV", "SNOVA", "UOV"] },
  mpc: { title: "MPC-in-the-head", families: ["FAEST", "MQOM", "SDitH"] },
  isogeny: { title: "Isogeny", families: ["SQIsign"] },
  baseline: { title: "Baseline", families: ["ECDSA", "ML-DSA", "SLH-DSA"] },
};
const KIND_OF = Object.fromEntries(Object.entries(KINDS).flatMap(([k, v]) => v.families.map((f) => [f, k])));
const FAMILIES = Object.values(KINDS).flatMap((k) => k.families);
// liboqs has portable C only, so an optimised build puts these at a disadvantage.
const PORTABLE = new Set(["ref", "clean", "slhdsa-c", "opt", "default"]);
const REFERENCES = { 1: "ML-DSA-44", 3: "ML-DSA-65", 5: "ML-DSA-87" };
const VIEWS = {
  overview: "Overview", scorecard: "Scorecard", protocols: "Protocols", platforms: "Platforms", data: "Data",
};
const METRICS = {
  sign: { title: "Signing", suite: "primitives", op: "sign", short: true },
  verify: { title: "Verification", suite: "primitives", op: "verify", short: true },
  keygen: { title: "Key generation", suite: "primitives", op: "keygen" },
  "tls-server": { title: "TLS server computation", suite: "protocols", op: "tls-server" },
  "tls-client": { title: "TLS client computation", suite: "protocols", op: "tls-client" },
  "x509-verify": { title: "Certificate chain verification", suite: "protocols", op: "x509-verify" },
  "cms-sign": { title: "CMS signing", suite: "protocols", op: "cms-sign", short: true },
  "cms-verify": { title: "CMS verification", suite: "protocols", op: "cms-verify", short: true },
};

/* ---------- data ---------- */

const algorithms = new Map(DATA.algorithms.map((a) => [a.name, { ...a, kind: KIND_OF[a.family], pksig: a.pk_bytes + a.sig_bytes }]));
for (const run of DATA.runs) {
  run.index = new Map();
  run.shortest = {};
  run.rows = run.rows.map((values) => Object.fromEntries(COLUMNS.map((c, i) => [c, values[i]])));
  for (const row of run.rows) {
    run.index.set([row.name, row.op, row.length, row.scenario, row.unit].join("|"), row);
    if (row.length !== null) run.shortest[row.op] = Math.min(run.shortest[row.op] ?? Infinity, row.length);
  }
}
const machines = [...new Set(DATA.runs.map((r) => r.label))];
const findRun = (label, suite, build) => DATA.runs.find((r) => r.label === label && r.suite === suite && r.build === build);

function lookup(label, build, name, metric, unit) {
  const run = findRun(label, metric.suite, build);
  if (!run) return null;
  const length = metric.short ? run.shortest[metric.op] : null;
  return run.index.get([name, metric.op, length, "", unit].join("|")) ?? null;
}

/* ---------- state, kept in the address so that every view can be shared ---------- */

const DEFAULTS = {
  view: "overview", machine: machines[0] ?? "", build: "opt", level: "1", show: "best", unit: "ns",
  hide: "", metric: "verify", ref: "", proto: "quic", stat: "median", extra: "1", sort: "",
};
const state = { ...DEFAULTS };

function readAddress() {
  const given = new URLSearchParams(location.hash.slice(1));
  for (const key of Object.keys(DEFAULTS)) state[key] = given.get(key) ?? DEFAULTS[key];
  if (!VIEWS[state.view]) state.view = DEFAULTS.view;
  if (!machines.includes(state.machine)) state.machine = DEFAULTS.machine;
  if (!METRICS[state.metric]) state.metric = DEFAULTS.metric;
  if (!REFERENCES[state.level]) state.level = DEFAULTS.level;
}

function address(changes) {
  const next = { ...state, ...changes };
  const out = new URLSearchParams();
  for (const [key, value] of Object.entries(next)) if (value !== DEFAULTS[key]) out.set(key, value);
  return "#" + out.toString();
}

function update(changes) {
  history.replaceState(null, "", address(changes));
  readAddress();
  render();
}

/* ---------- choosing what to show ---------- */

const hidden = () => new Set(state.hide.split(",").filter(Boolean));

function candidates() {
  const off = hidden();
  const level = Number(state.level);
  return [...algorithms.values()].filter((a) => !off.has(a.family)
    && (a.level === level || a.name === REFERENCES[level]));
}

// Cost of both sides of a TLS handshake; null for sets that cannot be used in TLS.
function speed(a) {
  const sum = (...keys) => {
    const rows = keys.map((k) => lookup(state.machine, state.build, a.name, METRICS[k], "ns"));
    return rows.every(Boolean) ? rows.reduce((t, r) => t + r.median, 0) : null;
  };
  return sum("tls-client", "tls-server");
}

// The smallest and the fastest parameter set of every scheme. Showing only one
// would let the choice of parameter set decide the comparison.
function best(list) {
  const chosen = new Set(list.filter((a) => a.group !== "round3").map((a) => a.name));
  for (const family of new Set(list.filter((a) => a.group === "round3").map((a) => a.family))) {
    const all = list.filter((a) => a.family === family);
    const measured = all.map((a) => ({ a, cost: speed(a) })).filter((m) => m.cost !== null);
    const members = measured.length ? measured : all.map((a) => ({ a, cost: 0 }));
    const smallest = members.reduce((x, y) => (y.a.pksig - x.a.pksig || y.cost - x.cost) < 0 ? y : x);
    const fastest = members.reduce((x, y) => y.cost < x.cost ? y : x);
    chosen.add(smallest.a.name).add(fastest.a.name);
  }
  return chosen;
}

function shown() {
  const list = candidates();
  if (state.show === "all") return list;
  const names = best(list);
  return list.filter((a) => names.has(a.name));
}

const byKind = (a, b) => Object.keys(KINDS).indexOf(a.kind) - Object.keys(KINDS).indexOf(b.kind)
  || a.family.localeCompare(b.family) || a.pksig - b.pksig;

const reference = () => algorithms.get(state.ref) ?? algorithms.get(REFERENCES[state.level]);

/* ---------- formatting ---------- */

const display = (name) => name.replace("SLH_DSA_PURE_SHA2_", "SLH-DSA-").replace("ECDSA-P256", "ECDSA P-256");
const digits = (v) => v >= 100 ? v.toLocaleString("en", { maximumFractionDigits: 0 })
  : v.toLocaleString("en", { maximumSignificantDigits: 3 });
function time(ns) {
  if (ns >= 1e9) return `${digits(ns / 1e9)} s`;
  if (ns >= 1e6) return `${digits(ns / 1e6)} ms`;
  return `${digits(ns / 1e3)} µs`;
}
function cycles(v) {
  if (v >= 1e9) return `${digits(v / 1e9)} G`;
  if (v >= 1e6) return `${digits(v / 1e6)} M`;
  return `${digits(v / 1e3)} k`;
}
const amount = (v, unit) => unit === "ns" ? time(v) : cycles(v);
const bytes = (v) => v >= 1000 ? `${digits(v / 1000)} kB` : `${v} B`;
const factor = (r) => `×${r >= 9.95 ? r.toLocaleString("en", { maximumFractionDigits: 0 }) : r >= 0.95 ? r.toFixed(1) : r.toFixed(2)}`;
const size = (n) => n >= 1 << 20 ? `${n / (1 << 20)} MiB` : n >= 1024 ? `${n / 1024} KiB` : `${n} B`;
const color = (kind) => `var(--${kind})`;
const isPortable = (implementation) => state.build === "opt" && PORTABLE.has(implementation);

function counterName(label = state.machine) {
  const run = DATA.runs.find((r) => r.label === label && r.build === state.build && r.counter !== "none");
  return { "core-cycles": "core cycles", "tsc-cycles": "time-stamp counter cycles" }[run?.counter] ?? null;
}

/* ---------- page elements ---------- */

function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attributes)) {
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (value !== null && value !== false) node.setAttribute(key, value === true ? "" : value);
  }
  node.append(...children.filter((c) => c !== null));
  return node;
}

function svg(tag, attributes = {}, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attributes)) if (value !== null) node.setAttribute(key, value);
  node.append(...children);
  return node;
}

function select(title, key, options) {
  const box = el("select", { id: `f-${key}`, onchange: (e) => update({ [key]: e.target.value }) },
    ...options.map(([value, text]) => el("option", { value, selected: value === state[key] }, text)));
  return el("label", { class: "field", for: `f-${key}` }, title, box);
}

function legend(...extra) {
  const present = new Set(candidates().map((a) => a.kind));
  return el("div", { class: "legend" },
    ...Object.entries(KINDS).filter(([k]) => present.has(k)).map(([k, v]) =>
      el("span", {}, el("i", { class: "key", style: `background:${color(k)}` }), v.title)),
    ...extra);
}
const hollowKey = (text) => el("span", {}, el("i", { class: "key hollow" }), text);
const solidKey = (text) => el("span", {}, el("i", { class: "key", style: "background:var(--ink)" }), text);

function section(title, description, ...content) {
  return el("section", {}, el("h2", {}, title), el("p", {}, description), ...content.filter(Boolean));
}
const empty = (text) => el("p", { class: "empty" }, text);

const tooltip = document.getElementById("tooltip");
function showTooltip(event, title, entries) {
  tooltip.replaceChildren(el("b", {}, title),
    el("dl", {}, ...entries.filter(Boolean).flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])));
  tooltip.hidden = false;
  const target = event.target.getBoundingClientRect();
  const x = event.clientX || target.right, y = event.clientY || target.bottom;
  const box = tooltip.getBoundingClientRect();
  tooltip.style.left = `${Math.max(8, x + 16 + box.width > innerWidth ? x - box.width - 16 : x + 16)}px`;
  tooltip.style.top = `${Math.max(8, Math.min(y + 14, innerHeight - box.height - 8))}px`;
}
const hideTooltip = () => { tooltip.hidden = true; };

function interactive(node, title, entries) {
  node.setAttribute("tabindex", "0");
  node.setAttribute("aria-label", `${title}: ${entries.filter(Boolean).map(([k, v]) => `${k} ${v}`).join(", ")}`);
  for (const type of ["pointermove", "focus"]) node.addEventListener(type, (e) => showTooltip(e, title, entries));
  for (const type of ["pointerleave", "blur"]) node.addEventListener(type, hideTooltip);
  return node;
}

function statistics(row, unit) {
  if (!row) return [];
  return [
    ["Median", amount(row.median, unit)],
    row.stdev === null ? null : ["Mean ± std. deviation", `${amount(row.mean, unit)} ± ${amount(row.stdev, unit)}`],
    ["Samples", row.n.toLocaleString("en")],
    ["Implementation", row.implementation],
    row.spread > 0.05 ? ["Unsteady machine", `rounds differ by ${(row.spread * 100).toFixed(0)}%`] : null,
  ];
}

/* ---------- charts ---------- */

const width = () => Math.max(300, document.getElementById("main").clientWidth - 48);

function logScale(low, high, from, to) {
  const a = Math.log10(low), b = Math.log10(high);
  const scale = (v) => from + (Math.log10(v) - a) / (b - a) * (to - from);
  // Labels need about 48 pixels on a horizontal axis.
  const crowded = (v) => scale.ticks.some((t) => Math.abs(scale(t) - scale(v)) < 48);
  scale.ticks = [];
  for (let e = Math.ceil(a - 1e-9); e <= b + 1e-9; e++) scale.ticks.push(10 ** e);
  if (scale.ticks.length < 3) {
    for (let e = Math.floor(a); e <= b; e++) for (const m of [2, 5]) if (m * 10 ** e >= low && m * 10 ** e <= high && !crowded(m * 10 ** e)) scale.ticks.push(m * 10 ** e);
  }
  return scale;
}
const padded = (values, below = 1.5, above = 1.5) => [Math.min(...values) / below, Math.max(...values) * above];

// Pushes labels apart vertically; each entry is {x, y, text}.
function separate(labels, gap = 15) {
  const placed = [];
  for (const label of [...labels].sort((a, b) => b.y - a.y)) {
    const wide = label.text.length * 7.3;
    label.at = label.y;
    for (const other of placed) {
      if (label.x < other.x + other.wide + 6 && other.x < label.x + wide + 6 && label.at > other.at - gap) label.at = other.at - gap;
    }
    placed.push(Object.assign(label, { wide }));
  }
  return placed;
}

function scatter(metric) {
  const unit = state.unit;
  const names = new Set(shown().map((a) => a.name));
  const points = candidates().map((a) => ({ a, row: lookup(state.machine, state.build, a.name, metric, unit) })).filter((p) => p.row);
  if (!points.length) return empty(`This machine has no results for ${metric.title.toLowerCase()} with the ${state.build} build.`);
  const W = width(), H = Math.min(620, Math.max(420, W * 0.52)), left = 74, bottom = H - 48;
  const x = logScale(...padded(points.map((p) => p.a.pksig), 1.6, W > 700 ? 4 : 8), left, W - 10);
  const y = logScale(...padded(points.map((p) => p.row.median), 1.8, 1.8), bottom, 14);
  const chart = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "group", "aria-label": `${metric.title} time against size` });
  for (const t of x.ticks) chart.append(svg("line", { class: "grid", x1: x(t), x2: x(t), y1: 14, y2: bottom }),
    svg("text", { class: "tick", x: x(t), y: bottom + 18, "text-anchor": "middle" }, bytes(t)));
  for (const t of y.ticks) chart.append(svg("line", { class: "grid", x1: left, x2: W - 10, y1: y(t), y2: y(t) }),
    svg("text", { class: "tick", x: left - 8, y: y(t) + 4, "text-anchor": "end" }, amount(t, unit)));
  chart.append(svg("text", { x: (left + W) / 2, y: H - 6, "text-anchor": "middle" }, "Public key + signature"));
  const labels = [];
  for (const p of points.sort((a, b) => names.has(a.a.name) - names.has(b.a.name))) {
    const main = names.has(p.a.name), hollow = isPortable(p.row.implementation);
    const cx = x(p.a.pksig), cy = y(p.row.median);
    const mark = svg("g", { class: "mark", opacity: main ? 1 : 0.35 },
      svg("circle", { cx, cy, r: 14, fill: "transparent" }),
      svg("circle", { class: "dot", cx, cy, r: main ? 7 : 4, fill: hollow ? "var(--surface)" : color(p.a.kind),
        stroke: hollow ? color(p.a.kind) : "var(--surface)", "stroke-width": hollow ? 2.5 : 1.5 }));
    chart.append(interactive(mark, display(p.a.name), [["Public key", bytes(p.a.pk_bytes)], ["Signature", bytes(p.a.sig_bytes)], ...statistics(p.row, unit)]));
    if (main && state.show !== "all") labels.push({ x: cx + 12, y: cy, text: display(p.a.name) });
  }
  for (const l of separate(labels)) {
    if (l.y - l.at > 5) chart.append(svg("line", { class: "axis", x1: l.x - 6, y1: l.y - 4, x2: l.x - 1, y2: l.at }));
    chart.append(svg("text", { x: l.x, y: l.at + 4, "pointer-events": "none" }, l.text));
  }
  return chart;
}

// Rows of dots on one logarithmic axis. `rows`: {a, dots: [{value, hollow, shape, title, entries}], text}.
function dotRows(rows, format, lines = []) {
  const W = width(), step = 27, top = lines.length ? 40 : 8, left = Math.max(...rows.map((r) => display(r.a.name).length)) * 7.1 + 18, H = top + rows.length * step + 34;
  const values = rows.flatMap((r) => r.dots.map((d) => d.value));
  const x = logScale(...padded([...values, ...lines.map((l) => l.value)], 1.25, W > 700 ? 1.8 : 3), left, W - 8);
  const chart = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "group" });
  for (const t of x.ticks) chart.append(svg("line", { class: "grid", x1: x(t), x2: x(t), y1: top, y2: H - 28 }),
    svg("text", { class: "tick", x: x(t), y: H - 10, "text-anchor": "middle" }, format(t)));
  for (const l of lines) {
    chart.append(svg("line", { x1: x(l.value), x2: x(l.value), y1: top - 6, y2: H - 28, stroke: "var(--ink)", "stroke-dasharray": "5 4" }),
      svg("text", { x: x(l.value) + (l.right ? 5 : -5), y: top - 14, "text-anchor": l.right ? "start" : "end", class: "tick" }, l.text));
  }
  rows.forEach((r, i) => {
    const cy = top + i * step + step / 2, xs = r.dots.map((d) => x(d.value));
    chart.append(svg("text", { x: left - 10, y: cy + 4, "text-anchor": "end" }, display(r.a.name)),
      svg("line", { x1: r.bar ? left : Math.min(...xs), x2: Math.max(...xs), y1: cy, y2: cy, stroke: color(r.a.kind), "stroke-width": 3, opacity: 0.4 }));
    for (const d of r.dots) {
      const cx = x(d.value), style = { fill: d.hollow ? "var(--surface)" : color(r.a.kind), stroke: d.hollow ? color(r.a.kind) : "var(--surface)", "stroke-width": d.hollow ? 2.5 : 1.5 };
      const shape = d.shape === "square" ? svg("rect", { class: "dot", x: cx - 6, y: cy - 6, width: 12, height: 12, rx: 2, ...style })
        : d.shape === "diamond" ? svg("path", { class: "dot", d: `M${cx} ${cy - 8.5}L${cx + 8.5} ${cy}L${cx} ${cy + 8.5}L${cx - 8.5} ${cy}Z`, ...style })
          : svg("circle", { class: "dot", cx, cy, r: 7, ...style });
      chart.append(interactive(svg("g", { class: "mark" }, svg("circle", { cx, cy, r: 13, fill: "transparent" }), shape), d.title, d.entries));
    }
    chart.append(svg("text", { x: Math.max(...xs) + 13, y: cy + 4, stroke: "var(--surface)", "stroke-width": 4, "paint-order": "stroke", "pointer-events": "none" }, r.text));
  });
  return chart;
}

/* ---------- views ---------- */

function overview() {
  const metric = METRICS[state.metric];
  const hollow = state.build === "opt" ? hollowKey("Portable C only") : null;
  return [section(`${metric.title} against size, level ${state.level}`,
    state.show === "best"
      ? "Lower left is better. Named points are the smallest and the fastest parameter set of each scheme; faint points are the others."
      : "Lower left is better. Point at a mark for its name and numbers.",
    el("div", { class: "controls" }, select("Operation", "metric", Object.entries(METRICS).map(([k, m]) => [k, m.title]))),
    legend(hollow), scatter(metric))];
}

function scoreColumns() {
  const timed = (key, title) => ({ title, value: (a) => lookup(state.machine, state.build, a.name, METRICS[key], state.unit)?.median ?? null,
    text: (v) => amount(v, state.unit) });
  const sent = (op, title) => ({ title, text: bytes, value: (a) =>
    lookup(state.machine, state.build, a.name, { suite: "protocols", op, short: op.startsWith("cms") }, "ns")?.bytes ?? null });
  return [
    { title: "Public key", value: (a) => a.pk_bytes, text: bytes }, { title: "Signature", value: (a) => a.sig_bytes, text: bytes },
    timed("keygen", "Keygen"), timed("sign", "Sign"), timed("verify", "Verify"),
    sent("x509-verify", "Certificate chain"), sent("cms-sign", "CMS message"), sent("tls-server", "TLS bytes from server"),
    timed("tls-server", "TLS server"), timed("tls-client", "TLS client"),
  ];
}

function scorecard() {
  const base = reference();
  const columns = scoreColumns().map((c) => ({ ...c, base: c.value(base) })).filter((c) => c.base);
  const [sortKey, direction] = state.sort.split(":");
  const rows = shown().filter((a) => a.name !== base.name).sort(byKind);
  const column = columns.find((c) => c.title === sortKey);
  if (column) rows.sort((a, b) => (direction === "down" ? -1 : 1) * ((column.value(a) ?? Infinity) - (column.value(b) ?? Infinity)));
  const cell = (a, c) => {
    const v = c.value(a);
    if (v === null) return el("td", { style: "color:var(--muted)" }, "–");
    const ratio = v / c.base, strength = Math.max(-1, Math.min(1, Math.log2(ratio) / 4));
    const alpha = Math.abs(strength).toFixed(2);
    const style = `background:rgba(var(${strength < 0 ? "--better" : "--worse"}),${alpha});${alpha > 0.7 ? "color:#fff;font-weight:600;" : ""}`;
    return interactive(el("td", { style }, factor(ratio)), `${display(a.name)}: ${c.title}`,
      [["Value", c.text(v)], [display(base.name), c.text(c.base)], ["Ratio", factor(ratio)]]);
  };
  const header = (c) => el("th", { scope: "col", "aria-sort": c === column ? (direction === "down" ? "descending" : "ascending") : null },
    el("button", { onclick: () => update({ sort: c !== column ? `${c.title}:up` : direction === "up" ? `${c.title}:down` : "" }) },
      c.title + (c === column ? (direction === "down" ? " ↓" : " ↑") : "")));
  const references = [...algorithms.values()].filter((a) => a.group !== "round3").map((a) => [a.name, display(a.name)]);
  const chooser = select("Compared with", "ref", references);
  chooser.querySelector("select").value = base.name;
  return [section(`Everything relative to ${display(base.name)}, level ${state.level}`,
    "Blue is smaller or faster, red is larger or slower; colour is full from a factor of 16. Select a heading to sort.",
    el("div", { class: "controls" }, chooser),
    el("div", { class: "scroll" }, el("table", {},
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "Parameter set"), ...columns.map(header))),
      el("tbody", {}, ...rows.map((a) => el("tr", {}, el("td", {}, el("span", { class: "name" },
        el("i", { class: "key", style: `background:${color(a.kind)}` }), display(a.name))), ...columns.map((c) => cell(a, c))))))),
    el("p", { class: "note" }, portableNote()))];
}

function portableNote() {
  if (state.build !== "opt") return "Portable C throughout. ML-DSA and SLH-DSA in TLS, X.509 and CMS, and ECDSA everywhere, are OpenSSL's own implementations.";
  const run = findRun(state.machine, "primitives", "opt");
  const families = new Set((run?.rows ?? []).filter((r) => PORTABLE.has(r.implementation)).map((r) => algorithms.get(r.name)?.family));
  return families.size ? `Portable C only on this machine, because liboqs has no optimised code for it: ${[...families].filter(Boolean).join(", ")}. Their speed is not the scheme's potential.` : "";
}

function tlsRows(op) {
  return shown().map((a) => ({ a, row: lookup(state.machine, state.build, a.name, { suite: "protocols", op }, state.unit) })).filter((r) => r.row);
}

function protocols() {
  const out = [];
  const sent = tlsRows("tls-server").sort((x, y) => x.row.bytes - y.row.bytes);
  out.push(section(`What a TLS 1.3 server sends, level ${state.level}`,
    "Two certificates, one handshake signature and X25519MLKEM768. Past a dashed line, the handshake needs at least one more round trip.",
    legend(), sent.length ? dotRows(sent.map(({ a, row }) => ({ a, bar: true, text: bytes(row.bytes),
      dots: [{ value: row.bytes, title: display(a.name), entries: [["Server sends", bytes(row.bytes)], ["Public key", bytes(a.pk_bytes)], ["Signature", bytes(a.sig_bytes)]] }] })),
    bytes, [{ value: 3600, text: "QUIC: 3 × first packet" }, { value: 14600, text: "TCP: first 10 packets", right: true }])
      : empty("No protocol results for this machine and build.")));

  const cost = tlsRows("tls-server").map(({ a, row }) => ({ a, server: row, client: lookup(state.machine, state.build, a.name, METRICS["tls-client"], state.unit) }))
    .filter((r) => r.client).sort((x, y) => Math.max(x.server.median, x.client.median) - Math.max(y.server.median, y.client.median));
  if (cost.length) out.push(section(`Computation per TLS 1.3 handshake, level ${state.level}`,
    "Without a network. The server signs once; the client verifies two certificates and the handshake.",
    legend(solidKey("Server"), hollowKey("Client")), dotRows(cost.map(({ a, server, client }) => ({ a, text: amount(Math.max(server.median, client.median), state.unit),
      dots: [{ value: server.median, title: `${display(a.name)}, server`, entries: statistics(server, state.unit) },
        { value: client.median, hollow: true, title: `${display(a.name)}, client`, entries: statistics(client, state.unit) }] })), (v) => amount(v, state.unit))));
  out.push(delay());
  return out;
}

function delay() {
  const run = findRun(state.machine, "network", state.build) ?? findRun(state.machine, "network", "opt");
  const title = `Handshake time as the network gets slower, level ${state.level}`;
  if (!run) return section(title, "Complete handshakes between two processes with emulated delay.", empty("No network results for this machine."));
  const base = reference(), extra = state.extra === "1";
  const scenarios = [...new Set(run.rows.map((r) => r.scenario))].map((s) => {
    const m = /^rtt([\d.]+)ms-loss([\d.]+)%$/.exec(s);
    return { id: s, rtt: m ? Number(m[1]) : 0, loss: m ? Number(m[2]) : 0 };
  });
  const clean = scenarios.filter((s) => s.loss === 0).sort((a, b) => a.rtt - b.rtt);
  const at = (name, scenario) => run.index.get([name, `${state.proto}-first-byte`, null, scenario.id, "ns"].join("|"));
  const value = (a, s) => {
    const row = at(a.name, s), zero = at(base.name, s);
    if (!row || !zero) return null;
    return (extra ? row[state.stat] - zero[state.stat] : row[state.stat]) / 1e6;
  };
  const series = shown().map((a) => ({ a, points: clean.map((s) => ({ s, v: value(a, s) })).filter((p) => p.v !== null) })).filter((s) => s.points.length > 1);
  const available = [...new Set(run.rows.map((r) => r.op.split("-")[0]))];
  const controls = el("div", { class: "controls" }, select("Protocol", "proto", available.map((p) => [p, p.toUpperCase()])),
    select("Handshakes", "stat", [["median", "Typical (median)"], ["p95", "Slowest 5% (95th percentile)"]]),
    select("Show", "extra", [["1", `Extra time over ${display(base.name)}`], ["0", "Total time"]]));
  const description = "From the first packet until the client receives data. Steps between lines are extra round trips.";
  if (!series.length) return section(title, description, controls, empty("No measurements with delay for this selection."));

  const W = width(), H = 520, left = 66, right = W > 700 ? 210 : 150, bottom = H - 46;
  const all = series.flatMap((s) => s.points.map((p) => p.v)), rtts = clean.map((s) => s.rtt);
  const top = Math.max(...all), low = Math.min(0, ...all), span = (top - low) || 1;
  const x = (v) => left + v / Math.max(...rtts) * (W - left - right), y = (v) => bottom - (v - low) / span * (bottom - 20);
  const chart = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "group" });
  const unit = 10 ** Math.floor(Math.log10(span)), step = span / unit >= 5 ? unit : span / unit >= 2 ? unit / 2 : unit / 5;
  for (let t = Math.ceil(low / step) * step; t <= top + 1e-9; t += step) {
    chart.append(svg("line", { class: Math.abs(t) < 1e-9 ? "axis" : "grid", x1: left, x2: W - right, y1: y(t), y2: y(t) }),
      svg("text", { class: "tick", x: left - 8, y: y(t) + 4, "text-anchor": "end" }, `${extra && t > 1e-9 ? "+" : ""}${Number(t.toPrecision(6))} ms`));
  }
  for (const s of clean) chart.append(svg("text", { class: "tick", x: x(s.rtt), y: bottom + 18, "text-anchor": "middle" }, s.rtt ? `${s.rtt}` : "0"));
  chart.append(svg("text", { x: (left + W - right) / 2, y: H - 6, "text-anchor": "middle" }, "Round-trip time of the network (ms)"));
  const groups = [];
  for (const s of series) {
    const points = s.points.map((p) => `${x(p.s.rtt)},${y(p.v)}`).join(" ");
    const line = svg("g", { class: "mark" }, svg("polyline", { points, fill: "none", stroke: "transparent", "stroke-width": 16 }),
      svg("polyline", { points, fill: "none", stroke: color(s.a.kind), "stroke-width": 2, "stroke-linejoin": "round" }),
      ...s.points.map((p) => svg("circle", { cx: x(p.s.rtt), cy: y(p.v), r: 3.5, fill: color(s.a.kind) })));
    interactive(line, `${display(s.a.name)}, ${state.proto.toUpperCase()}`, s.points.map((p) => [`${p.s.rtt} ms`, `${extra && p.v > 0 ? "+" : ""}${p.v.toFixed(1)} ms`]));
    groups.push({ line, kind: s.a.kind, x: x(s.points.at(-1).s.rtt) + 26, y: y(s.points.at(-1).v), text: display(s.a.name) });
    chart.append(line);
  }
  // Labels at the line ends, spread evenly around where the lines end.
  groups.sort((a, b) => a.y - b.y);
  groups.forEach((g, i) => { g.at = i ? Math.max(g.y, groups[i - 1].at + 15) : Math.max(g.y, 16); });
  for (let i = groups.length - 1, limit = bottom + 14; i >= 0; i--, limit -= 15) groups[i].at = Math.min(groups[i].at, limit);
  for (const g of groups) {
    const text = svg("text", { x: g.x, y: g.at + 4 }, g.text);
    chart.append(svg("line", { x1: g.x - 20, y1: g.y, x2: g.x - 4, y2: g.at, stroke: color(g.kind), opacity: 0.6, "pointer-events": "none" }), text);
    const focus = (on) => { for (const other of groups) other.line.classList.toggle("dimmed", on && other !== g); };
    for (const node of [g.line, text]) {
      node.addEventListener("pointerenter", () => focus(true));
      node.addEventListener("pointerleave", () => focus(false));
    }
  }
  const lossy = scenarios.filter((s) => s.loss > 0);
  const missing = shown().filter((a) => !series.some((s) => s.a === a)).map((a) => display(a.name));
  const note = missing.length ? el("p", { class: "note" }, `Not measured over a network: ${missing.join(", ")}.`) : null;
  return section(title, description, controls, legend(), chart, note, ...lossy.map((s) => lossTable(s, clean.find((c) => c.rtt === s.rtt), at)));
}

function lossTable(scenario, without, at) {
  const rows = shown().map((a) => ({ a, row: at(a.name, scenario), clean: without && at(a.name, without) })).filter((r) => r.row)
    .sort((x, y) => x.row.p95 - y.row.p95);
  if (!rows.length) return "";
  return el("div", { class: "scroll" }, el("h3", {}, `With ${scenario.loss}% packet loss, ${scenario.rtt} ms round trip`),
    el("table", { class: "plain" }, el("thead", {}, el("tr", {}, ...["Parameter set", "Median", "95th percentile", "95th without loss", "Handshakes", "Failed"].map((t) => el("th", { scope: "col" }, t)))),
      el("tbody", {}, ...rows.map(({ a, row, clean }) => el("tr", {}, ...[display(a.name), time(row.median), time(row.p95), clean ? time(clean.p95) : "–", row.n.toLocaleString("en"), String(row.failures)].map((t) => el("td", {}, t)))))));
}

function platforms() {
  const metric = METRICS[state.metric], shapes = ["circle", "diamond", "square"];
  const present = [state.machine, ...machines.filter((m) => m !== state.machine)].filter((m) => findRun(m, metric.suite, state.build)).slice(0, 3);
  const controls = el("div", { class: "controls" }, select("Operation", "metric", Object.entries(METRICS).map(([k, m]) => [k, m.title])));
  const title = `${metric.title} on every machine, level ${state.level}`;
  if (present.length < 2) return [section(title, "Does the order of the schemes change with the processor?", controls,
    empty("Results from a second machine are needed for this comparison."))];
  const rows = shown().map((a) => ({ a, values: present.map((m) => lookup(m, state.build, a.name, metric, "ns")) })).filter((r) => r.values.every(Boolean))
    .sort((x, y) => x.values[0].median - y.values[0].median);
  const key = (i) => {
    const d = { circle: "M7 1a6 6 0 1 0 .01 0Z", diamond: "M7 0L14 7L7 14L0 7Z", square: "M1 1H13V13H1Z" }[shapes[i]];
    return svg("svg", { viewBox: "0 0 14 14", style: "width:14px;height:14px" }, svg("path", { d, fill: "var(--ink)" }));
  };
  return [section(title, `Ordered by ${present[0]}. The text gives the slowdown of ${present.at(-1)}. Always in time, because cycles of different processors are not comparable.`,
    controls, legend(...present.map((m, i) => el("span", {}, key(i), m))),
    dotRows(rows.map(({ a, values }) => ({ a, text: factor(values.at(-1).median / values[0].median),
      dots: values.map((row, i) => ({ value: row.median, shape: shapes[i], title: `${display(a.name)} on ${present[i]}`, entries: statistics(row, "ns") })) })), time))];
}

function dataView() {
  const names = new Set(shown().map((a) => a.name));
  const rows = DATA.runs.filter((r) => r.label === state.machine && r.build === state.build).flatMap((r) => r.rows)
    .filter((r) => names.has(r.name) && r.unit === (r.scenario ? "ns" : state.unit));
  const columns = [["name", "Parameter set", display], ["op", "Operation"], ["length", "Input", (v) => v === null ? "" : size(v)], ["scenario", "Network"],
    ["median", "Median"], ["mean", "Mean"], ["stdev", "Std. deviation"], ["p95", "95th percentile"], ["n", "Samples"], ["bytes", "Bytes"], ["implementation", "Implementation"]];
  const [sortKey, direction] = state.sort.split(":");
  if (columns.some(([k]) => k === sortKey)) {
    const sign = direction === "down" ? -1 : 1;
    rows.sort((a, b) => sign * (typeof a[sortKey] === "string" ? a[sortKey].localeCompare(b[sortKey]) : (a[sortKey] ?? -1) - (b[sortKey] ?? -1)));
  }
  const show = (row, [key, , format]) => row[key] === null || row[key] === "" ? "" : format ? format(row[key])
    : ["median", "mean", "stdev", "p95"].includes(key) ? amount(row[key], row.unit) : typeof row[key] === "number" ? row[key].toLocaleString("en") : row[key];
  const download = () => {
    const quote = (v) => /[",\n]/.test(String(v ?? "")) ? `"${String(v).replaceAll('"', '""')}"` : String(v ?? "");
    const text = [COLUMNS.join(","), ...rows.map((r) => COLUMNS.map((c) => quote(r[c])).join(","))].join("\n");
    const link = el("a", { href: URL.createObjectURL(new Blob([text], { type: "text/csv" })), download: `${state.machine}-${state.build}-level${state.level}.csv` });
    link.click();
    URL.revokeObjectURL(link.href);
  };
  const LIMIT = 500;
  return [section(`All measurements, level ${state.level}`, `${rows.length.toLocaleString("en")} rows for the current filters${rows.length > LIMIT ? `, the first ${LIMIT} shown here` : ""}. Select a heading to sort.`,
    el("div", { class: "controls" }, el("button", { onclick: download }, "Download as CSV")),
    rows.length ? el("div", { class: "scroll" }, el("table", { class: "plain" }, el("thead", {}, el("tr", {}, ...columns.map(([k, t]) => el("th", { scope: "col" },
      el("button", { onclick: () => update({ sort: sortKey !== k ? `${k}:up` : direction === "up" ? `${k}:down` : "" }) }, t + (sortKey === k ? (direction === "down" ? " ↓" : " ↑") : "")))))),
    el("tbody", {}, ...rows.slice(0, LIMIT).map((r) => el("tr", {}, ...columns.map((c) => el("td", {}, show(r, c)))))))) : empty("Nothing measured for these filters."))];
}

/* ---------- page ---------- */

function filters() {
  const off = hidden(), counter = counterName();
  const builds = [["opt", "Optimised"], ["ref", "Portable C"]].filter(([b]) => DATA.runs.some((r) => r.label === state.machine && r.build === b));
  if (builds.length && !builds.some(([b]) => b === state.build)) state.build = builds[0][0];
  if (!counter) state.unit = "ns";
  const toggle = (f) => {
    const next = new Set(off);
    if (!next.delete(f)) next.add(f);
    update({ hide: FAMILIES.filter((x) => next.has(x)).join(",") });
  };
  document.getElementById("filters").replaceChildren(
    select("Machine", "machine", machines.map((m) => [m, m])), select("Implementation", "build", builds),
    select("Security level", "level", Object.keys(REFERENCES).map((l) => [l, l === "1" ? "1 (and ML-DSA-44)" : l])),
    select("Parameter sets", "show", [["best", "Smallest and fastest"], ["all", "All"]]),
    select("Unit", "unit", [["ns", "Time"], ...(counter ? [["cycles", counter[0].toUpperCase() + counter.slice(1)]] : [])]),
    el("fieldset", { class: "families" }, el("legend", {}, "Schemes"), ...FAMILIES.map((f) => el("button", { type: "button", "aria-pressed": String(!off.has(f)), onclick: () => toggle(f) },
      el("i", { class: "key", style: `background:${color(KIND_OF[f])}` }), f))));
}

function caveats() {
  const compared = state.view === "platforms" ? machines : [state.machine];
  const lines = compared.map((m) => [m, [...new Set(DATA.runs.filter((r) => r.label === m && r.build === state.build).flatMap((r) => r.caveats))]]).filter(([, c]) => c.length);
  document.getElementById("caveats").replaceChildren(...(lines.length ? [el("div", {}, el("strong", {}, "Preliminary numbers. "),
    lines.map(([m, c]) => `${m}: ${c.join("; ")}.`).join(" "))] : []));
}

function about() {
  const runs = DATA.runs.filter((r) => r.label === state.machine);
  const run = runs[0];
  if (!run) return;
  const newest = runs.map((r) => r.started).sort().at(-1).slice(0, 10);
  document.getElementById("about").replaceChildren(el("p", {},
    `${run.label}: ${run.cpu} (${run.architecture}), ${run.os}, kernel ${run.kernel}, ${run.compiler}. Measured ${newest} with liboqs ${run.liboqs.slice(0, 12)}, oqs-provider ${run.provider.slice(0, 12)} and OpenSSL ${run.openssl}. `,
    el("a", { href: "https://github.com/RodriM11/benchmarking-oqs/blob/main/docs/METHODOLOGY.md" }, "How this was measured"), " · ",
    el("a", { href: "https://github.com/RodriM11/benchmarking-oqs" }, "Code and results")));
}

function render() {
  hideTooltip();
  const active = document.activeElement?.id;
  document.getElementById("views").replaceChildren(...Object.entries(VIEWS).map(([v, title]) =>
    el("a", { href: address({ view: v, sort: "" }), "aria-current": v === state.view ? "page" : null }, title)));
  const main = document.getElementById("main");
  if (!DATA.runs.length) {
    main.replaceChildren(empty("No results have been published yet."));
    return;
  }
  filters();
  caveats();
  about();
  main.replaceChildren(...{ overview, scorecard, protocols, platforms, data: dataView }[state.view]());
  if (active) document.getElementById(active)?.focus();
}

addEventListener("hashchange", () => { readAddress(); render(); });
let resizing;
addEventListener("resize", () => { clearTimeout(resizing); resizing = setTimeout(render, 120); });
readAddress();
render();

"use strict";
// The interactive map on the Blockchain tab: devices, their certificates, and the blocks that hold them.
// Drawn with Cytoscape.js (MIT, see vendor/). Everything on it is real data from /api/blockchain/map, except the tamper
// demo, which changes a copy of a certificate in this browser and never saves it.
window.ChainMap = (box, { api, esc, fmt, short, ago }) => {
const $ = s => box.querySelector(s), DAY = 86400000, C = { bg: "#17191c", dev: "#5f8f8c", cert: "#f2a93b", block: "#e8eaed", line: "#6d747d", ok: "#4ade80", bad: "#ff6b5e", mute: "#9aa3ad" };
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
let data = null, signature = "", selected = null, range = null, demo = 0, dead = false;
const checked = new Map();   // certificate ID -> last verification status, kept while the tab is open

box.innerHTML = `<div class="cm-side">
  <section><h4>Find</h4><input class="cm-find" type="search" placeholder="Device, certificate or block" aria-label="Find a device, certificate or block"><p class="cm-hit" role="status"></p></section>
  <section class="cm-info" aria-live="polite"></section>
  <section class="cm-count"></section>
  <section><h4>View</h4><div class="cm-btns"><button data-m="fit">Show everything</button><button data-m="tidy">Tidy up</button></div></section></div>
  <div class="cm-main"><div class="cm-graph" role="img" aria-label="Map of devices, certificates and blocks. The table below the map lists the latest blocks."></div>
  <div class="cm-legend"><span><i style="background:${C.dev}"></i>Device</span><span><i style="background:${C.cert}"></i>Certificate</span><span><i class="sq" style="background:${C.block}"></i>Block</span><span><i class="ring" style="border-color:${C.ok}"></i>Online or valid</span></div></div>
  <div class="cm-time"><div class="cm-tbar"><span class="cm-range"></span><span class="cm-btns"><button data-r="7">Last 7 days</button><button data-r="30">Last 30 days</button><button data-r="0">All</button></span></div><svg class="cm-bars" role="img" aria-label="Certificates over time. Drag to choose a period."></svg></div>`;

const cy = window.cytoscape({ container: $(".cm-graph"), minZoom: .08, maxZoom: 3, boxSelectionEnabled: false, style: [
  { selector: "node", style: { width: 22, height: 22, "background-color": C.cert, "border-width": 0, color: "#dfe3e8", "font-size": 11, "text-valign": "bottom", "text-margin-y": 6, "min-zoomed-font-size": 7, "overlay-opacity": 0 } },
  { selector: ".device", style: { width: "data(size)", height: "data(size)", "background-color": "#22383a", "border-width": 2, "border-color": C.dev, label: "data(label)", "font-size": 13, "text-valign": "center", "text-margin-y": 0, "text-wrap": "wrap", "text-max-width": "data(size)", "text-overflow-wrap": "anywhere" } },
  { selector: ".unknown", style: { "border-style": "dashed", "border-color": C.line, "background-color": "#24272b" } },
  { selector: ".online", style: { "border-color": C.ok, "border-width": 5 } },
  { selector: ".block", style: { shape: "round-rectangle", width: 30, height: 20, "background-color": C.block, label: "data(label)", color: "#17191c", "font-size": 9, "text-valign": "center", "text-margin-y": 0 } },
  { selector: ".pending", style: { "background-opacity": .35, "border-width": 2, "border-style": "dashed", "border-color": C.cert } },
  { selector: "edge", style: { width: 1.5, "line-color": C.line, "curve-style": "straight", "overlay-opacity": 0 } },
  { selector: ".chain", style: { width: 1, "line-color": "#4a5561", "line-style": "dashed", "curve-style": "unbundled-bezier", "control-point-distances": 40, "control-point-weights": .5, opacity: .55 } },
  { selector: ".valid", style: { "border-width": 4, "border-style": "solid", "border-color": C.ok } },
  { selector: ".problem", style: { "border-width": 4, "border-style": "solid", "border-color": C.bad, "background-color": C.bad } },
  { selector: ".copy", style: { label: "Changed copy", "text-valign": "top", "text-margin-y": -6, "font-size": 13, color: C.bad, "background-color": C.cert, "border-width": 2, "border-style": "dashed", "border-color": C.bad } },
  { selector: ".copy.problem", style: { "background-color": C.bad, "border-style": "solid" } },
  { selector: "edge.broken", style: { "line-color": C.bad, "line-style": "dashed", width: 3, label: "✕", color: C.bad, "font-size": 22, "text-background-color": C.bg, "text-background-opacity": 1 } },
  { selector: ".dim", style: { opacity: .15 } }, { selector: ".out", style: { display: "none" } },
  { selector: "node:selected", style: { "underlay-color": "#fff", "underlay-opacity": .28, "underlay-padding": 7 } } ] });

// ---------- drawing ----------
// Each device sits in the middle of its certificates, with their blocks around the outside. Fast and always the same.
function positions() {
  const groups = new Map(data.devices.map(d => [d.id, []])), pos = {}, seen = new Set();
  data.certificates.forEach(c => (groups.get(c.device_id) || groups.set(c.device_id, []).get(c.device_id)).push(c));
  const cl = [...groups].map(([id, l]) => { const r = l.length ? Math.max(95, l.length * 34 / (2 * Math.PI)) : 45; return { id, l, r, R: l.length ? r + 85 : 75 }; }).sort((a, b) => b.R - a.R);
  const width = Math.max(cl[0] ? cl[0].R * 2 : 0, Math.sqrt(cl.reduce((s, c) => s + 4 * c.R * c.R, 0)) * 1.5); let x = 0, y = 0, row = 0;
  for (const c of cl) {
    if (x && x + 2 * c.R > width) { x = 0; y += row; row = 0; }
    if (!row) row = 2 * c.R;
    const cx = x + c.R, cyy = y + row / 2; x += 2 * c.R; pos["d:" + c.id] = { x: cx, y: cyy };
    c.l.forEach((k, i) => { const a = -Math.PI / 2 + i * 2 * Math.PI / c.l.length, at = r => ({ x: cx + r * Math.cos(a), y: cyy + r * Math.sin(a) }); pos["c:" + k.id] = at(c.r);
      if (k.block_number != null && !seen.has(k.block_number)) { seen.add(k.block_number); pos["b:" + k.block_number] = at(c.r + 58); } });
  }
  return pos;
}
function draw() {
  const pos = positions(), known = new Set(data.devices.map(d => d.id)), n = {}, els = [];
  data.certificates.forEach(c => n[c.device_id] = (n[c.device_id] || 0) + 1);
  const dev = (id, cls) => els.push({ data: { id: "d:" + id, label: id, size: Math.min(150, Math.max(70 + (n[id] || 0) * 3, id.length * 8 + 22)) }, classes: "device " + cls });
  data.devices.forEach(d => dev(d.id, "")); Object.keys(n).filter(id => !known.has(id)).forEach(id => dev(id, "unknown"));
  const blocks = [...new Set(data.certificates.map(c => c.block_number).filter(b => b != null))].sort((a, b) => a - b);
  blocks.forEach(b => els.push({ data: { id: "b:" + b, label: "#" + b }, classes: "block" }));
  data.certificates.forEach(c => { els.push({ data: { id: "c:" + c.id, t: Date.parse(c.issued_at) || 0 }, classes: c.anchor_status === "anchored" ? "cert" : "cert pending" }, { data: { source: "d:" + c.device_id, target: "c:" + c.id } });
    if (c.block_number != null) els.push({ data: { source: "c:" + c.id, target: "b:" + c.block_number } }); });
  blocks.slice(1).forEach((b, i) => els.push({ data: { source: "b:" + blocks[i], target: "b:" + b }, classes: "chain" }));
  cy.elements().remove(); cy.add(els); demo = 0;
  cy.nodes().positions(e => pos[e.id()] || { x: 0, y: 0 });
  checked.forEach((s, id) => mark(id, s)); cy.fit(undefined, 40);
}
function status() {
  data.devices.forEach(d => cy.getElementById("d:" + d.id).toggleClass("online", !!(d.connection && d.connection.online)));
  const on = data.devices.filter(d => d.connection && d.connection.online).length, s = data.status, shown = data.certificates.length;
  $(".cm-count").innerHTML = `<h4>Now</h4>${kv("Blockchain", s.reachable ? `<b class="g">Online</b>` : `<b class="r">Offline</b>`, 1)}${kv("Latest block", s.block ?? "-")}${kv("Devices online", `${on} of ${data.devices.length}`)}${kv("Certificates", shown < data.total ? `newest ${shown} of ${data.total}` : shown)}`;
}
const kv = (k, v, html) => `<div class="cm-kv"><span>${esc(k)}</span>${html ? v : `<b>${esc(v)}</b>`}</div>`;
const mark = (id, s) => { const e = cy.getElementById("c:" + id); e.toggleClass("valid", s === "VALID"); e.toggleClass("problem", ["TAMPERED", "INVALID", "NOT_ON_CHAIN"].includes(s)); };
const SAY = { VALID: ["Valid", "g", "Unchanged, and its fingerprint is on the blockchain."], TAMPERED: ["Tampered", "r", "The content no longer matches its fingerprint."], NOT_ON_CHAIN: ["Not on the blockchain", "r", "The fingerprint was not found on the blockchain."], INVALID: ["Invalid", "r", "The certificate failed the checks."], CHAIN_UNAVAILABLE: ["Can't check now", "y", "The blockchain can't be reached. Try again shortly."] };

// ---------- details panel ----------
const info = h => { $(".cm-info").innerHTML = h; };
const idle = () => info(`<h4>Details</h4><p>Click a device, certificate or block. Clicking a certificate also checks it against the blockchain.</p>`);
const button = (m, text, id) => `<button data-m="${m}" data-id="${esc(id)}">${text}</button>`;
async function verify(id) {
  const out = () => selected === "c:" + id && $(".cm-res");
  try { const r = await api("/verify/" + encodeURIComponent(id)), [t, k, m] = SAY[r.status] || [r.status, "y", ""]; if (dead) return; checked.set(id, r.status); mark(id, r.status); if (out()) out().innerHTML = `<b class="${k}">${esc(t)}</b><p>${esc(m)}</p>`; }
  catch (e) { if (!dead && out()) out().innerHTML = `<b class="y">Not checked</b><p>${esc(e.message)}</p>`; }
}
async function pick(node) {
  const id = node.id().slice(2), type = node.id()[0]; selected = node.id(); cy.elements().unselect(); node.select();
  if (type === "c") { const c = data.certificates.find(x => x.id === id); if (!c) return;
    info(`<h4>Certificate</h4><div class="cm-res"><b>Checking...</b></div>${kv("Device", c.device_id)}${kv("Wiped", fmt(c.issued_at))}${kv("Operator", c.operator_id)}${kv("Method", c.algorithm)}${kv("Block", c.block_number ?? "-")}${kv("Fingerprint", short(c.hash, 10))}
    <div class="cm-btns"><button data-act="viewcert" data-id="${esc(id)}">Open certificate</button>${button("tamper", "Try to tamper with a copy", id)}</div><div class="cm-demo"></div>`); verify(id); }
  if (type === "d") { const d = data.devices.find(x => x.id === id), l = data.certificates.filter(c => c.device_id === id), k = d && d.connection;
    info(`<h4>Device</h4>${kv("ID", id)}${d ? kv("Model", d.model) + kv("Status", d.status) : kv("Status", "Not registered")}${kv("Connection", k ? (k.online ? `<b class="g">Online</b>` : `<b>${k.seen_seconds == null ? "Never connected" : "Offline, seen " + esc(ago(k.seen_seconds))}</b>`) : "<b>No agent linked</b>", 1)}${kv("Certificates", l.length)}${l[0] ? kv("Last wipe", fmt(l[0].issued_at)) : ""}`); }
  if (type === "b") { info(`<h4>Block #${esc(id)}</h4><p>Loading...</p>`);
    try { const b = await api("/blockchain/blocks/" + id); if (selected !== node.id()) return;
      info(`<h4>Block #${esc(id)}</h4>${kv("Hash", short(b.hash, 10))}${kv("Previous block", short(b.parentHash, 10))}${kv("Transactions", b.transactions)}${kv("Certificates", data.certificates.filter(c => c.block_number === b.number).length)}${kv("Written", fmt(b.timestamp * 1000))}<p>This is a test blockchain. After a restart it records the certificates again, so this can be later than the wipe.</p>`); }
    catch (e) { if (selected === node.id()) info(`<h4>Block #${esc(id)}</h4><p>${esc(e.message)}</p>`); } }
}

// ---------- tamper demo: changes a copy in this browser, and lets the server check that copy ----------
function endDemo() { cy.remove(".copy"); demo++; const d = $(".cm-demo"); if (d) d.innerHTML = ""; }
async function tamper(id) {
  endDemo(); const run = demo, src = cy.getElementById("c:" + id), out = h => { if (run === demo && selected === "c:" + id) $(".cm-demo").innerHTML = h; };
  out(`<p>Making a copy...</p>`);
  try {
    const copy = structuredClone((await api("/certificates/" + encodeURIComponent(id))).certificate), was = copy.operator_id; copy.operator_id = "someone-else";
    if (run !== demo || dead) return;
    const p = src.position(), c = cy.getElementById("d:" + data.certificates.find(x => x.id === id).device_id).position(), a = Math.atan2(p.y - c.y, p.x - c.x) + .5, to = { x: p.x + 95 * Math.cos(a), y: p.y + 95 * Math.sin(a) };
    const n = cy.add([{ data: { id: "x:copy" }, position: { ...p }, classes: "copy" }, { data: { id: "x:link", source: "c:" + id, target: "x:copy" }, classes: "copy" }]);
    if (calm) n.nodes().position(to); else n.nodes().animate({ position: to }, { duration: 500 });
    const r = await api("/verify", { method: "POST", body: { certificate: copy } }); if (run !== demo || dead) return;
    const [t, k] = SAY[r.status] || [r.status, "y"]; if (r.status === "TAMPERED") { cy.getElementById("x:copy").addClass("problem"); cy.getElementById("x:link").addClass("broken"); }
    out(`<div class="cm-res"><b class="${k}">Copy: ${esc(t)}</b><p>Only the operator name was changed, and the fingerprint no longer matches. The real certificate was not touched.</p></div>${kv("Real operator", was)}${kv("In the copy", copy.operator_id)}<div class="cm-btns">${button("enddemo", "Remove the copy", id)}</div>`);
  } catch (e) { if (run === demo) { endDemo(); out(`<p>${esc(e.message)}</p>`); } }
}

// ---------- search and timeline ----------
function find(go) {
  const q = $(".cm-find").value.trim().toLowerCase(); cy.elements().removeClass("dim"); $(".cm-hit").textContent = ""; if (!q) return;
  const by = new Map(data.certificates.map(c => ["c:" + c.id, `${c.id} ${c.hash} ${c.tx_hash || ""}`.toLowerCase()]));
  const hit = cy.nodes().filter(e => !e.hasClass("copy") && !e.hasClass("out") && (e.id()[0] === "b" ? e.data("label") === (q[0] === "#" ? q : "#" + q) : (by.get(e.id()) || e.id().slice(2).toLowerCase()).includes(q)));
  cy.elements().not(hit).not(hit.neighborhood()).addClass("dim"); $(".cm-hit").textContent = hit.length ? `${hit.length} found${go ? "" : ". Press Enter to go there."}` : "Nothing found";
  if (go && hit.length) { cy.animate({ fit: { eles: hit.union(hit.neighborhood()), padding: 80 } }, { duration: calm ? 0 : 400 }); pick(hit[0]); }
}
function filter() {
  const inside = t => !range || (t >= range[0] && t < range[1]); let n = 0;
  cy.batch(() => { cy.nodes(".cert").forEach(e => { const y = inside(e.data("t")); n += y; e.toggleClass("out", !y); });
    cy.nodes(".block").forEach(b => { b.toggleClass("out", b.neighborhood(".cert").not(".out").empty()); }); });
  if (selected && cy.getElementById(selected).hasClass("out")) { selected = null; cy.elements().unselect(); endDemo(); idle(); }
  $(".cm-range").textContent = range ? `${n} of ${data.certificates.length} wipes, ${fmt(range[0])} to ${fmt(range[1])}` : `${n} wipes. Drag across the bars to choose a period.`; bars(); find();
}
let scale = null;
function bars() {
  const svg = $(".cm-bars"), W = svg.clientWidth || 800, H = 84, ts = data.certificates.map(c => Date.parse(c.issued_at)).filter(Boolean); svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  if (!ts.length) { scale = null; svg.innerHTML = `<text x="12" y="44">No wipes yet.</text>`; return; }
  let a = Math.min(...ts), b = Math.max(...ts); const step = [3600000, 6 * 3600000, DAY, 7 * DAY, 30 * DAY, 365 * DAY].find(s => (b - a) / s <= 60) || 365 * DAY, off = step < 7 * DAY ? new Date(a).getTimezoneOffset() * 60000 : 0;
  a = Math.floor((a - off) / step) * step + off - step; b = Math.floor((b - a) / step + 2) * step + a; const count = Math.round((b - a) / step), h = Array(count).fill(0); ts.forEach(t => h[Math.floor((t - a) / step)]++);
  const max = Math.max(...h), x = t => (t - a) / (b - a) * W, w = W / count; scale = { a, b, W, step };
  const day = t => new Date(t).toLocaleString(undefined, step < DAY ? { day: "numeric", month: "short", hour: "numeric" } : { day: "numeric", month: "short", year: "numeric" }), ticks = Math.max(2, Math.min(6, Math.floor(W / 130)));
  svg.innerHTML = (range ? `<rect class="sel" x="${x(Math.max(a, range[0]))}" y="0" width="${Math.max(2, x(Math.min(b, range[1])) - x(Math.max(a, range[0])))}" height="62"/>` : "") +
    h.map((n, i) => { const t = a + i * step, on = !range || (t + step > range[0] && t < range[1]); return n ? `<rect class="${on ? "on" : ""}" x="${x(t) + 1}" y="${60 - 52 * n / max}" width="${Math.max(2, Math.min(w - 2, 40))}" height="${52 * n / max}"><title>${esc(day(t))}: ${n}</title></rect>` : ""; }).join("") +
    `<line x1="0" x2="${W}" y1="61" y2="61"/>` + Array.from({ length: ticks }, (_, i) => `<text x="${(i + .5) * W / ticks}" y="78" text-anchor="middle">${esc(day(a + (i + .5) * (b - a) / ticks))}</text>`).join("");
}
let from = null; const svg = $(".cm-bars"), timeAt = e => { const r = svg.getBoundingClientRect(); return scale.a + Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)) * (scale.b - scale.a); };
const span = e => { const t = timeAt(e), s = scale.step, i = v => Math.floor((v - scale.a) / s) * s + scale.a; return [i(Math.min(from, t)), i(Math.max(from, t)) + s]; };
svg.addEventListener("pointerdown", e => { if (!scale) return; from = timeAt(e); svg.setPointerCapture(e.pointerId); });
svg.addEventListener("pointermove", e => { if (from !== null) { range = span(e); bars(); } });
svg.addEventListener("pointerup", e => { if (from === null) return; range = span(e); from = null; filter(); });
svg.addEventListener("pointercancel", () => { from = null; });

// ---------- wiring ----------
box.addEventListener("click", e => { const b = e.target.closest("button"); if (!b || !data) return; const m = b.dataset.m;
  if (m === "fit") cy.animate({ fit: { eles: cy.elements().not(".out"), padding: 40 } }, { duration: calm ? 0 : 400 });
  if (m === "tidy") { const p = positions(); endDemo(); cy.nodes().forEach(n => { if (p[n.id()]) calm ? n.position(p[n.id()]) : n.animate({ position: p[n.id()] }, { duration: 500 }); }); }
  if (m === "tamper") tamper(b.dataset.id); if (m === "enddemo") endDemo();
  if (b.dataset.r) { const d = +b.dataset.r; range = d ? [Date.now() - d * DAY, Date.now() + 60000] : null; filter(); } });
$(".cm-find").addEventListener("input", () => data && find()); $(".cm-find").addEventListener("keydown", e => { if (e.key === "Enter" && data) find(true); });
cy.on("tap", "node", e => { if (!e.target.hasClass("copy")) { endDemo(); pick(e.target); } });
cy.on("tap", e => { if (e.target === cy) { endDemo(); selected = null; cy.elements().unselect(); idle(); } });
cy.on("mouseover", "node", () => { $(".cm-graph").style.cursor = "pointer"; }); cy.on("mouseout", "node", () => { $(".cm-graph").style.cursor = ""; });
const resized = new ResizeObserver(() => { cy.resize(); if (data) bars(); }); resized.observe($(".cm-main")); idle();
return { cy,
  async refresh() {   // redraws only when something changed, so the view does not jump
    const d = await api("/blockchain/map"); if (dead) return; const s = JSON.stringify([d.devices.map(x => x.id), d.certificates.map(c => [c.id, c.anchor_status, c.block_number])]); data = d;
    if (s !== signature) { signature = s; draw(); if (selected && cy.getElementById(selected).nonempty()) cy.getElementById(selected).select(); filter(); }
    status();
  },
  destroy() { dead = true; resized.disconnect(); cy.destroy(); } };
};

"use strict";
// The interactive map on the Blockchain tab: devices, their certificates, and the blocks that hold them. This file has the parts that
// both views share: details, search, checks, timeline and the tamper demo. The drawing is in map3d.js (three.js) and map2d.js (Cytoscape.js).
// Everything on it is real data from /api/blockchain/map, except the tamper demo, which changes a copy of a certificate in this browser
// and never saves it. Items are named by a key: d:<device ID>, c:<certificate ID>, b:<block number>.
window.ChainMap = async (box, { api, esc, fmt, short, ago, script }) => {
const $ = s => box.querySelector(s), DAY = 86400000, calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
let data = null, signature = "", selected = null, range = null, demo = 0, dead = false, view = null, kind = "3d";
const checked = new Map();   // certificate ID -> last verification status, kept while the tab is open

box.innerHTML = `<div class="cm-graph" role="img" aria-label="Map of devices, certificates and blocks. The table below the map lists the latest blocks."></div>
  <div class="cm-side">
  <section><input class="cm-find" type="search" placeholder="Find a device, certificate or block" aria-label="Find a device, certificate or block"><p class="cm-hit" role="status"></p></section>
  <section class="cm-info" aria-live="polite"></section>
  <section class="cm-count"></section></div>
  <div class="cm-tools cm-btns"><button data-m="fit">Show everything</button><button data-m="move"></button><span class="cm-seg" role="group" aria-label="View"><button data-v3="2d">2D</button><button data-v3="3d">3D</button></span></div>
  <div class="cm-time"><div class="cm-tbar"><span class="cm-range"></span><span class="cm-btns"><button data-r="7">7 days</button><button data-r="30">30 days</button><button data-r="0">All</button></span></div><svg class="cm-bars" role="img" aria-label="Certificates over time. Drag to choose a period."></svg></div>`;

// ---------- the view: 3D, or 2D by choice or when this computer can't show 3D ----------
const VIEWS = { "3d": ["/vendor/three.min.js", "/map3d.js", "ChainMap3D"], "2d": ["/vendor/cytoscape.min.js", "/map2d.js", "ChainMap2D"] };
async function open(want, note = "") {
  const [lib, file, name] = VIEWS[want]; let next;
  try { await script(lib); await script(file); if (dead) return; if (view) { endDemo(); view.destroy(); view = null; } $(".cm-graph").innerHTML = ""; box.dataset.view = want;   // the 2D map needs its size before it is drawn
    next = window[name]($(".cm-graph"), { calm, onPick: key => { endDemo(); key ? pick(key) : clear(); }, onLost: () => open("2d", "3D stopped working on this computer, so this is the 2D map.").catch(() => {}) }); }
  catch (e) { if (want === "2d") throw e; return open("2d", "This computer can't show 3D, so this is the 2D map."); }
  view = next; kind = want;
  box.querySelectorAll("[data-v3]").forEach(b => b.setAttribute("aria-pressed", b.dataset.v3 === want)); moveLabel();
  if (data) { draw(); if (selected) view.select(selected); filter(true); status(); } if (note) $(".cm-hit").textContent = note;
}
const moveLabel = () => { $("[data-m=move]").textContent = view.moveLabel(); };
function draw() { demo++; view.draw(data); checked.forEach((s, id) => mark(id, s)); }
function status() {
  view.status(new Set(data.devices.filter(d => d.connection && d.connection.online).map(d => d.id)));
  const on = data.devices.filter(d => d.connection && d.connection.online).length, s = data.status, shown = data.certificates.length;
  $(".cm-count").innerHTML = `${kv("Blockchain", s.reachable ? `<b class="g">Online</b>` : `<b class="r">Offline</b>`, 1)}${kv("Latest block", s.block ?? "-")}${kv("Devices online", `${on} of ${data.devices.length}`)}${kv("Certificates", shown < data.total ? `newest ${shown} of ${data.total}` : shown)}`;
}
const kv = (k, v, html) => `<div class="cm-kv"><span>${esc(k)}</span>${html ? v : `<b>${esc(v)}</b>`}</div>`;
const mark = (id, s) => view.mark(id, s === "VALID" ? "valid" : ["TAMPERED", "INVALID", "NOT_ON_CHAIN"].includes(s) ? "problem" : "");
const SAY = { VALID: ["Valid", "g", "Unchanged, and its fingerprint is on the blockchain."], TAMPERED: ["Tampered", "r", "The content no longer matches its fingerprint."], NOT_ON_CHAIN: ["Not on the blockchain", "r", "The fingerprint was not found on the blockchain."], INVALID: ["Invalid", "r", "The certificate failed the checks."], CHAIN_UNAVAILABLE: ["Can't check now", "y", "The blockchain can't be reached. Try again shortly."] };

// ---------- details panel ----------
const info = h => { $(".cm-info").innerHTML = h; };
const idle = () => info(`<p>Click a dot to see its details. Clicking a certificate also checks it against the blockchain.</p>`);
const button = (m, text, id) => `<button data-m="${m}" data-id="${esc(id)}">${text}</button>`;
async function verify(id) {
  const out = () => selected === "c:" + id && $(".cm-res");
  try { const r = await api("/verify/" + encodeURIComponent(id)), [t, k, m] = SAY[r.status] || [r.status, "y", ""]; if (dead) return; checked.set(id, r.status); mark(id, r.status); if (out()) out().innerHTML = `<b class="${k}">${esc(t)}</b><p>${esc(m)}</p>`; }
  catch (e) { if (!dead && out()) out().innerHTML = `<b class="y">Not checked</b><p>${esc(e.message)}</p>`; }
}
const clear = () => { selected = null; view.select(null); idle(); };
async function pick(key) {
  const id = key.slice(2), type = key[0]; selected = key; view.select(key);
  if (type === "c") { const c = data.certificates.find(x => x.id === id); if (!c) return;
    info(`<h4>Certificate</h4><div class="cm-res"><b>Checking...</b></div>${kv("Device", c.device_id)}${kv("Wiped", fmt(c.issued_at))}${kv("Operator", c.operator_id)}${kv("Method", c.algorithm)}${kv("Block", c.block_number ?? "-")}${kv("Fingerprint", short(c.hash, 10))}
    <div class="cm-btns"><button data-act="viewcert" data-id="${esc(id)}">Open certificate</button>${button("tamper", "Try to tamper with a copy", id)}</div><div class="cm-demo"></div>`); verify(id); }
  if (type === "d") { const d = data.devices.find(x => x.id === id), l = data.certificates.filter(c => c.device_id === id), k = d && d.connection;
    info(`<h4>Device</h4>${kv("ID", id)}${d ? kv("Model", d.model) + kv("Status", d.status) : kv("Status", "Not registered")}${kv("Connection", k ? (k.online ? `<b class="g">Online</b>` : `<b>${k.seen_seconds == null ? "Never connected" : "Offline, seen " + esc(ago(k.seen_seconds))}</b>`) : "<b>Not enrolled</b>", 1)}${kv("Certificates", l.length)}${l[0] ? kv("Last wipe", fmt(l[0].issued_at)) : ""}`); }
  if (type === "b") { info(`<h4>Block #${esc(id)}</h4><p>Loading...</p>`);
    try { const b = await api("/blockchain/blocks/" + id); if (selected !== key) return;
      info(`<h4>Block #${esc(id)}</h4>${kv("Hash", short(b.hash, 10))}${kv("Previous block", short(b.parentHash, 10))}${kv("Transactions", b.transactions)}${kv("Certificates", data.certificates.filter(c => c.block_number === b.number).length)}${kv("Written", fmt(b.timestamp * 1000))}<p>This is a test blockchain. After a restart it records the certificates again, so this can be later than the wipe.</p>`); }
    catch (e) { if (selected === key) info(`<h4>Block #${esc(id)}</h4><p>${esc(e.message)}</p>`); } }
}

// ---------- tamper demo: changes a copy in this browser, and lets the server check that copy ----------
function endDemo() { demo++; if (view) view.removeCopy(); const d = $(".cm-demo"); if (d) d.innerHTML = ""; }
async function tamper(id) {
  endDemo(); const run = demo, out = h => { if (run === demo && selected === "c:" + id) $(".cm-demo").innerHTML = h; };
  out(`<p>Making a copy...</p>`);
  try {
    const copy = structuredClone((await api("/certificates/" + encodeURIComponent(id))).certificate), was = copy.operator_id; copy.operator_id = "someone-else";
    if (run !== demo || dead) return;
    view.addCopy("c:" + id);
    const r = await api("/verify", { method: "POST", body: { certificate: copy } }); if (run !== demo || dead) return;
    const [t, k] = SAY[r.status] || [r.status, "y"]; if (r.status === "TAMPERED") view.breakCopy();
    out(`<div class="cm-res"><b class="${k}">Copy: ${esc(t)}</b><p>Only the operator name was changed, and the fingerprint no longer matches. The real certificate was not touched.</p></div>${kv("Real operator", was)}${kv("In the copy", copy.operator_id)}<div class="cm-btns">${button("enddemo", "Remove the copy", id)}</div>`); $(".cm-demo")?.scrollIntoView({ block: "nearest" });
  } catch (e) { if (run === demo) { endDemo(); $(".cm-demo") && ($(".cm-demo").innerHTML = `<p>${esc(e.message)}</p>`); } }
}

// ---------- search and timeline ----------
const inRange = c => { const t = Date.parse(c.issued_at) || 0; return !range || (t >= range[0] && t < range[1]); };
function find(go) {
  const q = $(".cm-find").value.trim().toLowerCase(); $(".cm-hit").textContent = ""; if (!q) return view.highlight(null);
  const certs = data.certificates.filter(inRange), hit = [];
  new Set([...data.devices.map(d => d.id), ...data.certificates.map(c => c.device_id)]).forEach(id => { if (id.toLowerCase().includes(q)) hit.push("d:" + id); });
  certs.forEach(c => { if (`${c.id} ${c.hash} ${c.tx_hash || ""}`.toLowerCase().includes(q)) hit.push("c:" + c.id); });
  new Set(certs.map(c => c.block_number)).forEach(b => { if (b != null && String(b) === q.replace("#", "")) hit.push("b:" + b); });
  const near = new Set(hit); certs.forEach(c => { const l = ["d:" + c.device_id, "c:" + c.id, "b:" + c.block_number]; if (hit.includes(l[1])) l.forEach(x => near.add(x)); else if (hit.includes(l[0]) || hit.includes(l[2])) near.add(l[1]); });
  view.highlight(near); $(".cm-hit").textContent = hit.length ? `${hit.length} found${go ? "" : ". Press Enter to go there."}` : "Nothing found";
  if (go && hit.length) { endDemo(); pick(hit[0]); view.focus(hit.length > 1 ? near : new Set([hit[0]])); }
}
function filter(keepHit) {
  const l = data.certificates.filter(inRange), n = l.length; view.filter(new Set(l.map(c => c.id)));
  if (selected && ((selected[0] === "c" && !l.some(c => "c:" + c.id === selected)) || (selected[0] === "b" && !l.some(c => "b:" + c.block_number === selected)))) { endDemo(); clear(); }
  $(".cm-range").textContent = range ? `${n} of ${data.certificates.length} wipes, ${fmt(range[0])} to ${fmt(range[1])}` : `${n} wipes. Drag across the bars to choose a period.`; bars(); if (!keepHit || $(".cm-find").value.trim()) find();
}
let scale = null;
function bars() {
  const svg = $(".cm-bars"), W = svg.clientWidth || 800, H = 70, ts = data.certificates.map(c => Date.parse(c.issued_at)).filter(Boolean); svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  if (!ts.length) { scale = null; svg.innerHTML = `<text x="12" y="44">No wipes yet.</text>`; return; }
  let a = Math.min(...ts), b = Math.max(...ts); const step = [3600000, 6 * 3600000, DAY, 7 * DAY, 30 * DAY, 365 * DAY].find(s => (b - a) / s <= 60) || 365 * DAY, off = step < 7 * DAY ? new Date(a).getTimezoneOffset() * 60000 : 0;
  a = Math.floor((a - off) / step) * step + off - step; b = Math.floor((b - a) / step + 2) * step + a; const count = Math.round((b - a) / step), h = Array(count).fill(0); ts.forEach(t => h[Math.floor((t - a) / step)]++);
  const max = Math.max(...h), x = t => (t - a) / (b - a) * W, w = W / count; scale = { a, b, W, step };
  const day = t => new Date(t).toLocaleString(undefined, step < DAY ? { day: "numeric", month: "short", hour: "numeric" } : { day: "numeric", month: "short", year: "numeric" }), ticks = Math.max(2, Math.min(6, Math.floor(W / 130)));
  svg.innerHTML = (range ? `<rect class="sel" x="${x(Math.max(a, range[0]))}" y="0" width="${Math.max(2, x(Math.min(b, range[1])) - x(Math.max(a, range[0])))}" height="50"/>` : "") +
    h.map((n, i) => { const t = a + i * step, on = !range || (t + step > range[0] && t < range[1]); return n ? `<rect class="${on ? "on" : ""}" x="${x(t) + 1}" y="${48 - 42 * n / max}" width="${Math.max(2, Math.min(w - 2, 40))}" height="${42 * n / max}"><title>${esc(day(t))}: ${n}</title></rect>` : ""; }).join("") +
    `<line x1="0" x2="${W}" y1="49" y2="49"/>` + Array.from({ length: ticks }, (_, i) => `<text x="${(i + .5) * W / ticks}" y="65" text-anchor="middle">${esc(day(a + (i + .5) * (b - a) / ticks))}</text>`).join("");
}
let from = null; const svg = $(".cm-bars"), timeAt = e => { const r = svg.getBoundingClientRect(); return scale.a + Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)) * (scale.b - scale.a); };
const span = e => { const t = timeAt(e), s = scale.step, i = v => Math.floor((v - scale.a) / s) * s + scale.a; return [i(Math.min(from, t)), i(Math.max(from, t)) + s]; };
svg.addEventListener("pointerdown", e => { if (!scale) return; from = timeAt(e); svg.setPointerCapture(e.pointerId); });
svg.addEventListener("pointermove", e => { if (from !== null) { range = span(e); bars(); } });
svg.addEventListener("pointerup", e => { if (from === null) return; range = span(e); from = null; filter(); });
svg.addEventListener("pointercancel", () => { from = null; });

// ---------- wiring ----------
box.addEventListener("click", e => { const b = e.target.closest("button"); if (!b || !data || !view) return; const m = b.dataset.m;
  if (m === "fit") view.fit(); if (m === "move") { endDemo(); view.move(); moveLabel(); }
  if (m === "tamper") tamper(b.dataset.id); if (m === "enddemo") endDemo();
  if (b.dataset.v3 && b.dataset.v3 !== kind) { localStorage.setItem("sdw.map", b.dataset.v3); $(".cm-hit").textContent = ""; open(b.dataset.v3).catch(x => { $(".cm-hit").textContent = x.message; }); }
  if (b.dataset.r) { const d = +b.dataset.r; range = d ? [Date.now() - d * DAY, Date.now() + 60000] : null; filter(); } });
$(".cm-find").addEventListener("input", () => data && view && find()); $(".cm-find").addEventListener("keydown", e => { if (e.key === "Enter" && data && view) find(true); });
const resized = new ResizeObserver(() => { if (view) view.resize(); if (data) bars(); }); resized.observe(box); idle();
await open(localStorage.getItem("sdw.map") === "2d" ? "2d" : "3d");
return {
  async refresh() {   // redraws only when something changed, so the view does not jump
    const d = await api("/blockchain/map"); if (dead || !view) return; const s = JSON.stringify([d.devices.map(x => x.id), d.certificates.map(c => [c.id, c.anchor_status, c.block_number])]); data = d;
    if (s !== signature) { signature = s; draw(); if (selected) view.select(selected); filter(true); }
    status();
  },
  destroy() { dead = true; resized.disconnect(); if (view) view.destroy(); } };
};

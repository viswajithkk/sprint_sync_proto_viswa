"use strict";
// The flat view of the blockchain map, drawn with Cytoscape.js (MIT, see vendor/). chainmap.js has everything around it.
window.ChainMap2D = (box, { calm, onPick }) => {
const C = { bg: "#161719", dev: "#5f7f95", cert: "#c9a24d", block: "#dcd7ca", line: "#77767a", ok: "#6faa6b", bad: "#d8432f" };
let data = null;
const cy = window.cytoscape({ container: box, minZoom: .08, maxZoom: 3, boxSelectionEnabled: false, style: [
  { selector: "node", style: { width: 22, height: 22, "background-color": C.cert, "border-width": 0, color: "#dfe3e8", "font-size": 11, "text-valign": "bottom", "text-margin-y": 6, "min-zoomed-font-size": 7, "overlay-opacity": 0 } },
  { selector: ".device", style: { width: "data(size)", height: "data(size)", "background-color": "#27313a", "border-width": 2, "border-color": C.dev, label: "data(label)", "font-size": 13, "text-valign": "center", "text-margin-y": 0, "text-wrap": "wrap", "text-max-width": "data(size)", "text-overflow-wrap": "anywhere" } },
  { selector: ".unknown", style: { "border-style": "dashed", "border-color": C.line, "background-color": "#24272b" } },
  { selector: ".online", style: { "border-color": C.ok, "border-width": 5 } },
  { selector: ".block", style: { shape: "round-rectangle", width: 30, height: 20, "background-color": C.block, label: "data(label)", color: "#17191c", "font-size": 9, "text-valign": "center", "text-margin-y": 0 } },
  { selector: ".pending", style: { "background-opacity": .35, "border-width": 2, "border-style": "dashed", "border-color": C.cert } },
  { selector: "edge", style: { width: 1.5, "line-color": C.line, "curve-style": "straight", "overlay-opacity": 0 } },
  { selector: ".chain", style: { width: 1, "line-color": "#55555a", "line-style": "dashed", "curve-style": "unbundled-bezier", "control-point-distances": 40, "control-point-weights": .5, opacity: .55 } },
  { selector: ".valid", style: { "border-width": 4, "border-style": "solid", "border-color": C.ok } },
  { selector: ".problem", style: { "border-width": 4, "border-style": "solid", "border-color": C.bad, "background-color": C.bad } },
  { selector: ".copy", style: { label: "Changed copy", "text-valign": "top", "text-margin-y": -6, "font-size": 13, color: C.bad, "background-color": C.cert, "border-width": 2, "border-style": "dashed", "border-color": C.bad } },
  { selector: ".copy.problem", style: { "background-color": C.bad, "border-style": "solid" } },
  { selector: "edge.broken", style: { "line-color": C.bad, "line-style": "dashed", width: 3, label: "✕", color: C.bad, "font-size": 22, "text-background-color": C.bg, "text-background-opacity": 1 } },
  { selector: ".dim", style: { opacity: .15 } }, { selector: ".out", style: { display: "none" } },
  { selector: "node:selected", style: { "underlay-color": "#fff", "underlay-opacity": .28, "underlay-padding": 7 } } ] });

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
const time = calm ? 0 : 400, get = key => cy.getElementById(key), fit = (eles, padding) => cy.animate({ fit: { eles, padding } }, { duration: time });
cy.on("tap", "node", e => { if (!e.target.hasClass("copy")) onPick(e.target.id()); }); cy.on("tap", e => { if (e.target === cy) onPick(null); });
cy.on("mouseover", "node", () => { box.style.cursor = "pointer"; }); cy.on("mouseout", "node", () => { box.style.cursor = ""; });
return {
  draw(d) {
  data = d;
  const pos = positions(), known = new Set(data.devices.map(d => d.id)), n = {}, els = [];
  data.certificates.forEach(c => n[c.device_id] = (n[c.device_id] || 0) + 1);
  const dev = (id, cls) => els.push({ data: { id: "d:" + id, label: id, size: Math.min(150, Math.max(70 + (n[id] || 0) * 3, id.length * 8 + 22)) }, classes: "device " + cls });
  data.devices.forEach(d => dev(d.id, "")); Object.keys(n).filter(id => !known.has(id)).forEach(id => dev(id, "unknown"));
  const blocks = [...new Set(data.certificates.map(c => c.block_number).filter(b => b != null))].sort((a, b) => a - b);
  blocks.forEach(b => els.push({ data: { id: "b:" + b, label: "#" + b }, classes: "block" }));
  data.certificates.forEach(c => { els.push({ data: { id: "c:" + c.id, t: Date.parse(c.issued_at) || 0 }, classes: c.anchor_status === "anchored" ? "cert" : "cert pending" }, { data: { source: "d:" + c.device_id, target: "c:" + c.id } });
    if (c.block_number != null) els.push({ data: { source: "c:" + c.id, target: "b:" + c.block_number } }); });
  blocks.slice(1).forEach((b, i) => els.push({ data: { source: "b:" + blocks[i], target: "b:" + b }, classes: "chain" }));
  cy.elements().remove(); cy.add(els); cy.nodes().positions(e => pos[e.id()] || { x: 0, y: 0 }); cy.fit(undefined, 40);
  },
  status: online => cy.nodes(".device").forEach(e => { e.toggleClass("online", online.has(e.id().slice(2))); }),
  mark(id, s) { get("c:" + id).toggleClass("valid", s === "valid").toggleClass("problem", s === "problem"); },
  select(key) { cy.elements().unselect(); if (key) get(key).select(); },
  highlight(keys) { cy.elements().removeClass("dim"); if (!keys) return; const l = cy.nodes().filter(n => keys.has(n.id()) || n.hasClass("copy")); cy.elements().not(l).not(l.edgesWith(l)).addClass("dim"); },
  filter(ids) { cy.batch(() => { cy.nodes(".cert").forEach(e => { e.toggleClass("out", !ids.has(e.id().slice(2))); }); cy.nodes(".block").forEach(b => { b.toggleClass("out", b.neighborhood(".cert").not(".out").empty()); }); }); },
  focus: keys => fit(cy.nodes().filter(n => keys.has(n.id())).closedNeighborhood(), 80),
  fit: () => fit(cy.elements().not(".out"), 40),
  moveLabel: () => "Tidy up",
  move() { const p = positions(); cy.nodes().forEach(n => { if (p[n.id()]) calm ? n.position(p[n.id()]) : n.animate({ position: p[n.id()] }, { duration: 500 }); }); },
  addCopy(key) {
    const p = get(key).position(), c = get("d:" + data.certificates.find(x => "c:" + x.id === key).device_id).position(), a = Math.atan2(p.y - c.y, p.x - c.x) + .5, to = { x: p.x + 95 * Math.cos(a), y: p.y + 95 * Math.sin(a) };
    const n = cy.add([{ data: { id: "x:copy" }, position: { ...p }, classes: "copy" }, { data: { id: "x:link", source: key, target: "x:copy" }, classes: "copy" }]).nodes(); if (calm) n.position(to); else n.animate({ position: to }, { duration: 500 });
  },
  breakCopy() { get("x:copy").addClass("problem"); get("x:link").addClass("broken"); },
  removeCopy() { cy.remove(".copy"); },
  resize: () => cy.resize(), destroy: () => cy.destroy()
};
};

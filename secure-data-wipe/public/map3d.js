"use strict";
// The 3D view of the blockchain map, drawn with three.js (MIT, see vendor/). chainmap.js has everything around it.
// Each device is a large glowing node with its certificates as small dots around it. One chain runs through all devices, in the order in
// which they first appear on the blockchain. The cubes on the chain are the real blocks, in their real order.
window.ChainMap3D = (box, { calm, onPick, onLost }) => {
const T = window.THREE, V = (x, y, z) => new T.Vector3(x, y, z), COLORS = ["#38bdf8", "#a78bfa", "#fbbf24", "#f472b6", "#2dd4bf", "#fb923c"], OK = "#4ade80", BAD = "#ff4d5e", GREY = "#7b8494", CHAIN = "#7dd3fc";
const renderer = new T.WebGLRenderer({ antialias: true });   // throws when 3D is not available
renderer.setPixelRatio(Math.min(devicePixelRatio, 2)); box.append(renderer.domElement);
const canvas = renderer.domElement, scene = new T.Scene(), camera = new T.PerspectiveCamera(45, 1, 1, 20000), world = new T.Group(), controls = new T.OrbitControls(camera, canvas);
scene.add(world); Object.assign(controls, { enableDamping: true, dampingFactor: .08, minDistance: 30, maxDistance: 6000, autoRotate: !calm, autoRotateSpeed: .45 });

// ---------- small pictures for glow, ring and labels ----------
const pictures = [], paint = (w, h, f) => { const c = document.createElement("canvas"); c.width = w; c.height = h; f(c.getContext("2d")); const t = new T.CanvasTexture(c); t.colorSpace = T.SRGBColorSpace; pictures.push(t); return t; };
const radial = stops => paint(128, 128, g => { const r = g.createRadialGradient(64, 64, 0, 64, 64, 64); stops.forEach(([p, a]) => r.addColorStop(p, `rgba(255,255,255,${a})`)); g.fillStyle = r; g.fillRect(0, 0, 128, 128); });
const GLOW = radial([[0, .9], [.18, .42], [.5, .1], [1, 0]]), DOT = radial([[0, 1], [.2, 1], [.27, .4], [.55, .1], [1, 0]]);
const RING = paint(256, 256, g => { g.strokeStyle = "#fff"; g.lineWidth = 7; g.shadowColor = "#fff"; g.shadowBlur = 14; g.beginPath(); g.arc(128, 128, 104, 0, 7); g.stroke(); });
scene.background = paint(512, 512, g => { const r = g.createRadialGradient(310, 205, 0, 310, 205, 380); r.addColorStop(0, "#0f1624"); r.addColorStop(1, "#07090e"); g.fillStyle = r; g.fillRect(0, 0, 512, 512); });
const sprite = (map, color, size, add = true, opacity = 1) => { const s = new T.Sprite(new T.SpriteMaterial({ map, color, opacity, transparent: true, depthWrite: false, ...(add ? { blending: T.AdditiveBlending } : {}) })); s.scale.setScalar(size); s.userData.o = opacity; return s; };
function label(text, color, height) {
  const font = "600 44px Segoe UI, system-ui, sans-serif", m = document.createElement("canvas").getContext("2d"); m.font = font; const w = Math.ceil(m.measureText(text).width) + 24;
  const s = sprite(paint(w, 64, g => { g.font = font; g.textBaseline = "middle"; g.shadowColor = "#05070b"; g.shadowBlur = 8; g.fillStyle = "#fff"; g.fillText(text, 12, 34); }), color, 1, false); s.scale.set(height * w / 64, height, 1); s.material.depthTest = false; s.renderOrder = 5; return s;
}
const line = (points, color, opacity) => { const l = new T.Line(new T.BufferGeometry().setFromPoints(points), new T.LineBasicMaterial({ color, transparent: true, opacity, depthWrite: false })); l.userData.o = opacity; return l; };
const scrap = o => { o.traverse(x => { if (x.geometry && x.type !== "Sprite") x.geometry.dispose(); if (x.material) { if (x.material.map && ![GLOW, DOT, RING].includes(x.material.map)) x.material.map.dispose(); x.material.dispose(); } }); o.removeFromParent(); };

// ---------- drawing ----------
let coil = false, dots = null, lines = null, nodes = new Map(), certs = [], curve = null, lights = [], shown = null, lit = null, copy = null, beam = null, flight = null;
const around = (i, n) => { const y = n === 1 ? .25 : 1 - 2 * (i + .5) / n, r = Math.sqrt(1 - y * y), a = i * 2.39996; return V(r * Math.cos(a), y, r * Math.sin(a)); };   // spreads points evenly over a ball
const node = (key, pos, r, parts, extra = {}) => { parts.forEach(p => { if (p.type !== "Line") p.position.copy(p.userData.at ? p.userData.at.clone().add(pos) : pos); world.add(p); }); const n = { key, pos, r, parts, ...extra }; nodes.set(key, n); return n; };
function draw(d) {
  removeCopy(); aim(null); [...world.children].forEach(scrap); nodes = new Map(); certs = []; lights = []; curve = dots = lines = null;
  const groups = new Map(d.devices.map(x => [x.id, []])), known = new Set(groups.keys());
  d.certificates.forEach(c => (groups.get(c.device_id) || groups.set(c.device_id, []).get(c.device_id)).push(c));
  const first = l => Math.min(...l.map(c => c.block_number ?? Infinity), Infinity);
  const list = [...groups].map(([id, l]) => ({ id, l, f: first(l), core: Math.min(24, 9 + Math.sqrt(l.length) * 1.6), R: l.length ? 30 + Math.sqrt(l.length) * 7 : 22 })).sort((a, b) => (a.f === b.f ? a.id < b.id ? -1 : 1 : a.f - b.f));
  if (!list.length) return;
  // A few devices lie side by side on a gentle wave. Many devices wind around a coil, so they stay close enough to see.
  const gaps = list.map((g, i) => i ? (list[i - 1].R + g.R) * .8 + 30 : 0), total = gaps.reduce((p, q) => p + q, 0), big = Math.max(...list.map(g => g.R)); coil = list.length > 5; let x = 0;
  const pitch = big * 2 + 30, turns = Math.max(.8, Math.sqrt(1.1 * total / (2 * Math.PI * pitch))), wide = total / (2 * Math.PI * turns), s = Math.min(1, list.length / 3);
  list.forEach((g, i) => { x += gaps[i]; const w = x / wide; g.at = coil ? V(Math.sin(w) * wide, (.5 - x / total) * turns * pitch, Math.cos(w) * wide) : V(x - total / 2, Math.sin(i * 2.1) * 52 * s, Math.cos(i * 1.7) * 70 * s); });
  const a = list[0], z = list[list.length - 1], tail = 34;
  curve = new T.CatmullRomCurve3([a.at.clone().add(V(-a.R - tail, -16, 18)), ...list.map(g => g.at), z.at.clone().add(V(z.R + tail, 16, -18))], false, "centripetal"); curve.arcLengthDivisions = 60 * (list.length + 2);
  dots = { pos: [], own: [] }; lines = { pos: [], own: [] }; const add = (to, pts, power) => { const from = to.own.length; pts.forEach(p => { to.pos.push(p.x, p.y, p.z); to.own.push(power); }); return [from, to.own.length]; };
  const steps = 48 * (list.length + 1), tube = (r, opacity) => { const m = new T.Mesh(new T.TubeGeometry(curve, steps, r, 6), new T.MeshBasicMaterial({ color: CHAIN, transparent: true, opacity, depthWrite: false, blending: T.AdditiveBlending })); m.userData.o = opacity; world.add(m); };
  tube(.45, .9); tube(1.7, .14);
  list.forEach((g, i) => {
    const color = known.has(g.id) ? COLORS[i % COLORS.length] : GREY, shell = new T.LineSegments(new T.EdgesGeometry(new T.IcosahedronGeometry(g.core, 1)), new T.LineBasicMaterial({ color, transparent: true, opacity: .75 })); shell.userData.o = .75;
    const core = new T.Mesh(new T.SphereGeometry(g.core * .9, 24, 16), new T.MeshBasicMaterial({ color: new T.Color(color).multiplyScalar(.16), transparent: true })); core.userData.o = 1;
    const ring = sprite(RING, OK, g.core * 3.5), name = label(g.id, "#e6edf7", 11); ring.visible = false; name.userData.at = V(0, -g.core - 12, 0);
    node("d:" + g.id, g.at, g.core, [shell, core, sprite(GLOW, color, g.core * 6, true, .55), name, ring], { shell, ring, reach: g.R });
    g.l.forEach((c, k) => { const p = around(k, g.l.length).multiplyScalar(g.R * (.88 + .12 * ((k * 7) % 5) / 4)).add(g.at);
      certs.push(node("c:" + c.id, p, 4, [], { id: c.id, dev: "d:" + c.device_id, block: c.block_number == null ? null : "b:" + c.block_number, color, power: c.anchor_status === "anchored" ? 1 : .4, line: add(lines, [g.at, p], .5), dot: add(dots, [p], 1) })); });
  });
  // the blocks sit on the chain between the devices, never inside a device
  const blocks = [...new Set(d.certificates.map(c => c.block_number).filter(b => b != null))].sort((p, q) => p - q), free = [];
  for (let i = 0; i <= 600; i++) { const p = curve.getPointAt(i / 600); if (list.every(g => p.distanceTo(g.at) > g.core * 1.5 + 5)) free.push(p); }
  const side = Math.max(2, Math.min(6, 260 / Math.max(blocks.length, 1) + 2)), cube = new T.EdgesGeometry(new T.BoxGeometry(side, side, side)), corners = cube.attributes.position;
  blocks.forEach((b, i) => { const p = free[Math.floor((i + .5) * free.length / blocks.length)] || a.at, pts = Array.from({ length: corners.count }, (_, k) => V(0, 0, 0).fromBufferAttribute(corners, k).applyAxisAngle(V(0, 1, 0), .6 + i).applyAxisAngle(V(1, 0, 0), .5).add(p));
    node("b:" + b, p.clone(), side * .8, [], { color: "#a5e0ff", power: Math.min(1, 24 / blocks.length), line: add(lines, pts, .8), dot: add(dots, [p], .2) }); }); cube.dispose();
  // All certificates and blocks are one set of dots and one set of lines. Their light is added up, so black means hidden.
  const shape = o => { const g = new T.BufferGeometry(); g.setAttribute("position", new T.Float32BufferAttribute(o.pos, 3)); g.setAttribute("color", o.color = new T.Float32BufferAttribute(new Float32Array(o.pos.length), 3)); return g; }, light = { vertexColors: true, transparent: true, depthWrite: false, blending: T.AdditiveBlending };
  world.add(new T.Points(shape(dots), new T.PointsMaterial({ ...light, map: DOT, size: 19 / Math.tan(camera.fov * Math.PI / 360) })), new T.LineSegments(shape(lines), new T.LineBasicMaterial(light)));
  if (!calm) for (let i = 0; i < 6; i++) { const s = sprite(DOT, "#e0f7ff", 7, true, .8); s.userData.t = i / 6; lights.push(s); world.add(s); }
  looks(); fit(true); controls.autoRotateSpeed = .45;
}
const tint = new T.Color();
// one place decides what is visible and how bright
function looks() {
  const blocks = shown && new Set(certs.filter(c => shown.has(c.id)).map(c => c.block));
  nodes.forEach(n => { n.on = n.key[0] === "d" || !shown || (n.key[0] === "c" ? shown.has(n.id) : blocks.has(n.key)); const f = lit && !lit.has(n.key) ? .1 : 1;
    n.parts.forEach(p => { p.visible = n.on && !(p === n.ring && !n.online); p.material.opacity = p.userData.o * f; });
    if (n.dot) [[dots, n.dot], [lines, n.line]].forEach(([o, [from, to]]) => { for (let i = from; i < to; i++) { tint.set(n.color).multiplyScalar(n.on ? f * n.power * o.own[i] : 0); o.color.setXYZ(i, tint.r, tint.g, tint.b); } }); });
  if (dots) dots.color.needsUpdate = lines.color.needsUpdate = true;
}

// ---------- camera ----------
// The panels lie over the drawing, so the middle of the picture is the middle of the free part.
function resize() {
  const w = box.clientWidth || 1, h = box.clientHeight || 1, over = w > 760, l = over ? 280 : 0, b = over ? 110 : 0; renderer.setSize(w, h, false);
  camera.aspect = w / h; camera.setViewOffset(w, h, -l / 2, b / 2 - (over ? 12 : 0), w, h); camera.userData = { w: Math.max(80, w - l - 40), h: Math.max(80, h - b - 60), H: h }; camera.updateProjectionMatrix();
}
function show(l, now) {   // moves back, in the direction we already look from, until all these items are in the free part of the picture
  if (!l.length) return; const lo = V(Infinity, Infinity, Infinity), hi = lo.clone().negate(); l.forEach(n => { lo.min(n.pos); hi.max(n.pos); }); const mid = lo.add(hi).multiplyScalar(.5), u = camera.userData;
  const dir = camera.position.clone().sub(controls.target); if (dir.length() < 1 || now) dir.set(.32, .3, 1); dir.normalize();
  const right = V(0, 1, 0).cross(dir).normalize(), up = dir.clone().cross(right), k = u.H / 2 / Math.tan(camera.fov * Math.PI / 360); let far = 70;
  l.forEach(n => { const p = n.pos.clone().sub(mid), pad = n.r + (n.key && n.key[0] === "d" ? 14 : 6), z = p.dot(dir); far = Math.max(far, z + k * (Math.abs(p.dot(right)) + pad) / (u.w / 2), z + k * (Math.abs(p.dot(up)) + pad) / (u.h / 2)); });
  const to = mid.clone().add(dir.multiplyScalar(far));
  if (now || calm) { controls.target.copy(mid); camera.position.copy(to); flight = null; } else flight = { t: 0, a: camera.position.clone(), b: to, c: controls.target.clone(), d: mid };
}
const fit = now => show([...nodes.values()].filter(n => n.on !== false), now), frame = l => show(l);

// ---------- choosing with the mouse or a finger: the nearest visible item under the pointer ----------
const p3 = V(0, 0, 0);
function at(e) {
  const r = canvas.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top, scale = camera.userData.H / 2 / Math.tan(camera.fov * Math.PI / 360); let best = null, score = Infinity;
  nodes.forEach(n => { if (!n.on) return; const away = camera.position.distanceTo(n.pos); p3.copy(n.pos).project(camera); if (p3.z > 1) return;
    const px = Math.hypot((p3.x + 1) / 2 * r.width - mx, (1 - p3.y) / 2 * r.height - my), size = Math.max(n.r * scale / away, e.pointerType === "touch" ? 20 : 9); if (px > size) return;
    const s = px / size + away / 1e5 + (n.key[0] === "d" ? .5 : 0); if (s < score) { score = s; best = n; } });
  return best;
}
let down = null; const press = e => { down = [e.clientX, e.clientY]; flight = null; };
canvas.addEventListener("pointerdown", press); canvas.addEventListener("wheel", () => { flight = null; }, { passive: true });
canvas.addEventListener("pointermove", e => { if (!e.buttons) canvas.style.cursor = at(e) ? "pointer" : "grab"; });
canvas.addEventListener("click", e => { if (!down || Math.hypot(e.clientX - down[0], e.clientY - down[1]) > 6) return; const n = at(e); onPick(n ? n.key : null); if (n) frame(near(n)); });
canvas.addEventListener("webglcontextlost", e => { e.preventDefault(); if (!gone) onLost(); });
const near = n => n.key[0] === "d" ? [n, ...certs.filter(c => c.on && c.dev === n.key)] : n.key[0] === "c" ? [n, nodes.get(n.block), nodes.get(n.dev)].filter(Boolean) : [n, ...certs.filter(c => c.on && c.block === n.key)];

// ---------- the chosen item, with a line from a certificate to its block ----------
const arc = (a, b) => { const m = a.clone().add(b).multiplyScalar(.5); m.y += a.distanceTo(b) * .22; return new T.QuadraticBezierCurve3(a, m, b).getPoints(40); };
function aim(key) {
  if (beam) { scrap(beam); beam = null; } const n = key && nodes.get(key); if (!n) return;
  beam = new T.Group(); const halo = sprite(RING, "#ffffff", n.r * (n.key[0] === "d" ? 4.3 : 4.2)); halo.position.copy(n.pos); beam.add(halo);
  (n.key[0] === "c" ? [[n, nodes.get(n.block)]] : n.key[0] === "b" ? certs.filter(c => c.block === key).map(c => [c, n]) : []).forEach(([a, b]) => { if (a && b) beam.add(line(arc(a.pos, b.pos), "#ffffff", .75)); }); scene.add(beam);
}
function removeCopy() { if (copy) scrap(copy.group); copy = null; }

// ---------- the loop ----------
let gone = false, last = performance.now(), raf = 0;
function tick(t) {
  if (gone) return; raf = requestAnimationFrame(tick); const dt = Math.min(.05, (t - last) / 1000); last = t;
  if (flight) { flight.t = Math.min(1, flight.t + dt / .9); const k = 1 - Math.pow(1 - flight.t, 3); camera.position.lerpVectors(flight.a, flight.b, k); controls.target.lerpVectors(flight.c, flight.d, k); if (flight.t === 1) flight = null; }
  if (!coil) { const a = controls.getAzimuthalAngle(); if (Math.abs(a) > .7) controls.autoRotateSpeed = Math.sign(a) * .45; }   // a short chain swings, so it is never seen from its end
  controls.enabled = !flight; if (!flight) controls.update(dt); else camera.lookAt(controls.target);
  if (!calm) { nodes.forEach(n => { if (n.shell) n.shell.rotation.y += dt * .25; });
    if (curve) lights.forEach(s => { s.userData.t = (s.userData.t + dt * .035) % 1; curve.getPointAt(s.userData.t, s.position); s.material.opacity = lit ? .1 : .8 * Math.min(1, 12 * Math.min(s.userData.t, 1 - s.userData.t)); }); }
  if (copy && copy.t < 1) { copy.t = calm ? 1 : Math.min(1, copy.t + dt * 2); copy.dot.position.lerpVectors(copy.a, copy.b, copy.t); copy.name.position.copy(copy.dot.position).add(V(0, copy.up, 0)); }
  renderer.render(scene, camera);
}
resize(); raf = requestAnimationFrame(tick);

return {
  draw, fit: () => fit(), resize, select: aim, removeCopy,
  status(online) { nodes.forEach(n => { if (n.ring) n.online = online.has(n.key.slice(2)); }); looks(); },
  mark(id, s) { const n = nodes.get("c:" + id); if (!n) return; n.state = s; n.base = n.base || n.color; n.color = s === "problem" ? BAD : n.base;
    if (s && !n.parts.length) { const m = sprite(RING, OK, 14, true, .9); m.position.copy(n.pos); n.parts.push(m); world.add(m); } n.parts.forEach(m => { m.material.color.set(s === "problem" ? BAD : OK); m.userData.o = s ? .9 : 0; }); looks(); },
  highlight(keys) { lit = keys; looks(); }, filter(ids) { shown = ids; looks(); },
  focus: keys => frame([...keys].map(k => nodes.get(k)).filter(n => n && n.on).flatMap((n, i, l) => l.length === 1 ? near(n) : [n])),
  moveLabel: () => controls.autoRotate ? "Stop turning" : "Turn slowly", move() { controls.autoRotate = !controls.autoRotate; },
  addCopy(key) {
    removeCopy(); const n = nodes.get(key), hub = nodes.get(n.dev), out = n.pos.clone().sub(hub.pos).normalize().multiplyScalar(28), g = new T.Group();
    const dot = sprite(DOT, "#ffffff", 14), name = label("Changed copy", "#ffb4bb", 6), l = line([n.pos, n.pos], "#ffffff", .8); g.add(dot, name, l); scene.add(g); copy = { group: g, dot, name, line: l, a: n.pos.clone(), b: n.pos.clone().add(out), t: 0, up: out.y < 0 ? -9 : 9 };
    l.geometry.setFromPoints([copy.a, copy.b]); dot.position.copy(copy.a); name.position.copy(copy.a);
    frame([...near(n), { pos: copy.b, r: 14 }]);
  },
  breakCopy() {   // the copy turns red and its line is cut in the middle
    if (!copy) return; const { a, b, group } = copy, at = k => a.clone().lerp(b, k); copy.dot.material.color.set(BAD); copy.line.visible = false;
    group.add(line([a, at(.36)], BAD, .95), line([at(.64), b], BAD, .95)); const x = label("✕", BAD, 9); x.position.copy(at(.5)); group.add(x);
  },
  destroy() { gone = true; cancelAnimationFrame(raf); controls.dispose(); removeCopy(); aim(null); [...world.children].forEach(scrap); pictures.forEach(p => p.dispose()); renderer.dispose(); renderer.forceContextLoss(); canvas.remove(); },
  // for the browser checks
  at: key => { const n = nodes.get(key), r = canvas.getBoundingClientRect(); if (!n) return null; camera.updateMatrixWorld(); p3.copy(n.pos).project(camera); return { x: r.left + (p3.x + 1) / 2 * r.width, y: r.top + (1 - p3.y) / 2 * r.height, on: n.on, state: n.state || "", online: !!n.online }; }, keys: () => [...nodes.keys()]
};
};

"use strict";
// The 3D view of the blockchain map, drawn with three.js (MIT, see vendor/). chainmap.js has everything around it.
// It looks like a solid model. Each device is a small laptop or desktop computer with its certificates as balls around it. One rod, the chain, runs
// through all devices, in the order in which they first appear on the blockchain. The numbered cubes on it are the real blocks, in order.
window.ChainMap3D = (box, { calm, onPick, onLost }) => {
const T = window.THREE, V = (x, y, z) => new T.Vector3(x, y, z), COLORS = ["#5f86a3", "#c9a24d", "#7c9468", "#a9805f", "#8a7f9b", "#8fa3a0"], BACK = "#161719", BONE = "#dcd7ca", OK = "#6faa6b", BAD = "#d8432f", GREY = "#77767a";
const renderer = new T.WebGLRenderer({ antialias: true });   // throws when 3D is not available
renderer.setPixelRatio(Math.min(devicePixelRatio, 2)); box.append(renderer.domElement);
const canvas = renderer.domElement, scene = new T.Scene(), camera = new T.PerspectiveCamera(45, 1, 1, 20000), world = new T.Group(), controls = new T.OrbitControls(camera, canvas);
const sun = new T.DirectionalLight("#fff6e8", 2.3); sun.position.set(-.5, .9, .6); camera.add(sun); scene.add(world, camera, new T.HemisphereLight("#e8ecf2", "#4a4640", 1.5)); scene.background = new T.Color(BACK); scene.fog = new T.Fog(BACK, 1, 2);
const TURN = .25; Object.assign(controls, { enableDamping: true, dampingFactor: .08, minDistance: 30, maxDistance: 6000, autoRotate: !calm, autoRotateSpeed: TURN });

// ---------- rings and labels ----------
const pictures = [], paint = (w, h, f) => { const c = document.createElement("canvas"); c.width = w; c.height = h; f(c.getContext("2d")); const t = new T.CanvasTexture(c); t.colorSpace = T.SRGBColorSpace; pictures.push(t); return t; };
const RING = paint(256, 256, g => { g.strokeStyle = "#fff"; g.lineWidth = 6; g.beginPath(); g.arc(128, 128, 104, 0, 7); g.stroke(); });
const sprite = (map, color, size, opacity = 1) => { const s = new T.Sprite(new T.SpriteMaterial({ map, color, opacity, transparent: true, depthWrite: false, fog: false })); s.scale.setScalar(size); s.userData.o = opacity; return s; };
const matte = color => new T.MeshLambertMaterial({ color, transparent: true }), ball = (r, color) => { const m = new T.Mesh(new T.SphereGeometry(r, 40, 28), matte(color)); m.userData.o = 1; return m; };
function label(text, color, height) {
  const font = "500 44px Segoe UI, system-ui, sans-serif", m = document.createElement("canvas").getContext("2d"); m.font = font; const w = Math.ceil(m.measureText(text).width) + 24;
  const s = sprite(paint(w, 64, g => { g.font = font; g.textBaseline = "middle"; g.fillStyle = "#fff"; g.fillText(text, 12, 34); }), color, 1); s.scale.set(height * w / 64, height, 1); s.material.depthTest = false; s.renderOrder = 5; return s;
}
const line = (points, color, opacity) => { const l = new T.Line(new T.BufferGeometry().setFromPoints(points), new T.LineBasicMaterial({ color, transparent: true, opacity, depthWrite: false })); l.userData.o = opacity; return l; };
const scrap = o => { o.traverse(x => { if (x.geometry && x.type !== "Sprite") x.geometry.dispose(); if (x.material) { if (x.material.map && x.material.map !== RING) x.material.map.dispose(); x.material.dispose(); } if (x.isInstancedMesh) x.dispose(); }); o.removeFromParent(); };

// ---------- the computers, about r in size, with the front towards +z ----------
// The website does not store a device type, so the model and the ID decide: a desktop when they say so, otherwise a laptop.
const isDesktop = d => /desktop|tower|all-in-one|workstation|optiplex|prodesk|elitedesk|thinkcentre|imac|mac ?(mini|pro|studio)|server/i.test(d.model || "") || /^(pc|desk|desktop|ws|srv|server)[-_ ]?/i.test(d.id) && !/laptop|book/i.test(d.model || "");
function plate(w, h, deep, round, color, x = 0, y = 0, z = 0) {   // a board with round corners, w wide and h high
  const a = w / 2, b = h / 2, c = Math.min(round, a, b), k = new T.Shape(); k.moveTo(-a + c, -b); k.lineTo(a - c, -b); k.quadraticCurveTo(a, -b, a, -b + c); k.lineTo(a, b - c); k.quadraticCurveTo(a, b, a - c, b); k.lineTo(-a + c, b); k.quadraticCurveTo(-a, b, -a, b - c); k.lineTo(-a, -b + c); k.quadraticCurveTo(-a, -b, -a + c, -b);
  const m = new T.Mesh(new T.ExtrudeGeometry(k, { depth: deep, bevelEnabled: false, curveSegments: 6 }), matte(color)); m.position.set(x, y, z); m.userData.o = 1; return m;
}
function computer(r, color, desktop) {
  const g = new T.Group(), dark = "#222428", key = new T.Color(color).multiplyScalar(.42), glass = (w, h, z) => { const m = plate(w, h, .02 * r, .04 * r, dark, 0, 0, z); m.material.dispose(); m.material = new T.MeshBasicMaterial({ color: dark, transparent: true }); g.userData.screen = m; return m; };
  if (desktop) {
    const front = new T.Group(); front.add(plate(1.9 * r, 1.2 * r, .12 * r, .08 * r, color), glass(1.72 * r, 1.02 * r, .12 * r)); front.position.set(-.35 * r, .3 * r, 0);
    const foot = plate(.8 * r, .5 * r, .06 * r, .1 * r, color); foot.rotation.x = -Math.PI / 2; foot.position.set(-.35 * r, -.78 * r, .1 * r);
    g.add(front, plate(.18 * r, .5 * r, .08 * r, .01, color, -.35 * r, -.52 * r, -.02 * r), foot, plate(.55 * r, 1.45 * r, 1.1 * r, .06 * r, color, 1.05 * r, -.05 * r, -.55 * r));
    g.add(plate(.36 * r, .05 * r, .02 * r, .02 * r, key, 1.05 * r, .45 * r, .55 * r), plate(.36 * r, .05 * r, .02 * r, .02 * r, key, 1.05 * r, .32 * r, .55 * r), plate(.1 * r, .1 * r, .02 * r, .05 * r, BONE, 1.05 * r, .1 * r, .55 * r));
  } else {
    const flat = (w, d, high, y, z, c) => { const m = plate(w, d, high, .08 * r, c); m.rotation.x = -Math.PI / 2; m.position.set(0, y, z); return m; };
    g.add(flat(2.3 * r, 1.5 * r, .11 * r, -.5 * r, .5 * r, color), flat(2 * r, .72 * r, .015 * r, -.39 * r, .3 * r, key), flat(.66 * r, .4 * r, .015 * r, -.39 * r, .96 * r, key));
    const lid = new T.Group(); [plate(2.3 * r, 1.5 * r, .08 * r, .08 * r, color), glass(2.1 * r, 1.3 * r, .08 * r)].forEach(m => { m.position.y = .75 * r; lid.add(m); }); lid.position.set(0, -.42 * r, -.25 * r); lid.rotation.x = -.26; g.add(lid);
    g.children.forEach(m => { m.position.y += .45 * r; m.position.z -= .5 * r; });   // the keyboard is in the middle, where the chain arrives
  }
  return g;
}

// ---------- drawing ----------
let coil = false, balls = null, cubes = null, sticks = null, nodes = new Map(), certs = [], curve = null, shown = null, lit = null, copy = null, beam = null, flight = null;
const around = (i, n) => { const y = n === 1 ? .25 : 1 - 2 * (i + .5) / n, r = Math.sqrt(1 - y * y), a = i * 2.39996; return V(r * Math.cos(a), y, r * Math.sin(a)); };   // spreads points over a ball
const mix = text => { let h = 7; for (const c of text) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0; return h / 4294967296; };   // the same number between 0 and 1 for the same text
const node = (key, pos, r, parts, extra = {}) => { parts.forEach(p => { if (p.type !== "Line") p.position.copy(p.userData.at ? p.userData.at.clone().add(pos) : pos); world.add(p); }); const n = { key, pos, r, parts, ...extra }; nodes.set(key, n); return n; };
function draw(d) {
  removeCopy(); aim(null); [...world.children].forEach(scrap); nodes = new Map(); certs = []; curve = balls = cubes = sticks = null;
  const groups = new Map(d.devices.map(x => [x.id, []])), known = new Map(d.devices.map(x => [x.id, x]));
  d.certificates.forEach(c => (groups.get(c.device_id) || groups.set(c.device_id, []).get(c.device_id)).push(c));
  const first = l => Math.min(...l.map(c => c.block_number ?? Infinity), Infinity);
  const list = [...groups].map(([id, l]) => ({ id, l, f: first(l), core: Math.min(28, 12 + Math.sqrt(l.length) * 1.6), R: l.length ? 36 + Math.sqrt(l.length) * 7 : 22 })).sort((a, b) => (a.f === b.f ? a.id < b.id ? -1 : 1 : a.f - b.f));
  if (!list.length) return;
  // A few devices lie side by side on a gentle wave. Many devices wind around a coil, so they stay close enough to see.
  const gaps = list.map((g, i) => i ? (list[i - 1].R + g.R) * .8 + 30 : 0), total = gaps.reduce((p, q) => p + q, 0), big = Math.max(...list.map(g => g.R)); coil = list.length > 5; let x = 0;
  const pitch = big * 2 + 30, turns = Math.max(.8, Math.sqrt(1.1 * total / (2 * Math.PI * pitch))), wide = total / (2 * Math.PI * turns), s = Math.min(1, list.length / 3);
  list.forEach((g, i) => { x += gaps[i]; const w = x / wide; g.at = coil ? V(Math.sin(w) * wide, (.5 - x / total) * turns * pitch, Math.cos(w) * wide) : V(x - total / 2, Math.sin(i * 2.1) * 52 * s, Math.cos(i * 1.7) * 70 * s); });
  const a = list[0], z = list[list.length - 1], tail = 34;
  curve = new T.CatmullRomCurve3([a.at.clone().add(V(-a.R - tail, -16, 18)), ...list.map(g => g.at), z.at.clone().add(V(z.R + tail, 16, -18))], false, "centripetal"); curve.arcLengthDivisions = 60 * (list.length + 2);
  // the chain is a rod that plugs into the sides of each computer, so it never runs through a screen
  list.forEach(g => { g.desktop = isDesktop(known.get(g.id) || { id: g.id }); g.turn = coil ? Math.atan2(g.at.x, g.at.z) : 0; });
  const plug = (g, side) => g && V(side * g.core * (g.desktop ? 1.28 : 1.12), 0, 0).applyAxisAngle(V(0, 1, 0), g.turn).add(g.at), n = 60 * (list.length + 1), runs = [[]];
  for (let i = 0, was = true; i <= n; i++) { const p = curve.getPointAt(i / n), free = list.every(g => p.distanceTo(g.at) > g.core * 1.6); if (free) runs[runs.length - 1].push(p); else if (was) runs.push([]); was = free; }
  runs.forEach((run, i) => { const pts = [plug(list[i - 1], 1), ...run, plug(list[i], -1)].filter(Boolean); if (pts.length < 2) return; const rod = new T.Mesh(new T.TubeGeometry(new T.CatmullRomCurve3(pts, false, "centripetal"), pts.length * 2, .8, 8), matte("#8f8d86")); rod.userData.o = 1; world.add(rod); });
  const many = (shape, n) => { const m = new T.InstancedMesh(shape, new T.MeshLambertMaterial(), Math.max(1, n)); m.count = n; m.frustumCulled = false; world.add(m); return m; }, points = [];
  list.forEach((g, i) => {
    const color = known.has(g.id) ? COLORS[i % COLORS.length] : GREY, name = label(g.id, "#e9e6de", 10); name.userData.at = V(0, -g.core * 1.1 - 12, 0);
    const body = computer(g.core, color, g.desktop); body.rotation.y = g.turn;
    node("d:" + g.id, g.at, g.core, [body, name], { name, screen: body.userData.screen });
    g.l.forEach((c, k) => { const p = around(k, g.l.length).add(V(mix(c.id) - .5, mix(c.id + "y") - .5, mix(c.id + "z") - .5).multiplyScalar(.5)).normalize().multiplyScalar(g.R * (.72 + .5 * mix(c.id + "r"))).add(g.at);
      points.push(g.at, p); certs.push(node("c:" + c.id, p, c.anchor_status === "anchored" ? 3 : 1.8, [], { i: certs.length, id: c.id, dev: "d:" + c.device_id, block: c.block_number == null ? null : "b:" + c.block_number, color })); });
  });
  // the blocks sit on the chain between the devices, never inside a device
  const blocks = [...new Set(d.certificates.map(c => c.block_number).filter(b => b != null))].sort((p, q) => p - q), free = [];
  for (let i = 0; i <= 600; i++) { const p = curve.getPointAt(i / 600); if (list.every(g => p.distanceTo(g.at) > g.core * 1.6 + 6)) free.push(p); }
  const side = Math.max(2, Math.min(6.5, 260 / Math.max(blocks.length, 1) + 2)); cubes = many(new T.BoxGeometry(1, 1, 1), blocks.length);
  blocks.forEach((b, i) => { const p = free[Math.floor((i + .5) * free.length / blocks.length)] || a.at, parts = []; if (blocks.length <= 40) { const n = label(String(b), "#b4b2aa", 8); n.userData.at = V(0, side + 4, 0); parts.push(n); } node("b:" + b, p.clone(), side * .8, parts, { i, side, color: BONE }); });
  balls = many(new T.SphereGeometry(1, 20, 14), certs.length);
  const g = new T.BufferGeometry().setFromPoints(points); g.setAttribute("color", new T.Float32BufferAttribute(new Float32Array(points.length * 4), 4)); sticks = new T.LineSegments(g, new T.LineBasicMaterial({ vertexColors: true, transparent: true, depthWrite: false })); world.add(sticks);
  looks(); fit(true); controls.autoRotateSpeed = TURN;
}
const tint = new T.Color(), back = new T.Color(BACK), spot = new T.Object3D();
// one place decides what is visible and how bright
function looks() {
  const blocks = shown && new Set(certs.filter(c => shown.has(c.id)).map(c => c.block));
  nodes.forEach(n => { n.on = n.key[0] === "d" || !shown || (n.key[0] === "c" ? shown.has(n.id) : blocks.has(n.key)); const f = lit && !lit.has(n.key) ? .1 : 1;
    n.parts.forEach(p => { p.visible = n.on; p.traverse(m => { if (m.material) m.material.opacity = m.userData.o * f; }); });
    if (n.screen) { n.screen.material.color.set(n.online ? "#cfdccb" : "#222428"); n.name.material.color.set(n.online ? "#8cc987" : "#e9e6de"); }   // online: the screen is lit and the name is green
    if (n.i === undefined) return; const cube = n.key[0] === "b", m = cube ? cubes : balls; tint.set(n.color).lerp(back, 1 - Math.max(f, .15));
    spot.position.copy(n.pos); spot.rotation.set(0, cube ? .5 + mix(n.key) : 0, 0); spot.scale.setScalar(n.on ? (cube ? n.side : n.r) : 0); spot.updateMatrix(); m.setMatrixAt(n.i, spot.matrix); m.setColorAt(n.i, tint);
    if (!cube) for (let i = n.i * 2; i < n.i * 2 + 2; i++) sticks.geometry.attributes.color.setXYZW(i, tint.r, tint.g, tint.b, n.on ? .6 * f : 0); });
  if (sticks) { sticks.geometry.attributes.color.needsUpdate = true; [balls, cubes].forEach(m => { m.instanceMatrix.needsUpdate = true; if (m.instanceColor) m.instanceColor.needsUpdate = true; }); }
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
  const right = V(0, 1, 0).cross(dir).normalize(), up = dir.clone().cross(right), k = u.H / 2 / Math.tan(camera.fov * Math.PI / 360); let far = 130;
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
  beam = new T.Group(); const halo = sprite(RING, "#ffffff", n.key[0] === "d" ? n.r * 4.7 : n.r * 2.46 + 9); halo.position.copy(n.pos); beam.add(halo);
  (n.key[0] === "c" ? [[n, nodes.get(n.block)]] : n.key[0] === "b" ? certs.filter(c => c.block === key).map(c => [c, n]) : []).forEach(([a, b]) => { if (a && b) beam.add(line(arc(a.pos, b.pos), "#ffffff", .6)); }); scene.add(beam);
}
function removeCopy() { if (copy) scrap(copy.group); copy = null; }

// ---------- the loop ----------
let gone = false, last = performance.now(), raf = 0;
function tick(t) {
  if (gone) return; raf = requestAnimationFrame(tick); const real = Math.min(.5, (t - last) / 1000), dt = Math.min(.05, real); last = t;
  if (flight) { flight.t = Math.min(1, flight.t + real / .9); const k = 1 - Math.pow(1 - flight.t, 3); camera.position.lerpVectors(flight.a, flight.b, k); controls.target.lerpVectors(flight.c, flight.d, k); if (flight.t === 1) flight = null; }
  if (!coil) { const a = controls.getAzimuthalAngle(); if (Math.abs(a) > .7) controls.autoRotateSpeed = Math.sign(a) * TURN; }   // a short chain swings, so it is never seen from its end
  controls.enabled = !flight; if (!flight) controls.update(dt); else camera.lookAt(controls.target);
  if (copy && copy.t < 1) { copy.t = calm ? 1 : Math.min(1, copy.t + real * 2); copy.dot.position.lerpVectors(copy.a, copy.b, copy.t); copy.name.position.copy(copy.dot.position).add(V(0, copy.up, 0)); }
  const away = camera.position.distanceTo(controls.target); scene.fog.near = away * .9; scene.fog.far = away * 3; renderer.render(scene, camera);
}
resize(); raf = requestAnimationFrame(tick);

return {
  draw, fit: () => fit(), resize, select: aim, removeCopy,
  status(online) { nodes.forEach(n => { if (n.screen) n.online = online.has(n.key.slice(2)); }); looks(); },
  mark(id, s) { const n = nodes.get("c:" + id); if (!n) return; n.state = s; n.base = n.base || n.color; n.color = s === "problem" ? BAD : n.base;
    if (s && !n.parts.length) { const m = sprite(RING, OK, 13); m.position.copy(n.pos); n.parts.push(m); world.add(m); } n.parts.forEach(m => { m.material.color.set(s === "problem" ? BAD : OK); m.userData.o = s ? 1 : 0; }); looks(); },
  highlight(keys) { lit = keys; looks(); }, filter(ids) { shown = ids; looks(); },
  focus: keys => frame([...keys].map(k => nodes.get(k)).filter(n => n && n.on).flatMap((n, i, l) => l.length === 1 ? near(n) : [n])),
  moveLabel: () => controls.autoRotate ? "Stop turning" : "Turn slowly", move() { controls.autoRotate = !controls.autoRotate; },
  addCopy(key) {
    removeCopy(); const n = nodes.get(key), hub = nodes.get(n.dev), out = n.pos.clone().sub(hub.pos).normalize().multiplyScalar(28), g = new T.Group();
    const dot = ball(3, BONE), name = label("Changed copy", "#e9e6de", 6), l = line([n.pos, n.pos], "#ffffff", .8); g.add(dot, name, l); scene.add(g); copy = { group: g, dot, name, line: l, a: n.pos.clone(), b: n.pos.clone().add(out), t: 0, up: out.y < 0 ? -9 : 9 };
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

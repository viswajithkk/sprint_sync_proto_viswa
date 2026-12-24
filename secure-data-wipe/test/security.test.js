// Security regression tests. Each run starts its own server on a spare port with a temporary database and no blockchain.
const test = require("node:test"), assert = require("node:assert/strict");
const crypto = require("crypto"), fs = require("fs"), net = require("net"), os = require("os"), path = require("path"), { spawn } = require("child_process");
const cert = require("../server/certificate");
const ROOT = path.join(__dirname, ".."), sha = v => crypto.createHash("sha256").update(v).digest("hex");
const freePort = () => new Promise(r => { const s = net.createServer().listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => r(port)); }); });

async function startServer(t, env = {}, dir = fs.mkdtempSync(path.join(os.tmpdir(), "sdw-test-"))) {
  const port = await freePort(), base = `http://127.0.0.1:${port}`;
  const p = spawn(process.execPath, ["server/index.js"], { cwd: ROOT, env: { PATH: process.env.PATH, PORT: port, DATA_DIR: dir, WIPE_ROOT: path.join(dir, "wz"), RPC_URL: "http://127.0.0.1:1", TRUST_PROXY: "1",
    ADMIN_PASSWORD: "", TECH_PASSWORD: "", AUDITOR_PASSWORD: "", JWT_SECRET: "", ...env } });
  let log = ""; p.stdout.on("data", d => log += d); p.stderr.on("data", d => log += d);
  const exited = new Promise(r => p.on("exit", r));
  t.after(async () => { p.kill(); await exited; });
  for (let i = 0; i < 300 && !log.includes("listening on"); i++) { if (p.exitCode !== null) break; await new Promise(r => setTimeout(r, 100)); }
  const api = async (url, { method, body, token, ip } = {}) => {
    const r = await fetch(base + url, { method: method || (body ? "POST" : "GET"), headers: { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}), ...(ip ? { "X-Forwarded-For": ip } : {}) }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, data: await r.json() };
  };
  const raw = (url, body) => fetch(base + url, { method: "POST", headers: { "Content-Type": "application/json" }, body });
  const login = async (username, password, ip) => (await api("/api/auth/login", { body: { username, password }, ip })).data.token;
  return { api, raw, login, base, get: url => fetch(base + url), dir, exitCode: () => p.exitCode, log: () => log, stop: async () => { p.kill(); await exited; } };
}
const PW = { ADMIN_PASSWORD: "correct-horse-1", TECH_PASSWORD: "correct-horse-2", AUDITOR_PASSWORD: "correct-horse-3" };
function makeCert(sizes, extra = {}) {
  const files = sizes.map(n => ({ path: "C:\\x", original_size: n, original_sha256: sha("x"), status: "verified", passes: [{ pass: 1, pattern: "00", bytes_written: n, verification: "passed", sha256_of_pass_data: n <= 4096 ? sha(Buffer.alloc(n)) : sha("wrong") }] }));
  const c = { certificate_id: crypto.randomUUID(), operator_id: "someone-else", hostname: "PC", target: "C:\\x", target_type: "directory", file_count: files.length, total_bytes: sizes.reduce((a, b) => a + b, 0), algorithm: cert.METHODS.NIST_CLEAR_1PASS.algorithm,
    started_at: "2026-01-01T00:00:00Z", completed_at: "2026-01-01T00:00:00Z", status: "SUCCESS", verification: "ALL_PASSES_VERIFIED", files, tool: { name: "test" }, ...extra };
  c.certificate_hash = cert.hashOf(c); return c;
}

test("first start generates random passwords that must be changed", async t => {
  const s = await startServer(t);
  assert.equal(await s.login("admin", "Admin@12345"), undefined);
  const temp = s.log().match(/^ {2}admin\s+(\S+)$/m)[1], token = await s.login("admin", temp);
  assert.ok(token);
  assert.equal((await s.api("/api/users", { token })).status, 403);
  assert.equal((await s.api("/api/auth/change-password", { token, body: { current: temp, next: "Admin@12345" } })).status, 400);
  const r = await s.api("/api/auth/change-password", { token, body: { current: temp, next: "a-new-password" } });
  assert.equal((await s.api("/api/users", { token: r.data.token })).status, 200);
});
test("published default passwords are refused in the settings and flagged in old databases", async t => {
  const s = await startServer(t, { ...PW, ADMIN_PASSWORD: "Admin@12345" });
  assert.equal(s.exitCode(), 1);
  const a = await startServer(t, PW); await a.stop();
  const D = require("better-sqlite3"), db = new D(path.join(a.dir, "securedatawipe.db"));
  db.prepare("UPDATE users SET password_hash=? WHERE username='admin'").run(require("bcryptjs").hashSync("Admin@12345", 4));
  db.prepare("DELETE FROM meta WHERE k='published_pw_checked'").run(); db.close();
  const b = await startServer(t, PW, a.dir), token = await b.login("admin", "Admin@12345");
  assert.equal((await b.api("/api/users", { token })).status, 403);
  assert.equal((await b.api("/api/devices", { token: await b.login("tech", PW.TECH_PASSWORD) })).status, 200);
});
test("login limit ignores URL spelling and is separate for each visitor behind the proxy", async t => {
  const s = await startServer(t, PW), bad = { username: "nobody", password: "x" }, urls = ["/api/auth/login", "/api/auth/Login", "/API/auth/login/", "/api/auth/login/"];
  const codes = []; for (let i = 0; i < 21; i++) codes.push((await s.api(urls[i % 4], { body: bad, ip: "203.0.113.1" })).status);
  assert.deepEqual(codes, [...Array(20).fill(401), 429]);
  assert.ok(await s.login("admin", PW.ADMIN_PASSWORD, "203.0.113.2"));
});
test("a password change or reset ends the other sessions", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), a = await s.login("tech", PW.TECH_PASSWORD), b = await s.login("tech", PW.TECH_PASSWORD);
  const r = await s.api("/api/auth/change-password", { token: a, body: { current: PW.TECH_PASSWORD, next: "another-pass-1" } });
  assert.equal((await s.api("/api/devices", { token: a })).status, 401);
  assert.equal((await s.api("/api/devices", { token: b })).status, 401);
  assert.equal((await s.api("/api/devices", { token: r.data.token })).status, 200);
  await s.api("/api/users/2", { method: "PATCH", token: admin, body: { password: "another-pass-2" } });
  assert.equal((await s.api("/api/devices", { token: r.data.token })).status, 401);
});
test("certificates need an enrolled agent's signature and record the signed-in user", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), c = makeCert([1024]), agent = await enroll(s, admin), tech = (await signIn(s, agent)).data.token;
  const sign = (tok, h) => crypto.createHmac("sha256", crypto.createHmac("sha256", tok).update("secure-data-wipe-certificate-v1").digest("hex")).update(h).digest("hex");
  const send = extra => s.api("/api/certificates/ingest", { token: tech, body: { certificate: c, ...extra } });
  assert.equal((await send({})).status, 403);
  assert.equal((await send({ agentId: agent.agentId, signature: sign("guess", c.certificate_hash) })).status, 403);
  const ok = await send({ agentId: agent.agentId, signature: sign(agent.token, c.certificate_hash) });
  assert.equal(ok.status, 201); assert.equal(ok.data.operator_id, "tech"); assert.equal(ok.data.submitted_by, "tech");
  await s.api("/api/agents/" + agent.agentId, { method: "DELETE", token: admin });
  const c2 = makeCert([10]);
  assert.equal((await s.api("/api/certificates/ingest", { token: tech, body: { certificate: c2, agentId: agent.agentId, signature: sign(agent.token, c2.certificate_hash) } })).status, 401);
});
test("public verification does not accept device IDs, and its limit covers all references", async t => {
  const s = await startServer(t, PW), codes = [];
  for (let i = 0; i < 61; i++) codes.push((await s.api("/api/verify/DEV-" + i)).status);
  assert.deepEqual(codes, [...Array(60).fill(404), 429]);
  const D = require("better-sqlite3"), db = new D(path.join(s.dir, "securedatawipe.db")), c = makeCert([10]);
  db.prepare("INSERT INTO certificates(id,device_id,hash,source,json,anchor_status,issued_at) VALUES(?,?,?,?,?,?,?)").run(c.certificate_id, "LAP-001", c.certificate_hash, "agent", JSON.stringify(c), "pending", c.completed_at); db.close();
  assert.equal((await s.api("/api/verify/LAP-001", { ip: "203.0.113.9" })).status, 404);
  assert.equal((await s.api("/api/verify/" + c.certificate_id, { ip: "203.0.113.9" })).status, 200);
});
test("a certificate that claims huge files cannot freeze the server", async t => {
  const s = await startServer(t, PW), c = makeCert(Array.from({ length: 200 }, (_, i) => 256 * 1048576 - i));   // claims 50 GB
  const check = s.api("/api/verify", { body: { certificate: c } });
  let worst = 0; for (let i = 0; i < 20; i++) { const t0 = performance.now(); await s.api("/api/config"); worst = Math.max(worst, performance.now() - t0); await new Promise(r => setTimeout(r, 10)); }
  const r = await check;
  assert.equal(r.status, 200); assert.ok(r.data.digestsSkipped >= 199);
  assert.ok(worst < 500, `another request waited ${Math.round(worst)} ms`);
  const nested = JSON.stringify({ certificate: { ...makeCert([1]), tool: 1 } }).replace('"tool":1', '"tool":' + '{"a":'.repeat(100000) + "1" + "}".repeat(100000));
  assert.ok((await s.raw("/api/verify", nested)).status < 500);
  assert.equal((await s.api("/api/config")).status, 200);
});
test("wrong pass digests are still rejected", () => {
  const c = makeCert([10]); c.files[0].passes[0].sha256_of_pass_data = sha("nope"); c.certificate_hash = cert.hashOf(c);
  assert.equal(cert.validate(c).ok, false);
  c.files[0].passes = [null]; c.certificate_hash = cert.hashOf(c);
  assert.equal(cert.validate(c).ok, false);
});
test("the public health page shows only that the server is up", async t => {
  const s = await startServer(t, PW);
  assert.deepEqual((await s.api("/api/health")).data, { ok: true });
  assert.ok((await s.api("/api/health", { token: await s.login("auditor", PW.AUDITOR_PASSWORD) })).data.blockchain);
});
let deviceNo = 0;
async function enroll(s, admin, id = "DEV-" + ++deviceNo) {
  const d = (await s.api("/api/devices", { token: admin, body: { id, serial: "S-" + id, model: "M" } })).data;
  return (await s.api("/api/agent/enroll", { body: { code: d.enrollment.code, hostname: "PC", agentVersion: "2.6.0" } })).data;
}
const beat = (s, a, agentVersion) => s.api("/api/agent/heartbeat", { token: a.token, body: { drives: [], hostname: "PC", agentVersion } });
const signIn = (s, a, username = "tech", password = PW.TECH_PASSWORD) => s.api("/api/agent/login", { token: a.token, body: { username, password } });
const sqlite = s => new (require("better-sqlite3"))(path.join(s.dir, "securedatawipe.db"));
// The three pages must always agree
async function isOnline(s, token) {
  const g = async u => (await s.api(u, { token })).data, seen = [(await g("/api/agents"))[0], (await g("/api/devices"))[0].connection, (await g("/api/blockchain/map")).devices[0].connection].map(x => x.online);
  assert.equal(new Set(seen).size, 1, "pages disagree"); return seen[0];
}
test("a computer is online only while someone is signed in to the app, on every page", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), a = await enroll(s, admin), online = () => isOnline(s, admin);
  assert.equal((await beat(s, a)).status, 403); assert.equal(await online(), false);              // enrolled and running, but nobody signed in
  assert.equal((await signIn(s, a)).status, 200); assert.equal(await online(), true);
  assert.equal((await beat(s, a)).status, 200); assert.equal((await s.api("/api/agents", { token: admin })).data[0].user, "tech");
  await s.api("/api/agent/offline", { token: a.token, body: {} }); assert.equal(await online(), false);   // signed out or closed: at once
  assert.equal((await beat(s, a)).status, 403); assert.equal(await online(), false);              // opened again: needs a new sign-in
  await signIn(s, a); assert.equal(await online(), true);
  const db = sqlite(s); t.after(() => db.close());
  const silent = sec => db.prepare("UPDATE agents SET last_seen=?").run(new Date(Date.now() - sec * 1000).toISOString());
  silent(20); assert.equal(await online(), true); silent(31); assert.equal(await online(), false);   // power or network lost
  assert.equal((await beat(s, a)).status, 200); assert.equal(await online(), true);               // back within the same sign-in
  db.prepare("UPDATE agents SET session_until=?").run(new Date(Date.now() - 1000).toISOString());
  assert.equal(await online(), false); assert.equal((await beat(s, a)).status, 403);              // 8 hours are over
  await signIn(s, a); const id = (await s.api("/api/users", { token: admin })).data.find(u => u.username === "tech").id;
  await s.api("/api/users/" + id, { method: "PATCH", token: admin, body: { active: false } });
  assert.equal(await online(), false); assert.equal((await beat(s, a)).status, 403);              // account disabled
  assert.equal((await s.api("/api/agent/offline", { body: {}, token: "wrong" })).status, 401);
});
test("only an enrolled computer can sign in, and its sign-in ends when it is revoked", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), a = await enroll(s, admin), other = await enroll(s, admin);
  assert.equal((await signIn(s, { token: "not-enrolled" })).status, 401);
  assert.equal((await signIn(s, a, "tech", "wrong")).status, 403);
  assert.equal((await signIn(s, a, "auditor", PW.AUDITOR_PASSWORD)).status, 403);
  const app = (await signIn(s, a)).data.token, first = app;
  assert.equal((await s.api("/api/devices", { token: app })).status, 200);
  const c = makeCert([1024]), sign = x => crypto.createHmac("sha256", crypto.createHmac("sha256", x.token).update("secure-data-wipe-certificate-v1").digest("hex")).update(c.certificate_hash).digest("hex");
  const upload = (token, x) => s.api("/api/certificates/ingest", { token, body: { certificate: c, agentId: x.agentId, signature: sign(x) } });
  assert.equal((await upload(await s.login("tech", PW.TECH_PASSWORD), a)).status, 403);           // a website sign-in is not a sign-in on the computer
  assert.equal((await upload(app, other)).status, 403);                                           // signed in on another computer
  assert.equal((await upload(app, a)).status, 201);
  const second = (await signIn(s, a)).data.token;                                                 // a new sign-in replaces the old one
  assert.equal((await s.api("/api/devices", { token: first })).status, 401);
  await s.api("/api/agents/" + a.agentId, { method: "DELETE", token: admin });
  assert.equal((await s.api("/api/devices", { token: second })).status, 401);
  assert.equal((await signIn(s, a)).status, 401);
});
test("adding a device gives its enrollment code in the same step", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), tech = await s.login("tech", PW.TECH_PASSWORD), body = { id: "LAP-001", serial: "S1", model: "M" };
  const dev = async () => (await s.api("/api/devices", { token: admin })).data[0], use = code => s.api("/api/agent/enroll", { body: { code, hostname: "PC" } });
  assert.equal((await s.api("/api/devices", { token: tech, body })).status, 403);
  const r = await s.api("/api/devices", { token: admin, body });
  assert.equal(r.status, 201); assert.match(r.data.enrollment.code, /^\w{4}-\w{4}$/); assert.deepEqual([(await dev()).waiting, (await dev()).connection], [true, null]);
  const again = () => s.api("/api/agents/enroll-code", { token: admin, body: { deviceId: "LAP-001" } });
  assert.equal((await s.api("/api/agents/enroll-code", { token: admin, body: {} })).status, 404);     // every computer belongs to a device
  const newer = (await again()).data.code;
  assert.equal((await use(r.data.enrollment.code)).status, 403);                                      // a new code replaces the unused one
  const a = (await use(newer)).data; assert.equal(a.deviceId, "LAP-001"); assert.equal((await use(newer)).status, 403);
  assert.equal((await dev()).waiting, false); await signIn(s, a); assert.equal((await dev()).connection.online, true);
  const b = (await use((await again()).data.code)).data;                                              // reinstalled computer: the old enrollment ends
  assert.equal((await beat(s, a)).status, 401); assert.equal((await signIn(s, b)).status, 200);
  assert.equal((await s.api("/api/devices/LAP-001", { method: "DELETE", token: admin })).status, 200);
  assert.equal((await beat(s, b)).status, 401);                                                       // deleted device: its computer is out too
});
test("remote wipes need a signed-in computer, except for the background agent", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), a = await enroll(s, admin, "PC-1");
  const wipe = () => s.api(`/api/agents/${a.agentId}/commands`, { token: admin, body: { scope: "folders", paths: ["C:\\old"], confirmText: "S-PC-1" } });
  await beat(s, a); assert.equal((await wipe()).status, 409);
  await signIn(s, a); const { command, code } = (await wipe()).data; assert.ok(code);
  assert.equal((await beat(s, a)).data.command.id, command.id);
  await s.api("/api/agent/offline", { token: a.token, body: {} });
  assert.equal((await s.api(`/api/agent/commands/${command.id}/accept`, { token: a.token, body: { code } })).status, 403);   // signed out before accepting
  await signIn(s, a); assert.equal((await s.api(`/api/agent/commands/${command.id}/accept`, { token: a.token, body: { code } })).status, 200);
  assert.equal((await beat(s, a, "2.6.0-svc")).status, 200); assert.equal(await isOnline(s, admin), true);
  await s.api("/api/agent/offline", { token: a.token, body: {} }); assert.equal(await isOnline(s, admin), false);
  assert.equal((await beat(s, a, "2.6.0-svc")).status, 200); assert.equal(await isOnline(s, admin), true);   // no window, so no sign-in
});
test("changing other settings never turns off the wipe confirmation code", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), a = await enroll(s, admin);
  const patch = (body, token = admin) => s.api("/api/agents/" + a.agentId, { method: "PATCH", token, body }), required = async () => (await s.api("/api/agents", { token: admin })).data[0].require_confirm;
  assert.equal((await patch({ requireConfirm: false }, await s.login("tech", PW.TECH_PASSWORD))).status, 403);
  await patch({}); assert.equal(await required(), true);
  await patch({ requireConfirm: false }); assert.equal(await required(), false);
  await patch({}); assert.equal(await required(), false);
});
test("the blockchain map needs a login, hides secrets and works while the blockchain is offline", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), a = await enroll(s, admin), tech = (await signIn(s, a)).data.token, c = makeCert([1024]);
  assert.equal((await s.api("/api/blockchain/map")).status, 401);
  const signature = crypto.createHmac("sha256", crypto.createHmac("sha256", a.token).update("secure-data-wipe-certificate-v1").digest("hex")).update(c.certificate_hash).digest("hex");
  assert.equal((await s.api("/api/certificates/ingest", { token: tech, body: { certificate: c, agentId: a.agentId, signature } })).status, 201);
  const r = await s.api("/api/blockchain/map", { token: await s.login("auditor", PW.AUDITOR_PASSWORD) });
  assert.equal(r.status, 200); assert.equal(r.data.status.reachable, false); assert.equal(r.data.total, 1);
  assert.deepEqual([r.data.certificates[0].id, r.data.certificates[0].anchor_status], [c.certificate_id, "pending"]);
  assert.ok(!JSON.stringify(r.data).includes(a.token) && !/sign_key|token_hash/.test(JSON.stringify(r.data)));
  assert.equal((await s.api("/api/blockchain/blocks/1", { token: tech })).status, 503);
  assert.equal((await s.api("/api/blockchain/blocks/x", { token: tech })).status, 400);
});
const signed = (a, c) => ({ certificate: c, agentId: a.agentId, signature: crypto.createHmac("sha256", crypto.createHmac("sha256", a.token).update("secure-data-wipe-certificate-v1").digest("hex")).update(c.certificate_hash).digest("hex") });
test("a computer can file certificates only for its own device", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), a = await enroll(s, admin, "MINE"); await enroll(s, admin, "OTHER");
  const tech = (await signIn(s, a)).data.token, send = (c, extra = {}) => s.api("/api/certificates/ingest", { token: tech, body: { ...signed(a, c), ...extra } });
  assert.equal((await send(makeCert([10]), { deviceId: "OTHER" })).status, 403);
  assert.equal((await send(makeCert([10], { device_id: "OTHER" }), { deviceId: "MINE" })).status, 403);
  assert.equal((await send(makeCert([10]), { deviceId: "NO-SUCH-DEVICE" })).status, 403);
  const status = async id => (await s.api("/api/devices", { token: admin })).data.find(d => d.id === id).status;
  assert.deepEqual([await status("MINE"), await status("OTHER")], ["Ready", "Ready"]);
  const ok = await send(makeCert([10]));
  assert.equal(ok.status, 201); assert.equal(ok.data.device_id, "MINE"); assert.equal(await status("MINE"), "Files wiped");
});
test("certificates with impossible dates or IDs are refused", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), a = await enroll(s, admin), tech = (await signIn(s, a)).data.token;
  const send = async extra => (await s.api("/api/certificates/ingest", { token: tech, body: signed(a, makeCert([10], extra)) })).status;
  for (const bad of [{ completed_at: "not a date" }, { completed_at: { a: 1 } }, { completed_at: "9999-01-01T00:00:00Z" }, { completed_at: "2026-02-30T00:00:00Z" }, { completed_at: "2025-01-01T00:00:00Z" }, { started_at: "1970-01-01T00:00:00Z" },
    { certificate_id: "x".repeat(5000) }, { certificate_id: { a: 1 } }, { hostname: { a: 1 } }]) assert.equal(await send(bad), 422, JSON.stringify(bad).slice(0, 60));
  assert.equal(await send({ started_at: "2026-02-28T00:00:00.123456Z", completed_at: "2026-02-28T00:00:01Z" }), 201);   // the agents write microseconds
});
test("a long remote wipe stays alive, and its certificate is accepted even when it comes late", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), a = await enroll(s, admin, "BIG"), db = sqlite(s); t.after(() => db.close());
  const hb = running => s.api("/api/agent/heartbeat", { token: a.token, body: { drives: [], hostname: "PC", agentVersion: "0.9.0-svc", running } });
  await hb(); await s.api("/api/agents/" + a.agentId, { method: "PATCH", token: admin, body: { requireConfirm: false } });
  const id = (await s.api(`/api/agents/${a.agentId}/commands`, { token: admin, body: { scope: "folders", paths: ["D:\\big"], confirmText: "S-BIG" } })).data.command.id;
  const post = (what, body, token = a.token) => s.api(`/api/agent/commands/${id}/${what}`, { token, body }), status = async () => (await s.api("/api/commands", { token: admin })).data[0];
  const quiet = () => db.prepare("UPDATE commands SET updated_at=? WHERE id=?").run(new Date(Date.now() - 6 * 60000).toISOString(), id);
  assert.equal((await post("certificate", { certificate: makeCert([10]) })).status, 404);      // not started yet
  await hb(); assert.equal((await post("accept", {})).status, 200);
  quiet(); await hb(id); assert.equal((await status()).status, "running");                     // reading a huge file: no progress, but alive
  quiet(); await hb(""); assert.equal((await status()).status, "failed");                      // the agent no longer works on it
  assert.equal((await post("certificate", { certificate: makeCert([10], { device_id: "ELSE" }) })).status, 403);
  assert.equal((await post("certificate", { certificate: makeCert([10], { device_id: "BIG" }) })).status, 201);
  assert.equal((await post("result", { status: "completed" })).status, 200);                   // it was only out of reach
  const code = (await s.api("/api/agents/enroll-code", { token: admin, body: { deviceId: "BIG" } })).data.code, again = (await s.api("/api/agent/enroll", { body: { code, hostname: "PC" } })).data;
  assert.equal((await post("certificate", { certificate: makeCert([20], { device_id: "BIG" }) }, again.token)).status, 201);   // enrolled again
  const other = await enroll(s, admin); assert.equal((await post("certificate", { certificate: makeCert([30]) }, other.token)).status, 404);
  const c = await status(); assert.equal(c.status, "completed"); assert.equal(c.certificate_ids.length, 2);
});
// A remote wipe that the background agent has accepted. Returns the calls that the agent makes.
async function remoteWipe(s, admin, a, serial, body) {
  await beat(s, a, "0.9.0-svc"); await s.api("/api/agents/" + a.agentId, { method: "PATCH", token: admin, body: { requireConfirm: false } });
  const id = (await s.api(`/api/agents/${a.agentId}/commands`, { token: admin, body: { confirmText: serial, ...body } })).data.command.id;
  await beat(s, a, "0.9.0-svc"); const post = (what, b) => s.api(`/api/agent/commands/${id}/${what}`, { token: a.token, body: b });
  assert.equal((await post("accept", {})).status, 200); return post;
}
test("the certificate of a wipe with 20,000 files is accepted, listed and can be checked as a file", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), a = await enroll(s, admin, "MANY"), post = await remoteWipe(s, admin, a, "S-MANY", { scope: "folders", paths: ["D:\\many"] });
  const passes = ["00", "FF", "RANDOM"].map((pattern, i) => ({ pass: i + 1, pattern, bytes_written: 100, verification: "passed", sha256_of_pass_data: sha(Buffer.alloc(100, i ? 255 : 0)) }));
  const c = makeCert([1], { algorithm: cert.METHODS.DOD_3PASS.algorithm, file_count: 20000, total_bytes: 2000000, files: Array.from({ length: 20000 }, (_, i) => ({ path: "D:\\many\\folder\\document-" + i, original_size: 100, original_sha256: sha("x"), status: "verified", passes })) });
  assert.ok(JSON.stringify(c).length > 10 * 1048576);
  assert.equal((await post("certificate", { certificate: c })).status, 201);
  const check = () => s.api("/api/verify", { body: { certificate: c } }), r = await check();
  assert.equal(r.status, 200); assert.equal(r.data.hashMatches, true); assert.equal(r.data.structureValid, true);
  const codes = []; for (let i = 0; i < 10; i++) codes.push((await check()).status);
  assert.equal(codes.at(-1), 429);                                                                  // large checks have their own, lower limit
  assert.match((await s.api("/api/logs?kind=wipe", { token: admin })).data[0].detail, /20000 file\(s\), 2000000 bytes/);
  const big = { certificate: { x: "x".repeat(65 * 1048576) } }; assert.equal((await post("certificate", big)).status, 413);
});
test("the device status says what was erased", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), a = await enroll(s, admin, "PC-7"), status = async () => (await s.api("/api/devices", { token: admin })).data[0].status;
  const wipe = async (body, sizes, skipped = []) => { const post = await remoteWipe(s, admin, a, "S-PC-7", body); assert.equal((await post("certificate", { certificate: makeCert(sizes) })).status, 201); assert.equal((await post("result", { status: "completed", skipped })).status, 200); };
  await wipe({ scope: "folders", paths: ["D:\\empty"] }, []); assert.equal(await status(), "Ready");                                     // an empty folder: nothing was erased
  await wipe({ scope: "folders", paths: ["D:\\a"] }, [10]); assert.equal(await status(), "Files wiped");
  await wipe({ scope: "data_drives" }, [20], [{ path: "D:\\b", reason: "in use" }]); assert.equal(await status(), "Files wiped");        // something was left out
  await wipe({ scope: "data_drives" }, [30]); assert.equal(await status(), "Data drives wiped");
  await s.stop(); const D = require("better-sqlite3"), db = new D(path.join(s.dir, "securedatawipe.db"));                                // a database from an older version
  db.prepare("UPDATE devices SET status='Wiped'").run(); db.prepare("DELETE FROM meta WHERE k='status_names_v2'").run(); db.close();
  const b = await startServer(t, PW, s.dir); assert.equal((await b.api("/api/devices", { token: await b.login("admin", PW.ADMIN_PASSWORD) })).data[0].status, "Files wiped");
});
test("wrong guesses from other addresses cannot lock a user out where they signed in before", async t => {
  const s = await startServer(t, PW), home = "203.0.113.50", admin = await s.login("admin", PW.ADMIN_PASSWORD, home), a = await enroll(s, admin);
  const guess = (n, ip) => Promise.all(Array.from({ length: n }, () => s.api("/api/auth/login", { body: { username: "admin", password: "bad" }, ip })));
  for (let i = 0; i < 6; i++) await guess(18, "198.51.100." + i);
  assert.equal((await s.api("/api/auth/login", { body: { username: "admin", password: PW.ADMIN_PASSWORD }, ip: "198.51.100.99" })).status, 429);   // guessing is still limited
  assert.ok(await s.login("admin", PW.ADMIN_PASSWORD, home));
  assert.equal((await signIn(s, a, "admin", PW.ADMIN_PASSWORD)).status, 200);                      // and on an enrolled computer
});
test("many computers behind one address can enroll and sign in, but wrong codes are limited", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD);
  for (let i = 0; i < 25; i++) { const a = await enroll(s, admin); assert.ok(a.token, "computer " + i); if (i > 2) continue; assert.equal((await signIn(s, a)).status, 200); }
  const codes = []; for (let i = 0; i < 11; i++) codes.push((await s.api("/api/agent/enroll", { body: { code: "AAAA-AAA" + i } })).status);
  assert.deepEqual(codes, [...Array(10).fill(403), 429]);
});
test("a password set by an Admin is temporary, and a blocked user's old sign-in stays ended", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), user = b => s.api("/api/users", { token: admin, body: { name: "N", role: "Technician", password: "given-by-admin", ...b } });
  const made = await user({ username: "newbie" }); assert.equal(made.status, 201); assert.equal(made.data.must_change, true);
  const first = await s.login("newbie", "given-by-admin"); assert.equal((await s.api("/api/devices", { token: first })).status, 403);
  const own = (await s.api("/api/auth/change-password", { token: first, body: { current: "given-by-admin", next: "my-own-secret" } })).data.token;
  const patch = body => s.api("/api/users/" + made.data.id, { method: "PATCH", token: admin, body }), works = async () => (await s.api("/api/devices", { token: own })).status;
  assert.equal(await works(), 200); await patch({ active: false }); assert.equal(await works(), 401); await patch({ active: true }); assert.equal(await works(), 401);
  assert.equal((await patch({ password: "reset-by-admin" })).data.must_change, true);
  assert.equal((await user({ username: "NewBie" })).status, 409);
});
test("two devices cannot share a serial number", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), add = (id, serial) => s.api("/api/devices", { token: admin, body: { id, serial, model: "M" } });
  assert.equal((await add("A", "SN-1")).status, 201); assert.equal((await add("B", "sn-1")).status, 409); assert.equal((await add("B", "SN-2")).status, 201);
});
test("the audit check notices deleted entries, also the newest ones", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), check = async () => (await s.api("/api/audit/verify", { token: admin })).data, db = sqlite(s); t.after(() => db.close());
  for (let i = 0; i < 3; i++) await enroll(s, admin);
  const good = await check(); assert.equal(good.ok, true); assert.match(good.latest.hash, /^[0-9a-f]{64}$/);
  db.prepare("DELETE FROM audit WHERE seq>?").run(good.latest.seq - 2);
  const bad = await check(); assert.deepEqual([bad.ok, bad.missing, bad.brokenAt], [false, true, good.latest.seq - 1]);
});
test("all certificates can be listed and searched, page by page", async t => {
  const s = await startServer(t, PW), admin = await s.login("admin", PW.ADMIN_PASSWORD), db = sqlite(s); t.after(() => db.close());
  const ins = db.prepare("INSERT INTO certificates(id,device_id,hash,source,json,anchor_status,issued_at) VALUES(?,?,?,?,?,?,?)");
  db.transaction(() => { for (let i = 0; i < 620; i++) ins.run("c" + i, i === 0 ? "OLD_ONE" : "D1", "h" + i, "agent", "{}", "anchored", new Date(1.7e12 + i * 1000).toISOString()); })();
  const list = async q => (await s.api("/api/certificates" + q, { token: admin })).data.map(c => c.id);
  const all = [...await list("?limit=500"), ...await list("?limit=500&offset=500")]; assert.equal(new Set(all).size, 620); assert.equal(all[0], "c619");
  assert.deepEqual(await list("?q=old_one"), ["c0"]); assert.deepEqual(await list("?q=old%25one"), []);
  assert.equal((await list("?limit=x&offset=-1")).length, 500);
});
test("a server that runs from the repository offers the agent files, and only those", { skip: !fs.existsSync(path.join(ROOT, "../secure-data-wipe-agent/install.sh")) }, async t => {
  const s = await startServer(t, PW), get = f => s.get("/agent/" + f);
  for (const f of ["install.sh", "install.ps1", "secure_data_wipe_headless.py"]) { const r = await get(f); assert.equal(r.status, 200, f); assert.match(r.headers.get("content-type"), /text\/plain/); }
  for (const f of ["test_agents.py", "agent_state.json", "..%2fREADME.md", ""]) assert.equal((await get(f)).status, 404, f);
});

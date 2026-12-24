const express = require("express"), path = require("path"), os = require("os"), fs = require("fs"), crypto = require("crypto");
const cfg = require("./config");
const { db, audit, verifyAudit } = require("./db");
const { httpError, wrap, uid, now } = require("./util");
const auth = require("./auth"), chain = require("./chain"), wiper = require("./wiper"), cert = require("./certificate");
const { validatePublic, validateTrusted } = require("./validator");

auth.seedUsers();
db.prepare("UPDATE jobs SET status='failed', error='Interrupted by server restart', ended_at=? WHERE status IN ('queued','running')").run(now());

const app = express();
app.set("trust proxy", cfg.trustProxy);
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.set({
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"
  });
  next();
});
// Routes that take a certificate read their own larger body, after the rate limit or the login check.
const smallJson = express.json({ limit: "100kb" }), publicCertJson = express.json({ limit: "2mb" }), certJson = express.json({ limit: "64mb" });
// Anyone may check a certificate file. Large ones cost memory, so only a few at a time, and only with their size given in advance.
let bigChecks = 0;
function publicCert(req, res, next) {
  if (!(Number(req.headers["content-length"]) > 2 * 1048576)) return publicCertJson(req, res, next);
  count(`verify-big|${req.ip}`, 10);
  if (bigChecks >= 2) throw httpError(503, "The server is busy with other large certificates. Try again shortly.");
  bigChecks++; res.once("close", () => { bigChecks--; });
  certJson(req, res, next);
}
const LARGE_BODY = [/^\/api\/verify\/?$/i, /^\/api\/certificates\/ingest\/?$/i, /^\/api\/agent\/commands\/[^/]+\/certificate\/?$/i];
app.use((req, res, next) => (LARGE_BODY.some(r => r.test(req.path)) ? next() : smallJson(req, res, next)));

// ---- tiny rate limiter (5-minute windows). Counts by a fixed name, never by URL: /login, /Login and /login/ are one route.
const hits = new Map();
function count(key, max) {
  const t = Date.now();
  let h = hits.get(key); if (!h || h.reset < t) { h = { n: 0, reset: t + 300000 }; hits.set(key, h); }
  if (++h.n > max) throw httpError(429, "Too many requests. Try again in a few minutes.");
}
const uncount = key => { const h = hits.get(key); if (h && h.n) h.n--; };   // it was not a wrong guess after all
const limiter = (name, max) => (req, res, next) => { count(`${name}|${req.ip}`, max); next(); };
setInterval(() => { const t = Date.now(); for (const [k, h] of hits) if (h.reset < t) hits.delete(k); }, 60000).unref();

const A = auth.authenticate, R = auth.requireRole;
const WRITE = R("Admin", "Technician"), ADMIN = R("Admin"), READ_AUDIT = R("Admin", "Auditor");
const str = (v, max = 200) => (typeof v === "string" ? v.trim().slice(0, max) : "");

// ================= health / config =================
app.get("/api/health", wrap(async (req, res) => {
  if (!auth.userFromRequest(req)) return res.json({ ok: true });
  res.json({ ok: true, version: cfg.version, time: now(), blockchain: await chain.status() });
}));
app.get("/api/config", (req, res) => res.json({ organization: cfg.org, version: cfg.version, methods: Object.entries(cert.METHODS).map(([id, m]) => ({ id, label: m.label })) }));

// ================= auth =================
// enrolled: the request came with an enrolled computer's secret token, so it is not from a stranger.
async function checkLogin(req, enrolled = false) {
  const username = str(req.body && req.body.username, 60), password = String((req.body && req.body.password) || "");
  const u = db.prepare("SELECT * FROM users WHERE username=? AND active=1").get(username);
  // Limits wrong guesses at one account spread over many addresses. Where the user signed in before, only the limit per address counts:
  // otherwise anybody could lock the user out.
  const key = `login-user|${username.toLowerCase()}`, known = enrolled || (u && db.prepare("SELECT 1 FROM known_logins WHERE user_id=? AND ip=? AND at>?").get(u.id, req.ip, new Date(Date.now() - 90 * 86400000).toISOString()));
  if (!known) count(key, 100);
  const good = await auth.compare(password, u ? u.password_hash : auth.DUMMY_HASH);
  if (!u || !good) { audit({ username: username || "?", role: "-" }, "Login failed", req.ip); throw httpError(401, "Invalid username or password"); }
  if (!known) uncount(key);
  uncount(`login|${req.ip}`);
  db.prepare("INSERT INTO known_logins(user_id,ip,at) VALUES(?,?,?) ON CONFLICT(user_id,ip) DO UPDATE SET at=excluded.at").run(u.id, req.ip, now());
  return u;
}
app.post("/api/auth/login", limiter("login", 20), wrap(async (req, res) => {
  const u = await checkLogin(req);
  audit(u, "Login", req.ip);
  res.json({ token: auth.sign(u), user: auth.pub(u) });
}));
app.get("/api/auth/me", auth.authenticateAny, (req, res) => res.json({ user: auth.pub(req.user) }));
app.post("/api/auth/change-password", auth.authenticateAny, limiter("password", 20), wrap(async (req, res) => {
  const { current, next } = req.body || {};
  if (!(await auth.compare(String(current || ""), req.user.password_hash))) throw httpError(400, "Current password is incorrect");
  auth.checkNewPassword(next);
  if (next === current) throw httpError(400, "The new password must be different from the current one");
  db.prepare("UPDATE users SET password_hash=?, must_change=0, token_version=token_version+1 WHERE id=?").run(auth.hashPw(next), req.user.id);
  audit(req.user, "Password changed", "all other sessions ended");
  const u = db.prepare("SELECT * FROM users WHERE id=?").get(req.user.id);
  res.json({ ok: true, token: auth.sign(u), user: auth.pub(u) });   // keeps this browser signed in
}));

// ================= users (admin) =================
app.get("/api/users", A, ADMIN, (req, res) => res.json(db.prepare("SELECT * FROM users ORDER BY id").all().map(auth.pub)));
app.post("/api/users", A, ADMIN, (req, res) => {
  const b = req.body || {}, username = str(b.username, 40), name = str(b.name, 80);
  if (!/^[A-Za-z0-9._-]{3,40}$/.test(username)) throw httpError(400, "Username: 3-40 chars (letters, digits . _ -)");
  if (!name) throw httpError(400, "Name is required");
  if (!auth.ROLES.includes(b.role)) throw httpError(400, "Invalid role");
  auth.checkNewPassword(b.password);
  if (db.prepare("SELECT 1 FROM users WHERE username=? COLLATE NOCASE").get(username)) throw httpError(409, "Username already exists");
  const r = db.prepare("INSERT INTO users(username,name,role,password_hash,must_change,created_at) VALUES(?,?,?,?,1,?)").run(username, name, b.role, auth.hashPw(b.password), now());
  audit(req.user, "User created", `${username} (${b.role})`);
  res.status(201).json(auth.pub(db.prepare("SELECT * FROM users WHERE id=?").get(r.lastInsertRowid)));
});
app.patch("/api/users/:id", A, ADMIN, (req, res) => {
  const u = db.prepare("SELECT * FROM users WHERE id=?").get(req.params.id);
  if (!u) throw httpError(404, "User not found");
  const b = req.body || {};
  const role = b.role !== undefined ? b.role : u.role, active = b.active !== undefined ? (b.active ? 1 : 0) : u.active;
  if (!auth.ROLES.includes(role)) throw httpError(400, "Invalid role");
  if (u.id === req.user.id && (!active || role !== "Admin")) throw httpError(400, "You cannot deactivate or demote your own account");
  if (b.password !== undefined) auth.checkNewPassword(b.password);
  db.prepare("UPDATE users SET name=?, role=?, active=?, password_hash=?, must_change=?, token_version=token_version+? WHERE id=?")
    .run(b.name !== undefined ? str(b.name, 80) || u.name : u.name, role, active, b.password ? auth.hashPw(b.password) : u.password_hash,
      b.password && u.id !== req.user.id ? 1 : u.must_change,        // only the user may know the password in the end
      b.password || (u.active && !active) ? 1 : 0, u.id);            // sign-ins from before a reset or a block never work again
  audit(req.user, "User updated", `${u.username}${b.password ? " (password reset)" : ""}`);
  res.json(auth.pub(db.prepare("SELECT * FROM users WHERE id=?").get(u.id)));
});

// ================= devices =================
app.get("/api/devices", A, (req, res) => {
  const m = deviceConnections(), codes = new Map(db.prepare("SELECT device_id,MAX(expires_at) e FROM enroll_codes WHERE used_at IS NULL AND expires_at>? GROUP BY device_id").all(now()).map(c => [c.device_id, c.e]));
  // waiting: an enrollment code was made and no computer has used it yet
  res.json(db.prepare("SELECT * FROM devices ORDER BY created_at DESC").all().map(d => ({ ...d, connection: m.get(d.id) || null, waiting: !m.has(d.id) && codes.has(d.id) })));
});
app.get("/api/devices/:id", A, (req, res) => {
  const d = db.prepare("SELECT * FROM devices WHERE id=?").get(req.params.id);
  if (!d) throw httpError(404, "Device not found");
  res.json({ ...d, certificates: db.prepare("SELECT id,issued_at,algorithm,anchor_status FROM certificates WHERE device_id=? ORDER BY issued_at DESC").all(d.id) });
});
// Adding a device and getting the enrollment code for its computer is one step.
app.post("/api/devices", A, ADMIN, (req, res) => {
  const b = req.body || {}, id = str(b.id, 40), serial = str(b.serial, 80), model = str(b.model, 120);
  if (!/^[A-Za-z0-9._-]{1,40}$/.test(id)) throw httpError(400, "Device ID: letters, digits . _ - only");
  if (!serial || !model) throw httpError(400, "Serial number and model are required");
  if (db.prepare("SELECT 1 FROM devices WHERE id=?").get(id)) throw httpError(409, "Device ID already exists");
  const same = db.prepare("SELECT id FROM devices WHERE serial=? COLLATE NOCASE").get(serial);   // the serial number confirms a remote wipe, so it must name one device
  if (same) throw httpError(409, `Device ${same.id} already has this serial number`);
  const status = ["Ready", "Pending Review"].includes(b.status) ? b.status : "Ready";
  const enrollment = db.transaction(() => {
    db.prepare("INSERT INTO devices(id,serial,model,storage,department,status,created_at) VALUES(?,?,?,?,?,?,?)").run(id, serial, model, str(b.storage, 60), str(b.department, 80), status, now());
    audit(req.user, "Device registered", `${id} (${serial})`);
    return enrollCode(id, req.user);
  })();
  res.status(201).json({ ...db.prepare("SELECT * FROM devices WHERE id=?").get(id), enrollment });
});
app.delete("/api/devices/:id", A, ADMIN, (req, res) => {
  if (db.prepare("SELECT 1 FROM certificates WHERE device_id=?").get(req.params.id)) throw httpError(409, "Device has certificates and cannot be deleted");
  db.transaction(() => {
    if (!db.prepare("DELETE FROM devices WHERE id=?").run(req.params.id).changes) throw httpError(404, "Device not found");
    db.prepare("DELETE FROM enroll_codes WHERE device_id=? AND used_at IS NULL").run(req.params.id);
    revokeAgents(req.params.id, req.user, "device deleted");
    audit(req.user, "Device deleted", req.params.id);
  })(); res.json({ ok: true });
});

// ================= wipe (disabled unless ENABLE_WEB_WIPE=true; the Windows agent does the wiping) =================
app.use("/api/wipe", (req, res, next) => cfg.webWipe ? next() : next(httpError(404, "Website wiping is disabled. Use the Windows agent.")));
app.get("/api/wipe/browse", A, WRITE, wrap(async (req, res) => res.json(await wiper.browse(String(req.query.path || "")))));
app.post("/api/wipe/sandbox/seed", A, WRITE, wrap(async (req, res) => {
  const dir = await wiper.seedSample(5); audit(req.user, "Sample data created", dir); res.json({ path: dir });
}));

const tokens = new Map(); // single-use preview tokens
setInterval(() => { const t = Date.now(); for (const [k, v] of tokens) if (v.exp < t) tokens.delete(k); }, 60000).unref();

app.post("/api/wipe/preview", A, WRITE, wrap(async (req, res) => {
  const dev = db.prepare("SELECT * FROM devices WHERE id=?").get(str(req.body && req.body.deviceId, 40));
  if (!dev) throw httpError(404, "Select a registered device first");
  const p = await wiper.preview(req.body && req.body.targetPath);
  if (p.fileCount === 0 && p.type === "file") throw httpError(400, "Nothing to wipe");
  const token = crypto.randomBytes(24).toString("hex"), phrase = `WIPE ${p.fileCount} ${p.fileCount === 1 ? "FILE" : "FILES"}`;
  tokens.set(token, { userId: req.user.id, deviceId: dev.id, target: p.target, fileCount: p.fileCount, phrase, exp: Date.now() + 5 * 60000 });
  audit(req.user, "Wipe dry-run", `${dev.id} target=${p.target} files=${p.fileCount} bytes=${p.totalBytes}`);
  res.json({ ...p, token, confirmPhrase: phrase, expiresInSeconds: 300 });
}));

const publicJob = j => ({ id: j.id, device_id: j.device_id, target: j.target, method: j.method, status: j.status, progress: j.progress, message: j.message, error: j.error, certificate_id: j.certificate_id, operator_name: j.operator_name, file_count: j.file_count, total_bytes: j.total_bytes, created_at: j.created_at, ended_at: j.ended_at });
app.get("/api/wipe/jobs", A, (req, res) => res.json(db.prepare("SELECT * FROM jobs ORDER BY created_at DESC LIMIT 100").all().map(publicJob)));
app.get("/api/wipe/jobs/:id", A, (req, res) => {
  const j = db.prepare("SELECT * FROM jobs WHERE id=?").get(req.params.id);
  if (!j) throw httpError(404, "Job not found"); res.json(publicJob(j));
});

app.post("/api/wipe/jobs", A, WRITE, wrap(async (req, res) => {
  const b = req.body || {}, t = tokens.get(String(b.token || ""));
  if (!t || t.exp < Date.now() || t.userId !== req.user.id) throw httpError(400, "Dry-run preview missing or expired. Run the preview again.");
  const dev = db.prepare("SELECT * FROM devices WHERE id=?").get(t.deviceId);
  if (!dev) throw httpError(404, "Device not found");
  if (str(b.deviceSerial, 80).toLowerCase() !== dev.serial.toLowerCase()) throw httpError(400, "Device serial number does not match the selected device");
  if (str(b.confirmPhrase, 80) !== t.phrase) throw httpError(400, `Type the confirmation phrase exactly: ${t.phrase}`);
  const method = cert.METHODS[b.method];
  if (!method) throw httpError(400, "Unknown wipe method");
  tokens.delete(b.token); // single use
  const id = uid("JOB");
  db.prepare("INSERT INTO jobs(id,device_id,target,method,status,message,operator_id,operator_name,file_count,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)")
    .run(id, dev.id, t.target, b.method, "queued", "Queued", req.user.username, req.user.name, t.fileCount, now());
  audit(req.user, "Wipe authorized", `${id} device=${dev.id} target=${t.target} method=${b.method}`);
  enqueue(() => execJob(id, req.user, dev, t, method));
  res.status(202).json(publicJob(db.prepare("SELECT * FROM jobs WHERE id=?").get(id)));
}));

let jobQ = Promise.resolve();
const enqueue = fn => { jobQ = jobQ.then(fn).catch(e => console.error("job error", e)); };
async function execJob(id, user, dev, t, method) {
  const upd = (f) => db.prepare(`UPDATE jobs SET ${Object.keys(f).map(k => k + "=@" + k).join(",")} WHERE id=@id`).run({ ...f, id });
  upd({ status: "running", message: "Overwriting and verifying files" });
  let lastWrite = 0;
  try {
    const r = await wiper.run({ rel: t.target, patterns: method.patterns, expectFiles: t.fileCount,
      onProgress: p => { if (Date.now() - lastWrite > 400) { lastWrite = Date.now(); upd({ progress: Math.round(p * 10) / 10 }); } } });
    upd({ progress: 99, message: "Building certificate", total_bytes: r.totalBytes, file_count: r.fileCount });
    const c = {
      certificate_id: crypto.randomUUID(), device_id: dev.id, device_serial: dev.serial, device_model: dev.model,
      operator_id: user.username, hostname: os.hostname(), target: `wipe-zone/${r.target}`, target_type: r.type,
      file_count: r.fileCount, total_bytes: r.totalBytes, algorithm: method.algorithm,
      started_at: r.started, completed_at: r.completed, status: "SUCCESS", verification: "ALL_PASSES_VERIFIED",
      files: r.files, tool: { name: "Secure Data Wipe Service", version: cfg.version }
    };
    c.certificate_hash = cert.hashOf(c);
    const v = await validateTrusted(c);
    if (!v.ok) throw new Error("Self-validation failed: " + v.errors.join("; "));
    storeCertificate(c, { deviceId: dev.id, operator: c.operator_id, source: "server" });
    upd({ message: "Recording proof on blockchain", certificate_id: c.certificate_id });
    const ok = await anchorOne(c.certificate_id);
    upd({ status: "completed", progress: 100, ended_at: now(), message: ok ? "Completed and anchored on blockchain" : "Wiped. Blockchain anchoring pending (will retry automatically)" });
    audit(user, "Wipe completed", `${id} cert=${c.certificate_id} files=${r.fileCount} anchored=${ok}`);
  } catch (e) {
    console.error("wipe failed:", e.message);
    upd({ status: "failed", error: e.message, ended_at: now(), message: "Failed" });
    db.prepare("UPDATE devices SET status='Failed' WHERE id=?").run(dev.id);
    audit(user, "Wipe FAILED", `${id}: ${e.message} (files may be partially overwritten)`);
  }
}

// ================= certificates =================
// A certificate proves which files were erased, not that nothing else is on the device. The device status says exactly that.
const FILES_WIPED = "Files wiped", DRIVES_WIPED = "Data drives wiped";
const storeCertificate = db.transaction((c, { deviceId, operator, source, submittedBy = null, agentId = null }) => {
  db.prepare("INSERT INTO certificates(id,device_id,hash,algorithm,operator_id,source,json,anchor_status,issued_at,submitted_by,agent_id,file_count,total_bytes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")
    .run(c.certificate_id, deviceId, c.certificate_hash, c.algorithm, operator, source, JSON.stringify(c), "pending", c.completed_at, submittedBy, agentId, c.file_count, c.total_bytes);
  if (c.file_count > 0) db.prepare("UPDATE devices SET status=? WHERE id=? AND status<>?").run(FILES_WIPED, deviceId, DRIVES_WIPED);
});
async function anchorOne(certId) {
  const row = db.prepare("SELECT id,device_id,hash,algorithm,operator_id FROM certificates WHERE id=?").get(certId);
  if (!row) return false;
  try {
    const r = await chain.anchor({ deviceId: row.device_id, logHash: row.hash, algorithm: row.algorithm || "unknown", operatorId: row.operator_id || "unknown", status: "SUCCESS" });
    db.prepare("UPDATE certificates SET anchor_status='anchored', tx_hash=COALESCE(?,tx_hash), block_number=COALESCE(?,block_number), contract_address=? WHERE id=?").run(r.txHash, r.blockNumber, r.address, certId);
    return true;
  } catch (e) { console.error(`[anchor] ${certId}: ${e.shortMessage || e.message}`); return false; }
}
let reconciling = false;
async function reconcile() { // heal after blockchain restarts + retry pending anchors
  if (reconciling) return; reconciling = true;
  try {
    const e = await chain.ensure();
    if (e.redeployed) { db.prepare("UPDATE certificates SET anchor_status='pending', tx_hash=NULL, block_number=NULL").run(); console.log("[chain] re-anchoring all certificates on the new contract"); audit(null, "Chain redeployed", `Registry ${e.address}; certificates re-anchored`); }
    for (const r of db.prepare("SELECT id FROM certificates WHERE anchor_status='pending' ORDER BY issued_at").all()) await anchorOne(r.id);
  } catch (e) { /* chain down; try again later */ } finally { reconciling = false; }
}
const pubCert = r => ({ id: r.id, device_id: r.device_id, hash: r.hash, algorithm: r.algorithm, operator_id: r.operator_id, submitted_by: r.submitted_by, agent_id: r.agent_id, source: r.source, anchor_status: r.anchor_status, tx_hash: r.tx_hash, block_number: r.block_number, contract_address: r.contract_address, issued_at: r.issued_at });
const CERT_COLS = "id,device_id,hash,algorithm,operator_id,submitted_by,agent_id,source,anchor_status,tx_hash,block_number,contract_address,issued_at";   // everything but the certificate itself, which can be large
// Newest first. ?q= searches all certificates, ?offset= and ?limit= (at most 500) read the next ones. X-Total-Count says how many match.
app.get("/api/certificates", A, (req, res) => {
  const num = (v, d, max) => (/^\d{1,9}$/.test(v || "") ? Math.min(Number(v), max) : d), q = str(req.query.q, 100);
  const where = q ? `WHERE ${["id", "device_id", "operator_id", "algorithm", "hash", "tx_hash"].map(k => `${k} LIKE @q ESCAPE '\\'`).join(" OR ")}` : "";
  const p = q ? { q: `%${q.replace(/[\\%_]/g, "\\$&")}%` } : {};
  res.set("X-Total-Count", String(db.prepare(`SELECT COUNT(*) c FROM certificates ${where}`).get(p).c));
  res.json(db.prepare(`SELECT ${CERT_COLS} FROM certificates ${where} ORDER BY issued_at DESC, id LIMIT @limit OFFSET @offset`).all({ ...p, limit: num(req.query.limit, 500, 500), offset: num(req.query.offset, 0, 1e9) }).map(pubCert));
});
app.get("/api/certificates/:id", A, (req, res) => {
  const r = db.prepare("SELECT * FROM certificates WHERE id=?").get(req.params.id);
  if (!r) throw httpError(404, "Certificate not found");
  res.json({ ...pubCert(r), certificate: JSON.parse(r.json), organization: cfg.org });
});
// Accept certificates produced by the desktop agent (secure_data_wipe_agent.py) and anchor them. The certificate must be signed
// by an enrolled agent, and the recorded operator is the signed-in user, not the name written in the certificate.
function signingAgent(agentId, signature, certHash) {
  const a = db.prepare("SELECT * FROM agents WHERE id=? AND revoked=0").get(str(agentId, 60));
  if (!a || !a.sign_key || typeof signature !== "string" || !/^[0-9a-f]{64}$/.test(signature)) return null;
  const want = crypto.createHmac("sha256", a.sign_key).update(certHash).digest();
  return crypto.timingSafeEqual(want, Buffer.from(signature, "hex")) ? a : null;
}
const sameDevice = (own, claimed) => { if (claimed !== undefined && claimed !== null && claimed !== "" && claimed !== own) throw httpError(403, `This certificate is for device ${str(claimed, 40) || "?"}, but this computer is enrolled as ${own}`); };
const storable = c => { const e = cert.checkNew(c); if (e.length) throw httpError(422, "Certificate rejected: " + e.join("; ")); };
app.post("/api/certificates/ingest", A, WRITE, certJson, wrap(async (req, res) => {
  const c = req.body && req.body.certificate;
  const v = await validateTrusted(c);
  if (!v.ok) throw httpError(422, "Certificate rejected: " + v.errors.slice(0, 5).join("; "));
  storable(c);
  const agent = signingAgent(req.body.agentId, req.body.signature, c.certificate_hash);
  if (!agent) throw httpError(403, "This certificate is not signed by an enrolled computer. Add the device on the website, enroll this computer with its code, then submit it again from the app.");
  if (req.user.app_agent !== agent.id) throw httpError(403, "Sign in in the app on the enrolled computer to upload its certificates.");
  if (!agent.device_id) throw httpError(403, "This computer is not linked to a device. Enroll it again with a new code.");
  const deviceId = agent.device_id;   // the enrollment decides, never the certificate or the request
  sameDevice(deviceId, req.body.deviceId); sameDevice(deviceId, c.device_id);
  if (db.prepare("SELECT 1 FROM certificates WHERE hash=? OR id=?").get(c.certificate_hash, c.certificate_id)) throw httpError(409, "This certificate is already registered");
  storeCertificate(c, { deviceId, operator: req.user.username, source: "agent", submittedBy: req.user.username, agentId: agent.id });
  const ok = await anchorOne(c.certificate_id);
  audit(req.user, "Agent certificate ingested", `${c.certificate_id} device=${deviceId} agent=${agent.id} anchored=${ok}${c.operator_id !== req.user.username ? ` operator named in certificate="${str(c.operator_id, 60)}"` : ""}`);
  res.status(201).json(pubCert(db.prepare(`SELECT ${CERT_COLS} FROM certificates WHERE id=?`).get(c.certificate_id)));
}));

// ================= verification (public) =================
async function verifyCertificate(c) {
  const v = await validatePublic(c);
  let ch = { exists: false };
  if (v.hashOk) try { ch = await chain.lookup(c.certificate_hash); } catch (e) { ch = { reachable: false }; }
  const mismatches = [];
  if (ch.exists) {
    if (c.device_id && ch.record.deviceId !== c.device_id) mismatches.push("device_id differs from blockchain record");
    if (ch.record.algorithm !== c.algorithm) mismatches.push("algorithm differs from blockchain record");
  }
  let status;
  if (!v.hashOk) status = "TAMPERED";
  else if (ch.reachable === false) status = "CHAIN_UNAVAILABLE";
  else if (!ch.exists) status = "NOT_ON_CHAIN";
  else if (!v.ok || mismatches.length) status = "INVALID";
  else status = "VALID";
  return { status, hashMatches: v.hashOk, structureValid: v.ok, digestsSkipped: v.digestsSkipped, errors: [...v.errors, ...mismatches], onChain: !!ch.exists, chainRecord: ch.record || null, contract: ch.address || null, certificateHash: c.certificate_hash };
}
// Public lookup needs an unguessable reference. Device IDs are guessable, so they are not accepted.
app.get("/api/verify/:ref", limiter("verify", 60), wrap(async (req, res) => {
  const ref = str(req.params.ref, 200);
  const r = db.prepare("SELECT * FROM certificates WHERE id=? OR hash=? OR tx_hash=?").get(ref, ref.toLowerCase(), ref);
  if (!r) return res.status(404).json({ status: "NOT_FOUND", error: "No certificate matches that reference" });
  const c = JSON.parse(r.json);
  res.json({ ...(await verifyCertificate(c)), certificate: pubCert(r), summary: { certificate_id: c.certificate_id, device_id: r.device_id, algorithm: c.algorithm, operator_id: c.operator_id, completed_at: c.completed_at, file_count: c.file_count, total_bytes: c.total_bytes } });
}));
app.post("/api/verify", limiter("verify", 60), publicCert, wrap(async (req, res) => { // verify an uploaded certificate file independently of our DB
  const c = req.body && req.body.certificate;
  if (!c || typeof c !== "object") throw httpError(400, "Provide the certificate JSON in { certificate }");
  const out = await verifyCertificate(c);
  res.json({ ...out, summary: { certificate_id: c.certificate_id, device_id: c.device_id, algorithm: c.algorithm, operator_id: c.operator_id, completed_at: c.completed_at, file_count: c.file_count, total_bytes: c.total_bytes } });
}));

// ================= stats / audit =================
app.get("/api/stats", A, wrap(async (req, res) => {
  const n = sql => db.prepare(sql).get().c;
  res.json({
    devices: n("SELECT COUNT(*) c FROM devices"), wiped: n("SELECT COUNT(*) c FROM devices WHERE status IN ('Files wiped','Data drives wiped')"),
    certificates: n("SELECT COUNT(*) c FROM certificates"), anchored: n("SELECT COUNT(*) c FROM certificates WHERE anchor_status='anchored'"),
    pending: n("SELECT COUNT(*) c FROM certificates WHERE anchor_status='pending'"), jobsRunning: n("SELECT COUNT(*) c FROM jobs WHERE status IN ('queued','running')"),
    blockchain: await chain.status()
  });
}));
app.get("/api/audit", A, READ_AUDIT, (req, res) => res.json(db.prepare("SELECT seq,time,user,role,action,detail,hash FROM audit ORDER BY seq DESC LIMIT ?").all(Math.min(Number(req.query.limit) || 300, 2000))));
app.get("/api/audit/verify", A, READ_AUDIT, (req, res) => res.json(verifyAudit()));

// ================= connected agents: enrollment, heartbeat, list =================
// Agents report every 10 s. A computer is online if it was heard from in the last 30 s, has not said goodbye since, and somebody
// is signed in to the app on it. A background agent has no window to sign in, so for that one being connected is enough.
// This is the only place that decides it, so every page shows the same status.
const ONLINE_MS = 30000;
function sessionUser(a) {   // who is signed in to the desktop app on this computer, or null
  if (!a.session || a.session_until < now()) return null;
  const u = db.prepare("SELECT * FROM users WHERE id=? AND active=1 AND token_version=?").get(a.session_user, a.session_version);
  return u && APP_ROLES.includes(u.role) ? u : null;
}
const APP_ROLES = ["Admin", "Technician"];
const canWork = a => !!a.service || !!sessionUser(a);
const connection = a => { const seen = a.last_seen ? Date.now() - Date.parse(a.last_seen) : null;
  return { online: seen !== null && seen < ONLINE_MS && !a.offline_at && canWork(a), seen_seconds: seen === null ? null : Math.max(0, Math.round(seen / 1000)) }; };
function deviceConnections() {   // device ID -> its most recently seen computer
  const m = new Map();
  for (const a of db.prepare("SELECT * FROM agents WHERE revoked=0 AND device_id IS NOT NULL ORDER BY last_seen").all()) {
    const c = { hostname: a.hostname, ...connection(a) }, old = m.get(a.device_id); if (!old || c.online || !old.online) m.set(a.device_id, c);
  }
  return m;
}
const CODE_CHARS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const sha = v => crypto.createHash("sha256").update(v).digest("hex");
const newCode = () => { let c = ""; for (const b of crypto.randomBytes(8)) c += CODE_CHARS[b % CODE_CHARS.length]; return c.slice(0, 4) + "-" + c.slice(4); };
// Each agent signs its certificates with a key derived from its secret token (same derivation in secure_data_wipe_agent.py).
const signKey = token => crypto.createHmac("sha256", token).update("secure-data-wipe-certificate-v1").digest("hex");
function agentAuth(req, res, next) {
  const h = req.headers.authorization || "";
  if (!h.startsWith("Bearer ")) return next(httpError(401, "Agent token required"));
  const a = db.prepare("SELECT * FROM agents WHERE token_hash=? AND revoked=0").get(sha(h.slice(7)));
  if (!a) return next(httpError(401, "Agent not recognised (revoked or unknown)"));
  if (!a.sign_key) { a.sign_key = signKey(h.slice(7)); db.prepare("UPDATE agents SET sign_key=? WHERE id=?").run(a.sign_key, a.id); }   // enrolled before signing existed
  db.prepare("UPDATE agents SET last_seen=?, offline_at=NULL WHERE id=?").run(now(), a.id);   // any call counts as a sign of life, also during a long wipe
  req.agent = a; next();
}
const NEED_LOGIN = "Nobody is signed in on this computer. Sign in in the app.";
const revokeAgents = (deviceId, user, why) => { for (const a of db.prepare("SELECT id FROM agents WHERE device_id=? AND revoked=0").all(deviceId)) { db.prepare("UPDATE agents SET revoked=1 WHERE id=?").run(a.id); audit(user, "Agent revoked", `${a.id}: ${why}`); } };
// A single-use code (valid 30 min) for the computer of one device; the agent exchanges it for its own secret token. A new code replaces an unused one.
function enrollCode(deviceId, user) {
  const code = newCode(), expires = new Date(Date.now() + 30 * 60000).toISOString();
  db.prepare("DELETE FROM enroll_codes WHERE device_id=? AND used_at IS NULL").run(deviceId);
  db.prepare("INSERT INTO enroll_codes(code_hash,device_id,created_by,expires_at) VALUES(?,?,?,?)").run(sha(code), deviceId, user.username, expires);
  audit(user, "Agent enrollment code created", `for device ${deviceId}`);
  return { code, expires, deviceId };
}
app.post("/api/agents/enroll-code", A, ADMIN, (req, res) => {
  const dev = str(req.body && req.body.deviceId, 40);
  if (!db.prepare("SELECT 1 FROM devices WHERE id=?").get(dev)) throw httpError(404, "Device not found");
  res.status(201).json(enrollCode(dev, req.user));
});
app.post("/api/agent/enroll", (req, res) => {
  const key = `enroll|${req.ip}`; count(key, 10);   // wrong codes only: a whole office can share one address
  const b = req.body || {};
  let code = str(b.code, 20).toUpperCase().replace(/[\s-]/g, ""); code = code.slice(0, 4) + "-" + code.slice(4);
  const row = db.prepare("SELECT * FROM enroll_codes WHERE code_hash=?").get(sha(code));
  if (!row || row.used_at || row.expires_at < now()) { audit({ username: "agent", role: "-" }, "Agent enrollment refused", req.ip); throw httpError(403, "Invalid, used or expired enrollment code"); }
  uncount(key);
  const token = crypto.randomBytes(32).toString("hex"), id = uid("AGT");
  db.transaction(() => {
    if (!db.prepare("UPDATE enroll_codes SET used_at=? WHERE code_hash=? AND used_at IS NULL").run(now(), row.code_hash).changes) throw httpError(403, "Code already used");
    if (row.device_id) revokeAgents(row.device_id, { username: row.created_by, role: "Admin" }, `replaced by ${id}`);   // one device is one computer
    db.prepare("INSERT INTO agents(id,device_id,hostname,os,agent_version,token_hash,sign_key,enrolled_at,last_ip,service) VALUES(?,?,?,?,?,?,?,?,?,?)")
      .run(id, row.device_id, str(b.hostname, 80), str(b.os, 60), str(b.agentVersion, 20), sha(token), signKey(token), now(), req.ip, isService(b.agentVersion));
  })();
  audit({ username: row.created_by, role: "Admin" }, "Agent enrolled", `${id} host=${str(b.hostname, 80)} device=${row.device_id || "-"}`);
  res.status(201).json({ agentId: id, token, deviceId: row.device_id });
});
const isService = version => (/-svc$/.test(str(version, 20)) ? 1 : 0);
// Sign-in in the desktop app. The computer's own token is needed too, so only an enrolled computer can do this.
app.post("/api/agent/login", limiter("login", 20), agentAuth, wrap(async (req, res) => {
  let u; try { u = await checkLogin(req, true); } catch (e) { throw e.status === 401 ? httpError(403, e.message) : e; }   // 401 is kept for a revoked computer
  if (u.must_change) throw httpError(403, "Log in on the website first and choose your own password.");
  if (!APP_ROLES.includes(u.role)) throw httpError(403, "Auditor accounts are read-only. Use a Technician or Admin account.");
  const sid = crypto.randomBytes(16).toString("hex"), until = new Date(Date.now() + auth.SESSION_HOURS * 3600000).toISOString();
  db.prepare("UPDATE agents SET session=?, session_user=?, session_version=?, session_until=? WHERE id=?").run(sid, u.id, u.token_version, until, req.agent.id);
  audit(u, "Signed in on computer", `${req.agent.id} (${req.agent.hostname}) device=${req.agent.device_id || "-"}`);
  res.json({ token: auth.sign(u, { agt: req.agent.id, sid }), user: auth.pub(u), until, deviceId: req.agent.device_id });
}));
app.post("/api/agent/heartbeat", agentAuth, (req, res) => {
  const b = req.body || {}, num = v => (Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0);
  const drives = (Array.isArray(b.drives) ? b.drives : []).slice(0, 26).map(d => ({ path: str(d && d.path, 10), label: str(d && d.label, 40), system: !!(d && d.system), total: num(d && d.total), free: num(d && d.free) }));
  db.prepare("UPDATE agents SET last_seen=?, drives=?, hostname=COALESCE(NULLIF(?,''),hostname), agent_version=COALESCE(NULLIF(?,''),agent_version), last_ip=? WHERE id=?")
    .run(now(), JSON.stringify(drives), str(b.hostname, 80), str(b.agentVersion, 20), req.ip, req.agent.id);
  if (str(b.agentVersion, 20)) { req.agent.service = isService(b.agentVersion); db.prepare("UPDATE agents SET service=? WHERE id=?").run(req.agent.service, req.agent.id); }
  // The agent names the wipe it is working on. Reading a very large file gives no progress for a long time, but the wipe is alive.
  if (str(b.running, 60)) db.prepare("UPDATE commands SET updated_at=? WHERE id=? AND agent_id=? AND status='running'").run(now(), str(b.running, 60), req.agent.id);
  if (!canWork(req.agent)) throw httpError(403, NEED_LOGIN);
  sweepCommands();
  const c = db.prepare("SELECT * FROM commands WHERE agent_id=? AND status IN ('pending','awaiting_code','accepted') ORDER BY created_at LIMIT 1").get(req.agent.id);
  let command = null;
  if (c) {
    if (c.status === "pending") { c.status = c.require_code ? "awaiting_code" : "accepted"; db.prepare("UPDATE commands SET status=?, updated_at=?, message=? WHERE id=?").run(c.status, now(), c.require_code ? "Waiting for the code to be entered on the computer" : "Starting", c.id); audit({ username: c.requested_by, role: "Admin" }, "Remote wipe delivered to agent", c.id); }
    command = { id: c.id, scope: c.scope, paths: JSON.parse(c.paths), method: c.method, requireCode: !!c.require_code, requestedBy: c.requested_by, status: c.status, deviceId: req.agent.device_id, expiresAt: c.expires_at };
  }
  res.json({ ok: true, command, serverTime: now() });
});
app.post("/api/agent/offline", agentAuth, (req, res) => { db.prepare("UPDATE agents SET offline_at=?, session=NULL WHERE id=?").run(now(), req.agent.id); res.json({ ok: true }); });   // app closed or signed out, or service stopped
app.get("/api/agents", A, ADMIN, (req, res) => {
  res.json(db.prepare("SELECT a.*, d.model AS device_model, d.serial AS device_serial FROM agents a LEFT JOIN devices d ON d.id=a.device_id WHERE a.revoked=0 ORDER BY a.enrolled_at DESC").all().map(a => ({
    id: a.id, device_id: a.device_id, device_model: a.device_model, device_serial: a.device_serial, require_confirm: !!a.require_confirm, hostname: a.hostname, os: a.os, agent_version: a.agent_version,
    drives: JSON.parse(a.drives), enrolled_at: a.enrolled_at, last_seen: a.last_seen, last_ip: a.last_ip,
    user: (sessionUser(a) || {}).username || null, service: !!a.service, ...connection(a) })));
});
app.delete("/api/agents/:id", A, ADMIN, (req, res) => {
  if (!db.prepare("UPDATE agents SET revoked=1 WHERE id=? AND revoked=0").run(req.params.id).changes) throw httpError(404, "Agent not found");
  audit(req.user, "Agent revoked", req.params.id); res.json({ ok: true });
});

// ================= remote wipe commands (Admin requests; the agent accepts on the computer) =================
const LOST = "Lost contact with the agent while running";
const COMMAND_TTL_MS = 15 * 60000, ACTIVE = ["pending", "awaiting_code", "accepted", "running"];
const cmdPub = c => ({ id: c.id, agent_id: c.agent_id, hostname: c.hostname, scope: c.scope, paths: JSON.parse(c.paths), method: c.method, status: c.status, require_code: !!c.require_code,
  requested_by: c.requested_by, created_at: c.created_at, expires_at: c.expires_at, finished_at: c.finished_at, progress: c.progress, message: c.message,
  certificate_ids: JSON.parse(c.certificate_ids), result: c.result ? JSON.parse(c.result) : null });
function sweepCommands() {
  const t = now(), stale = new Date(Date.now() - 5 * 60000).toISOString();
  for (const c of db.prepare("SELECT id,requested_by FROM commands WHERE status IN ('pending','awaiting_code','accepted') AND expires_at < ?").all(t)) {
    db.prepare("UPDATE commands SET status='expired', finished_at=?, updated_at=?, message='Expired before it was accepted on the computer' WHERE id=?").run(t, t, c.id);
    audit({ username: c.requested_by, role: "Admin" }, "Remote wipe expired", c.id);
  }
  for (const c of db.prepare("SELECT id,requested_by FROM commands WHERE status='running' AND updated_at < ?").all(stale)) {
    db.prepare("UPDATE commands SET status='failed', finished_at=?, updated_at=?, message=? WHERE id=?").run(t, t, LOST, c.id);
    audit({ username: c.requested_by, role: "Admin" }, "Remote wipe FAILED", `${c.id}: lost contact with the agent`);
  }
}
const okPath = p => typeof p === "string" && p.length >= 4 && p.length <= 300 && !/[\u0000-\u001f]/.test(p) && (/^[A-Za-z]:[\\/]/.test(p) || p.startsWith("/")) && !/^[A-Za-z]:[\\/]*$/.test(p) && !/^\/+$/.test(p);

app.patch("/api/agents/:id", A, ADMIN, (req, res) => {
  const a = db.prepare("SELECT * FROM agents WHERE id=? AND revoked=0").get(req.params.id);
  if (!a) throw httpError(404, "Agent not found");
  const b = req.body || {};
  if (b.requireConfirm === undefined) return res.json({ ok: true, require_confirm: !!a.require_confirm });
  const v = b.requireConfirm ? 1 : 0;
  db.prepare("UPDATE agents SET require_confirm=? WHERE id=?").run(v, a.id);
  audit(req.user, "Agent confirmation setting changed", `${a.id} (${a.hostname}): confirmation code on device ${v ? "ON" : "OFF"}`);
  res.json({ ok: true, require_confirm: !!v });
});
app.post("/api/agents/:id/commands", A, ADMIN, (req, res) => {
  sweepCommands();
  const a = db.prepare("SELECT a.*, d.serial AS device_serial FROM agents a LEFT JOIN devices d ON d.id=a.device_id WHERE a.id=? AND a.revoked=0").get(req.params.id);
  if (!a) throw httpError(404, "Agent not found");
  if (!connection(a).online) throw httpError(409, "That computer is offline");
  if (db.prepare(`SELECT 1 FROM commands WHERE agent_id=? AND status IN (${ACTIVE.map(() => "?").join(",")})`).get(a.id, ...ACTIVE)) throw httpError(409, "This computer already has an active remote wipe request");
  const b = req.body || {}, scope = b.scope, method = b.method || "DOD_3PASS";
  if (!["folders", "data_drives"].includes(scope)) throw httpError(400, "Invalid scope");
  if (!cert.METHODS[method]) throw httpError(400, "Unknown wipe method");
  let paths = [];
  if (scope === "folders") {
    paths = (Array.isArray(b.paths) ? b.paths : []).map(p => str(p, 300)).filter(Boolean);
    if (!paths.length || paths.length > 20 || !paths.every(okPath)) throw httpError(400, "Enter 1 to 20 absolute folder paths such as D:\\Projects (drive roots are not allowed)");
  }
  const expected = (a.device_serial || a.hostname || "").trim().toLowerCase();
  if (!expected || str(b.confirmText, 100).toLowerCase() !== expected) throw httpError(400, `Type ${a.device_serial ? "the device serial number" : "the computer name"} exactly to confirm`);
  const id = uid("CMD"), t = now(), exp = new Date(Date.now() + COMMAND_TTL_MS).toISOString();
  const code = a.require_confirm ? String(crypto.randomInt(0, 1000000)).padStart(6, "0") : null;
  db.prepare("INSERT INTO commands(id,agent_id,scope,paths,method,status,require_code,code_hash,requested_by,created_at,expires_at,updated_at,message) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")
    .run(id, a.id, scope, JSON.stringify(paths), method, "pending", a.require_confirm ? 1 : 0, code ? sha(id + ":" + code) : null, req.user.username, t, exp, t, "Waiting for the computer to pick it up");
  audit(req.user, "Remote wipe requested", `${id} on ${a.hostname} scope=${scope}${paths.length ? " paths=" + paths.join(" | ") : ""} confirmation=${a.require_confirm ? "code on device" : "UNATTENDED"}`);
  res.status(201).json({ command: cmdPub({ ...db.prepare("SELECT * FROM commands WHERE id=?").get(id), hostname: a.hostname }), code: code ? code.slice(0, 3) + "-" + code.slice(3) : null });
});
app.get("/api/commands", A, ADMIN, (req, res) => {
  sweepCommands();
  res.json(db.prepare("SELECT c.*, a.hostname FROM commands c LEFT JOIN agents a ON a.id=c.agent_id ORDER BY c.created_at DESC LIMIT 50").all().map(cmdPub));
});
app.post("/api/commands/:id/cancel", A, ADMIN, (req, res) => {
  const t = now();
  if (!db.prepare("UPDATE commands SET status='cancelled', finished_at=?, updated_at=?, message='Cancelled by an administrator' WHERE id=? AND status IN ('pending','awaiting_code','accepted')").run(t, t, req.params.id).changes) throw httpError(409, "Only requests that have not started can be cancelled");
  audit(req.user, "Remote wipe cancelled", req.params.id); res.json({ ok: true });
});

// ---- agent side of the command channel
const ownCmd = req => { const c = db.prepare("SELECT * FROM commands WHERE id=? AND agent_id=?").get(req.params.id, req.agent.id); if (!c) throw httpError(404, "Command not found"); return c; };
app.post("/api/agent/commands/:id/accept", agentAuth, (req, res) => {
  sweepCommands();
  if (!canWork(req.agent)) throw httpError(403, NEED_LOGIN);
  const c = ownCmd(req), who = { username: c.requested_by, role: "Admin" };
  if (!["awaiting_code", "accepted"].includes(c.status)) throw httpError(409, `This request is no longer waiting for approval (${c.status})`);
  if (c.require_code) {
    const code = String((req.body && req.body.code) || "").replace(/\D/g, "");
    const good = code.length === 6 && crypto.timingSafeEqual(Buffer.from(sha(c.id + ":" + code)), Buffer.from(c.code_hash));
    if (!good) {
      const n = c.attempts + 1, t = now();
      if (n >= 5) { db.prepare("UPDATE commands SET status='cancelled', attempts=?, finished_at=?, updated_at=?, message='Cancelled after too many wrong codes' WHERE id=?").run(n, t, t, c.id); audit(who, "Remote wipe cancelled", `${c.id}: too many wrong codes on the device`); throw httpError(403, "Too many wrong codes. The request was cancelled."); }
      db.prepare("UPDATE commands SET attempts=? WHERE id=?").run(n, c.id);
      audit(who, "Remote wipe code rejected", `${c.id}: wrong code (${n}/5)`);
      throw httpError(403, `Wrong code (${5 - n} attempts left)`);
    }
  }
  db.prepare("UPDATE commands SET status='running', accepted_at=?, updated_at=?, message='Running' WHERE id=?").run(now(), now(), c.id);
  audit(who, "Remote wipe accepted on device", `${c.id} ${c.require_code ? "(code entered)" : "(unattended)"}`);
  res.json({ ok: true, scope: c.scope, paths: JSON.parse(c.paths), method: c.method, requestedBy: c.requested_by, deviceId: req.agent.device_id });
});
app.post("/api/agent/commands/:id/decline", agentAuth, (req, res) => {
  const c = ownCmd(req), t = now();
  if (!db.prepare("UPDATE commands SET status='cancelled', finished_at=?, updated_at=?, message='Declined on the computer' WHERE id=? AND status IN ('awaiting_code','accepted','pending')").run(t, t, c.id).changes) throw httpError(409, "Request already started or finished");
  audit({ username: c.requested_by, role: "Admin" }, "Remote wipe declined on device", c.id); res.json({ ok: true });
});
app.post("/api/agent/commands/:id/progress", agentAuth, (req, res) => {
  const c = ownCmd(req), b = req.body || {};
  if (c.status === "running") db.prepare("UPDATE commands SET progress=?, message=?, updated_at=? WHERE id=?").run(Math.min(100, Math.max(0, Number(b.percent) || 0)), str(b.message, 200), now(), c.id);
  res.json({ ok: true });
});
app.post("/api/agent/commands/:id/certificate", agentAuth, certJson, wrap(async (req, res) => {
  // Also after the request has ended, and after the same device was enrolled again: a late certificate is still the proof of that wipe.
  const c = db.prepare("SELECT c.* FROM commands c JOIN agents a ON a.id=c.agent_id WHERE c.id=? AND (a.id=? OR a.device_id=?)").get(req.params.id, req.agent.id, req.agent.device_id);
  if (!c || !c.accepted_at) throw httpError(404, "This computer has not started that request");
  const k = req.body && req.body.certificate, v = await validateTrusted(k);
  if (!v.ok) throw httpError(422, "Certificate rejected: " + v.errors.slice(0, 3).join("; "));
  storable(k); if (req.agent.device_id) sameDevice(req.agent.device_id, k.device_id);
  if (db.prepare("SELECT 1 FROM certificates WHERE hash=? OR id=?").get(k.certificate_hash, k.certificate_id)) throw httpError(409, "Already registered");
  const dev = req.agent.device_id || str(req.agent.hostname, 40) || req.agent.id;
  storeCertificate(k, { deviceId: dev, operator: `${c.requested_by} (remote)`, source: "remote", submittedBy: c.requested_by, agentId: req.agent.id });
  const ok = await anchorOne(k.certificate_id);
  const ids = JSON.parse(db.prepare("SELECT certificate_ids FROM commands WHERE id=?").get(c.id).certificate_ids);   // read again: another one may have arrived meanwhile
  db.prepare("UPDATE commands SET certificate_ids=?, updated_at=? WHERE id=?").run(JSON.stringify([...ids, k.certificate_id]), now(), c.id);
  res.status(201).json({ ok: true, anchored: ok });
}));
app.post("/api/agent/commands/:id/result", agentAuth, (req, res) => {
  const c = ownCmd(req), b = req.body || {}, t = now();
  if (c.status !== "running" && !(c.status === "failed" && c.message === LOST)) throw httpError(409, "Request is not running");
  const status = b.status === "completed" ? "completed" : "failed";
  const skipped = (Array.isArray(b.skipped) ? b.skipped : []).slice(0, 200).map(s => ({ path: str(s && s.path, 300), reason: str(s && s.reason, 200) }));
  const result = { skipped, note: "The Windows system drive is never wiped by the agent. Whole-disk erasure needs MDM or boot media." };
  const msg = str(b.message, 300) || (status === "completed" ? "Completed" : "Failed");
  db.prepare("UPDATE commands SET status=?, progress=?, finished_at=?, updated_at=?, message=?, result=? WHERE id=?").run(status, status === "completed" ? 100 : c.progress, t, t, msg, JSON.stringify(result), c.id);
  if (status === "completed" && c.scope === "data_drives" && !skipped.length) db.prepare("UPDATE devices SET status=? WHERE id=?").run(DRIVES_WIPED, req.agent.device_id);
  audit({ username: c.requested_by, role: "Admin" }, status === "completed" ? "Remote wipe completed" : "Remote wipe FAILED", `${c.id}: ${msg} (${JSON.parse(c.certificate_ids).length} certificate(s), ${skipped.length} skipped)`);
  res.json({ ok: true });
});

// ================= logs (wipe events + activity, filterable) =================
app.get("/api/logs", A, READ_AUDIT, (req, res) => {
  const q = str(req.query.q, 100).toLowerCase(), kind = str(req.query.kind, 20), out = [];
  if (kind !== "activity") for (const c of db.prepare("SELECT id,device_id,algorithm,operator_id,source,anchor_status,issued_at,file_count,total_bytes FROM certificates ORDER BY issued_at DESC LIMIT 500").all()) {
    out.push({ time: c.issued_at, kind: "wipe", user: c.operator_id, title: `Wipe certified (${c.source})`, detail: `${c.device_id} - ${c.file_count} file(s), ${c.total_bytes} bytes - ${c.algorithm} - blockchain: ${c.anchor_status}`, ref: c.id });
  }
  if (kind !== "wipe") for (const a of db.prepare("SELECT time,user,action,detail FROM audit ORDER BY seq DESC LIMIT 1000").all())
    out.push({ time: a.time, kind: "activity", user: a.user, title: a.action, detail: a.detail });
  const list = out.filter(r => !q || `${r.user} ${r.title} ${r.detail}`.toLowerCase().includes(q)).sort((a, b) => b.time.localeCompare(a.time)).slice(0, 500);
  res.json(list);
});

// ================= blockchain view =================
app.get("/api/blockchain", A, wrap(async (req, res) => {
  const st = await chain.status();
  let blocks = []; if (st.reachable) { try { blocks = await chain.recentBlocks(12); } catch (e) {} }
  const byTx = new Map(db.prepare("SELECT id,tx_hash,device_id FROM certificates WHERE tx_hash IS NOT NULL").all().map(r => [r.tx_hash, r]));
  blocks = blocks.map(b => ({ ...b, certificates: b.txs.map(t => byTx.get(t)).filter(Boolean).map(r => ({ id: r.id, device_id: r.device_id })) }));
  const head = blocks[0] ? blocks[0].hash : null, h = st.block ?? null;
  const nodes = [{ id: "node-1", name: "Primary node", role: "Admin (this server)", real: true, status: st.reachable ? "online" : "offline", height: h, head }]
    .concat([["Auditor node", "Auditor"], ["Backup node", "Backup"], ["Regulator node", "Regulator"]].map(([name, role], i) => ({ id: `node-${i + 2}`, name, role, real: false, status: "simulated", height: h, head })));
  res.json({ status: st, blocks, nodes, note: "Only the primary node is a real running node. The other nodes are SIMULATED replicas shown for demonstration." });
}));

// Everything the blockchain map draws: registered devices, the newest certificates and the block that holds each one.
const MAP_LIMIT = 500;
app.get("/api/blockchain/map", A, wrap(async (req, res) => {
  const m = deviceConnections(), certs = db.prepare(`SELECT ${CERT_COLS} FROM certificates ORDER BY issued_at DESC LIMIT ?`).all(MAP_LIMIT);
  res.json({ status: await chain.status(), total: db.prepare("SELECT COUNT(*) c FROM certificates").get().c,
    devices: db.prepare("SELECT id,model,status FROM devices ORDER BY created_at").all().map(d => ({ ...d, connection: m.get(d.id) || null })),
    certificates: certs.map(c => ({ id: c.id, device_id: c.device_id, hash: c.hash, operator_id: c.operator_id, algorithm: c.algorithm, issued_at: c.issued_at, anchor_status: c.anchor_status, block_number: c.block_number, tx_hash: c.tx_hash })) });
}));
app.get("/api/blockchain/blocks/:n", A, wrap(async (req, res) => {
  if (!/^\d{1,12}$/.test(req.params.n)) throw httpError(400, "Invalid block number");
  let b; try { b = await chain.block(Number(req.params.n)); } catch (e) { throw httpError(503, "The blockchain node can't be reached"); }
  if (!b) throw httpError(404, "Block not found");
  res.json(b);
}));

// ================= static + errors =================
app.use("/api", (req, res) => res.status(404).json({ error: "Unknown API endpoint" }));
// Agent installers and files (public on purpose: they contain no secrets; the enrollment code is the secret).
// .ps1/.sh/.py are sent as text/plain so that `irm ... | iex` receives text, not bytes.
// Docker copies them to agent-dist/. A server that runs from the repository takes them from there. Only the named files: that folder can hold more.
const AGENT_DIR = [path.join(cfg.ROOT, "agent-dist"), path.join(cfg.ROOT, "../secure-data-wipe-agent")].find(d => fs.existsSync(path.join(d, "install.sh")));
const AGENT_FILES = ["secure_data_wipe_headless.py", "secure_data_wipe_agent.py", "install.sh", "install.ps1", "uninstall.sh", "uninstall.ps1", "run_agent.bat", "README.md"];
app.use("/agent", (req, res, next) => (AGENT_DIR && AGENT_FILES.includes(req.path.slice(1)) ? next() : res.status(404).type("text/plain").send("Not found")));
if (AGENT_DIR) app.use("/agent", express.static(AGENT_DIR, {
  index: false, maxAge: 0,
  setHeaders: (res, p) => { if (/\.(ps1|sh|py|md|txt)$/i.test(p)) res.setHeader("Content-Type", "text/plain; charset=utf-8"); }
}));
app.use(express.static(path.join(cfg.ROOT, "public"), { index: "index.html", maxAge: 0 }));
app.use((err, req, res, next) => {
  const status = err.status || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: status === 413 ? "The request is too large" : status >= 500 && status !== 503 ? "Internal server error" : err.message });
});

wiper.root().then(r => console.log(`[wipe] sandbox: ${r}`));
app.listen(cfg.port, cfg.host, () => {
  console.log(`Secure Data Wipe ${cfg.version} listening on http://${cfg.host}:${cfg.port}`);
  reconcile(); setInterval(reconcile, 30000).unref();
});

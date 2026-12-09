const express = require("express"), path = require("path"), os = require("os"), crypto = require("crypto");
const cfg = require("./config");
const { db, audit, verifyAudit } = require("./db");
const { httpError, wrap, uid, now } = require("./util");
const auth = require("./auth"), chain = require("./chain"), wiper = require("./wiper"), cert = require("./certificate");

auth.seedUsers();
db.prepare("UPDATE jobs SET status='failed', error='Interrupted by server restart', ended_at=? WHERE status IN ('queued','running')").run(now());

const app = express();
app.set("trust proxy", "loopback");
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.set({
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"
  });
  next();
});
app.use(express.json({ limit: "8mb" }));

// ---- tiny login/verify rate limiter
const hits = new Map();
const limiter = (max) => (req, res, next) => {
  const t = Date.now(), k = req.ip + req.path;
  let h = hits.get(k); if (!h || h.reset < t) { h = { n: 0, reset: t + 300000 }; hits.set(k, h); }
  if (++h.n > max) return next(httpError(429, "Too many requests. Try again in a few minutes."));
  next();
};
setInterval(() => { const t = Date.now(); for (const [k, h] of hits) if (h.reset < t) hits.delete(k); }, 60000).unref();

const A = auth.authenticate, R = auth.requireRole;
const WRITE = R("Admin", "Technician"), ADMIN = R("Admin"), READ_AUDIT = R("Admin", "Auditor");
const str = (v, max = 200) => (typeof v === "string" ? v.trim().slice(0, max) : "");

// ================= health / config =================
app.get("/api/health", wrap(async (req, res) => {
  res.json({ ok: true, version: cfg.version, time: now(), blockchain: await chain.status() });
}));
app.get("/api/config", (req, res) => res.json({ organization: cfg.org, version: cfg.version, methods: Object.entries(cert.METHODS).map(([id, m]) => ({ id, label: m.label })) }));

// ================= auth =================
app.post("/api/auth/login", limiter(20), wrap(async (req, res) => {
  const username = str(req.body && req.body.username, 60), password = String((req.body && req.body.password) || "");
  const u = db.prepare("SELECT * FROM users WHERE username=? AND active=1").get(username);
  if (!u || !(await auth.compare(password, u.password_hash))) { audit({ username: username || "?", role: "-" }, "Login failed", req.ip); throw httpError(401, "Invalid username or password"); }
  audit(u, "Login", req.ip);
  res.json({ token: auth.sign(u), user: auth.pub(u) });
}));
app.get("/api/auth/me", A, (req, res) => res.json({ user: auth.pub(req.user) }));
app.post("/api/auth/change-password", A, wrap(async (req, res) => {
  const { current, next } = req.body || {};
  if (!(await auth.compare(String(current || ""), req.user.password_hash))) throw httpError(400, "Current password is incorrect");
  if (typeof next !== "string" || next.length < 8) throw httpError(400, "New password must be at least 8 characters");
  db.prepare("UPDATE users SET password_hash=? WHERE id=?").run(auth.hashPw(next), req.user.id);
  audit(req.user, "Password changed", ""); res.json({ ok: true });
}));

// ================= users (admin) =================
app.get("/api/users", A, ADMIN, (req, res) => res.json(db.prepare("SELECT * FROM users ORDER BY id").all().map(auth.pub)));
app.post("/api/users", A, ADMIN, (req, res) => {
  const b = req.body || {}, username = str(b.username, 40), name = str(b.name, 80);
  if (!/^[A-Za-z0-9._-]{3,40}$/.test(username)) throw httpError(400, "Username: 3-40 chars (letters, digits . _ -)");
  if (!name) throw httpError(400, "Name is required");
  if (!auth.ROLES.includes(b.role)) throw httpError(400, "Invalid role");
  if (typeof b.password !== "string" || b.password.length < 8) throw httpError(400, "Password must be at least 8 characters");
  if (db.prepare("SELECT 1 FROM users WHERE username=?").get(username)) throw httpError(409, "Username already exists");
  const r = db.prepare("INSERT INTO users(username,name,role,password_hash,created_at) VALUES(?,?,?,?,?)").run(username, name, b.role, auth.hashPw(b.password), now());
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
  if (b.password !== undefined && (typeof b.password !== "string" || b.password.length < 8)) throw httpError(400, "Password must be at least 8 characters");
  db.prepare("UPDATE users SET name=?, role=?, active=?, password_hash=? WHERE id=?")
    .run(b.name !== undefined ? str(b.name, 80) || u.name : u.name, role, active, b.password ? auth.hashPw(b.password) : u.password_hash, u.id);
  audit(req.user, "User updated", `${u.username}${b.password ? " (password reset)" : ""}`);
  res.json(auth.pub(db.prepare("SELECT * FROM users WHERE id=?").get(u.id)));
});

// ================= devices =================
app.get("/api/devices", A, (req, res) => res.json(db.prepare("SELECT * FROM devices ORDER BY created_at DESC").all()));
app.get("/api/devices/:id", A, (req, res) => {
  const d = db.prepare("SELECT * FROM devices WHERE id=?").get(req.params.id);
  if (!d) throw httpError(404, "Device not found");
  res.json({ ...d, certificates: db.prepare("SELECT id,issued_at,algorithm,anchor_status FROM certificates WHERE device_id=? ORDER BY issued_at DESC").all(d.id) });
});
app.post("/api/devices", A, WRITE, (req, res) => {
  const b = req.body || {}, id = str(b.id, 40), serial = str(b.serial, 80), model = str(b.model, 120);
  if (!/^[A-Za-z0-9._-]{1,40}$/.test(id)) throw httpError(400, "Device ID: letters, digits . _ - only");
  if (!serial || !model) throw httpError(400, "Serial number and model are required");
  if (db.prepare("SELECT 1 FROM devices WHERE id=?").get(id)) throw httpError(409, "Device ID already exists");
  const status = ["Ready", "Pending Review"].includes(b.status) ? b.status : "Ready";
  db.prepare("INSERT INTO devices(id,serial,model,storage,department,status,created_at) VALUES(?,?,?,?,?,?,?)").run(id, serial, model, str(b.storage, 60), str(b.department, 80), status, now());
  audit(req.user, "Device registered", `${id} (${serial})`);
  res.status(201).json(db.prepare("SELECT * FROM devices WHERE id=?").get(id));
});
app.delete("/api/devices/:id", A, ADMIN, (req, res) => {
  if (db.prepare("SELECT 1 FROM certificates WHERE device_id=?").get(req.params.id)) throw httpError(409, "Device has certificates and cannot be deleted");
  if (!db.prepare("DELETE FROM devices WHERE id=?").run(req.params.id).changes) throw httpError(404, "Device not found");
  audit(req.user, "Device deleted", req.params.id); res.json({ ok: true });
});

// ================= wipe: browse / preview / jobs =================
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
      files: r.files, tool: { name: "Sprint Sync Wipe Service", version: cfg.version }
    };
    c.certificate_hash = cert.hashOf(c);
    const v = cert.validate(c);
    if (!v.ok) throw new Error("Self-validation failed: " + v.errors.join("; "));
    db.prepare("INSERT INTO certificates(id,device_id,hash,algorithm,operator_id,source,json,anchor_status,issued_at) VALUES(?,?,?,?,?,?,?,?,?)")
      .run(c.certificate_id, dev.id, c.certificate_hash, c.algorithm, c.operator_id, "server", JSON.stringify(c), "pending", c.completed_at);
    db.prepare("UPDATE devices SET status='Wiped' WHERE id=?").run(dev.id);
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
async function anchorOne(certId) {
  const row = db.prepare("SELECT * FROM certificates WHERE id=?").get(certId);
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
const pubCert = r => ({ id: r.id, device_id: r.device_id, hash: r.hash, algorithm: r.algorithm, operator_id: r.operator_id, source: r.source, anchor_status: r.anchor_status, tx_hash: r.tx_hash, block_number: r.block_number, contract_address: r.contract_address, issued_at: r.issued_at });
app.get("/api/certificates", A, (req, res) => res.json(db.prepare("SELECT * FROM certificates ORDER BY issued_at DESC LIMIT 500").all().map(pubCert)));
app.get("/api/certificates/:id", A, (req, res) => {
  const r = db.prepare("SELECT * FROM certificates WHERE id=?").get(req.params.id);
  if (!r) throw httpError(404, "Certificate not found");
  res.json({ ...pubCert(r), certificate: JSON.parse(r.json), organization: cfg.org });
});
// Accept certificates produced by the Windows agent (sprint_sync_agent.py) and anchor them.
app.post("/api/certificates/ingest", A, WRITE, wrap(async (req, res) => {
  const c = req.body && req.body.certificate;
  const v = cert.validate(c);
  if (!v.ok) throw httpError(422, "Certificate rejected: " + v.errors.slice(0, 5).join("; "));
  if (db.prepare("SELECT 1 FROM certificates WHERE hash=? OR id=?").get(c.certificate_hash, c.certificate_id)) throw httpError(409, "This certificate is already registered");
  const deviceId = str(req.body.deviceId, 40) || str(c.device_id, 40) || str(c.hostname, 40);
  db.prepare("INSERT INTO certificates(id,device_id,hash,algorithm,operator_id,source,json,anchor_status,issued_at) VALUES(?,?,?,?,?,?,?,?,?)")
    .run(c.certificate_id, deviceId, c.certificate_hash, c.algorithm, c.operator_id, "agent", JSON.stringify(c), "pending", c.completed_at);
  const dev = db.prepare("SELECT 1 FROM devices WHERE id=?").get(deviceId);
  if (dev) db.prepare("UPDATE devices SET status='Wiped' WHERE id=?").run(deviceId);
  const ok = await anchorOne(c.certificate_id);
  audit(req.user, "Agent certificate ingested", `${c.certificate_id} device=${deviceId} anchored=${ok}`);
  res.status(201).json(pubCert(db.prepare("SELECT * FROM certificates WHERE id=?").get(c.certificate_id)));
}));

// ================= verification (public) =================
async function verifyCertificate(c) {
  const v = cert.validate(c);
  let ch; try { ch = await chain.lookup(c.certificate_hash); } catch (e) { ch = { reachable: false }; }
  const mismatches = [];
  if (ch.exists) {
    if (c.device_id && ch.record.deviceId !== c.device_id) mismatches.push("device_id differs from blockchain record");
    if (ch.record.operatorId !== c.operator_id) mismatches.push("operator differs from blockchain record");
    if (ch.record.algorithm !== c.algorithm) mismatches.push("algorithm differs from blockchain record");
  }
  let status;
  if (!v.hashOk) status = "TAMPERED";
  else if (ch.reachable === false) status = "CHAIN_UNAVAILABLE";
  else if (!ch.exists) status = "NOT_ON_CHAIN";
  else if (!v.ok || mismatches.length) status = "INVALID";
  else status = "VALID";
  return { status, hashMatches: v.hashOk, structureValid: v.ok, errors: [...v.errors, ...mismatches], onChain: !!ch.exists, chainRecord: ch.record || null, contract: ch.address || null, certificateHash: c.certificate_hash };
}
app.get("/api/verify/:ref", limiter(60), wrap(async (req, res) => {
  const ref = str(req.params.ref, 200);
  let r = db.prepare("SELECT * FROM certificates WHERE id=? OR hash=? OR tx_hash=?").get(ref, ref.toLowerCase(), ref);
  if (!r) r = db.prepare("SELECT * FROM certificates WHERE device_id=? ORDER BY issued_at DESC LIMIT 1").get(ref);
  if (!r) return res.status(404).json({ status: "NOT_FOUND", error: "No certificate matches that reference" });
  const c = JSON.parse(r.json);
  res.json({ ...(await verifyCertificate(c)), certificate: pubCert(r), summary: { certificate_id: c.certificate_id, device_id: r.device_id, algorithm: c.algorithm, operator_id: c.operator_id, completed_at: c.completed_at, file_count: c.file_count, total_bytes: c.total_bytes } });
}));
app.post("/api/verify", limiter(60), wrap(async (req, res) => { // verify an uploaded certificate file independently of our DB
  const c = req.body && req.body.certificate;
  if (!c || typeof c !== "object") throw httpError(400, "Provide the certificate JSON in { certificate }");
  const out = await verifyCertificate(c);
  res.json({ ...out, summary: { certificate_id: c.certificate_id, device_id: c.device_id, algorithm: c.algorithm, operator_id: c.operator_id, completed_at: c.completed_at, file_count: c.file_count, total_bytes: c.total_bytes } });
}));

// ================= stats / audit =================
app.get("/api/stats", A, wrap(async (req, res) => {
  const n = sql => db.prepare(sql).get().c;
  res.json({
    devices: n("SELECT COUNT(*) c FROM devices"), wiped: n("SELECT COUNT(*) c FROM devices WHERE status='Wiped'"),
    certificates: n("SELECT COUNT(*) c FROM certificates"), anchored: n("SELECT COUNT(*) c FROM certificates WHERE anchor_status='anchored'"),
    pending: n("SELECT COUNT(*) c FROM certificates WHERE anchor_status='pending'"), jobsRunning: n("SELECT COUNT(*) c FROM jobs WHERE status IN ('queued','running')"),
    blockchain: await chain.status()
  });
}));
app.get("/api/audit", A, READ_AUDIT, (req, res) => res.json(db.prepare("SELECT seq,time,user,role,action,detail,hash FROM audit ORDER BY seq DESC LIMIT ?").all(Math.min(Number(req.query.limit) || 300, 2000))));
app.get("/api/audit/verify", A, READ_AUDIT, (req, res) => res.json(verifyAudit()));

// ================= static + errors =================
app.use("/api", (req, res) => res.status(404).json({ error: "Unknown API endpoint" }));
app.use(express.static(path.join(cfg.ROOT, "public"), { index: "index.html", maxAge: 0 }));
app.use((err, req, res, next) => {
  const status = err.status || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: status >= 500 ? "Internal server error" : err.message });
});

wiper.root().then(r => console.log(`[wipe] sandbox: ${r}`));
app.listen(cfg.port, cfg.host, () => {
  console.log(`Sprint Sync ${cfg.version} listening on http://${cfg.host}:${cfg.port}`);
  reconcile(); setInterval(reconcile, 30000).unref();
});

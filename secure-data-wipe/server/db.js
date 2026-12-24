const fs = require("fs"), path = require("path"), Database = require("better-sqlite3");
const cfg = require("./config"), { sha256, now } = require("./util");
fs.mkdirSync(cfg.dataDir, { recursive: true });
const db = new Database(path.join(cfg.dataDir, "securedatawipe.db"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, serial TEXT NOT NULL, model TEXT NOT NULL, storage TEXT, department TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, device_id TEXT NOT NULL, target TEXT NOT NULL, method TEXT NOT NULL, status TEXT NOT NULL, progress REAL NOT NULL DEFAULT 0, message TEXT, error TEXT, certificate_id TEXT, operator_id TEXT NOT NULL, operator_name TEXT NOT NULL, file_count INTEGER, total_bytes INTEGER, created_at TEXT NOT NULL, ended_at TEXT);
CREATE TABLE IF NOT EXISTS certificates(id TEXT PRIMARY KEY, device_id TEXT NOT NULL, hash TEXT UNIQUE NOT NULL, algorithm TEXT, operator_id TEXT, source TEXT NOT NULL, json TEXT NOT NULL, anchor_status TEXT NOT NULL, tx_hash TEXT, block_number INTEGER, contract_address TEXT, issued_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT NOT NULL, user TEXT NOT NULL, role TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, device_id TEXT, hostname TEXT, os TEXT, agent_version TEXT, token_hash TEXT UNIQUE NOT NULL, drives TEXT NOT NULL DEFAULT '[]', enrolled_at TEXT NOT NULL, last_seen TEXT, last_ip TEXT, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS enroll_codes(code_hash TEXT PRIMARY KEY, device_id TEXT, created_by TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT);
`);
db.exec(`CREATE TABLE IF NOT EXISTS commands(id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, scope TEXT NOT NULL, paths TEXT NOT NULL DEFAULT '[]', method TEXT NOT NULL, status TEXT NOT NULL, require_code INTEGER NOT NULL, code_hash TEXT, attempts INTEGER NOT NULL DEFAULT 0, requested_by TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, accepted_at TEXT, finished_at TEXT, updated_at TEXT NOT NULL, progress REAL NOT NULL DEFAULT 0, message TEXT, certificate_ids TEXT NOT NULL DEFAULT '[]', result TEXT);`);
if (!db.prepare("PRAGMA table_info(agents)").all().some(c => c.name === "require_confirm")) db.exec("ALTER TABLE agents ADD COLUMN require_confirm INTEGER NOT NULL DEFAULT 1");
const addColumn = (table, name, def) => { if (!db.prepare(`PRAGMA table_info(${table})`).all().some(c => c.name === name)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${def}`); };
addColumn("users", "token_version", "INTEGER NOT NULL DEFAULT 0");   // raised to end every session of a user
addColumn("users", "must_change", "INTEGER NOT NULL DEFAULT 0");     // must set a new password before anything else
addColumn("agents", "sign_key", "TEXT");                             // checks certificate signatures from this agent
addColumn("agents", "offline_at", "TEXT");                           // the agent said goodbye (closed or stopped)
addColumn("agents", "service", "INTEGER NOT NULL DEFAULT 0");         // 1 = background agent without a window, so nobody signs in on it
addColumn("agents", "session", "TEXT");                               // the current sign-in in the desktop app: a random ID, who, their token_version, and the end
addColumn("agents", "session_user", "INTEGER");
addColumn("agents", "session_version", "INTEGER");
addColumn("agents", "session_until", "TEXT");
addColumn("certificates", "submitted_by", "TEXT");
addColumn("certificates", "agent_id", "TEXT");
addColumn("certificates", "file_count", "INTEGER");                   // copies from the certificate, so that lists never read whole certificates
addColumn("certificates", "total_bytes", "INTEGER");
db.exec("UPDATE certificates SET file_count=json_extract(json,'$.file_count'), total_bytes=json_extract(json,'$.total_bytes') WHERE file_count IS NULL AND json_valid(json)");
// Addresses from which a user has signed in before. Wrong guesses from elsewhere cannot lock them out there.
db.exec("CREATE TABLE IF NOT EXISTS known_logins(user_id INTEGER NOT NULL, ip TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY(user_id, ip))");
const ZERO = "0".repeat(64);
const auditRow = (prev, time, user, role, action, detail) => sha256(`${prev}|${time}|${user}|${role}|${action}|${detail}`);

// Hash-chained, append-only audit log. Each row commits to the previous row's hash.
const insAudit = db.transaction((user, action, detail) => {
  const last = db.prepare("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").get();
  const prev = last ? last.hash : ZERO, time = now();
  const u = user && user.username ? user.username : "system", r = user && user.role ? user.role : "System";
  const d = String(detail || "").slice(0, 2000);
  const hash = auditRow(prev, time, u, r, action, d);
  const { lastInsertRowid } = db.prepare("INSERT INTO audit(time,user,role,action,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?)").run(time, u, r, action, d, prev, hash);
  setMeta("audit_head", `${lastInsertRowid}:${hash}`);   // the chain alone cannot show that its newest entries were deleted
});
function audit(user, action, detail) { try { insAudit(user, action, detail); } catch (e) { console.error("audit failed", e); } }
function verifyAudit() {
  let prev = ZERO, n = 0, seq = 0;
  for (const a of db.prepare("SELECT * FROM audit ORDER BY seq").iterate()) {
    if (a.prev_hash !== prev || a.hash !== auditRow(a.prev_hash, a.time, a.user, a.role, a.action, a.detail))
      return { ok: false, brokenAt: a.seq, checked: n };
    prev = a.hash; seq = a.seq; n++;
  }
  if (getMeta("audit_head") !== `${seq}:${prev}`) return { ok: false, brokenAt: seq + 1, missing: true, checked: n };
  return { ok: true, checked: n, latest: { seq, hash: prev } };
}
const getMeta = k => { const r = db.prepare("SELECT v FROM meta WHERE k=?").get(k); return r ? r.v : null; };
const setMeta = (k, v) => db.prepare("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").run(k, v);
if (!getMeta("audit_head")) {   // a database from an older version
  const last = db.prepare("SELECT seq,hash FROM audit ORDER BY seq DESC LIMIT 1").get(); setMeta("audit_head", last ? `${last.seq}:${last.hash}` : `0:${ZERO}`);
}
if (!getMeta("status_names_v2")) {   // "Wiped" used to be set by any certificate, also for a single file
  db.prepare("UPDATE devices SET status='Files wiped' WHERE status='Wiped'").run(); setMeta("status_names_v2", now());
}
module.exports = { db, audit, verifyAudit, getMeta, setMeta };

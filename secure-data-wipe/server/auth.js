const crypto = require("crypto"), bcrypt = require("bcryptjs"), jwt = require("jsonwebtoken");
const cfg = require("./config"), { db, audit, getMeta, setMeta } = require("./db"), { httpError, now } = require("./util");
let secret = cfg.jwtSecret || getMeta("jwt_secret");
if (!secret) { secret = crypto.randomBytes(48).toString("hex"); setMeta("jwt_secret", secret); }
const ROLES = ["Admin", "Technician", "Auditor"];
// Defaults printed in earlier versions of this project. Anyone can look them up, so they are never accepted.
const PUBLISHED = ["Admin@12345", "Tech@12345", "Audit@12345", "admin123", "tech123", "audit123"];
const hashPw = pw => bcrypt.hashSync(pw, 11);
// Compared against when a username does not exist, so response time does not reveal which usernames are real.
const DUMMY_HASH = hashPw(crypto.randomBytes(16).toString("hex"));

function checkNewPassword(pw) {
  if (typeof pw !== "string" || pw.length < 8) throw httpError(400, "Password must be at least 8 characters");
  if (PUBLISHED.includes(pw)) throw httpError(400, "That password is published in this project's old documentation. Choose another one.");
}
function seedUsers() {
  if (db.prepare("SELECT COUNT(*) c FROM users").get().c) return flagPublishedPasswords();
  const ins = db.prepare("INSERT INTO users(username,name,role,password_hash,must_change,created_at) VALUES(?,?,?,?,?,?)");
  const accounts = [["admin", "System Administrator", "Admin", cfg.seed.admin], ["tech", "Wipe Technician", "Technician", cfg.seed.tech], ["auditor", "Compliance Auditor", "Auditor", cfg.seed.auditor]];
  for (const [username, , , pw] of accounts) if (pw) try { checkNewPassword(pw); } catch (e) { console.error(`Initial password for "${username}": ${e.message}`); process.exit(1); }
  const generated = [];
  db.transaction(() => {
    for (const [username, name, role, pw] of accounts) {
      const initial = pw || crypto.randomBytes(12).toString("base64url");
      if (!pw) generated.push(`  ${username.padEnd(8)} ${initial}`);
      ins.run(username, name, role, hashPw(initial), pw ? 0 : 1, now());
    }
  })();
  audit(null, "Seed users", "Initial admin/tech/auditor accounts created");
  if (generated.length) console.log(`\n=== First start: temporary passwords (shown once; each must be changed at first login) ===\n${generated.join("\n")}\n`);
}
// Databases created by older versions may still use a published default: force a change before those accounts can do anything.
function flagPublishedPasswords() {
  if (getMeta("published_pw_checked")) return;
  for (const u of db.prepare("SELECT * FROM users").all()) {
    if (!PUBLISHED.some(p => bcrypt.compareSync(p, u.password_hash))) continue;
    db.prepare("UPDATE users SET must_change=1, token_version=token_version+1 WHERE id=?").run(u.id);
    audit(null, "Password change required", `${u.username} still used a published default password`);
    console.warn(`[security] "${u.username}" still uses a published default password. Log in and change it now.`);
  }
  setMeta("published_pw_checked", now());
}
const SESSION_HOURS = 8;
// app = { agt, sid }: a sign-in in the desktop app. It only works while that computer is enrolled and that sign-in is its current one.
const sign = (u, app = {}) => jwt.sign({ sub: u.id, role: u.role, v: u.token_version, ...app }, secret, { expiresIn: SESSION_HOURS + "h", algorithm: "HS256" });
const pub = u => ({ id: u.id, username: u.username, name: u.name, role: u.role, active: !!u.active, must_change: !!u.must_change, created_at: u.created_at });
function userFromRequest(req) {
  const h = req.headers.authorization || "";
  if (!h.startsWith("Bearer ")) return null;
  try {
    const p = jwt.verify(h.slice(7), secret, { algorithms: ["HS256"] });
    const u = db.prepare("SELECT * FROM users WHERE id=? AND active=1").get(p.sub);
    if (!u || p.v !== u.token_version) return null;
    if (p.agt && !db.prepare("SELECT 1 FROM agents WHERE id=? AND session=? AND revoked=0").get(p.agt, p.sid)) return null;
    return { ...u, app_agent: p.agt || null };
  } catch { return null; }
}
// Signed in, even if the password still has to be changed. Only for the account's own routes.
function authenticateAny(req, res, next) {
  const u = userFromRequest(req);
  if (!u) return next(httpError(401, req.headers.authorization ? "Session expired or invalid. Please sign in again." : "Authentication required"));
  req.user = u; next();
}
function authenticate(req, res, next) {
  authenticateAny(req, res, err => {
    if (err) return next(err);
    if (req.user.must_change) return next(httpError(403, "Change your password on the website before doing anything else."));
    next();
  });
}
const requireRole = (...roles) => (req, res, next) =>
  roles.includes(req.user.role) ? next() : next(httpError(403, "Your role is not permitted to do this"));
module.exports = { ROLES, SESSION_HOURS, DUMMY_HASH, hashPw, checkNewPassword, seedUsers, sign, pub, userFromRequest, authenticate, authenticateAny, requireRole, compare: bcrypt.compare };

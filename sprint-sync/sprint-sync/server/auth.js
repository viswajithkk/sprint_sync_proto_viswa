const crypto = require("crypto"), bcrypt = require("bcryptjs"), jwt = require("jsonwebtoken");
const cfg = require("./config"), { db, audit, getMeta, setMeta } = require("./db"), { httpError, now } = require("./util");
let secret = cfg.jwtSecret || getMeta("jwt_secret");
if (!secret) { secret = crypto.randomBytes(48).toString("hex"); setMeta("jwt_secret", secret); }
const ROLES = ["Admin", "Technician", "Auditor"];
const hashPw = pw => bcrypt.hashSync(pw, 11);
function seedUsers() {
  if (db.prepare("SELECT COUNT(*) c FROM users").get().c) return;
  const ins = db.prepare("INSERT INTO users(username,name,role,password_hash,created_at) VALUES(?,?,?,?,?)");
  ins.run("admin", "System Administrator", "Admin", hashPw(cfg.seed.admin), now());
  ins.run("tech", "Wipe Technician", "Technician", hashPw(cfg.seed.tech), now());
  ins.run("auditor", "Compliance Auditor", "Auditor", hashPw(cfg.seed.auditor), now());
  audit(null, "Seed users", "Default admin/tech/auditor accounts created");
}
const sign = u => jwt.sign({ sub: u.id, role: u.role }, secret, { expiresIn: "8h" });
const pub = u => ({ id: u.id, username: u.username, name: u.name, role: u.role, active: !!u.active, created_at: u.created_at });
function authenticate(req, res, next) {
  const h = req.headers.authorization || "";
  if (!h.startsWith("Bearer ")) return next(httpError(401, "Authentication required"));
  try {
    const p = jwt.verify(h.slice(7), secret);
    const u = db.prepare("SELECT * FROM users WHERE id=? AND active=1").get(p.sub);
    if (!u) throw new Error("no user");
    req.user = u; next();
  } catch { next(httpError(401, "Session expired or invalid. Please sign in again.")); }
}
const requireRole = (...roles) => (req, res, next) =>
  roles.includes(req.user.role) ? next() : next(httpError(403, "Your role is not permitted to do this"));
module.exports = { ROLES, hashPw, seedUsers, sign, pub, authenticate, requireRole, compare: bcrypt.compare };

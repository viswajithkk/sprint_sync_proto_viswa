const crypto = require("crypto");
exports.httpError = (status, message) => Object.assign(new Error(message), { status });
exports.wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
exports.sha256 = d => crypto.createHash("sha256").update(d).digest("hex");
exports.now = () => new Date().toISOString();
exports.uid = p => `${p}-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

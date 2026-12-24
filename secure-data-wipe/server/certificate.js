// Certificate schema v1 (compatible with the Windows agent's JSON certificates) + canonical hashing + validation.
const crypto = require("crypto");
const METHODS = {
  DOD_3PASS: { algorithm: "DoD-style 3-pass overwrite", patterns: ["00", "FF", "RANDOM"], label: "DoD-style 3-pass (00, FF, random)" },
  NIST_CLEAR_1PASS: { algorithm: "NIST SP 800-88 Clear (1-pass zero overwrite)", patterns: ["00"], label: "NIST 800-88 Clear (1-pass zeros)" },
  RANDOM_3PASS: { algorithm: "Random 3-pass overwrite", patterns: ["RANDOM", "RANDOM", "RANDOM"], label: "Random 3-pass" }
};
const byAlgorithm = a => Object.values(METHODS).find(m => m.algorithm === a);

// Deterministic JSON: sorted keys, no whitespace (same bytes as Python json.dumps(sort_keys, separators=(",",":"), ensure_ascii=False)).
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.keys(v).filter(k => v[k] !== undefined).sort().map(k => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}
const sha256 = d => crypto.createHash("sha256").update(d).digest("hex");
function hashOf(cert) { const { certificate_hash, ...rest } = cert; return sha256(Buffer.from(canonical(rest), "utf8")); }
function patternHash(byte, size) {
  const h = crypto.createHash("sha256"), chunk = Buffer.alloc(Math.min(size, 1 << 20), byte);
  for (let left = size; left > 0;) { const n = Math.min(left, chunk.length); h.update(n === chunk.length ? chunk : chunk.subarray(0, n)); left -= n; }
  return h.digest("hex");
}
const HEX64 = /^[0-9a-f]{64}$/;
const REQUIRED = ["certificate_id", "operator_id", "hostname", "target", "target_type", "file_count", "total_bytes", "algorithm", "started_at", "completed_at", "status", "verification", "files", "tool", "certificate_hash"];

// maxHashBytes caps the total work of one call: the sizes come from the certificate, so they cannot be trusted.
// Pass digests beyond the cap are not recomputed; `digestsSkipped` says how many.
function validate(c, { maxHashBytes = Infinity } = {}) {
  const errors = [], known = new Map(); let hashOk = false, budget = maxHashBytes, digestsSkipped = 0;
  if (!c || typeof c !== "object" || Array.isArray(c)) return { ok: false, hashOk, digestsSkipped, errors: ["Certificate must be a JSON object"] };
  for (const k of REQUIRED) if (c[k] === undefined || c[k] === null || c[k] === "") errors.push(`Missing field: ${k}`);
  if (errors.length) return { ok: false, hashOk, digestsSkipped, errors };
  const expected = (byte, size) => {
    const k = byte + ":" + size;
    if (!known.has(k)) { if (size > budget) return null; budget -= size; known.set(k, patternHash(byte, size)); }
    return known.get(k);
  };
  if (typeof c.certificate_hash !== "string" || !HEX64.test(c.certificate_hash)) errors.push("certificate_hash must be 64 hex chars");
  else if (hashOf(c) !== c.certificate_hash) errors.push("Certificate content does not match its certificate_hash (modified?)");
  else hashOk = true;
  if (c.status !== "SUCCESS") errors.push("status must be SUCCESS");
  if (c.verification !== "ALL_PASSES_VERIFIED") errors.push("verification must be ALL_PASSES_VERIFIED");
  const m = byAlgorithm(c.algorithm);
  if (!m) errors.push(`Unknown algorithm: ${c.algorithm}`);
  if (!Array.isArray(c.files)) errors.push("files must be an array");
  else {
    if (c.file_count !== c.files.length) errors.push("file_count does not match files length");
    let sum = 0;
    c.files.forEach((f, i) => {
      const t = `files[${i}]`;
      if (!f || typeof f.path !== "string" || !Number.isInteger(f.original_size) || f.original_size < 0) return errors.push(`${t}: bad path/size`);
      sum += f.original_size;
      if (f.status !== "verified") errors.push(`${t}: status not verified`);
      if (!HEX64.test(f.original_sha256 || "")) errors.push(`${t}: bad original_sha256`);
      if (!Array.isArray(f.passes)) return errors.push(`${t}: passes missing`);
      if (f.original_size === 0) { if (f.passes.length) errors.push(`${t}: empty file must have no passes`); return; }
      if (m && f.passes.length !== m.patterns.length) return errors.push(`${t}: expected ${m.patterns.length} passes`);
      f.passes.forEach((p, j) => {
        if (!p || typeof p !== "object") return errors.push(`${t}: pass ${j + 1} is not an object`);
        if (p.pass !== j + 1) errors.push(`${t}: pass order wrong`);
        if (m && p.pattern !== m.patterns[j]) errors.push(`${t}: pass ${j + 1} pattern should be ${m.patterns[j]}`);
        if (p.bytes_written !== f.original_size) errors.push(`${t}: pass ${j + 1} bytes_written mismatch`);
        if (p.verification !== "passed") errors.push(`${t}: pass ${j + 1} not verified`);
        if (!HEX64.test(p.sha256_of_pass_data || "")) errors.push(`${t}: pass ${j + 1} bad digest`);
        else if ((p.pattern === "00" || p.pattern === "FF") && f.original_size <= 256 * 1048576) {
          const want = expected(p.pattern === "00" ? 0 : 255, f.original_size);
          if (want === null) digestsSkipped++;
          else if (p.sha256_of_pass_data !== want) errors.push(`${t}: pass ${j + 1} digest does not match ${p.pattern} pattern`);
        }
      });
    });
    if (c.total_bytes !== sum) errors.push("total_bytes does not match sum of files");
  }
  return { ok: errors.length === 0, hashOk, digestsSkipped, errors: errors.slice(0, 25) };
}
// Extra checks for a certificate that the server is about to store. Kept apart from validate(), so older certificates still verify.
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/, TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$/;
function timeOf(v) {   // milliseconds, or NaN for anything that is not a real date (such as 30 February)
  if (typeof v !== "string" || !TIME.test(v)) return NaN;
  const d = new Date(v.slice(0, 19) + "Z"); return Number.isFinite(d.getTime()) && d.toISOString().slice(0, 19) === v.slice(0, 19) ? d.getTime() : NaN;
}
function checkNew(c) {
  const errors = [], start = timeOf(c.started_at), end = timeOf(c.completed_at);
  if (typeof c.certificate_id !== "string" || !UUID.test(c.certificate_id)) errors.push("certificate_id is not a valid ID");
  for (const [k, max] of [["operator_id", 200], ["hostname", 255], ["target", 33000], ["target_type", 20]]) if (typeof c[k] !== "string" || c[k].length > max) errors.push(`${k} is not valid`);
  if (!Number.isFinite(start) || !Number.isFinite(end)) errors.push("started_at and completed_at must be real dates");
  else if (end < start) errors.push("completed_at is before started_at");
  else if (start < Date.UTC(2020, 0, 1) || end > Date.now() + 86400000) errors.push("The date of the wipe is not possible. Check the clock of the computer");   // one day of tolerance
  return errors;
}
module.exports = { checkNew, METHODS, byAlgorithm, canonical, hashOf, validate };

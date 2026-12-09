// End-to-end self test against a RUNNING server started with ENABLE_WEB_WIPE=true:  ENABLE_WEB_WIPE=true npm start ; npm test   (BASE=http://127.0.0.1:3000 ADMIN_PASSWORD=... npm test)
const crypto = require("crypto"), cert = require("../server/certificate");
const BASE = process.env.BASE || "http://127.0.0.1:3000";
const PW = process.env.TECH_PASSWORD || "Tech@12345";
let token = "", pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log(`${c ? "PASS" : "FAIL"}  ${m}`); };
async function api(p, { method = "GET", body, auth = true } = {}) {
  const r = await fetch(BASE + "/api" + p, { method, headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...(auth && token ? { Authorization: "Bearer " + token } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, data: await r.json().catch(() => ({})) };
}
(async () => {
  let r = await api("/health", { auth: false }); ok(r.data.ok && r.data.blockchain.reachable, "health + blockchain reachable");
  r = await api("/devices", { auth: false }); ok(r.status === 401, "API rejects unauthenticated access");
  r = await api("/auth/login", { method: "POST", body: { username: "tech", password: "wrong" }, auth: false }); ok(r.status === 401, "bad password rejected");
  r = await api("/auth/login", { method: "POST", body: { username: "tech", password: PW }, auth: false }); token = r.data.token; ok(!!token, "technician login");
  const devId = "TEST-" + Date.now().toString(36), serial = "SN-" + crypto.randomBytes(3).toString("hex");
  r = await api("/devices", { method: "POST", body: { id: devId, serial, model: "Selftest Laptop", storage: "256 GB", department: "QA" } }); ok(r.status === 201, "register device");
  r = await api("/wipe/sandbox/seed", { method: "POST" }); const dir = r.data.path; ok(!!dir, "create sample data: " + dir);
  r = await api("/wipe/preview", { method: "POST", body: { deviceId: devId, targetPath: "../etc" } }); ok(r.status >= 400, "path traversal blocked");
  r = await api("/wipe/preview", { method: "POST", body: { deviceId: devId, targetPath: dir } }); const pv = r.data; ok(pv.fileCount === 5, "dry-run preview lists 5 files");
  r = await api("/wipe/jobs", { method: "POST", body: { token: pv.token, deviceSerial: "WRONG", confirmPhrase: pv.confirmPhrase, method: "DOD_3PASS" } }); ok(r.status === 400, "wrong serial rejected");
  r = await api("/wipe/jobs", { method: "POST", body: { token: pv.token, deviceSerial: serial, confirmPhrase: pv.confirmPhrase, method: "DOD_3PASS" } }); ok(r.status === 202, "wipe job accepted");
  const jobId = r.data.id; let job;
  for (let i = 0; i < 120; i++) { job = (await api("/wipe/jobs/" + jobId)).data; if (["completed", "failed"].includes(job.status)) break; await new Promise(s => setTimeout(s, 500)); }
  ok(job.status === "completed", `job completed (${job.message})`);
  r = await api("/wipe/preview", { method: "POST", body: { deviceId: devId, targetPath: dir } }); ok(r.status === 404, "wiped folder no longer exists");
  r = await api("/certificates/" + job.certificate_id); const c = r.data; ok(c.anchor_status === "anchored" && /^0x/.test(c.tx_hash || ""), "certificate anchored on chain, tx " + (c.tx_hash || "").slice(0, 12) + "...");
  ok(cert.validate(c.certificate).ok, "certificate passes independent validation");
  r = await api("/verify/" + job.certificate_id, { auth: false }); ok(r.data.status === "VALID", "public verify => VALID");
  const forged = JSON.parse(JSON.stringify(c.certificate)); forged.operator_id = "someone-else";
  r = await api("/verify", { method: "POST", body: { certificate: forged }, auth: false }); ok(r.data.status === "TAMPERED", "modified certificate => TAMPERED");
  // Agent-format certificate (as produced by sprint_sync_agent.py) ingested and anchored
  const f = { path: "C:\\tmp\\a.txt", original_size: 10, original_sha256: crypto.createHash("sha256").update("x").digest("hex"), status: "verified", passes: [
    { pass: 1, pattern: "00", bytes_written: 10, verification: "passed", sha256_of_pass_data: crypto.createHash("sha256").update(Buffer.alloc(10, 0)).digest("hex") },
    { pass: 2, pattern: "FF", bytes_written: 10, verification: "passed", sha256_of_pass_data: crypto.createHash("sha256").update(Buffer.alloc(10, 255)).digest("hex") },
    { pass: 3, pattern: "RANDOM", bytes_written: 10, verification: "passed", sha256_of_pass_data: crypto.randomBytes(32).toString("hex") }] };
  const ag = { certificate_id: crypto.randomUUID(), operator_id: "agent-op", hostname: "WIN-PC", target: "C:\\tmp", target_type: "directory", file_count: 1, total_bytes: 10, algorithm: "DoD-style 3-pass overwrite", started_at: "2026-12-06T10:00:00Z", completed_at: "2026-12-06T10:01:00Z", status: "SUCCESS", verification: "ALL_PASSES_VERIFIED", files: [f], tool: { name: "Sprint Sync Wipe Agent", version: "1.0.1" } };
  ag.certificate_hash = cert.hashOf(ag);
  r = await api("/certificates/ingest", { method: "POST", body: { certificate: ag, deviceId: devId } }); ok(r.status === 201 && r.data.anchor_status === "anchored", "agent certificate ingested + anchored");
  r = await api("/certificates/ingest", { method: "POST", body: { certificate: ag } }); ok(r.status === 409, "duplicate certificate rejected");
  r = await api("/auth/login", { method: "POST", body: { username: "auditor", password: process.env.AUDITOR_PASSWORD || "Audit@12345" }, auth: false }); token = r.data.token;
  r = await api("/audit/verify"); ok(r.data.ok, `audit hash-chain intact (${r.data.checked} entries)`);
  r = await api("/devices", { method: "POST", body: { id: "X1", serial: "1", model: "m" } }); ok(r.status === 403, "auditor cannot register devices (RBAC)");
  console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });

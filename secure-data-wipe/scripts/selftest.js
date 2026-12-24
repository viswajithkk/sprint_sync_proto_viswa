// End-to-end self test against a RUNNING server with a fresh database, the dev chain and ENABLE_WEB_WIPE=true.
// Start the server and this script with the same ADMIN_PASSWORD, TECH_PASSWORD and AUDITOR_PASSWORD:  npm run selftest
const crypto = require("crypto"), cert = require("../server/certificate");
const BASE = process.env.BASE || "http://127.0.0.1:3000";
const { ADMIN_PASSWORD, TECH_PASSWORD: PW, AUDITOR_PASSWORD } = process.env;
if (!ADMIN_PASSWORD || !PW || !AUDITOR_PASSWORD) { console.error("Set ADMIN_PASSWORD, TECH_PASSWORD and AUDITOR_PASSWORD to the server's initial passwords."); process.exit(1); }
let token = "", pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log(`${c ? "PASS" : "FAIL"}  ${m}`); };
async function api(p, { method = "GET", body, auth = true } = {}) {
  const r = await fetch(BASE + "/api" + p, { method, headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...(auth && token ? { Authorization: "Bearer " + token } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, data: await r.json().catch(() => ({})) };
}
(async () => {
  let r = await api("/health", { auth: false }); ok(r.data.ok && !r.data.blockchain, "public health shows no details");
  r = await api("/devices", { auth: false }); ok(r.status === 401, "API rejects unauthenticated access");
  r = await api("/auth/login", { method: "POST", body: { username: "tech", password: "wrong" }, auth: false }); ok(r.status === 401, "bad password rejected");
  r = await api("/auth/login", { method: "POST", body: { username: "tech", password: PW }, auth: false }); token = r.data.token; ok(!!token, "technician login");
  r = await api("/health"); ok(r.data.blockchain && r.data.blockchain.reachable, "blockchain reachable");
  const devId = "TEST-" + Date.now().toString(36), serial = "SN-" + crypto.randomBytes(3).toString("hex");
  const techToken = token; token = (await api("/auth/login", { method: "POST", body: { username: "admin", password: ADMIN_PASSWORD }, auth: false })).data.token;
  r = await api("/devices", { method: "POST", body: { id: devId, serial, model: "Selftest Laptop", storage: "256 GB", department: "QA" } }); ok(r.status === 201 && !!r.data.enrollment.code, "add device and get its enrollment code");
  const code = r.data.enrollment.code; token = techToken;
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
  // Agent-format certificate (as produced by secure_data_wipe_agent.py) ingested and anchored
  const f = { path: "C:\\tmp\\a.txt", original_size: 10, original_sha256: crypto.createHash("sha256").update("x").digest("hex"), status: "verified", passes: [
    { pass: 1, pattern: "00", bytes_written: 10, verification: "passed", sha256_of_pass_data: crypto.createHash("sha256").update(Buffer.alloc(10, 0)).digest("hex") },
    { pass: 2, pattern: "FF", bytes_written: 10, verification: "passed", sha256_of_pass_data: crypto.createHash("sha256").update(Buffer.alloc(10, 255)).digest("hex") },
    { pass: 3, pattern: "RANDOM", bytes_written: 10, verification: "passed", sha256_of_pass_data: crypto.randomBytes(32).toString("hex") }] };
  const ag = { certificate_id: crypto.randomUUID(), operator_id: "agent-op", hostname: "WIN-PC", target: "C:\\tmp", target_type: "directory", file_count: 1, total_bytes: 10, algorithm: "DoD-style 3-pass overwrite", started_at: "2026-12-06T10:00:00Z", completed_at: "2026-12-06T10:01:00Z", status: "SUCCESS", verification: "ALL_PASSES_VERIFIED", files: [f], tool: { name: "Secure Data Wipe Agent", version: "1.0.1" } };
  ag.certificate_hash = cert.hashOf(ag);
  const agent = (await api("/agent/enroll", { method: "POST", body: { code, hostname: "WIN-PC" }, auth: false })).data;
  const hmac = (k, v) => crypto.createHmac("sha256", k).update(v).digest("hex"), signature = hmac(hmac(agent.token, "secure-data-wipe-certificate-v1"), ag.certificate_hash);
  token = agent.token; r = await api("/agent/login", { method: "POST", body: { username: "tech", password: PW } }); token = r.data.token; ok(r.status === 200 && r.data.deviceId === devId, "sign in on the enrolled computer");
  r = await api("/certificates/ingest", { method: "POST", body: { certificate: ag, deviceId: devId } }); ok(r.status === 403, "unsigned certificate rejected");
  r = await api("/certificates/ingest", { method: "POST", body: { certificate: ag, deviceId: devId, agentId: agent.agentId, signature } }); ok(r.status === 201 && r.data.anchor_status === "anchored", "agent certificate ingested + anchored");
  r = await api("/certificates/ingest", { method: "POST", body: { certificate: ag, agentId: agent.agentId, signature } }); ok(r.status === 409, "duplicate certificate rejected");
  r = await api("/blockchain/map"); const onMap = r.data.certificates.filter(x => [job.certificate_id, ag.certificate_id].includes(x.id)); ok(onMap.length === 2 && onMap.every(x => x.anchor_status === "anchored" && x.block_number > 0), "blockchain map shows both certificates in their blocks");
  const files = await Promise.all(["chainmap.js", "map3d.js", "map2d.js", "vendor/three.min.js", "vendor/cytoscape.min.js"].map(f => fetch(BASE + "/" + f))); ok(files.every(f => f.status === 200 && /javascript/.test(f.headers.get("content-type"))), "the 3D and 2D map files are served");
  r = await api("/blockchain/blocks/" + onMap[0].block_number); ok(/^0x[0-9a-f]{64}$/.test(r.data.hash || "") && r.data.transactions === 1, "block details come from the blockchain");
  r = await api("/auth/login", { method: "POST", body: { username: "auditor", password: AUDITOR_PASSWORD }, auth: false }); token = r.data.token;
  r = await api("/audit/verify"); ok(r.data.ok, `audit hash-chain intact (${r.data.checked} entries)`);
  r = await api("/devices", { method: "POST", body: { id: "X1", serial: "1", model: "m" } }); ok(r.status === 403, "auditor cannot register devices (RBAC)");
  console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });

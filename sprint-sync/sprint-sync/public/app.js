(() => {
"use strict";
const $ = (s, r = document) => r.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = v => v ? new Date(v).toLocaleString() : "";
const size = n => { n = Number(n) || 0; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + " " + u[i]; };
let token = sessionStorage.getItem("ss_token"), me = null, view = "dashboard", config = { methods: [] }, poll = null;
const W = { deviceId: "", path: "", method: "DOD_3PASS", preview: null, jobId: null };
const VIEWS = {
  dashboard: ["Dashboard", ["Admin", "Technician", "Auditor"]], devices: ["Devices", ["Admin", "Technician"]],
  wipe: ["Secure Wipe", ["Admin", "Technician"]], certificates: ["Certificates", ["Admin", "Technician", "Auditor"]],
  verify: ["Verify", ["Admin", "Technician", "Auditor"]], users: ["Users", ["Admin"]], audit: ["Audit Log", ["Admin", "Auditor"]]
};
function toast(msg, err) { const t = $("#toast"); t.textContent = msg; t.className = "toast" + (err ? " err" : ""); clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.add("hidden"), 4500); }
async function api(path, { method = "GET", body } = {}) {
  const r = await fetch("/api" + path, { method, headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...(token ? { Authorization: "Bearer " + token } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const d = await r.json().catch(() => ({}));
  if (r.status === 401 && token && !path.startsWith("/auth/login")) { logout(true); throw new Error(d.error || "Signed out"); }
  if (!r.ok) { const e = new Error(d.error || ("HTTP " + r.status)); e.data = d; throw e; }
  return d;
}
const guard = fn => async (...a) => { try { await fn(...a); } catch (e) { toast(e.message, true); } };
const openModal = h => { $("#layer").innerHTML = `<div class="modal">${h}</div>`; $("#layer").classList.remove("hidden"); };
const closeModal = () => { $("#layer").classList.add("hidden"); $("#layer").innerHTML = ""; };
const tag = (t, cls) => `<span class="tag ${cls || ""}">${esc(t)}</span>`;
const statusTag = s => tag(s, { Ready: "ok", Wiped: "info", Failed: "bad", completed: "ok", failed: "bad", anchored: "ok", VALID: "ok", TAMPERED: "bad", INVALID: "bad" }[s] || "");

// ---------- boot / auth ----------
async function boot() {
  config = await fetch("/api/config").then(r => r.json()).catch(() => config);
  $("#orgName").textContent = config.organization || "";
  renderVerifyBox($("#publicVerify"));
  const m = location.hash.match(/^#verify=(.+)$/);
  if (token) { try { me = (await api("/auth/me")).user; return enterApp(); } catch { token = null; } }
  if (m) { $("#publicVerify input[name=ref]").value = decodeURIComponent(m[1]); $("#publicVerify form").requestSubmit(); }
}
function enterApp() {
  $("#loginScreen").classList.add("hidden"); $("#appScreen").classList.remove("hidden");
  $("#meName").textContent = me.name; $("#meRole").textContent = me.role; $("#orgLine").textContent = config.organization;
  $("#nav").innerHTML = Object.entries(VIEWS).filter(([, v]) => v[1].includes(me.role)).map(([k, v]) => `<button data-act="nav" data-v="${k}">${v[0]}</button>`).join("");
  show("dashboard");
}
function logout(silent) {
  token = null; me = null; sessionStorage.removeItem("ss_token"); clearInterval(poll);
  $("#appScreen").classList.add("hidden"); $("#loginScreen").classList.remove("hidden");
  if (!silent) toast("Signed out");
}
async function show(v) {
  view = v; clearInterval(poll);
  document.querySelectorAll("#nav button").forEach(b => b.classList.toggle("on", b.dataset.v === v));
  $("#viewTitle").textContent = VIEWS[v][0];
  try { $("#content").innerHTML = await RENDER[v](); const st = await api("/health").catch(() => null); chainBadge(st); AFTER[v] && AFTER[v](); }
  catch (e) { $("#content").innerHTML = `<div class="empty">${esc(e.message)}</div>`; }
}
function chainBadge(h) { const b = h && h.blockchain; $("#chainBadge").innerHTML = b && b.reachable ? tag("Blockchain online - block " + b.block, "ok") : tag("Blockchain offline", "bad"); }

// ---------- views ----------
const RENDER = {
  async dashboard() {
    const [s, jobs] = await Promise.all([api("/stats"), api("/wipe/jobs")]);
    const m = [["Devices", s.devices], ["Wiped devices", s.wiped], ["Certificates", s.certificates], ["Anchored on-chain", s.anchored], ["Pending anchor", s.pending]];
    return `<div class="grid c4">${m.map(x => `<div class="panel metric"><span>${x[0]}</span><strong>${x[1]}</strong></div>`).join("")}</div>
    <div class="grid c2"><div class="panel"><h2>Blockchain</h2><div class="kv"><div><span>Status</span><b>${s.blockchain.reachable ? "Online" : "Offline"}</b></div><div><span>Chain ID</span><b>${esc(s.blockchain.chainId)}</b></div><div><span>Latest block</span><b>${esc(s.blockchain.block ?? "-")}</b></div><div><span>Registry contract</span><b class="hash">${esc(s.blockchain.contract || "not deployed yet")}</b></div></div></div>
    <div class="panel"><h2>Recent wipe jobs</h2>${jobTable(jobs.slice(0, 6))}</div></div>`;
  },
  async devices() {
    const d = await api("/devices");
    return `<div class="grid c2"><div class="panel"><h2>Register device</h2><form class="stack" data-form="device">
      <div class="row"><label>Device ID<input name="id" required placeholder="DEV-006"></label><label>Serial number<input name="serial" required></label></div>
      <div class="row"><label>Model<input name="model" required></label><label>Storage<input name="storage" placeholder="512 GB SSD"></label></div>
      <div class="row"><label>Department<input name="department"></label><label>Status<select name="status"><option>Ready</option><option>Pending Review</option></select></label></div>
      <button class="btn">Add device</button></form></div>
      <div class="panel"><h2>How wiping works here</h2><p class="muted" style="line-height:1.6">Register a device, then use <b>Secure Wipe</b> to overwrite and delete files/folders in the server's wipe-zone. Each completed job produces a certificate whose SHA-256 fingerprint is recorded on the blockchain registry.</p></div></div>
      <div class="panel"><h2>Inventory</h2><div class="tw"><table><thead><tr><th>ID</th><th>Serial</th><th>Model</th><th>Storage</th><th>Department</th><th>Status</th><th></th></tr></thead><tbody>
      ${d.map(x => `<tr><td><b>${esc(x.id)}</b></td><td>${esc(x.serial)}</td><td>${esc(x.model)}</td><td>${esc(x.storage)}</td><td>${esc(x.department)}</td><td>${statusTag(x.status)}</td><td>${me.role === "Admin" ? `<button class="btn danger sm" data-act="deldev" data-id="${esc(x.id)}">Delete</button>` : ""}</td></tr>`).join("") || `<tr><td colspan="7">No devices yet.</td></tr>`}</tbody></table></div></div>`;
  },
  async wipe() {
    const [devs, listing, jobs] = await Promise.all([api("/devices"), api("/wipe/browse?path=" + encodeURIComponent(W.path)), api("/wipe/jobs")]);
    if (!W.deviceId && devs[0]) W.deviceId = devs[0].id;
    const pv = W.preview;
    return `<div class="grid c2"><div class="panel"><h2>1. Choose device &amp; method</h2><div class="stack">
      <label>Device<select data-bind="deviceId">${devs.map(d => `<option value="${esc(d.id)}" ${d.id === W.deviceId ? "selected" : ""}>${esc(d.id)} - ${esc(d.model)} (${esc(d.status)})</option>`).join("")}</select></label>
      <label>Wipe method<select data-bind="method">${config.methods.map(m => `<option value="${esc(m.id)}" ${m.id === W.method ? "selected" : ""}>${esc(m.label)}</option>`).join("")}</select></label>
      <button class="btn sec" data-act="seed">Create sample test data</button></div></div>
    <div class="panel"><h2>2. Select target in wipe-zone</h2><div class="muted" style="margin-bottom:8px">/wipe-zone/${esc(W.path)}</div>
      <div class="tw browse">${listing.parent !== null ? `<a data-act="cd" data-p="${esc(listing.parent)}"><span>.. (up)</span></a>` : ""}
      ${listing.entries.map(e => `<a ${e.type === "dir" ? `data-act="cd" data-p="${esc(e.path)}"` : ""}><span>${e.type === "dir" ? "[folder] " : e.type === "file" ? "" : "(unsupported) "}${esc(e.name)} ${e.type === "file" ? `<span class="muted">${size(e.size)}</span>` : ""}</span>
      ${e.type === "dir" || e.type === "file" ? `<button class="btn sm warn" data-act="pick" data-p="${esc(e.path)}">Select</button>` : ""}</a>`).join("") || `<div class="empty">Empty. Use "Create sample test data".</div>`}</div></div></div>
    ${pv ? `<div class="panel"><h2>3. Dry-run preview &amp; authorization</h2>
      <div class="kv"><div><span>Target</span><b>${esc(pv.target)}</b></div><div><span>Type</span><b>${esc(pv.type)}</b></div><div><span>Files</span><b>${pv.fileCount}</b></div><div><span>Total size</span><b>${size(pv.totalBytes)}</b></div></div>
      <div class="pre" style="margin:10px 0">${pv.sample.map(f => `${esc(f.path)} (${size(f.size)})`).join("<br>")}</div>
      <p><b>This permanently destroys the data above.</b> Confirm by entering the device serial number and typing <code>${esc(pv.confirmPhrase)}</code>.</p>
      <form class="row" data-form="execwipe"><label>Device serial<input name="deviceSerial" required autocomplete="off"></label><label>Confirmation phrase<input name="confirmPhrase" required autocomplete="off"></label>
      <div style="align-self:end"><button class="btn danger">Start wipe</button> <button type="button" class="btn sec" data-act="cancelpv">Cancel</button></div></form></div>` : ""}
    <div class="panel"><div id="jobLive"></div><h2>Wipe jobs</h2>${jobTable(jobs)}</div>`;
  },
  async certificates() {
    const c = await api("/certificates");
    return `<div class="panel"><h2>Import Windows agent certificate</h2><form class="row" data-form="ingest"><label>Certificate JSON file<input type="file" name="file" accept=".json,application/json" required></label><label>Device ID (optional)<input name="deviceId"></label><div style="align-self:end"><button class="btn">Import &amp; anchor</button></div></form></div>
    <div class="panel"><h2>Certificates</h2><div class="tw"><table><thead><tr><th>Certificate</th><th>Device</th><th>Method</th><th>Source</th><th>Blockchain</th><th>Issued</th><th></th></tr></thead><tbody>
    ${c.map(x => `<tr><td class="hash">${esc(x.id.slice(0, 18))}...</td><td>${esc(x.device_id)}</td><td>${esc(x.algorithm)}</td><td>${esc(x.source)}</td><td>${statusTag(x.anchor_status)}</td><td>${fmt(x.issued_at)}</td><td><button class="btn sec sm" data-act="viewcert" data-id="${esc(x.id)}">View</button></td></tr>`).join("") || `<tr><td colspan="7">No certificates yet.</td></tr>`}</tbody></table></div></div>`;
  },
  async verify() { return `<div class="panel" style="max-width:640px"><h2>Verify a certificate</h2><div id="verifyBox"></div></div>`; },
  async users() {
    const u = await api("/users");
    return `<div class="grid c2"><div class="panel"><h2>Add user</h2><form class="stack" data-form="user"><div class="row"><label>Name<input name="name" required></label><label>Username<input name="username" required></label></div>
      <div class="row"><label>Password (min 8)<input name="password" type="password" required minlength="8"></label><label>Role<select name="role"><option>Technician</option><option>Auditor</option><option>Admin</option></select></label></div><button class="btn">Create user</button></form></div>
      <div class="panel"><h2>Users</h2><div class="tw"><table><thead><tr><th>Name</th><th>Username</th><th>Role</th><th>Active</th><th></th></tr></thead><tbody>
      ${u.map(x => `<tr><td>${esc(x.name)}</td><td>${esc(x.username)}</td><td>${esc(x.role)}</td><td>${x.active ? "Yes" : "No"}</td><td>${x.id !== me.id ? `<button class="btn sec sm" data-act="toggleuser" data-id="${x.id}" data-a="${x.active ? 0 : 1}">${x.active ? "Disable" : "Enable"}</button> <button class="btn sec sm" data-act="resetpw" data-id="${x.id}">Reset password</button>` : ""}</td></tr>`).join("")}</tbody></table></div></div></div>`;
  },
  async audit() {
    const a = await api("/audit");
    return `<div class="panel"><h2>Audit log <button class="btn sec sm" data-act="chkaudit">Verify hash chain</button></h2><div class="tw"><table><thead><tr><th>#</th><th>Time</th><th>User</th><th>Role</th><th>Action</th><th>Detail</th></tr></thead><tbody>
    ${a.map(x => `<tr><td>${x.seq}</td><td>${fmt(x.time)}</td><td>${esc(x.user)}</td><td>${esc(x.role)}</td><td>${esc(x.action)}</td><td>${esc(x.detail)}</td></tr>`).join("")}</tbody></table></div></div>`;
  }
};
const AFTER = { verify() { renderVerifyBox($("#verifyBox")); }, wipe() { if (W.jobId) trackJob(W.jobId); } };

function jobTable(jobs) {
  return `<div class="tw"><table><thead><tr><th>Job</th><th>Device</th><th>Target</th><th>Status</th><th>Progress</th><th>Certificate</th></tr></thead><tbody>
  ${jobs.map(j => `<tr><td class="hash">${esc(j.id)}</td><td>${esc(j.device_id)}</td><td>${esc(j.target)}</td><td>${statusTag(j.status)}${j.error ? `<div class="muted">${esc(j.error)}</div>` : ""}</td><td>${Math.round(j.progress)}%</td>
  <td>${j.certificate_id ? `<button class="btn sec sm" data-act="viewcert" data-id="${esc(j.certificate_id)}">View</button>` : ""}</td></tr>`).join("") || `<tr><td colspan="6">No jobs yet.</td></tr>`}</tbody></table></div>`;
}
function trackJob(id) {
  W.jobId = id; clearInterval(poll);
  const box = $("#jobLive"); if (!box) return;
  const tick = async () => {
    try {
      const j = await api("/wipe/jobs/" + id);
      box.innerHTML = `<h2>Running: ${esc(j.id)}</h2><div class="bar"><i style="width:${j.progress}%"></i></div><p class="muted">${esc(j.message || "")} (${Math.round(j.progress)}%)${j.error ? ` <b style="color:var(--danger)">${esc(j.error)}</b>` : ""}</p>`;
      if (j.status === "completed" || j.status === "failed") { clearInterval(poll); W.jobId = null; toast(j.status === "completed" ? "Wipe completed" : "Wipe failed: " + j.error, j.status === "failed"); if (j.certificate_id && j.status === "completed") viewCert(j.certificate_id); if (view === "wipe") { W.preview = null; show("wipe"); } }
    } catch { clearInterval(poll); }
  };
  tick(); poll = setInterval(tick, 1000);
}

// ---------- verify widget (used on login screen and in-app) ----------
function renderVerifyBox(el) {
  el.innerHTML = `<form class="stack" data-form="verifyref"><label>Certificate ID, certificate hash, transaction hash or device ID<input name="ref" required></label><button class="btn">Verify</button></form>
  <p class="muted" style="margin:10px 0 4px">Or check a downloaded certificate file independently:</p>
  <form class="row" data-form="verifyfile"><label><input type="file" name="file" accept=".json,application/json" required></label><div><button class="btn sec">Check file</button></div></form><div class="vres" style="margin-top:12px"></div>`;
}
function showVerify(form, d) {
  const box = form.closest(".card, .panel").querySelector(".vres");
  const cls = d.status === "VALID" ? "ok" : d.status === "NOT_FOUND" || d.status === "NOT_ON_CHAIN" || d.status === "CHAIN_UNAVAILABLE" ? "" : "bad";
  const msg = { VALID: "Certificate is authentic: its fingerprint is recorded on the blockchain and the content is unmodified.", TAMPERED: "The certificate content does NOT match its fingerprint. It has been modified.", NOT_ON_CHAIN: "The certificate is internally consistent but its fingerprint is not on the blockchain registry.", CHAIN_UNAVAILABLE: "The blockchain node could not be reached. Try again shortly.", INVALID: "Certificate failed validation.", NOT_FOUND: "No certificate matches that reference." }[d.status] || "";
  const s = d.summary || {};
  box.innerHTML = `<div>${tag(d.status, cls)} <span>${esc(msg)}</span></div>${d.summary ? `<div class="kv" style="margin-top:10px"><div><span>Certificate</span><b>${esc(s.certificate_id)}</b></div><div><span>Device</span><b>${esc(s.device_id || "-")}</b></div><div><span>Method</span><b>${esc(s.algorithm)}</b></div><div><span>Operator</span><b>${esc(s.operator_id)}</b></div><div><span>Completed</span><b>${fmt(s.completed_at)}</b></div><div><span>Files / size</span><b>${esc(s.file_count)} / ${size(s.total_bytes)}</b></div></div>` : ""}
  ${d.chainRecord ? `<p class="muted">Blockchain record time: ${fmt(d.chainRecord.timestamp * 1000)} - contract <span class="hash">${esc(d.contract)}</span></p>` : ""}${d.errors && d.errors.length ? `<div class="pre">${d.errors.map(esc).join("<br>")}</div>` : ""}`;
}

// ---------- certificate viewer ----------
const viewCert = guard(async id => {
  const r = await api("/certificates/" + encodeURIComponent(id)), c = r.certificate;
  const kv = (k, v) => `<div><span>${esc(k)}</span><b>${esc(v)}</b></div>`;
  openModal(`<div class="mh"><b>Certificate of Data Erasure</b><span><button class="btn sec sm" data-act="print">Print / Save PDF</button> <button class="btn sec sm" data-act="dl" data-id="${esc(id)}">Download JSON</button> <button class="btn sec sm" data-act="closem">Close</button></span></div>
  <div class="mb" id="printArea"><div class="cert"><h2>Certificate of Data Erasure</h2><div class="sub">${esc(r.organization)}</div>
  <div class="kv">${kv("Certificate ID", c.certificate_id)}${kv("Completed", fmt(c.completed_at))}${kv("Device", (c.device_id || "-") + (c.device_model ? " - " + c.device_model : ""))}${kv("Device serial", c.device_serial || "-")}${kv("Operator", c.operator_id)}${kv("Host", c.hostname)}${kv("Method", c.algorithm)}${kv("Files wiped", c.file_count)}${kv("Total size", size(c.total_bytes))}${kv("Verification", c.verification)}${kv("Source", r.source)}${kv("Blockchain status", r.anchor_status)}</div>
  <p><b>Certificate SHA-256 fingerprint</b><br><span class="hash">${esc(c.certificate_hash)}</span></p>
  <p><b>Blockchain transaction</b><br><span class="hash">${esc(r.tx_hash || (r.anchor_status === "anchored" ? "(previously recorded)" : "pending"))}</span> ${r.block_number != null ? `- block ${esc(r.block_number)}` : ""}<br><b>Registry contract</b> <span class="hash">${esc(r.contract_address || "-")}</span></p>
  <p class="muted">Verify at: ${esc(location.origin)}/#verify=${esc(c.certificate_id)}<br>Only the cryptographic fingerprint is stored on-chain; file contents and paths are never published.</p></div></div>`);
});

// ---------- events ----------
const ACT = {
  nav: d => show(d.v), logout: () => logout(), closem: closeModal, print: () => window.print(),
  cd: guard(async d => { W.path = d.p; await show("wipe"); }),
  pick: guard(async d => { W.preview = await api("/wipe/preview", { method: "POST", body: { deviceId: W.deviceId, targetPath: d.p } }); W.previewDevice = W.deviceId; await show("wipe"); $("form[data-form=execwipe]")?.scrollIntoView(); }),
  cancelpv: () => { W.preview = null; show("wipe"); },
  seed: guard(async () => { const r = await api("/wipe/sandbox/seed", { method: "POST" }); toast("Created " + r.path); await show("wipe"); }),
  viewcert: d => viewCert(d.id),
  dl: guard(async d => { const r = await api("/certificates/" + encodeURIComponent(d.id)); const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([JSON.stringify(r.certificate, null, 2)], { type: "application/json" })); a.download = `SprintSync-${d.id}.json`; a.click(); URL.revokeObjectURL(a.href); }),
  deldev: guard(async d => { if (!confirm("Delete device " + d.id + "?")) return; await api("/devices/" + encodeURIComponent(d.id), { method: "DELETE" }); show("devices"); }),
  toggleuser: guard(async d => { await api("/users/" + d.id, { method: "PATCH", body: { active: d.a === "1" } }); show("users"); }),
  resetpw: guard(async d => { const p = prompt("New password for this user (min 8 characters):"); if (!p) return; await api("/users/" + d.id, { method: "PATCH", body: { password: p } }); toast("Password reset"); }),
  chkaudit: guard(async () => { const r = await api("/audit/verify"); toast(r.ok ? `Audit chain intact (${r.checked} entries)` : `Audit chain BROKEN at entry ${r.brokenAt}`, !r.ok); }),
  chpw: guard(async () => { const cur = prompt("Current password:"); if (!cur) return; const nx = prompt("New password (min 8 characters):"); if (!nx) return; await api("/auth/change-password", { method: "POST", body: { current: cur, next: nx } }); toast("Password changed"); })
};
document.addEventListener("click", e => { const a = e.target.closest("[data-act]"); if (a && ACT[a.dataset.act]) { e.preventDefault(); ACT[a.dataset.act](a.dataset, a); } });
document.addEventListener("change", e => { const b = e.target.closest("[data-bind]"); if (!b) return; W[b.dataset.bind] = b.value; if (b.dataset.bind === "deviceId") W.preview = null; });
const readFile = f => new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(r.result); r.onerror = rej; r.readAsText(f); });
const FORMS = {
  login: async f => { const d = await api("/auth/login", { method: "POST", body: Object.fromEntries(new FormData(f)) }); token = d.token; me = d.user; sessionStorage.setItem("ss_token", token); f.reset(); enterApp(); },
  device: async f => { await api("/devices", { method: "POST", body: Object.fromEntries(new FormData(f)) }); toast("Device added"); show("devices"); },
  user: async f => { await api("/users", { method: "POST", body: Object.fromEntries(new FormData(f)) }); toast("User created"); show("users"); },
  execwipe: async f => {
    const d = Object.fromEntries(new FormData(f));
    if (W.previewDevice !== W.deviceId) throw new Error("Device changed after preview. Run the preview again.");
    const j = await api("/wipe/jobs", { method: "POST", body: { token: W.preview.token, deviceSerial: d.deviceSerial, confirmPhrase: d.confirmPhrase, method: W.method } });
    W.preview = null; await show("wipe"); trackJob(j.id);
  },
  ingest: async f => { const fd = new FormData(f); const cert = JSON.parse(await readFile(fd.get("file"))); await api("/certificates/ingest", { method: "POST", body: { certificate: cert, deviceId: fd.get("deviceId") || undefined } }); toast("Certificate imported and anchored"); show("certificates"); },
  verifyref: async f => { try { showVerify(f, await api("/verify/" + encodeURIComponent(new FormData(f).get("ref").trim()))); } catch (e) { if (e.data && e.data.status) showVerify(f, e.data); else throw e; } },
  verifyfile: async f => { const cert = JSON.parse(await readFile(new FormData(f).get("file"))); showVerify(f, await api("/verify", { method: "POST", body: { certificate: cert } })); }
};
document.addEventListener("submit", e => { const f = e.target.closest("[data-form]"); if (!f || !FORMS[f.dataset.form]) return; e.preventDefault(); guard(FORMS[f.dataset.form])(f); });
boot();
})();

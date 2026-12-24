(() => {
"use strict";
const $ = (s, r = document) => r.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = v => v ? new Date(v).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "";
const size = n => { n = Number(n) || 0; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + " " + u[i]; };
const short = (h, n = 10) => h ? String(h).slice(0, n + 2) + "..." + String(h).slice(-6) : "-";
let pollT = null, chainMap = null;
let token = sessionStorage.getItem("sdw_token"), me = null, view = "overview", config = {}, sel = { device: null };
const ALL = ["Admin", "Technician", "Auditor"];
const VIEWS = {
  overview: ["Overview", ALL], devices: ["Devices", ["Admin", "Technician"]], connected: ["Connected", ["Admin"]], certificates: ["Certificates", ALL],
  verify: ["Verify", ALL], blockchain: ["Blockchain", ALL], logs: ["Logs", ["Admin", "Auditor"]],
  audit: ["Audit", ["Admin", "Auditor"]], users: ["Users", ["Admin"]]
};
function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.remove("hidden"); clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.add("hidden"), 4000); }
async function api(path, { method = "GET", body, full } = {}) {
  const r = await fetch("/api" + path, { method, headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...(token ? { Authorization: "Bearer " + token } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const d = await r.json().catch(() => ({}));
  if (r.status === 401 && token && !path.startsWith("/auth/login")) { logout(true); throw new Error(d.error || "Signed out"); }
  if (!r.ok) { const e = new Error(d.error || "HTTP " + r.status); e.data = d; throw e; }
  return full ? { data: d, total: Number(r.headers.get("X-Total-Count")) } : d;
}
const guard = fn => async (...a) => { try { await fn(...a); } catch (e) { toast(e.message); } };
const openModal = h => { $("#layer").innerHTML = `<div class="modal">${h}</div>`; $("#layer").classList.remove("hidden"); };
const closeModal = () => { $("#layer").classList.add("hidden"); $("#layer").innerHTML = ""; };
const pill = (t, c) => `<span class="pill ${c || ""}">${esc(t)}</span>`;
const stat = s => ({ anchored: pill("On blockchain", "ok"), pending: pill("Pending", "warn"), VALID: pill("Valid", "ok"), "Files wiped": pill("Files wiped", "ok"), "Data drives wiped": pill("Data drives wiped", "ok"), Ready: pill("Ready"), Failed: pill("Failed", "bad"), TAMPERED: pill("Tampered", "bad"), INVALID: pill("Invalid", "bad") }[s] || pill(s));
const head = (eyebrow, title, lede) => `<div class="eyebrow">${esc(eyebrow)}</div><h1 class="title">${esc(title)}</h1>${lede ? `<p class="lede">${esc(lede)}</p>` : '<div style="height:24px"></div>'}`;

// ---------- boot / auth ----------
const decodeRef = v => { try { return decodeURIComponent(v); } catch { return v; } };
async function showVerifyLink(ref) { await show("verify"); const f = $("#content form[data-form=verifyref]"); if (f) { f.elements.ref.value = ref; f.requestSubmit(); } }
async function boot() {
  config = await fetch("/api/config").then(r => r.json()).catch(() => ({}));
  if (config.organization) $("#orgName").textContent = config.organization;
  $("#pubBox").innerHTML = `<h3>Verify a certificate</h3>${verifyForms()}`;
  const m = location.hash.match(/^#verify=(.+)$/);
  if (token) { try { me = (await api("/auth/me")).user; enter(m && decodeRef(m[1])); return; } catch { token = null; } }
  if (m) { $("#pubBox input[name=ref]").value = decodeRef(m[1]); $("#pubBox form").requestSubmit(); $("#check").scrollIntoView(); }
}
function mustChangePassword() {
  openModal(`<div class="mh"><h3>Choose a new password</h3></div><form class="stack" data-form="newpw"><p class="mute" style="margin:0">This account uses a temporary password. Set your own to continue.</p>
  <label>Current password<input name="current" type="password" autocomplete="current-password" required></label><label>New password (min 8)<input name="next" type="password" minlength="8" autocomplete="new-password" required></label><button class="btn">Save and continue</button></form>`);
}
function enter(ref) {
  $("#site").classList.add("hidden"); $("#login").classList.add("hidden"); $("#app").classList.remove("hidden"); $("#meName").textContent = me.name; $("#meRole").textContent = me.role;
  $("#nav").innerHTML = Object.entries(VIEWS).filter(([, v]) => v[1].includes(me.role)).map(([k, v]) => `<button class="tab" data-act="nav" data-v="${k}">${v[0]}</button>`).join("");
  if (me.must_change) return mustChangePassword();
  if (ref) showVerifyLink(ref); else show("overview");
}
function logout(silent) {
  clearInterval(pollT); if (chainMap) { chainMap.destroy(); chainMap = null; }
  token = null; me = null; sessionStorage.removeItem("sdw_token");
  $("#app").classList.add("hidden"); $("#site").classList.remove("hidden"); window.scrollTo(0, 0); if (!silent) toast("Signed out");
}
async function show(v) {
  if (me && me.must_change) return mustChangePassword();
  view = v; window.scrollTo(0, 0); clearInterval(pollT); if (chainMap) { chainMap.destroy(); chainMap = null; }
  document.querySelectorAll("#nav button").forEach(b => b.classList.toggle("on", b.dataset.v === v));
  try { $("#content").innerHTML = `<div class="page">${await RENDER[v]()}</div>`; countUp(); if (v === "blockchain") await openMap(); if (LIVE[v]) pollT = setInterval(refreshLive, 5000); } catch (e) { $("#content").innerHTML = `<div class="page"><div class="empty">${esc(e.message)}</div></div>`; }
}
function countUp() {
  document.querySelectorAll("[data-n]").forEach(el => { const to = +el.dataset.n, t0 = performance.now(); (function f(t) { const k = Math.min((t - t0) / 800, 1); el.textContent = Math.round(to * (1 - Math.pow(1 - k, 4))); if (k < 1) requestAnimationFrame(f); })(t0); });
}
function setTheme(t) { document.documentElement.dataset.theme = t; try { localStorage.setItem("sdw.theme", t); } catch (e) {} }
try { const t = localStorage.getItem("sdw.theme"); if (t) document.documentElement.dataset.theme = t; } catch (e) {}
window.addEventListener("scroll", () => { const h = document.documentElement; $("#bar").style.width = (h.scrollTop / ((h.scrollHeight - h.clientHeight) || 1) * 100) + "%"; document.querySelectorAll(".nav").forEach(n => n.classList.toggle("sc", h.scrollTop > 8)); }, { passive: true });
if (typeof IntersectionObserver === "function") {
  const io = new IntersectionObserver(es => es.forEach(x => { if (x.isIntersecting) { x.target.classList.add("in"); io.unobserve(x.target); } }), { threshold: .12 });
  document.querySelectorAll(".rv").forEach(el => io.observe(el));
} else document.querySelectorAll(".rv").forEach(el => el.classList.add("in"));

// ---------- views ----------
const RENDER = {
  async overview() {
    const [s, certs] = await Promise.all([api("/stats"), api("/certificates?limit=5")]);
    return `<div class="eyebrow">${esc(config.organization || "")}</div>
    <h1 class="hero2">Every wipe. On the record.</h1>
    <p class="lede">${s.certificates} certificate${s.certificates === 1 ? "" : "s"} issued. ${s.anchored} recorded on the blockchain.</p>
    <div class="grid g4">${[["Devices", s.devices], ["With wiped files", s.wiped], ["Certificates", s.certificates], ["On blockchain", s.anchored]].map(x => `<div class="card stat"><span>${x[0]}</span><strong data-n="${x[1]}">0</strong></div>`).join("")}</div>
    <div class="grid g2 sect">
      <div class="card lift"><h3>Blockchain</h3><div class="kv"><div><span>Status</span><b>${s.blockchain.reachable ? "Online" : "Offline"}</b></div><div><span>Latest block</span><b>${esc(s.blockchain.block ?? "-")}</b></div><div><span>Chain ID</span><b>${esc(s.blockchain.chainId)}</b></div><div><span>Pending</span><b>${s.pending}</b></div></div>
        <div style="margin-top:22px"><span class="mute" style="font-size:12px">Registry contract</span><div class="mono">${esc(s.blockchain.contract || "not deployed")}</div></div></div>
      <div class="card"><h3>Latest certificates</h3>${certTable(certs.slice(0, 5), true)}<div style="margin-top:14px"><a class="link" data-act="nav" data-v="certificates">View all certificates</a></div></div>
    </div>`;
  },
  async devices() {
    const devs = await api("/devices");
    if (sel.device && !devs.find(d => d.id === sel.device)) sel.device = null;
    const d = sel.device ? await api("/devices/" + encodeURIComponent(sel.device)) : null;
    return `${head("Inventory", "Devices", "Select a device to see its details and certificates. Adding a device gives you the code that enrolls its computer.")}
    <div class="bar"><input id="devSearch" data-filter="devrows" placeholder="Search devices"><span id="liveNote" class="mute"></span><span class="sp"></span>${me.role === "Admin" ? `<button class="btn" data-act="adddev">Add device</button>` : ""}</div>
    <div class="grid g2" style="grid-template-columns:minmax(0,3fr) minmax(0,2fr);align-items:start">
    <div class="card" style="padding:20px"><div class="tw"><table><thead><tr><th>ID</th><th>Model</th><th>Department</th><th>Status</th><th>Connection</th></tr></thead><tbody id="devrows">
      ${devs.map(x => `<tr class="pick ${x.id === sel.device ? "sel" : ""}" data-act="seldev" data-id="${esc(x.id)}" data-text="${esc((x.id + x.model + x.serial + x.department).toLowerCase())}"><td><b>${esc(x.id)}</b></td><td>${esc(x.model)}</td><td>${esc(x.department)}</td><td data-st="${esc(x.id)}">${stat(x.status)}</td><td data-conn="${esc(x.id)}">${devConn(x)}</td></tr>`).join("") || `<tr><td colspan="5" class="empty">No devices yet.</td></tr>`}</tbody></table></div></div>
    <div class="card">${d ? `<h3>${esc(d.id)}</h3><div class="kv" style="grid-template-columns:1fr 1fr"><div><span>Serial</span><b>${esc(d.serial)}</b></div><div><span>Model</span><b>${esc(d.model)}</b></div><div><span>Storage</span><b>${esc(d.storage || "-")}</b></div><div><span>Department</span><b>${esc(d.department || "-")}</b></div><div><span>Status</span><b>${esc(d.status)}</b></div><div><span>Added</span><b>${fmt(d.created_at)}</b></div></div>
      <h3 style="margin-top:28px">Certificates</h3>${d.certificates.length ? d.certificates.map(c => `<div style="display:flex;justify-content:space-between;align-items:center;padding:10px 0;border-bottom:1px solid var(--line2)"><span style="font-size:13px">${fmt(c.issued_at)}</span><span><a class="link" data-act="viewcert" data-id="${esc(c.id)}">View</a></span></div>`).join("") : `<div class="mute">No certificates yet.</div>`}
      ${me.role === "Admin" ? `<div style="margin-top:22px;display:flex;gap:10px;flex-wrap:wrap"><button class="btn sec sm" data-act="newcode" data-id="${esc(d.id)}" data-enrolled="${devs.find(x => x.id === d.id).connection ? 1 : ""}">New enrollment code</button><button class="btn line sm" data-act="deldev" data-id="${esc(d.id)}">Delete device</button></div>` : ""}` : `<div class="empty">Select a device.</div>`}</div></div>`;
  },
  async connected() {
    const [a, cmds] = await Promise.all([api("/agents"), api("/commands")]); agentsCache = a;
    return `${head("Fleet", "Connected devices", "Computers enrolled with the Secure Data Wipe app. A computer is online while someone is signed in to the app on it. The status updates every 5 seconds.")}
    <div class="bar"><span id="connCount" class="mute">${connCount(a)}</span><span id="liveNote" class="mute"></span><span class="sp"></span><button class="btn" data-act="adddev">Add device</button></div>
    <div class="card" style="padding:20px"><div class="tw"><table><thead><tr><th>Computer</th><th>Registered device</th><th>Drives</th><th>Status</th><th>Agent</th><th></th></tr></thead><tbody id="connRows">${connRows(a)}</tbody></table></div></div>
    <div class="card sect" style="padding:20px"><h3 style="padding:0 6px">Remote wipe requests</h3><div class="tw"><table><thead><tr><th>Requested</th><th>Computer</th><th>Scope</th><th>By</th><th>Status</th><th></th><th>Certificates</th><th></th></tr></thead><tbody id="cmdRows">${cmdRows(cmds)}</tbody></table></div></div>`;
  },
  async certificates() {
    certPage = { q: "", rows: [], total: 0 }; await loadCerts();
    return `${head("Records", "Certificates", "Each certificate's fingerprint is recorded on the blockchain. Anyone can verify one.")}
    <div class="bar"><input id="certQ" placeholder="Search by certificate, device, operator, method"></div><div class="card" style="padding:20px" id="certList">${certList()}</div>`;
  },
  async verify() {
    return `${head("Check", "Verify a certificate", "Enter a certificate ID, hash or transaction hash, or upload a certificate file.")}<div class="card" style="max-width:720px" data-vbox>${verifyForms()}</div>`;
  },
  async blockchain() {
    const b = await api("/blockchain"), st = b.status;
    return `${head("Network", "Blockchain", "Every device, its certificates, and the blocks that hold them. Click a dot to see its details or check it.")}
    <div id="chainMap" class="cm"><div class="empty">Loading the map...</div></div>
    <div class="card sect"><h3>Registry contract</h3><div class="kv"><div><span>Address</span><b class="mono">${esc(st.contract || "-")}</b></div><div><span>Chain ID</span><b>${esc(st.chainId ?? "-")}</b></div><div><span>Writer account</span><b class="mono">${esc(st.signer || "-")}</b></div></div></div>
    <div class="card sect"><h3>Latest blocks</h3><div class="tw"><table><thead><tr><th>Block</th><th>Time</th><th>Hash</th><th>Transactions</th><th>Certificates</th></tr></thead><tbody>
      ${b.blocks.map(x => `<tr><td><b>#${x.number}</b></td><td>${fmt(x.timestamp * 1000)}</td><td class="mono">${esc(short(x.hash, 10))}</td><td>${x.txs.length}</td><td>${x.certificates.map(c => `<a class="link" data-act="viewcert" data-id="${esc(c.id)}">${esc(c.device_id)}</a>`).join(", ") || "-"}</td></tr>`).join("") || `<tr><td colspan="5" class="empty">No blocks (node offline?).</td></tr>`}</tbody></table></div></div>
    <details class="card sect"><summary>Network nodes (demonstration)</summary>${netSvg(b.nodes)}<p class="mute" style="font-size:13px;margin:12px 0 0">${esc(b.note)}</p></details>`;
  },
  async logs() {
    return `${head("Activity", "Logs", "Wipe events and system activity in one place.")}
    <div class="bar"><select id="logKind"><option value="">All events</option><option value="wipe">Wipes</option><option value="activity">Activity</option></select><input id="logQ" placeholder="Filter logs"></div><div class="card" style="padding:20px"><div id="logRows">${logTable(await api("/logs"))}</div></div>`;
  },
  async audit() {
    const a = await api("/audit");
    return `${head("Integrity", "Audit", "A tamper-evident record: every entry is chained to the one before it.")}
    <div class="bar"><button class="btn" data-act="chkaudit">Verify audit chain</button><span id="auditRes" class="mute"></span></div>
    <div class="card" style="padding:20px"><div class="tw"><table><thead><tr><th>#</th><th>Time</th><th>User</th><th>Action</th><th>Detail</th></tr></thead><tbody>
    ${a.map(x => `<tr><td>${x.seq}</td><td style="white-space:nowrap">${fmt(x.time)}</td><td>${esc(x.user)}</td><td>${esc(x.action)}</td><td class="mute">${esc(x.detail)}</td></tr>`).join("")}</tbody></table></div></div>`;
  },
  async users() {
    const u = await api("/users");
    return `${head("Access", "Users", "Who can sign in, and what they can do.")}<div class="bar"><span class="sp"></span><button class="btn" data-act="adduser">Add user</button></div>
    <div class="card" style="padding:20px"><div class="tw"><table><thead><tr><th>Name</th><th>Username</th><th>Role</th><th>Status</th><th></th></tr></thead><tbody>
    ${u.map(x => `<tr><td><b>${esc(x.name)}</b></td><td>${esc(x.username)}</td><td>${esc(x.role)}</td><td>${x.active ? pill("Active", "ok") : pill("Disabled")}</td><td style="text-align:right">${x.id !== me.id ? `<button class="btn sec sm" data-act="toggleuser" data-id="${x.id}" data-a="${x.active ? 0 : 1}">${x.active ? "Disable" : "Enable"}</button> <button class="btn sec sm" data-act="resetpw" data-id="${x.id}">Reset password</button>` : ""}</td></tr>`).join("")}</tbody></table></div></div>`;
  }
};
// Seconds come from the server, so a wrong clock on this computer cannot change what is shown
const ago = s => s == null ? "never" : s < 60 ? "just now" : s < 3600 ? Math.round(s / 60) + " min ago" : s < 86400 ? Math.round(s / 3600) + " h ago" : Math.round(s / 86400) + " days ago";
const connPill = c => c ? `${c.online ? pill("Online", "ok") : pill("Offline")}${c.online ? "" : `<div class="mute" style="font-size:12px;margin-top:4px">${c.seen_seconds == null ? "never connected" : "seen " + ago(c.seen_seconds)}</div>`}` : '<span class="mute">Not enrolled</span>';
const devConn = d => d.waiting ? `${pill("Waiting", "warn")}<div class="mute" style="font-size:12px;margin-top:4px">code not used yet</div>` : connPill(d.connection);
const connCount = a => `${a.filter(x => x.online).length} online of ${a.length} enrolled`;
let agentsCache = [];
const connRows = a => a.map(x => `<tr><td><b>${esc(x.hostname || x.id)}</b><div class="mute" style="font-size:12px">${esc(x.os || "")} ${x.last_ip ? "- " + esc(x.last_ip) : ""}</div></td>
  <td>${x.device_id ? `<b>${esc(x.device_id)}</b><div class="mute" style="font-size:12px">${esc(x.device_model || "")}</div>` : '<span class="mute">Not linked</span>'}</td>
  <td class="drv">${x.drives.map(d => `${esc(d.path)} ${size(d.free)} free of ${size(d.total)}${d.system ? " (system)" : ""}`).join("<br>") || "-"}</td>
  <td>${connPill(x)}${x.online ? `<div class="mute" style="font-size:12px;margin-top:4px">${x.service ? "background service" : esc(x.user || "")}</div>` : ""}</td>
  <td class="mute">${esc(x.agent_version || "")}<div style="font-size:12px;margin-top:4px">Code on computer: <a class="link" data-act="toggleconfirm" data-id="${esc(x.id)}" data-v="${x.require_confirm ? 0 : 1}">${x.require_confirm ? "Required" : "Off"}</a></div></td>
  <td style="text-align:right;white-space:nowrap"><button class="btn sm" data-act="remotewipe" data-id="${esc(x.id)}" ${x.online ? "" : "disabled"}>Remote wipe</button> <button class="btn sec sm" data-act="revokeagent" data-id="${esc(x.id)}">Revoke</button></td></tr>`).join("") || `<tr><td colspan="6" class="empty">No computers enrolled yet. Click "Add device" to get an enrollment code.</td></tr>`;
const CMD_STATE = { pending: ["Waiting for the computer", "warn"], awaiting_code: ["Waiting for the code", "warn"], accepted: ["Starting", "warn"], running: ["Running", "warn"], completed: ["Completed", "ok"], failed: ["Failed", "bad"], cancelled: ["Cancelled", ""], expired: ["Expired", ""] };
const cmdRows = l => l.map(c => { const [t, k] = CMD_STATE[c.status] || [c.status, ""], sk = c.result && c.result.skipped.length ? c.result.skipped.length : 0;
  return `<tr><td style="white-space:nowrap">${fmt(c.created_at)}</td><td><b>${esc(c.hostname || c.agent_id)}</b></td><td>${c.scope === "data_drives" ? "All data drives" : c.paths.map(esc).join("<br>")}</td><td>${esc(c.requested_by)}</td>
  <td ${sk ? `title="${esc(c.result.skipped.map(x => x.path + ": " + x.reason).join("\n"))}"` : ""}>${pill(t, k)}<div class="mute" style="font-size:12px;margin-top:4px">${esc(c.message || "")}${sk ? " (" + sk + " skipped)" : ""}</div></td>
  <td>${c.status === "running" ? Math.round(c.progress) + "%" : ""}</td><td>${c.certificate_ids.map((id, i) => `<a class="link" data-act="viewcert" data-id="${esc(id)}">#${i + 1}</a>`).join(" ")}</td>
  <td style="text-align:right">${["pending", "awaiting_code", "accepted"].includes(c.status) ? `<button class="btn sec sm" data-act="cancelcmd" data-id="${esc(c.id)}">Cancel</button>` : ""}</td></tr>`; }).join("") || `<tr><td colspan="8" class="empty">No remote wipe requests yet.</td></tr>`;
const refreshConnected = async () => { if (!$("#connRows")) return; const [a, c] = await Promise.all([api("/agents"), api("/commands")]); agentsCache = a; $("#connRows").innerHTML = connRows(a); $("#cmdRows").innerHTML = cmdRows(c); $("#connCount").textContent = connCount(a); };
const refreshDevices = async () => { for (const d of await api("/devices")) { const c = document.querySelector(`[data-conn="${CSS.escape(d.id)}"]`), s = document.querySelector(`[data-st="${CSS.escape(d.id)}"]`); if (c) c.innerHTML = devConn(d); if (s) s.innerHTML = stat(d.status); } };
const LIVE = { connected: refreshConnected, devices: refreshDevices, blockchain: async () => { if (chainMap) await chainMap.refresh(); } };
const script = src => new Promise((ok, no) => { if (document.querySelector(`script[src="${src}"]`)) return ok(); const s = document.createElement("script"); s.src = src; s.onload = ok; s.onerror = () => { s.remove(); no(new Error("Could not load " + src)); }; document.head.append(s); });
async function openMap() {   // the map and its libraries are only loaded when this tab is opened
  const box = $("#chainMap");
  try { await script("/chainmap.js"); if (!box.isConnected) return; const m = await window.ChainMap(box, { api, esc, fmt, short, ago, script }); await m.refresh(); if (box.isConnected) chainMap = m; else m.destroy(); }
  catch (e) { box.innerHTML = `<div class="empty">${esc(e.message)}</div>`; }
}
async function refreshLive() {   // never leave an old status on screen without saying so
  const v = view; if (!LIVE[v] || document.hidden) return;
  let note = ""; try { await LIVE[v](); } catch (e) { note = "The server can't be reached. This status may be out of date."; }
  const n = $("#liveNote"); if (n && v === view) n.textContent = note;
}
document.addEventListener("visibilitychange", refreshLive);
const CERT_PAGE = 100; let certPage = { q: "", rows: [], total: 0 };
async function loadCerts() {   // adds the next page. The search runs on the server, over all certificates
  const p = certPage, r = await api(`/certificates?limit=${CERT_PAGE}&offset=${p.rows.length}&q=${encodeURIComponent(p.q)}`, { full: true });
  const have = new Set(p.rows.map(x => x.id)); p.rows.push(...r.data.filter(x => !have.has(x.id))); p.total = r.total;   // a new certificate shifts the pages
}
const certList = () => `${certTable(certPage.rows)}<div class="bar" style="margin:16px 6px 0"><span class="mute">${certPage.rows.length} of ${certPage.total}</span><span class="sp"></span>${certPage.rows.length < certPage.total ? `<button class="btn sec sm" data-act="morecerts">Show more</button>` : ""}</div>`;
let certT; function searchCerts(q) { clearTimeout(certT); certT = setTimeout(guard(async () => { const p = certPage = { q, rows: [], total: 0 }; await loadCerts(); if (p === certPage && $("#certList")) $("#certList").innerHTML = certList(); }), 250); }
function certTable(c, compact) {
  return `<div class="tw"><table><thead><tr><th>Issued</th><th>Device</th>${compact ? "" : "<th>Operator</th><th>Method</th><th>Source</th>"}<th>Blockchain</th><th></th></tr></thead><tbody id="certrows">
  ${c.map(x => `<tr data-text="${esc((x.id + x.device_id + x.operator_id + x.algorithm).toLowerCase())}"><td style="white-space:nowrap">${fmt(x.issued_at)}</td><td><b>${esc(x.device_id)}</b></td>${compact ? "" : `<td>${esc(x.operator_id)}</td><td>${esc(x.algorithm)}</td><td>${esc(x.source)}</td>`}<td>${stat(x.anchor_status)}</td><td style="text-align:right"><a class="link" data-act="viewcert" data-id="${esc(x.id)}">View</a></td></tr>`).join("") || `<tr><td colspan="7" class="empty">No certificates yet.</td></tr>`}</tbody></table></div>`;
}
function logTable(l) {
  return `<div class="tw"><table><thead><tr><th>Time</th><th>Type</th><th>User</th><th>Event</th><th>Detail</th></tr></thead><tbody>
  ${l.map(x => `<tr><td style="white-space:nowrap">${fmt(x.time)}</td><td>${pill(x.kind === "wipe" ? "Wipe" : "Activity", x.kind === "wipe" ? "ok" : "")}</td><td>${esc(x.user)}</td><td>${x.ref ? `<a class="link" data-act="viewcert" data-id="${esc(x.ref)}">${esc(x.title)}</a>` : esc(x.title)}</td><td class="mute">${esc(x.detail)}</td></tr>`).join("") || `<tr><td colspan="5" class="empty">Nothing matches.</td></tr>`}</tbody></table></div>`;
}
function netSvg(nodes) {
  const W = 760, H = 320, cx = W / 2, cy = H / 2, R = 108, pts = nodes.map((n, i) => { const a = -Math.PI / 2 + i * 2 * Math.PI / nodes.length; return { n, x: cx + R * 1.6 * Math.cos(a), y: cy + R * 0.8 * Math.sin(a) }; });
  let o = `<svg class="net" viewBox="0 0 ${W} ${H}" role="img" aria-label="Blockchain network">`;
  pts.forEach((a, i) => pts.forEach((b, j) => { if (j > i) o += `<line class="ln" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"/>`; }));
  pts.forEach(p => { const real = p.n.real; o += `<circle class="${real ? "nr" : "ns"}" cx="${p.x}" cy="${p.y}" r="28"/><text class="${real ? "tr" : "ts"}" x="${p.x}" y="${p.y + 5}" text-anchor="middle">${esc(p.n.id.replace("node-", "N"))}</text><text class="tn" x="${p.x}" y="${p.y + 50}" text-anchor="middle">${esc(p.n.name)}</text><text class="tm" x="${p.x}" y="${p.y + 66}" text-anchor="middle">${real ? "real node" : "simulated"}</text>`; });
  return o + "</svg>";
}

// ---------- verify ----------
function verifyForms() {
  return `<form class="stack" data-form="verifyref"><label>Certificate ID, hash or transaction hash<input name="ref" required></label><button class="btn">Verify</button></form>
  <p class="mute" style="margin:26px 0 12px;font-size:14px">Or check a downloaded certificate file:</p>
  <form class="row" data-form="verifyfile" style="align-items:end"><label><input type="file" name="file" accept=".json,application/json" required></label><div><button class="btn sec">Check file</button></div></form><div class="vres" style="margin-top:26px"></div>`;
}
function showVerify(form, d) {
  const box = form.closest("[data-vbox]").querySelector(".vres"), s = d.summary || {};
  const msg = { VALID: "Authentic. The certificate is unmodified and its fingerprint is recorded on the blockchain.", TAMPERED: "Not authentic. The content does not match its fingerprint: it has been modified.", NOT_ON_CHAIN: "Consistent, but the fingerprint is not on the blockchain registry.", CHAIN_UNAVAILABLE: "The blockchain node could not be reached. Try again shortly.", INVALID: "The certificate failed validation.", NOT_FOUND: "No certificate matches that reference." }[d.status] || "";
  box.innerHTML = `<div class="big">${esc({ VALID: "Valid", TAMPERED: "Tampered", NOT_ON_CHAIN: "Not on chain", CHAIN_UNAVAILABLE: "Chain unavailable", INVALID: "Invalid", NOT_FOUND: "Not found" }[d.status] || d.status)}</div><p class="mute" style="margin:0 0 22px">${esc(msg)}</p>
  ${d.summary ? `<div class="kv"><div><span>Certificate</span><b class="mono">${esc(s.certificate_id)}</b></div><div><span>Device</span><b>${esc(s.device_id || "-")}</b></div><div><span>Method</span><b>${esc(s.algorithm)}</b></div><div><span>Operator</span><b>${esc(s.operator_id)}</b></div>${d.chainRecord ? `<div><span>Registered by</span><b>${esc(d.chainRecord.operatorId)}</b></div>` : ""}<div><span>Completed</span><b>${fmt(s.completed_at)}</b></div><div><span>Files</span><b>${esc(s.file_count)} (${size(s.total_bytes)})</b></div></div>` : ""}
  ${d.chainRecord ? `<p class="mute" style="font-size:13px;margin-top:20px">Recorded on the blockchain ${fmt(d.chainRecord.timestamp * 1000)}. Contract <span class="mono">${esc(d.contract)}</span></p>` : ""}${d.errors && d.errors.length ? `<p class="mono" style="margin-top:14px">${d.errors.map(esc).join("<br>")}</p>` : ""}`;
}

// ---------- certificate viewer ----------
const viewCert = guard(async id => {
  const r = await api("/certificates/" + encodeURIComponent(id)), c = r.certificate, kv = (k, v) => `<div><span>${esc(k)}</span><b>${esc(v)}</b></div>`;
  openModal(`<div class="mh"><h3>Certificate</h3><span><button class="btn sec sm" data-act="print">Print</button> <button class="btn sec sm" data-act="dl" data-id="${esc(id)}">Download JSON</button> <button class="btn sm" data-act="closem">Close</button></span></div>
  <div id="printArea"><div class="cert"><h2>Certificate of Data Erasure</h2><div class="csub">${esc(r.organization)}</div>
  <div class="kv">${kv("Certificate", c.certificate_id)}${kv("Completed", fmt(c.completed_at))}${kv("Device", (c.device_id || "-") + (c.device_model ? " - " + c.device_model : ""))}${kv("Serial", c.device_serial || "-")}${kv("Operator", c.operator_id)}${r.submitted_by ? kv("Registered by", r.submitted_by) : ""}${kv("Host", c.hostname)}${kv("Method", c.algorithm)}${kv("Files wiped", c.file_count)}${kv("Total size", size(c.total_bytes))}${kv("Verification", c.verification)}${kv("Source", r.source)}${kv("Blockchain", r.anchor_status === "anchored" ? "Recorded" : "Pending")}</div>
  <p style="margin:26px 0 4px" class="mute">SHA-256 fingerprint</p><div class="mono">${esc(c.certificate_hash)}</div>
  <p style="margin:18px 0 4px" class="mute">Blockchain transaction${r.block_number != null ? " (block " + esc(r.block_number) + ")" : ""}</p><div class="mono">${esc(r.tx_hash || (r.anchor_status === "anchored" ? "previously recorded" : "pending"))}</div>
  <p class="mute" style="font-size:12px;margin-top:22px">Verify at ${esc(location.origin)}/#verify=${esc(c.certificate_id)}. File names and contents are never stored on the blockchain.</p></div></div>`);
});

// ---------- events ----------
const ACT = {
  nav: d => show(d.v), logout: () => logout(), closem: closeModal, print: () => window.print(),
  acct: () => $("#acct").classList.toggle("hidden"),
  theme: () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"),
  openlogin: () => { $("#login").classList.remove("hidden"); const u = $("#loginForm input[name=username]"); u && u.focus(); }, closelogin: () => $("#login").classList.add("hidden"),
  viewcert: d => viewCert(d.id),
  morecerts: guard(async () => { const p = certPage; await loadCerts(); if (p === certPage && $("#certList")) $("#certList").innerHTML = certList(); }),
  seldev: d => { sel.device = d.id; show("devices"); },
  adddev: () => openModal(`<div class="mh"><h3>Add device</h3><button class="btn sec sm" data-act="closem">Close</button></div><form class="stack" data-form="device"><p class="mute" style="margin:0">Next you get a one-time code to enroll this device's computer.</p><div class="row"><label>Device ID<input name="id" required placeholder="LAP-001"></label><label>Serial number<input name="serial" required></label></div><div class="row"><label>Model<input name="model" required></label><label>Storage<input name="storage" placeholder="512 GB SSD"></label></div><div class="row"><label>Department<input name="department"></label><label>Status<select name="status"><option>Ready</option><option>Pending Review</option></select></label></div><button class="btn">Add device</button></form>`),
  adduser: () => openModal(`<div class="mh"><h3>Add user</h3><button class="btn sec sm" data-act="closem">Close</button></div><form class="stack" data-form="user"><div class="row"><label>Name<input name="name" required></label><label>Username<input name="username" required></label></div><div class="row"><label>Temporary password (min 8)<input name="password" type="password" minlength="8" required></label><label>Role<select name="role"><option>Technician</option><option>Auditor</option><option>Admin</option></select></label></div><button class="btn">Create user</button></form>`),
  newcode: guard(async d => { if (d.enrolled && !confirm("This device already has an enrolled computer. When the new code is used, the old enrollment stops working.\n\nCreate a new code?")) return;
    const r = await api("/agents/enroll-code", { method: "POST", body: { deviceId: d.id } }); await show("devices"); showCode(r, "Enrollment code"); }),
  remotewipe: d => { const a = agentsCache.find(x => x.id === d.id); if (!a) return;
    const hint = a.device_serial ? `the device serial number (${esc(a.device_serial)})` : `the computer name (${esc(a.hostname)})`;
    openModal(`<div class="mh"><h3>Remote wipe</h3><button class="btn sec sm" data-act="closem">Close</button></div>
    <form class="stack" data-form="remotewipe"><input type="hidden" name="agentId" value="${esc(a.id)}">
    <p style="margin:0"><b>${esc(a.hostname)}</b>${a.device_id ? " - " + esc(a.device_id) : ""}. This permanently destroys data and cannot be undone. The Windows system drive is never wiped.</p>
    <label>What to erase<select name="scope"><option value="folders">Specific folders</option><option value="data_drives">All data drives (not the Windows drive)</option></select></label>
    <label id="pathsBox">Folders on that computer, one per line<textarea name="paths" placeholder="D:\\Projects\\Old"></textarea></label>
    <label>Method<select name="method">${(config.methods || []).map(m => `<option value="${esc(m.id)}">${esc(m.label)}</option>`).join("")}</select></label>
    <label>Type ${hint} to confirm<input name="confirmText" autocomplete="off" required></label>
    <label style="display:flex;gap:10px;align-items:center;color:var(--ink)"><input type="checkbox" name="ack" required> I understand this permanently destroys data</label>
    <p class="mute" style="margin:0;font-size:13px">${a.require_confirm ? "You will get a one-time code. Give it to the person at the computer; the agent asks for it before anything is erased." : "This computer is set to run without a code: the wipe starts within seconds of the request."} Requests expire after 15 minutes.</p>
    <button class="btn">Send request</button></form>`); },
  cancelcmd: guard(async d => { await api("/commands/" + encodeURIComponent(d.id) + "/cancel", { method: "POST" }); toast("Request cancelled"); refreshConnected(); }),
  toggleconfirm: guard(async d => { if (d.v === "0" && !confirm("Turn OFF the confirmation code for this computer?\n\nRemote wipes will then start without anyone approving on the computer.")) return; await api("/agents/" + encodeURIComponent(d.id), { method: "PATCH", body: { requireConfirm: d.v === "1" } }); toast("Setting saved"); refreshConnected(); }),
  revokeagent: guard(async d => { if (!confirm("Revoke this computer? Nobody can sign in to the app on it until you enroll it again with a new code.")) return; await api("/agents/" + encodeURIComponent(d.id), { method: "DELETE" }); toast("Agent revoked"); show("connected"); }),
  deldev: guard(async d => { if (!confirm("Delete device " + d.id + "?\n\nIts computer is no longer enrolled after this.")) return; await api("/devices/" + encodeURIComponent(d.id), { method: "DELETE" }); sel.device = null; show("devices"); }),
  toggleuser: guard(async d => { await api("/users/" + d.id, { method: "PATCH", body: { active: d.a === "1" } }); show("users"); }),
  resetpw: guard(async d => { const p = prompt("Temporary password (min 8 characters). The user must change it at the next sign-in:"); if (!p) return; await api("/users/" + d.id, { method: "PATCH", body: { password: p } }); toast("Password reset. The user must choose a new one at the next sign-in."); }),
  chkaudit: guard(async () => { const r = await api("/audit/verify"); $("#auditRes").textContent = r.ok ? `Intact: ${r.checked} entries verified. Newest: #${r.latest.seq}, fingerprint ${r.latest.hash.slice(0, 16)}. Note it down to compare later.` : r.missing ? `Broken: the newest entries were deleted or changed, from entry ${r.brokenAt}.` : `Broken at entry ${r.brokenAt}.`; }),
  chpw: guard(async () => { const cur = prompt("Current password:"); if (!cur) return; const nx = prompt("New password (min 8 characters):"); if (!nx) return; setSession(await api("/auth/change-password", { method: "POST", body: { current: cur, next: nx } })); toast("Password changed. Other sessions were signed out."); }),
  dl: guard(async d => { const r = await api("/certificates/" + encodeURIComponent(d.id)); const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([JSON.stringify(r.certificate, null, 2)], { type: "application/json" })); a.download = `SecureDataWipe-${d.id}.json`; a.click(); URL.revokeObjectURL(a.href); })
};
document.addEventListener("click", e => { if (!e.target.closest(".menu")) $("#acct").classList.add("hidden"); else if (e.target.closest(".pop button")) setTimeout(() => $("#acct").classList.add("hidden"), 0); const a = e.target.closest("[data-act]"); if (a && ACT[a.dataset.act]) { e.preventDefault(); ACT[a.dataset.act](a.dataset, a); } });
document.addEventListener("input", e => {
  const f = e.target.dataset && e.target.dataset.filter;
  if (f) { const q = e.target.value.toLowerCase(); document.querySelectorAll(`#${f} tr[data-text]`).forEach(r => r.classList.toggle("hidden", !r.dataset.text.includes(q))); }
  if (e.target.id === "logQ") refreshLogs();
  if (e.target.id === "certQ") searchCerts(e.target.value.trim());
});
document.addEventListener("change", e => { if (e.target.name === "scope" && $("#pathsBox")) $("#pathsBox").classList.toggle("hidden", e.target.value !== "folders"); if (e.target.id === "logKind") refreshLogs(); });
let logT; function refreshLogs() { clearTimeout(logT); logT = setTimeout(guard(async () => { $("#logRows").innerHTML = logTable(await api(`/logs?kind=${encodeURIComponent($("#logKind").value)}&q=${encodeURIComponent($("#logQ").value)}`)); }), 250); }
const readFile = f => new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(r.result); r.onerror = rej; r.readAsText(f); });
const setSession = d => { token = d.token; me = d.user; sessionStorage.setItem("sdw_token", token); };
function showCode(r, title) {
  const http = location.protocol === "http:";
  openModal(`<div class="mh"><h3>${title}</h3><button class="btn sm" data-act="closem">Done</button></div><div class="code">${esc(r.code)}</div><ol style="margin:0;padding-left:20px;line-height:1.7"><li>Install and open Secure Data Wipe on the computer.</li><li>Enter the server address <b>${esc(location.origin)}</b> and this code.</li><li>Sign in with your username and password. The computer is then online.</li></ol>
    <p class="mute" style="margin:10px 0 0">The code works once, for device ${esc(r.deviceId)}, until ${fmt(r.expires)}. You can make a new one on the Devices page.</p>
    <h3 style="margin:22px 0 8px;font-size:16px">Or install remotely (IT admins)</h3>
    ${http ? `<p style="margin:0 0 10px;font-size:13px"><b>This website is not using HTTPS.</b> Anyone on the network path could replace the installer, which runs with full rights. Use these commands on a closed test network only.</p>` : ""}
    <p class="mute" style="margin:0 0 6px;font-size:13px">Windows, PowerShell as Administrator (click a line to select it):</p>
    <div class="mono" style="user-select:all;padding:10px;background:var(--soft);border-radius:10px;margin-bottom:14px">$env:SDW_SERVER='${esc(location.origin)}'; $env:SDW_CODE='${esc(r.code)}'; ${http ? "$env:SDW_ALLOW_HTTP='1'; " : ""}iex (irm '${esc(location.origin)}/agent/install.ps1')</div>
    <p class="mute" style="margin:0 0 6px;font-size:13px">Linux, as root:</p>
    <div class="mono" style="user-select:all;padding:10px;background:var(--soft);border-radius:10px;margin-bottom:14px">curl -fsSL ${esc(location.origin)}/agent/install.sh | sudo SDW_SERVER=${esc(location.origin)} SDW_CODE=${esc(r.code)}${http ? " SDW_ALLOW_HTTP=1" : ""} bash</div>
    <p class="mute" style="margin:0;font-size:13px">This installs a background service with no window. A service has no screen for a code prompt, so after the computer appears here set <b>Code on computer</b> to Off for it, or remote wipes will be declined.</p>`);
}
const FORMS = {
  newpw: async f => { setSession(await api("/auth/change-password", { method: "POST", body: Object.fromEntries(new FormData(f)) })); closeModal(); toast("Password changed"); show("overview"); },
  login: async f => { const d = await api("/auth/login", { method: "POST", body: Object.fromEntries(new FormData(f)) }); setSession(d); f.reset(); enter(); },
  device: async f => { const b = Object.fromEntries(new FormData(f)); const r = await api("/devices", { method: "POST", body: b }); closeModal(); sel.device = b.id; await show("devices"); showCode(r.enrollment, "Device added"); },
  remotewipe: async f => { const fd = new FormData(f), scope = fd.get("scope");
    const r = await api(`/agents/${encodeURIComponent(fd.get("agentId"))}/commands`, { method: "POST", body: { scope, method: fd.get("method"), confirmText: fd.get("confirmText"), paths: scope === "folders" ? String(fd.get("paths") || "").split(/\r?\n/).map(x => x.trim()).filter(Boolean) : [] } });
    $("#layer .modal").innerHTML = `<div class="mh"><h3>Request sent</h3><button class="btn sm" data-act="closem">Done</button></div>${r.code ? `<p style="margin:0 0 6px">Give this code to the person at <b>${esc(r.command.hostname)}</b>. The agent will ask for it before anything is erased.</p><div class="code">${esc(r.code)}</div><p class="mute" style="margin:0">Shown only once. The request expires at ${fmt(r.command.expires_at)}.</p>` : `<p style="margin:0">This computer runs remote wipes without a code, so it starts within about 10 seconds. Follow progress in the Remote wipe requests list.</p>`}`;
    refreshConnected(); },
  user: async f => { await api("/users", { method: "POST", body: Object.fromEntries(new FormData(f)) }); closeModal(); toast("User created"); show("users"); },
  verifyref: async f => { try { showVerify(f, await api("/verify/" + encodeURIComponent(new FormData(f).get("ref").trim()))); } catch (e) { if (e.data && e.data.status) showVerify(f, e.data); else throw e; } },
  verifyfile: async f => { const c = JSON.parse(await readFile(new FormData(f).get("file"))); showVerify(f, await api("/verify", { method: "POST", body: { certificate: c } })); }
};
document.addEventListener("submit", e => { const f = e.target.closest("[data-form]"); if (!f || !FORMS[f.dataset.form]) return; e.preventDefault(); guard(FORMS[f.dataset.form])(f); });
document.addEventListener("keydown", e => { if (e.key === "Escape") { closeModal(); $("#login").classList.add("hidden"); } });
document.addEventListener("mousedown", e => { if (e.target.id === "login") $("#login").classList.add("hidden"); });
window.addEventListener("hashchange", () => { const m = location.hash.match(/^#verify=(.+)$/); if (m && me && !me.must_change) showVerifyLink(decodeRef(m[1])); });
boot();
})();

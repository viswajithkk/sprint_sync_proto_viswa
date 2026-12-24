// The website in a simulated browser (jsdom), against a real server without a blockchain.
const test = require("node:test"), assert = require("node:assert/strict"), fs = require("fs"), net = require("net"), os = require("os"), path = require("path"), { spawn } = require("child_process");
const ROOT = path.join(__dirname, "..");
let JSDOM; try { ({ JSDOM } = require("jsdom")); } catch { /* the Docker test image has no development packages */ }
const until = async (check, what) => { for (let i = 0; i < 100; i++) { const v = check(); if (v) return v; await new Promise(r => setTimeout(r, 100)); } throw new Error("Timed out: " + what); };

test("verify links work while signed in, and older certificates can be reached", { skip: !JSDOM && "jsdom is not installed" }, async t => {
  const port = await new Promise(r => { const s = net.createServer().listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => r(p)); }); });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sdw-web-")), base = `http://127.0.0.1:${port}`; let log = "";
  const p = spawn(process.execPath, ["server/index.js"], { cwd: ROOT, env: { PATH: process.env.PATH, PORT: port, DATA_DIR: dir, WIPE_ROOT: path.join(dir, "wz"), RPC_URL: "http://127.0.0.1:1", ADMIN_PASSWORD: "correct-horse-1", TECH_PASSWORD: "correct-horse-2", AUDITOR_PASSWORD: "correct-horse-3" } });
  const exited = new Promise(r => p.on("exit", r)); t.after(async () => { p.kill(); await exited; });
  p.stdout.on("data", d => { log += d; }); await until(() => log.includes("listening on"), "server");
  const db = new (require("better-sqlite3"))(path.join(dir, "securedatawipe.db")), ins = db.prepare("INSERT INTO certificates(id,device_id,hash,algorithm,operator_id,source,json,anchor_status,issued_at) VALUES(?,?,?,'M','tech','agent',?,'anchored',?)");
  for (let i = 0; i < 230; i++) ins.run("cert-" + i, i ? "D1" : "OLDEST", "h" + i, JSON.stringify({ certificate_id: "cert-" + i, device_id: "D1" }), new Date(1.7e12 + i * 1000).toISOString());
  db.close();
  const { token } = await (await fetch(base + "/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "admin", password: "correct-horse-1" }) })).json();
  const open = (hash, signedIn) => {
    const { window } = new JSDOM(fs.readFileSync(path.join(ROOT, "public/index.html"), "utf8").replace('<script src="/app.js"></script>', ""), { url: base + "/" + hash, runScripts: "outside-only", pretendToBeVisual: true });
    t.after(() => window.close());
    Object.assign(window, { fetch: (u, o) => fetch(new URL(u, base), o), scrollTo() {} }); window.Element.prototype.scrollIntoView = () => {};
    if (signedIn) window.sessionStorage.setItem("sdw_token", token);
    window.eval(fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8")); return window.document;
  };
  for (const signedIn of [false, true]) {
    const d = open("#verify=cert-7", signedIn), box = signedIn ? "#content" : "#pubBox";
    await until(() => d.querySelector(box + " .vres .big"), "result of the verify link, signed in: " + signedIn);
    assert.match(d.querySelector(box + " .vres").textContent, /cert-7/);
  }
  const d = open("", true); (await until(() => d.querySelector("#nav [data-v=certificates]"), "signed in")).click();
  const rows = () => d.querySelectorAll("#certList #certrows tr[data-text]").length;
  await until(() => rows() === 100, "first page"); d.querySelector("[data-act=morecerts]").click();
  await until(() => rows() === 200, "second page"); d.querySelector("[data-act=morecerts]").click();
  await until(() => rows() === 230, "last page"); assert.equal(d.querySelector("[data-act=morecerts]"), null);
  const q = d.querySelector("#certQ"); q.value = "oldest"; q.dispatchEvent(new d.defaultView.Event("input", { bubbles: true }));
  await until(() => rows() === 1, "search over all certificates");
});

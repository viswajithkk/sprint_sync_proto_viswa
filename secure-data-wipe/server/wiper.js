// File/folder wiping engine. Operates ONLY inside cfg.wipeRoot (a sandbox directory). Real overwrite + read-back verification.
const fs = require("fs"), fsp = fs.promises, path = require("path"), crypto = require("crypto");
const cfg = require("./config"), { httpError } = require("./util");
const CHUNK = 1 << 20;
let rootReal = null;
async function root() {
  if (!rootReal) { await fsp.mkdir(cfg.wipeRoot, { recursive: true }); rootReal = await fsp.realpath(cfg.wipeRoot); }
  return rootReal;
}
const relOf = (r, abs) => path.relative(r, abs).split(path.sep).join("/");

async function resolveTarget(rel) {
  const r = await root();
  if (typeof rel !== "string" || !rel.trim()) throw httpError(400, "Target path is required");
  const abs = path.resolve(r, rel.replace(/^[/\\]+/, ""));
  let st;
  try { st = await fsp.lstat(abs); } catch { throw httpError(404, "Target does not exist"); }
  if (st.isSymbolicLink()) throw httpError(400, "Symbolic links cannot be wiped");
  const real = await fsp.realpath(abs);
  if (real === r) throw httpError(403, "The wipe-zone root itself cannot be selected");
  if (!real.startsWith(r + path.sep)) throw httpError(403, "Target is outside the permitted wipe-zone");
  return { abs: real, root: r };
}
async function collect(abs, r) {
  const st = await fsp.lstat(abs);
  if (st.isFile() && st.nlink > 1) throw httpError(400, `File has another name elsewhere (hard link): ${relOf(r, abs)}`);
  if (st.isFile()) return { type: "file", files: [{ abs, rel: relOf(r, abs), size: st.size }], dirs: [] };
  if (!st.isDirectory()) throw httpError(400, "Only regular files and folders can be wiped");
  const files = [], dirs = [abs];
  const walk = async d => {
    for (const e of await fsp.readdir(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isSymbolicLink()) throw httpError(400, `Symbolic link inside target not allowed: ${relOf(r, p)}`);
      if (e.isDirectory()) { dirs.push(p); await walk(p); }
      else if (e.isFile()) { const s = await fsp.stat(p); if (s.nlink > 1) throw httpError(400, `File has another name elsewhere (hard link): ${relOf(r, p)}`); files.push({ abs: p, rel: relOf(r, p), size: s.size }); }
      else throw httpError(400, `Unsupported file type: ${relOf(r, p)}`);
    }
  };
  await walk(abs);
  return { type: "directory", files, dirs };
}
async function preview(rel) {
  const { abs, root: r } = await resolveTarget(rel);
  const c = await collect(abs, r);
  return { target: relOf(r, abs), type: c.type, fileCount: c.files.length, totalBytes: c.files.reduce((s, f) => s + f.size, 0), sample: c.files.slice(0, 50).map(f => ({ path: f.rel, size: f.size })) };
}
async function browse(rel) {
  const r = await root();
  const abs = path.resolve(r, (rel || "").replace(/^[/\\]+/, ""));
  const real = await fsp.realpath(abs).catch(() => { throw httpError(404, "Folder not found"); });
  if (real !== r && !real.startsWith(r + path.sep)) throw httpError(403, "Outside wipe-zone");
  if (!(await fsp.stat(real)).isDirectory()) throw httpError(400, "Not a folder");
  const out = [];
  for (const e of await fsp.readdir(real, { withFileTypes: true })) {
    const p = path.join(real, e.name);
    const type = e.isSymbolicLink() ? "symlink" : e.isDirectory() ? "dir" : e.isFile() ? "file" : "other";
    out.push({ name: e.name, path: relOf(r, p), type, size: type === "file" ? (await fsp.stat(p)).size : null });
  }
  out.sort((a, b) => (a.type === "dir" ? 0 : 1) - (b.type === "dir" ? 0 : 1) || a.name.localeCompare(b.name));
  return { path: real === r ? "" : relOf(r, real), parent: real === r ? null : (path.dirname(real) === r ? "" : relOf(r, path.dirname(real))), entries: out };
}
async function sha256File(p) {
  const h = crypto.createHash("sha256"), fh = await fsp.open(p, "r"), buf = Buffer.allocUnsafe(CHUNK);
  try { for (let pos = 0; ;) { const { bytesRead } = await fh.read(buf, 0, CHUNK, pos); if (!bytesRead) break; h.update(buf.subarray(0, bytesRead)); pos += bytesRead; } }
  finally { await fh.close(); }
  return h.digest("hex");
}
async function wipeFile(f, patterns, onBytes) {
  const entry = { path: f.rel, original_size: f.size, original_sha256: await sha256File(f.abs), passes: [], status: "verified" };
  if (f.size === 0) return entry;
  const z = Buffer.alloc(CHUNK, 0x00), o = Buffer.alloc(CHUNK, 0xff), rb = Buffer.allocUnsafe(CHUNK);
  for (let i = 0; i < patterns.length; i++) {
    const pat = patterns[i], wh = crypto.createHash("sha256"), vh = crypto.createHash("sha256");
    const fh = await fsp.open(f.abs, "r+");
    try {
      for (let pos = 0; pos < f.size;) {
        const n = Math.min(CHUNK, f.size - pos);
        const b = pat === "00" ? z.subarray(0, n) : pat === "FF" ? o.subarray(0, n) : crypto.randomBytes(n);
        const { bytesWritten } = await fh.write(b, 0, n, pos);
        if (bytesWritten !== n) throw new Error(`Short write on ${f.rel}`);
        wh.update(b); pos += n; onBytes(n);
      }
      await fh.sync();
      for (let pos = 0; pos < f.size;) {            // read-back verification
        const n = Math.min(CHUNK, f.size - pos);
        const { bytesRead } = await fh.read(rb, 0, n, pos);
        if (bytesRead !== n) throw new Error(`Short read during verification of ${f.rel}`);
        vh.update(rb.subarray(0, n)); pos += n;
      }
    } finally { await fh.close(); }
    const digest = wh.digest("hex");
    if (vh.digest("hex") !== digest) throw new Error(`Verification FAILED for ${f.rel} on pass ${i + 1}`);
    entry.passes.push({ pass: i + 1, pattern: pat, bytes_written: f.size, verification: "passed", sha256_of_pass_data: digest });
  }
  return entry;
}
async function destroyFile(abs) {
  const fh = await fsp.open(abs, "r+"); await fh.truncate(0); await fh.sync(); await fh.close();
  const hidden = path.join(path.dirname(abs), crypto.randomBytes(12).toString("hex"));
  await fsp.rename(abs, hidden); await fsp.unlink(hidden);
}
// Overwrite+verify every file first; delete only after ALL succeeded.
async function run({ rel, patterns, expectFiles, onProgress }) {
  const { abs, root: r } = await resolveTarget(rel);
  const c = await collect(abs, r);
  if (expectFiles !== undefined && c.files.length !== expectFiles) throw httpError(409, "Target contents changed since preview; aborting before any write");
  const total = c.files.reduce((s, f) => s + f.size, 0), work = Math.max(1, total * patterns.length);
  let done = 0;
  const started = new Date().toISOString(), entries = [];
  for (const f of c.files) entries.push(await wipeFile(f, patterns, n => { done += n; onProgress(Math.min(99, (done / work) * 100)); }));
  for (const f of c.files) await destroyFile(f.abs);
  for (const d of c.dirs.sort((a, b) => b.length - a.length)) await fsp.rmdir(d).catch(() => {});
  return { target: relOf(r, abs), type: c.type, files: entries, fileCount: c.files.length, totalBytes: total, started, completed: new Date().toISOString() };
}
async function seedSample(count = 5) {
  const r = await root();
  const dirName = `test-${new Date().toISOString().replace(/[:.]/g, "-")}`, dir = path.join(r, dirName);
  await fsp.mkdir(path.join(dir, "docs"), { recursive: true });
  for (let i = 1; i <= count; i++) {
    const body = Buffer.concat([Buffer.from(`CONFIDENTIAL SAMPLE ${i}\n`.repeat(200)), crypto.randomBytes(1024 * (50 + Math.floor(Math.random() * 400)))]);
    await fsp.writeFile(path.join(i % 2 ? dir : path.join(dir, "docs"), `sample-${i}.dat`), body);
  }
  return dirName;
}
module.exports = { root, preview, browse, run, seedSample };

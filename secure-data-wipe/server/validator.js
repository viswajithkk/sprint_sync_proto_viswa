// Runs certificate validation in worker threads so hashing never blocks the API.
// Public and signed-in requests use separate lanes: a flood of public checks cannot delay agents.
const path = require("path"), { Worker } = require("worker_threads"), { httpError } = require("./util");
const MB = 1048576;

function lane(maxHashBytes, maxWaiting) {
  let worker = null, seq = 0; const waiting = new Map();
  const failAll = () => { worker = null; for (const p of waiting.values()) p.reject(httpError(422, "Certificate could not be checked")); waiting.clear(); };
  const start = () => {
    const w = new Worker(path.join(__dirname, "validator-worker.js")); w.unref();
    w.on("message", m => { const p = waiting.get(m.id); if (!p) return; waiting.delete(m.id); m.error ? p.reject(httpError(422, "Certificate could not be checked")) : p.resolve(m.result); });
    w.on("error", e => { console.error("validator worker:", e.message); if (worker === w) failAll(); });
    w.on("exit", () => { if (worker === w) failAll(); });
    return w;
  };
  return certificate => new Promise((resolve, reject) => {
    if (waiting.size >= maxWaiting) return reject(httpError(503, "The server is busy. Try again shortly."));
    if (!worker) worker = start();
    const id = ++seq; waiting.set(id, { resolve, reject });
    try { worker.postMessage({ id, certificate, maxHashBytes }); }
    catch { waiting.delete(id); reject(httpError(400, "Certificate could not be read")); }
  });
}
module.exports = { validatePublic: lane(256 * MB, 20), validateTrusted: lane(8192 * MB, 200) };

const { parentPort } = require("worker_threads"), { validate } = require("./certificate");
parentPort.on("message", ({ id, certificate, maxHashBytes }) => {
  try { parentPort.postMessage({ id, result: validate(certificate, { maxHashBytes }) }); }
  catch (e) { parentPort.postMessage({ id, error: e.message }); }
});

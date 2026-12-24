// Fails if the server, the test chain and both agents do not have the same version. Run it after changing a version.
const fs = require("fs"), path = require("path");
const root = path.resolve(__dirname, "../..");
const read = f => fs.readFileSync(path.join(root, f), "utf8");
const json = f => JSON.parse(read(f));
const agent = f => (read("secure-data-wipe-agent/" + f).match(/^APP_VERSION = "(.+?)"/m) || [])[1];
const found = {
  "secure-data-wipe/package.json": json("secure-data-wipe/package.json").version,
  "secure-data-wipe/package-lock.json": json("secure-data-wipe/package-lock.json").version,
  "secure-data-wipe/chain/package.json": json("secure-data-wipe/chain/package.json").version,
  "secure-data-wipe/chain/package-lock.json": json("secure-data-wipe/chain/package-lock.json").version,
  "secure_data_wipe_agent.py": agent("secure_data_wipe_agent.py"),
  "secure_data_wipe_headless.py": (agent("secure_data_wipe_headless.py") || "").replace(/-svc$/, "")
};
const want = found["secure-data-wipe/package.json"];
const wrong = Object.entries(found).filter(([, v]) => v !== want);
for (const [f, v] of wrong) console.error(`${f} has version ${v}, expected ${want}`);
if (wrong.length) process.exit(1);
console.log("Version " + want + " everywhere");

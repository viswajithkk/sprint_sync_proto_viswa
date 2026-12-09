const fs = require("fs"), path = require("path");
const ROOT = path.resolve(__dirname, "..");
const envFile = path.join(ROOT, ".env");
if (fs.existsSync(envFile)) {
  for (const line of fs.readFileSync(envFile, "utf8").split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
}
const e = process.env;
module.exports = {
  ROOT,
  version: "2.0.0",
  port: Number(e.PORT) || 3000,
  host: e.HOST || "127.0.0.1",
  rpcUrl: e.RPC_URL || "http://127.0.0.1:8545",
  chainId: Number(e.CHAIN_ID) || 31337,
  // Default = Hardhat dev account #0. It is a PUBLIC test key: safe ONLY because the chain is local (127.0.0.1).
  chainKey: e.CHAIN_PRIVATE_KEY || "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
  dataDir: path.resolve(ROOT, e.DATA_DIR || "data"),
  wipeRoot: path.resolve(ROOT, e.WIPE_ROOT || "wipe-zone"),
  webWipe: e.ENABLE_WEB_WIPE === "true",   // website wipe is disabled: wiping is done by the Windows agent
  org: e.ORG_NAME || "Sprint Sync IV - Sri Sairam Institute of Technology",
  jwtSecret: e.JWT_SECRET || "",
  seed: {
    admin: e.ADMIN_PASSWORD || "Admin@12345",
    tech: e.TECH_PASSWORD || "Tech@12345",
    auditor: e.AUDITOR_PASSWORD || "Audit@12345"
  }
};

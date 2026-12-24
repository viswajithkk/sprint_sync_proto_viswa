const { ethers } = require("ethers");
const art = require("../contract/WipeRegistry.json");
const cfg = require("./config"), { db, audit, getMeta, setMeta } = require("./db");
let provider, wallet, contract = null, q = Promise.resolve();
// (Re)create the RPC client. Done again after any failure so a restarted/reset dev chain never leaves stale cached state.
function connect() {
  if (provider) provider.destroy();
  provider = new ethers.JsonRpcProvider(cfg.rpcUrl, cfg.chainId, { staticNetwork: true, cacheTimeout: -1 });
  wallet = new ethers.Wallet(cfg.chainKey, provider);
  contract = null;
}
connect();
const locked = fn => { const p = q.then(fn); q = p.catch(() => {}); return p; };

// Make sure a WipeRegistry exists on the chain; (re)deploy if the dev chain was reset. A new registry is empty, so in the same step
// every certificate goes back to "pending" and is recorded again, no matter which request noticed the reset first.
async function ensureRaw() {
  const addr = getMeta("contract_address");
  if (addr) {
    const code = await provider.getCode(addr);
    if (code && code !== "0x") {
      if (!contract || contract.target !== addr) contract = new ethers.Contract(addr, art.abi, wallet);
      return;
    }
  }
  const c = await new ethers.ContractFactory(art.abi, art.bytecode, wallet).deploy();
  await c.waitForDeployment();
  const a = await c.getAddress();
  db.transaction(() => {
    setMeta("contract_address", a);
    db.prepare("UPDATE certificates SET anchor_status='pending', tx_hash=NULL, block_number=NULL").run();
    audit(null, "Chain redeployed", `Registry ${a}; certificates are recorded again`);
  })();
  contract = new ethers.Contract(a, art.abi, wallet);
  console.log(`[chain] WipeRegistry deployed at ${a}`);
}
const ensure = () => locked(async () => { try { return await ensureRaw(); } catch (e) { connect(); return await ensureRaw(); } });

async function anchorOnce(rec) {
  await ensureRaw();
  if (await contract.verifyWipe(rec.logHash)) return { txHash: null, blockNumber: null, existing: true, address: contract.target };
  const tx = await contract.recordWipe(rec.deviceId, rec.logHash, rec.algorithm, rec.operatorId, rec.status);
  const r = await tx.wait();
  return { txHash: tx.hash, blockNumber: r.blockNumber, address: contract.target };
}
const anchor = rec => locked(async () => {
  try { return await anchorOnce(rec); }
  catch (e) { connect(); return await anchorOnce(rec); }   // one retry with a fresh connection
});

async function lookup(logHash) {
  const addr = getMeta("contract_address");
  if (!addr) return { exists: false };
  const code = await provider.getCode(addr);
  if (!code || code === "0x") return { exists: false };
  const c = new ethers.Contract(addr, art.abi, provider);
  if (!(await c.verifyWipe(logHash))) return { exists: false, address: addr };
  const r = await c.getCertificate(logHash);
  return { exists: true, address: addr, record: { deviceId: r.deviceId, logHash: r.logHash, algorithm: r.algorithm, operatorId: r.operatorId, status: r.status, timestamp: Number(r.timestamp) } };
}
async function status() {
  try { return { reachable: true, block: await provider.getBlockNumber(), chainId: cfg.chainId, contract: getMeta("contract_address"), signer: wallet.address }; }
  catch (e) { return { reachable: false, error: "Blockchain node unreachable", contract: getMeta("contract_address") }; }
}
async function recentBlocks(n) {
  const tip = await provider.getBlockNumber(), out = [];
  for (let i = tip; i >= Math.max(0, tip - n + 1); i--) {
    const b = await provider.getBlock(i, false);
    out.push({ number: b.number, hash: b.hash, parentHash: b.parentHash, timestamp: b.timestamp, txs: [...b.transactions], gasUsed: b.gasUsed.toString() });
  }
  return out;
}
async function block(n) {
  const b = await provider.getBlock(n, false);
  return b && { number: b.number, hash: b.hash, parentHash: b.parentHash, timestamp: b.timestamp, transactions: b.transactions.length };
}
const disconnect = () => provider.destroy();   // for the tests
module.exports = { block, disconnect, ensure, anchor, lookup, status, recentBlocks };

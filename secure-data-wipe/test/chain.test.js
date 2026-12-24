// What happens when the blockchain restarts empty. A small stand-in answers like the test blockchain, so no blockchain is needed.
const test = require("node:test"), assert = require("node:assert/strict"), fs = require("fs"), http = require("http"), os = require("os"), path = require("path");
const { ethers } = require("ethers"), art = require("../contract/WipeRegistry.json"), abi = new ethers.Interface(art.abi);

function fakeChain() {
  let code, nonce, records, receipts;
  const reset = () => { code = null; nonce = 0; records = new Set(); receipts = new Map(); };
  const hex = n => "0x" + n.toString(16), H = n => ethers.zeroPadValue(ethers.toBeHex(n + 1), 32), Z = ethers.ZeroAddress;
  const answers = {
    eth_chainId: () => hex(31337), eth_blockNumber: () => hex(nonce), eth_getTransactionCount: () => hex(nonce), eth_estimateGas: () => hex(3000000),
    eth_gasPrice: () => hex(1e9), eth_maxPriorityFeePerGas: () => hex(1e9), eth_getCode: () => code || "0x", eth_getTransactionReceipt: h => receipts.get(h) || null,
    eth_getBlockByNumber: () => ({ number: hex(nonce), hash: H(nonce), parentHash: H(0), timestamp: hex(1), nonce: "0x0000000000000000", difficulty: "0x0", gasLimit: hex(3e7), gasUsed: "0x0", miner: Z, extraData: "0x", baseFeePerGas: hex(1), transactions: [] }),
    eth_call: tx => { const c = abi.parseTransaction({ data: tx.data }); return abi.encodeFunctionResult(c.name, [records.has(c.args[0])]); },   // only verifyWipe
    eth_getTransactionByHash: h => { const r = receipts.get(h); return r && { hash: h, blockHash: r.blockHash, blockNumber: r.blockNumber, transactionIndex: "0x0", type: "0x2", nonce: "0x0", to: r.to, from: r.from, value: "0x0", gas: "0x1", gasPrice: "0x1", maxFeePerGas: "0x1", maxPriorityFeePerGas: "0x1", input: "0x", chainId: hex(31337), accessList: [], r: H(1), s: H(1), v: "0x0", yParity: "0x0" }; },
    eth_sendRawTransaction: raw => {
      const tx = ethers.Transaction.from(raw);
      if (tx.to) records.add(abi.parseTransaction({ data: tx.data }).args[1]); else code = "0x01";
      nonce++;
      receipts.set(tx.hash, { transactionHash: tx.hash, blockHash: H(nonce), blockNumber: hex(nonce), transactionIndex: "0x0", from: tx.from, to: tx.to, contractAddress: tx.to ? null : ethers.getCreateAddress(tx), logs: [], logsBloom: "0x" + "0".repeat(512), status: "0x1", type: "0x2", gasUsed: "0x1", cumulativeGasUsed: "0x1", effectiveGasPrice: "0x1" });
      return tx.hash;
    }
  };
  reset();
  const server = http.createServer(async (req, res) => {
    let body = ""; for await (const d of req) body += d;
    const one = ({ id, method, params }) => ({ jsonrpc: "2.0", id, ...(answers[method] ? { result: answers[method](...params) } : { error: { code: -32601, message: "not in the stand-in: " + method } }) });
    const q = JSON.parse(body); res.setHeader("Content-Type", "application/json"); res.end(JSON.stringify(Array.isArray(q) ? q.map(one) : one(q)));
  });
  return { server, reset };
}

test("after the blockchain restarts empty, all certificates are recorded again, also if a new one comes first", async t => {
  const fake = fakeChain(); await new Promise(r => fake.server.listen(0, "127.0.0.1", r));
  Object.assign(process.env, { DATA_DIR: fs.mkdtempSync(path.join(os.tmpdir(), "sdw-chain-")), RPC_URL: `http://127.0.0.1:${fake.server.address().port}`, CHAIN_ID: "31337", CHAIN_PRIVATE_KEY: "" });
  const chain = require("../server/chain"), { db } = require("../server/db");
  t.after(() => { chain.disconnect(); db.close(); fake.server.closeAllConnections(); fake.server.close(); });
  const record = hash => chain.anchor({ deviceId: "D", logHash: hash, algorithm: "a", operatorId: "o", status: "SUCCESS" });
  const old = () => db.prepare("SELECT anchor_status,tx_hash FROM certificates WHERE id='old'").get();
  const first = await record("old");
  db.prepare("INSERT INTO certificates(id,device_id,hash,source,json,anchor_status,tx_hash,issued_at) VALUES('old','D','old','agent','{}','anchored',?,'2026-01-01')").run(first.txHash);
  await record("second"); assert.deepEqual(old(), { anchor_status: "anchored", tx_hash: first.txHash });
  fake.reset();
  await record("new");                       // arrives before the regular check notices the restart
  await chain.ensure();                      // the regular check
  assert.deepEqual(old(), { anchor_status: "pending", tx_hash: null });
});

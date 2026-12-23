// Dev-only: recompiles contract/WipeRegistry.sol into contract/WipeRegistry.json (abi + bytecode).
const fs = require("fs"), path = require("path"), solc = require("solc");
const src = fs.readFileSync(path.join(__dirname, "../contract/WipeRegistry.sol"), "utf8");
const out = JSON.parse(solc.compile(JSON.stringify({
  language: "Solidity", sources: { "WipeRegistry.sol": { content: src } },
  settings: { optimizer: { enabled: true, runs: 200 }, outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } } }
})));
if (out.errors && out.errors.some(e => e.severity === "error")) { console.error(out.errors); process.exit(1); }
const c = out.contracts["WipeRegistry.sol"].WipeRegistry;
fs.writeFileSync(path.join(__dirname, "../contract/WipeRegistry.json"), JSON.stringify({ abi: c.abi, bytecode: "0x" + c.evm.bytecode.object }, null, 1));
console.log("Compiled WipeRegistry.");

// Only used to run `hardhat node` (local Ethereum dev chain). The contract is precompiled
// in contract/WipeRegistry.json and deployed automatically by the API.
module.exports = {
  solidity: "0.8.20",
  paths: { sources: "./contract-src-unused" },
  networks: { hardhat: { chainId: 31337 } }
};

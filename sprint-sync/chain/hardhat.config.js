// Only used to run `hardhat node` (local Ethereum dev chain). The contract is precompiled
// in ../contract/WipeRegistry.json and deployed automatically by the API.
export default {
  networks: { node: { type: "edr-simulated", chainType: "l1", chainId: 31337 } }
};

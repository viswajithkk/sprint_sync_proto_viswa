# Secure Data Wipe server

One Node.js process that serves the website and the REST API, stores data in SQLite, and is the only writer to the blockchain.
The [main README](../README.md) covers features, setup, configuration, the API and the limitations.
To run it with Docker, see [DOCKER.md](../DOCKER.md).

| Folder | What it is |
|---|---|
| `server/` | API, sign-in, certificate checks, blockchain access |
| `public/` | Website (plain JavaScript, no build step) |
| `contract/` | `WipeRegistry.sol` and its compiled form |
| `chain/` | Local test blockchain (Hardhat), kept apart so its packages never ship with the server |
| `scripts/` | `selftest.js` (end-to-end test), `compile.js` (compile the contract), `check-version.js` |
| `test/` | Security tests (`npm test`) |
| `deploy/` | `setup.sh` for an Ubuntu server without Docker, service files, nginx config, upload script |
| `docs/` | Certificate format |

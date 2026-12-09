# Sprint Sync v2 - Secure Wipe + Blockchain Certification

Complete rewrite of the server side. One Node.js process serves the web UI **and** the REST API; a Hardhat node
provides the Ethereum chain; the API is the **only** blockchain writer (no keys or tokens ever reach the browser).

## Install on the EC2 server (Ubuntu, Node 20 already installed)

```bash
# on your PC: upload the zip
scp sprint-sync.zip ubuntu@<server-ip>:~
# on the server:
sudo apt-get install -y unzip
unzip sprint-sync.zip && cd sprint-sync
bash deploy/setup.sh
```

`setup.sh` installs dependencies, creates `.env`, installs/starts the `hardhat` and `sprint-sync-api` systemd services
(replacing the old ones), points nginx (port 80) at the app, deploys the contract automatically and runs a self-test.
Your old `/home/ubuntu/wipe` folder is not touched.

Open `http://<server-ip>/`. First-time logins (**change them**; use the Password button):

| Role | User | Password |
|---|---|---|
| Admin | admin | Admin@12345 |
| Technician | tech | Tech@12345 |
| Auditor | auditor | Audit@12345 |

## How a wipe works
1. **Devices** - register the device (ID, serial, model).
2. **Secure Wipe** - pick device + method, browse the server's `wipe-zone/`, select a file/folder. ("Create sample test data" makes safe test files.)
3. **Dry-run preview** lists exactly what will be destroyed. To start you must enter the **device serial** and a **typed phrase** (e.g. `WIPE 5 FILES`). Preview tokens are single-use and expire in 5 minutes.
4. Every file is overwritten (DoD 3-pass 00/FF/random, NIST Clear, or random 3-pass), `fsync`ed, **read back and hash-verified**; only after *all* files verify are they truncated, renamed and deleted.
5. A certificate (JSON) is built, SHA-256 hashed over canonical JSON, and recorded in the `WipeRegistry` contract. The UI shows the certificate (print/PDF, JSON download).
6. **Verify** (works without login, also via `http://<ip>/#verify=<certificate-id>`) recomputes the hash and checks the chain. Edited certificates show **TAMPERED**.

## Windows agent
Certificates made by `sprint_sync_agent.py` use the same schema. In **Certificates -> Import Windows agent certificate** upload the JSON
from the `certificates/` folder; the server validates it and anchors it. (Tested with a simulated agent-format certificate, not with real agent output.)

## API summary (all JSON; `Authorization: Bearer <token>` except public routes)
| Method | Path | Role |
|---|---|---|
| GET | /api/health, /api/config | public |
| POST | /api/auth/login, /api/auth/change-password | public / any |
| GET/POST/PATCH | /api/users | Admin |
| GET/POST/DELETE | /api/devices | read: any, write: Admin/Tech, delete: Admin |
| GET | /api/wipe/browse?path= | Admin/Tech |
| POST | /api/wipe/sandbox/seed | Admin/Tech |
| POST | /api/wipe/preview | Admin/Tech |
| POST | /api/wipe/jobs ; GET /api/wipe/jobs[/:id] | Admin/Tech ; any |
| GET | /api/certificates[/:id] | any |
| POST | /api/certificates/ingest | Admin/Tech |
| GET | /api/verify/:ref ; POST /api/verify | **public** |
| GET | /api/stats | any |
| GET | /api/audit, /api/audit/verify | Admin/Auditor |

## Operations
```bash
sudo systemctl status hardhat sprint-sync-api
journalctl -u sprint-sync-api -f
curl localhost:3000/api/health
npm test            # end-to-end self-test against the running server
```
Data: `data/sprintsync.db` (SQLite - back it up). Config: `.env`.

## Honest limitations - read before relying on this
* **Scope is files/folders inside `wipe-zone/`** (path-traversal, symlink and outside-root attempts are rejected). It does not raw-wipe disks - doing that from a web app on your EC2 root disk would be destructive. Whole-drive purge needs a dedicated, privileged tool (e.g. `blkdiscard`/ATA secure erase/crypto-erase).
* **SSD/NVMe/cloud volumes:** overwriting files does not guarantee physical erasure (wear-levelling, TRIM, snapshots). Read-back verification goes through the OS cache. Do not claim formal DoD/NIST compliance without independent validation.
* **The blockchain is a local Hardhat dev chain.** It forgets everything when restarted. The API detects this, redeploys the contract and re-anchors all certificates from the database automatically, but the on-chain timestamps then restart, so it is not independent tamper-evidence. A production deployment needs a persistent permissioned network (e.g. Besu/PoA) - set `RPC_URL`, `CHAIN_ID`, `CHAIN_PRIVATE_KEY`.
* The default chain key is Hardhat's publicly known test key: acceptable only because the chain listens on 127.0.0.1 only. Keep port 8545 closed in the AWS security group.
* HTTP only. Put a domain + HTTPS (certbot) in front before using real passwords over the internet.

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

## How it works
Wiping is done by the **Windows agent** (separate zip). The agent logs in, shows the devices registered here, wipes a folder/file with
read-back verification, and uploads a certificate. The server validates it and records its SHA-256 fingerprint in the `WipeRegistry`
contract. The website is for managing devices/users and reviewing certificates, logs, audit and the blockchain.
Tabs: Overview, Devices, Certificates, Verify (public too: `http://<ip>/#verify=<certificate-id>`), Blockchain, Logs, Audit, Users.
The Blockchain tab shows one REAL node (this server) and clearly labelled SIMULATED nodes. Website wiping is off by default
(set `ENABLE_WEB_WIPE=true` in `.env` to re-enable the old server-side wipe-zone feature and run `npm test`).

## Connected devices
Admin -> **Connected** tab -> **Add agent** creates a one-time code (valid 30 min). In the agent (v2.1+): Server connection tab ->
Device enrollment -> enter the code -> Enroll. The agent then sends a heartbeat every 10 s (hostname, drives) and shows Online/Offline
on the website. **Revoke** removes it.

## Remote wipe (Admin only)
Connected tab -> **Remote wipe** on an ONLINE computer. Choose *Specific folders* (absolute paths on that computer, one per line) or
*All data drives* (every fixed drive except the Windows drive), pick a method, type the device serial (or computer name if the agent
is not linked to a device), tick the acknowledgement, send. Requests expire after 15 minutes; one active request per computer.
* **Code on computer = Required (default):** you get a one-time 6-digit code. The person at the computer must enter it in the agent's
  prompt; 5 wrong tries cancel the request. They can also refuse. Nothing is erased before the code is accepted.
* **Code on computer = Off** (per-computer setting, audited): the agent starts the wipe within ~10 seconds of the request.
* Each wiped item produces a normal certificate (source `remote`, operator `<admin> (remote)`), recorded on the blockchain.
  Skipped items (links, protected paths) are listed with the reason. Every step is in the Audit log.
* The Windows system drive is never wiped. Whole-disk erasure needs MDM or boot media.

## Update the server from your PC
Unzip the project on your PC and double-click `deploy\deploy-to-server.bat` (uploads public/, server/, scripts/, deploy/ and restarts the API).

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
ENABLE_WEB_WIPE=true npm test   # full self-test (needs web wipe enabled in .env and a restart)
```
Data: `data/sprintsync.db` (SQLite - back it up). Config: `.env`.

## Honest limitations - read before relying on this
* **Scope is files/folders inside `wipe-zone/`** (path-traversal, symlink and outside-root attempts are rejected). It does not raw-wipe disks - doing that from a web app on your EC2 root disk would be destructive. Whole-drive purge needs a dedicated, privileged tool (e.g. `blkdiscard`/ATA secure erase/crypto-erase).
* **SSD/NVMe/cloud volumes:** overwriting files does not guarantee physical erasure (wear-levelling, TRIM, snapshots). Read-back verification goes through the OS cache. Do not claim formal DoD/NIST compliance without independent validation.
* **The blockchain is a local Hardhat dev chain.** It forgets everything when restarted. The API detects this, redeploys the contract and re-anchors all certificates from the database automatically, but the on-chain timestamps then restart, so it is not independent tamper-evidence. A production deployment needs a persistent permissioned network (e.g. Besu/PoA) - set `RPC_URL`, `CHAIN_ID`, `CHAIN_PRIVATE_KEY`.
* The default chain key is Hardhat's publicly known test key: acceptable only because the chain listens on 127.0.0.1 only. Keep port 8545 closed in the AWS security group.
* HTTP only. Put a domain + HTTPS (certbot) in front before using real passwords over the internet.

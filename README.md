# Secure Data Wiping with Blockchain Certificate Verification

Secure Data Wipe erases files and folders on a computer, proves it with a certificate, and records that certificate's
fingerprint on a blockchain registry so changes to a certificate can be detected later. In this release the registry is a
local test chain that the server itself refills, so it does not yet prove anything independently of the server.

> **Status: beta (0.9.0-beta).** It runs end to end, but it is not yet hardened for production use.
> Read [Limitations](#limitations-read-before-relying-on-this) first.

## How it fits together

```
 Agent (Python, Windows + Linux)           Server (one Node.js process)                Chain
 ------------------------------            ----------------------------                -----
 wipe + read-back verify  --certificate-->  validate, hash, store (SQLite)  --anchor--> WipeRegistry
 heartbeat every 10 s     <--commands-----  web UI + REST API + audit log   <--lookup-- (Hardhat node)
```

| Part | What it is |
|---|---|
| `secure-data-wipe/server/`, `public/` | Express API and the web console (single process, serves both) |
| `secure-data-wipe/contract/` | `WipeRegistry.sol` and its compiled ABI/bytecode |
| `secure-data-wipe-agent/` | Desktop agent (`secure_data_wipe_agent.py`, GUI), service agent (`secure_data_wipe_headless.py`), install/uninstall scripts. Standard library only |
| `installer/` | Builds and tests the desktop app's Windows installer and Linux package |
| `secure-data-wipe/deploy/` | `setup.sh`, systemd units, nginx config, one-click upload script |
| `Dockerfile`, `docker-compose.yml`, `docker.env.example`, `deploy/Caddyfile` | Container build and the three-service stack (see [DOCKER.md](DOCKER.md)) |
| `secure-data-wipe/scripts/` | `selftest.js` (end-to-end test), `compile.js` (recompile the contract), `check-version.js` |
| `secure-data-wipe/docs/` | Certificate JSON schema |

The API is the only blockchain writer: no keys or tokens ever reach the browser.

## Features

**Web console**
- Roles: **Admin**, **Technician**, **Auditor**, enforced on the API.
- Overview, Devices, Connected, Certificates, Verify, Blockchain, Logs, Audit and Users tabs.
- Device inventory with per-device certificate history.
- Certificates: view, print or save as PDF, download JSON.
- **Public verification** (no login): by certificate ID, hash or transaction hash, or by uploading a certificate file.
  Results: `VALID`, `TAMPERED`, `NOT_ON_CHAIN`, `INVALID`, `CHAIN_UNAVAILABLE`, `NOT_FOUND`. Shareable link: `/#verify=<certificate-id>`.
- Hash-chained, append-only **audit log** with a one-click chain integrity check.
- **Blockchain map**: a live 3D view. Each device is a laptop or a desktop (chosen from its model and ID) with its certificates around it, and one chain with the blocks runs through all devices.
  A 2D map is one click away, and opens by itself where 3D is not available. Click a certificate to check it, drag across the timeline to filter by date,
  search, or try to tamper with a copy and watch the check fail. Contract details and the latest blocks are below it.
- **Connection status** on Devices, Connected and the map comes from one rule: online means that someone is signed in to the app
  on that computer and it was heard from in the last 30 seconds. Signing out or closing the app shows Offline at once. The background agent has no window,
  so it is online while it runs.

**Desktop app (Windows + Linux)**
- Dry-run scan, typed confirmation phrase (`WIPE 12 FILES`) and a final dialog before anything is touched.
- Overwrite with read-back verification. Files are deleted only after **every** file has been overwritten and verified.
- Methods: DoD-style 3-pass (00, FF, random), NIST 800-88 Clear (1-pass zeros), Random 3-pass.
- Refuses drive roots, Windows/Program Files/ProgramData, the whole home folder of any user, its own folder, links/junctions, and folders in which another drive or network share is mounted.
- Checks every file first: if one is in use or has a second name elsewhere (hard link), nothing in that target is erased.
- Refuses a target with too many files for one certificate (more than about 60,000), before anything is erased. Erase the folders inside it one by one.
- Works offline: certificates wait on the computer until they are uploaded. Once the server has one, its file is deleted from the computer.

**Unattended service agent (Windows + Linux)**
- `secure_data_wipe_headless.py` runs with no window: a systemd service on Linux, a SYSTEM scheduled task on Windows.
- IT admins install it remotely with one command shown after **Devices → Add device**
  (the server hosts the installers at `/agent/install.ps1` and `/agent/install.sh`). Needs Python 3.8+ (the Windows installer adds it with winget if missing).
- A service has no screen, so requests that need the on-computer code are declined. For unattended computers an Admin sets **Code on computer** to Off.
- Linux supports remote wipe of specific folders; "All data drives" is Windows-only.

**Connected devices and remote wipe (Admin only)**
- **Add device** registers a computer and gives its one-time enrollment code (valid 30 minutes) in one step. While someone is signed in to the app on it, it sends a heartbeat every 10 seconds
  (computer name, fixed drives, free space) and shows Online/Offline on the website. Admins can revoke it.
- Remote wipe of **specific folders** or **all data drives** (every fixed drive except the Windows drive).
- The Admin must type the device serial (or computer name if unlinked) and tick an acknowledgement.
- Per-computer setting **Code on computer**:
  - *Required (default):* the Admin gets a one-time 6-digit code and gives it to the person at the computer.
    Nothing is erased until it is entered. Five wrong tries cancel the request, and the person can refuse.
  - *Off:* the wipe starts within about 10 seconds of the request (audited).
- Requests expire after 15 minutes, one active request per computer, cancellable before they start.
- Each wiped item produces its own certificate (source `remote`), anchored on chain. Skipped items are listed with reasons.
  On data drives that includes drives that cannot be read, deleted files in the Recycle Bin and folders of Windows: they are not erased.
- The Windows system drive is never wiped.

## Quick start

### Run with Docker (recommended)

```bash
cp docker.env.example .env      # set the passwords (and HTTP_PORT if 80 is busy)
docker compose up -d --build
```

Open `https://localhost/` (or your `SITE_ADDRESS`). This starts the web UI + API, the local blockchain and a Caddy HTTPS front door;
your data lives in a Docker volume and survives updates. To use the published images instead of building them, see
[DOCKER.md](DOCKER.md#published-images). Step-by-step instructions for a laptop, AWS and virtual machines,
updating, backups and a test checklist are in **[DOCKER.md](DOCKER.md)**.

### Run locally (development)

Requires Node.js 22.13+. Start in the server folder, in both terminals:

```bash
cd secure-data-wipe
npm install && npm --prefix chain install
cp .env.example .env          # then edit it (see Configuration)
npm run chain                 # terminal 1: local Hardhat chain on 127.0.0.1:8545
npm start                     # terminal 2: web UI + API on http://127.0.0.1:3000
```

On first start the contract is deployed automatically and three accounts are created (see below).

### Install on an Ubuntu server without Docker

Needs Node.js 22.13+ on the server.

```bash
git clone https://github.com/V2K07/secure-data-wipe.git secure-data-wipe
cd secure-data-wipe/secure-data-wipe
DOMAIN=wipe.example.org bash deploy/setup.sh      # your domain, needed for HTTPS
```

`setup.sh` installs dependencies, creates `.env` with a random `JWT_SECRET`, installs and starts the `hardhat` and
`secure-data-wipe-api` systemd services, points nginx (port 80) at the app and checks the blockchain connection.

Update a running server from Windows: edit the `KEY` and `HOST` lines at the top of `secure-data-wipe\deploy\deploy-to-server.bat`, then run it.

### Computers to be wiped

- **Remote, for IT teams (recommended):** Admin → Devices → **Add device**, then run the command shown for Windows or Linux. See [DOCKER.md](DOCKER.md#3-virtual-machines-as-the-computers-to-be-wiped).
  The server offers the agent files at `/agent/`. Without Docker it takes them from `secure-data-wipe-agent/` next to it, or from `secure-data-wipe/agent-dist/`.
- **Desktop app, technician at the keyboard:** install it from the project's [Releases page](https://github.com/V2K07/secure-data-wipe/releases).
  - Windows 10/11: run `SecureDataWipe-Agent-Setup.exe`, then open **Secure Data Wipe** from the Start menu or search. Uninstall it under Settings > Apps.
  - Ubuntu 22.04+ / Debian 12+: `sudo apt install ./secure-data-wipe.deb`, then open it from the app menu or run `secure-data-wipe`. Remove it with `sudo apt remove secure-data-wipe`.

See [`secure-data-wipe-agent/README.md`](secure-data-wipe-agent/README.md) for connecting, enrolling and remote wipe on the computer side.
To enroll a computer: Admin → Devices → **Add device** → enter the code in the app → sign in. Remote wipes need a computer that is online.

## Default accounts

`admin`, `tech` and `auditor` are created the first time the database is created. Set their `*_PASSWORD` variables in `.env` before the
first start, or leave them empty: random temporary passwords are then printed once in the server log and must be changed at first login.
A password that an Admin sets for somebody else is temporary too.

| Capability | Admin | Technician | Auditor |
|---|:-:|:-:|:-:|
| View overview, certificates, blockchain, verify | yes | yes | yes |
| Sign in to the app, submit certificates | yes | yes | no |
| Add and delete devices, manage users, connected devices, remote wipe | yes | no | no |
| View logs and audit log | yes | no | yes |

## Configuration (`.env`)

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | API/web port |
| `HOST` | `127.0.0.1` | Bind address. Keep it local and put nginx or a reverse proxy in front |
| `RPC_URL` | `http://127.0.0.1:8545` | Blockchain node |
| `CHAIN_ID` | `31337` | Chain ID |
| `CHAIN_PRIVATE_KEY` | Hardhat test key #0 | Account that writes to the registry. The default is a public test key and is refused unless `CHAIN_ID` is `31337` |
| `TRUST_PROXY` | `loopback` | Number of reverse proxies in front, or their addresses |
| `ORG_NAME` | Secure Data Wipe | Shown in the UI and on certificates |
| `DATA_DIR` | `data` | SQLite database location (back it up) |
| `JWT_SECRET` | auto-generated into the DB | Session signing secret |
| `ADMIN_PASSWORD`, `TECH_PASSWORD`, `AUDITOR_PASSWORD` | random | Initial passwords (first run only) |
| `ENABLE_WEB_WIPE` | `false` | Re-enables the legacy server-side `wipe-zone/` wiping. Off by default: wiping is done by the agent |
| `WIPE_ROOT` | `wipe-zone` | Sandbox folder for the legacy server-side wipe |

## What is stored on the blockchain

For each certificate the registry stores: the **SHA-256 certificate fingerprint**, **device ID**, **operator ID**,
**wipe method** and **status**, plus the block timestamp. File names, file contents and paths are never published;
they stay in the certificate JSON in the server database. Treat device and operator IDs as public if you point
`RPC_URL` at a public network.

## What the device status means

A certificate proves which files were erased, not that nothing else is on the device. So the status is **Files wiped** after any certificate
with at least one file, and **Data drives wiped** only after a remote wipe of all data drives in which nothing was skipped. The Windows drive is never included.

## API summary

All JSON. Send `Authorization: Bearer <token>` except on public routes.

| Area | Routes | Access |
|---|---|---|
| Health, config | `GET /api/health` (details only when signed in), `GET /api/config` | public |
| Auth | `POST /api/auth/login` | public |
| | `GET /api/auth/me`, `POST /api/auth/change-password` | any user |
| Users | `GET/POST /api/users`, `PATCH /api/users/:id` | Admin |
| Devices | `GET /api/devices[/:id]` | any user |
| | `POST /api/devices` | Admin |
| | `DELETE /api/devices/:id` | Admin |
| Certificates | `GET /api/certificates[/:id]` (list: `?q=`, `?limit=`, `?offset=`) | any user |
| | `POST /api/certificates/ingest` (signed by an enrolled agent, with a sign-in from that computer) | Admin, Technician |
| Verification | `GET /api/verify/:ref`, `POST /api/verify` | **public** |
| Stats, chain | `GET /api/stats`, `GET /api/blockchain` | any user |
| Audit, logs | `GET /api/audit`, `/api/audit/verify`, `/api/logs` | Admin, Auditor |
| Agents | `POST /api/agents/enroll-code`, `GET /api/agents`, `PATCH/DELETE /api/agents/:id` | Admin |
| Remote wipe | `POST /api/agents/:id/commands`, `GET /api/commands`, `POST /api/commands/:id/cancel` | Admin |
| Agent channel | `POST /api/agent/enroll` (code), `POST /api/agent/login`, `POST /api/agent/offline`, `POST /api/agent/heartbeat`, `POST /api/agent/commands/:id/{accept,decline,progress,certificate,result}` | enrollment code / agent token |
| Agent downloads | `GET /agent/*` (installers, agent scripts) | **public** |
| Legacy web wipe | `/api/wipe/*` | disabled unless `ENABLE_WEB_WIPE=true` |

The certificate format is described in [`certificate_schema.json`](secure-data-wipe/docs/certificate_schema.json):
`certificate_hash` is the SHA-256 of the canonical JSON (sorted keys, no whitespace, UTF-8) of the certificate without that field.

## Testing

- `npm test` in `secure-data-wipe/` runs the security tests. No blockchain needed.
- `test-local.bat` (Windows with Docker) runs everything: the security tests, the end-to-end self-test, and both real agents with
  enrollment, remote wipe and signed certificates. On Linux and macOS use the commands at the top of `docker-compose.test.yml`.

GitHub Actions runs the same tests on every pull request, and builds and tests the installers. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Operations

```bash
sudo systemctl status hardhat secure-data-wipe-api
journalctl -u secure-data-wipe-api -f
curl localhost:3000/api/health
```

Data lives in `data/securedatawipe.db` (SQLite, back it up). Configuration lives in `.env`.

## Limitations (read before relying on this)

- **Files and folders only.** Neither the agent nor the server raw-wipes disks. Whole-disk erasure needs MDM, boot media,
  or a dedicated tool (ATA secure erase, `blkdiscard`, crypto-erase). The agent never touches the Windows drive.
- **SSD/NVMe and cloud volumes:** overwriting files does not guarantee physical erasure (wear levelling, TRIM, snapshots).
  Read-back verification goes through the OS cache. Do not claim formal DoD or NIST compliance without independent validation.
- **The blockchain is a local Hardhat dev chain.** It forgets everything when restarted. The API detects this, redeploys the
  contract and re-anchors every certificate from the database, but on-chain timestamps then restart, so it is not
  independent tamper evidence. A production deployment needs a persistent permissioned network (for example Besu with PoA):
  set `RPC_URL`, `CHAIN_ID` and `CHAIN_PRIVATE_KEY`.
- The default chain key is Hardhat's publicly known test key. It is acceptable only because the chain listens on
  `127.0.0.1`. Keep port 8545 closed in your firewall or security group.
- **HTTPS:** the Docker setup uses it by default. `setup.sh` starts with HTTP and prints the command that turns HTTPS on; do that before
  using real passwords. Agents refuse plain HTTP unless told otherwise.
- **Agent signatures** show that a certificate came from a computer holding an enrolled agent's token. An administrator of that computer
  can read the token, so a signature is not proof against them.
- The audit check finds changed, removed and cut-off entries. Somebody who can write to the database file could still rewrite the whole log: note down the newest
  entry's fingerprint that the check shows, or keep backups, to compare.
- The background agent needs Python 3.8+ on the computer. The Windows installer of the desktop app brings its own Python, and the Linux package installs it. Running the desktop app without an installer needs Python 3.10+.
- "Code on computer: Off" lets an Admin start a destructive wipe with nobody approving on the machine. Use it knowingly.

## Security notes for contributors and deployers

- Never commit `.env`, `agent_state.json` (it holds the computer's secret token), `agent_config.json`, `data/` or
  `certificates/`. They are in `.gitignore`.
- If an agent token was ever committed or shared, revoke that agent in **Connected** and re-enroll it.
- To report a vulnerability, follow [SECURITY.md](SECURITY.md). Do not open a public issue.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)

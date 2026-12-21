# Running Sprint Sync with Docker

One command starts three containers: **api** (web UI + REST API), **hardhat** (the local blockchain) and **proxy** (nginx, the only thing exposed).
Your data (users, devices, certificates, audit log) lives in the `data` volume, so you can rebuild and update the image without losing it.

```
 browser / agents ──HTTP──> proxy :80 ──> api :3000 ──> hardhat :8545      (only the proxy publishes a port)
                                            └── /data  (volume)
```

> Layout assumed by the `Dockerfile`: the repo root contains `sprint-sync/` (server) and `sprint-sync-agent/`.
> If yours differs, change the `COPY` lines at the top of the `Dockerfile`.

## 0. One-time: apply the update to your code

From the repo root (unzip the update package here first):

```bash
python apply_update.py --check     # shows what it would change
python apply_update.py             # applies it (safe to run twice)
```

It makes five small edits (trust-proxy setting, `/agent` downloads, install commands in the Add-agent dialog,
corrected on-chain wording, `setup.sh` self-test). Then commit.

## 1. Laptop (Windows / macOS / Linux with Docker Desktop or Docker Engine)

```bash
cp docker.env.example .env        # edit: set the three passwords; HTTP_PORT=8080 if port 80 is busy
docker compose up -d --build      # first build takes a few minutes
docker compose ps                 # all three should be "healthy"/"running"
```

Open `http://localhost:8080/` (or your `HTTP_PORT`). Log in as `admin` with the password you set.

```bash
docker compose logs -f api        # watch the server
curl http://localhost:8080/api/health   # "blockchain":{"reachable":true,...}
```

Docker Desktop hides client IPs behind its own gateway, so all browsers share one login rate limit while testing. That does not happen on a Linux server.

## 2. AWS (Ubuntu 22.04/24.04 EC2)

1. Launch an instance with **2 GB RAM or more** (t3.small). Give it an **Elastic IP**.
2. Security group, inbound: **80** (or 443 later) from the networks that need the website and the agents; **22** from your IP only.
   Never open 3000 or 8545: they are not published anyway.
3. Install Docker and get the code:
   ```bash
   curl -fsSL https://get.docker.com | sudo sh && sudo usermod -aG docker $USER && newgrp docker
   git clone https://github.com/viswajithkk/sprint_sync_proto_viswa.git && cd sprint_sync_proto_viswa
   cp docker.env.example .env && nano .env
   docker compose up -d --build
   ```
4. Open `http://<elastic-ip>/`.

Small instance (1 GB) runs out of memory while building? Build on your laptop and ship the image instead:

```bash
docker build -t sprint-sync:local .                                     # on the laptop
docker save sprint-sync:local | gzip | ssh ubuntu@<ip> 'gunzip | docker load'
ssh ubuntu@<ip> 'cd sprint_sync_proto_viswa && docker compose up -d --no-build'
```

## 3. Virtual machines as the computers to be wiped

The VM must be able to reach the server's address (use the laptop's LAN IP or the AWS Elastic IP, **not** `localhost`).
On a Windows host, allow Docker through the firewall when asked. Use bridged networking, or NAT with the host's IP.

1. On the website (Admin): **Connected → Add agent**. Optionally link a registered device (its serial is what you type to confirm a wipe).
2. Copy the command for the VM's OS from the dialog. The code is single-use and valid for 30 minutes.

**Linux VM** (root; needs `python3` 3.8+ and `curl`):
```bash
curl -fsSL http://SERVER/agent/install.sh | sudo SS_SERVER=http://SERVER SS_CODE=ABCD-EFGH bash
```
**Windows VM** (PowerShell **as Administrator**; installs Python via winget if missing):
```powershell
$env:SS_SERVER='http://SERVER'; $env:SS_CODE='ABCD-EFGH'; iex (irm 'http://SERVER/agent/install.ps1')
```

The installer enrolls the computer and starts a background service (systemd on Linux, a SYSTEM scheduled task on Windows). The computer appears **Online** under Connected within about 10 seconds.
Remove it with `uninstall.sh` / `uninstall.ps1` (also served at `/agent/`) and then **Revoke** it on the website.

**Important: unattended wipes.** A service has no screen, so it cannot show the on-computer code prompt. A new computer defaults to
**Code on computer: Required**, and the service will decline such requests. For computers your IT team wipes remotely, set
**Code on computer** to **Off** (click it in the Agent column). Every request, acceptance and setting change is in the audit log.

Desktop (GUI) agent for a technician at the keyboard: `/agent/sprint_sync_agent.py` and `/agent/run_agent.bat`. It asks for the code on screen.
Use either the service or the GUI agent on a computer, not both.

## 4. Test checklist

1. `docker compose ps` shows hardhat, api, proxy up; `/api/health` says blockchain reachable.
2. Log in, change the passwords (Account → Change password). Register a device with a serial.
3. Add agent → run the command on a VM → it shows **Online**.
4. On the VM create `C:\wipetest` (Windows) or `/srv/wipetest` (Linux) with a few files.
5. Remote wipe that folder with **Code on computer: Required** → the service declines (expected). Set it to **Off** and repeat → **Completed**; the folder is gone.
6. Open the certificate (Remote wipe requests → #1): **On blockchain**. Use Verify, then edit a downloaded copy and verify the file → **Tampered**.
7. Blockchain tab shows blocks. `docker compose restart hardhat`; within about 30 s the API redeploys the contract and re-anchors every certificate.
8. `docker compose down` then `up -d`: users, devices and certificates are still there. (`down -v` deletes them.)
9. Try a protected path (`C:\Windows`, `/etc`) and a drive root: the agent refuses and lists them as skipped.
10. Revoke the agent on the website: the service stops itself within ~10 s.

Not supported: **All data drives** on Linux (Windows only; the server returns a clear message), and whole-disk erasure.

## 5. Updating, rolling back, backups

```bash
# new version
git pull && docker build -t sprint-sync:1.0.1 . && sed -i 's/^SS_IMAGE=.*/SS_IMAGE=sprint-sync:1.0.1/' .env
docker compose up -d                 # replaces api/hardhat; the data volume is kept
# roll back: set SS_IMAGE back to the previous tag and run `docker compose up -d` again
```

Always use version tags (`1.0.0`, `1.0.1`), not only `latest`, so a bad release can be undone. Back up before upgrading:

```bash
docker compose stop api
docker run --rm -v sprint-sync_data:/data -v "$PWD":/backup alpine tar czf /backup/sprint-sync-data-$(date +%F).tgz -C /data .
docker compose start api
# restore: stop api, then: docker run --rm -v sprint-sync_data:/data -v "$PWD":/backup alpine sh -c "cd /data && tar xzf /backup/<file>.tgz"
```

Initial passwords are applied only when the database is first created. To start over completely: `docker compose down -v`.

## 6. Publishing the image (when you are ready)

```bash
docker tag sprint-sync:1.0.0 ghcr.io/<your-github-user>/sprint-sync:1.0.0
echo $GITHUB_TOKEN | docker login ghcr.io -u <your-github-user> --password-stdin
docker push ghcr.io/<your-github-user>/sprint-sync:1.0.0
```
Others then set `SS_IMAGE=ghcr.io/<you>/sprint-sync:1.0.0` in `.env` and run `docker compose pull && docker compose up -d --no-build`.

## 7. Known limits

- **HTTP only.** Passwords and agent tokens cross the network in clear text. Put HTTPS in front (Caddy, Traefik, or an AWS load balancer with a certificate) before any use beyond a closed test network; agents accept `https://` URLs.
- **The blockchain is a dev chain** that resets when the `hardhat` container is recreated. The API detects this and re-anchors everything, but on-chain timestamps restart. It is demo-grade tamper evidence.
- The Windows desktop agent still has a hard-coded default server address (`DEFAULT_SERVER` in `sprint_sync_agent.py`). Change it, or type the address in the agent.
- The Windows installer (`install.ps1`) and the Windows service behaviour could not be run where this was prepared. Test it on a Windows VM first.

# Running Secure Data Wipe with Docker

One command starts three containers: **api** (web UI + REST API), **hardhat** (the local blockchain) and **proxy** (Caddy with HTTPS, the only thing exposed).
Your data (users, devices, certificates, audit log) lives in the `data` volume, so you can rebuild and update the image without losing it.

```
 browser / agents ──HTTPS──> proxy :443──> api :3000 ──> hardhat :8545      (only the proxy publishes a port)
                                            └── /data  (volume)
```

## Published images

Each release puts two images on Docker Hub, for 64-bit Intel/AMD (`linux/amd64`). You still need this repository for `docker-compose.yml` and `deploy/Caddyfile`.

| Image | What it is |
|---|---|
| `viswajithkk2006/secure-data-wipe` | Website and API |
| `viswajithkk2006/secure-data-wipe-chain` | Local test blockchain |

To use them instead of building, set both in `.env`, with the same version:

```bash
SDW_IMAGE=viswajithkk2006/secure-data-wipe:0.9.0-beta
SDW_CHAIN_IMAGE=viswajithkk2006/secure-data-wipe-chain:0.9.0-beta
```

Then start with `docker compose pull && docker compose up -d --no-build` wherever this page says `docker compose up -d --build`.
Beta versions have no `latest` tag.

## 1. Laptop (Windows / macOS / Linux with Docker Desktop or Docker Engine)

```bash
cp docker.env.example .env        # edit: SITE_ADDRESS, passwords, ports
docker compose up -d --build      # first build takes a few minutes
docker compose ps                 # all three should be "healthy"/"running"
```

Open `https://localhost/` (accept the certificate warning, which appears only for `localhost`). Log in as `admin` with the password you set,
or with the temporary one from `docker compose logs api`.

```bash
docker compose logs -f api        # watch the server
curl -k https://localhost/api/health    # {"ok":true}
```

Docker Desktop hides client IPs behind its own gateway, so all browsers share one login rate limit while testing. That does not happen on a Linux server.

## 2. AWS (Ubuntu 22.04/24.04 EC2)

1. Launch an instance with **2 GB RAM or more** (t3.small). Give it an **Elastic IP**.
2. Security group, inbound: **443** and **80** (80 is needed to obtain the certificate) from the networks that need the website and the agents; **22** from your IP only.
   Never open 3000 or 8545: they are not published anyway.
3. Install Docker and get the code:
   ```bash
   curl -fsSL https://get.docker.com | sudo sh && sudo usermod -aG docker $USER && newgrp docker
   git clone https://github.com/V2K07/secure-data-wipe.git secure-data-wipe && cd secure-data-wipe
   cp docker.env.example .env && nano .env
   docker compose up -d --build
   ```
4. Point a domain at the Elastic IP, set `SITE_ADDRESS=<your domain>` in `.env`, and open `https://<your domain>/`.

Small instance (1 GB) runs out of memory while building? Build on your laptop and ship the image instead:

```bash
docker compose build                                                    # on the laptop
docker save secure-data-wipe:local secure-data-wipe-chain:local | gzip | ssh ubuntu@<ip> 'gunzip | docker load'
ssh ubuntu@<ip> 'cd secure-data-wipe && docker compose up -d --no-build'
```

## 2b. Inside a company network (private address, with HTTPS)

Computers reach the server only from that network or through its VPN. A private address such as `10.0.0.5` cannot get a public certificate,
so Caddy makes one with its own local authority. Browsers and agents refuse it until the authority's **root certificate** is installed on each computer. Do that once:

1. Set `SITE_ADDRESS=10.0.0.5` (no `http://`, leave `TLS_MODE=auto`) in `.env` and run `docker compose up -d`.
2. Copy the root certificate out of the container:
   ```bash
   docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt secure-data-wipe-root.crt
   ```
3. Install it on every computer, **before** the agent. Send the file over a channel you trust, not from the server's own website.
   - Windows, one computer (as Administrator): `certutil -addstore -f Root secure-data-wipe-root.crt`
   - Windows, whole domain: Group Policy > Computer Configuration > Policies > Windows Settings > Security Settings > Public Key Policies > Trusted Root Certification Authorities.
   - Ubuntu / Debian: `sudo cp secure-data-wipe-root.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`
4. Install and enroll the agent with `https://10.0.0.5` as usual.

Anyone who has the authority's private key could imitate any website to these computers. It stays in the `caddy_data` volume: protect that server and its backups.
`docker compose down -v` deletes the volume, and then every computer needs the new root certificate. If your company has its own certificate authority or a public domain name
with DNS validation, use a certificate from there instead.

## 3. Virtual machines as the computers to be wiped

The VM must be able to reach the server's address (**not** `localhost`). For a server with a private address, see [2b](#2b-inside-a-company-network-private-address-with-https). For a closed test network without any
encryption, set `SITE_ADDRESS=http://<LAN IP>`; the install commands shown on the website then include `SDW_ALLOW_HTTP=1`.
On a Windows host, allow Docker through the firewall when asked. Use bridged networking, or NAT with the host's IP.

1. On the website (Admin): **Devices → Add device**. You get the code at once. The serial number is what you type to confirm a wipe.
2. Copy the command for the VM's OS from the dialog. The code is single-use and valid for 30 minutes.

**Linux VM** (root; needs `python3` 3.8+ and `curl`):
```bash
curl -fsSL https://SERVER/agent/install.sh | sudo SDW_SERVER=https://SERVER SDW_CODE=ABCD-EFGH bash
```
**Windows VM** (PowerShell **as Administrator**; installs Python via winget if missing):
```powershell
$env:SDW_SERVER='https://SERVER'; $env:SDW_CODE='ABCD-EFGH'; iex (irm 'https://SERVER/agent/install.ps1')
```

The installer enrolls the computer and starts a background service (systemd on Linux, a SYSTEM scheduled task on Windows). The computer appears **Online** under Connected within about 10 seconds.
Remove it with `uninstall.sh` / `uninstall.ps1` (also served at `/agent/`) and then **Revoke** it on the website.

**Important: unattended wipes.** A service has no screen, so it cannot show the on-computer code prompt. A new computer defaults to
**Code on computer: Required**, and the service will decline such requests. For computers your IT team wipes remotely, set
**Code on computer** to **Off** (click it in the Agent column). Every request, acceptance and setting change is in the audit log.

Desktop (GUI) agent for a technician at the keyboard: `/agent/secure_data_wipe_agent.py` and `/agent/run_agent.bat`. It asks for the code on screen.
Use either the service or the GUI agent on a computer, not both.

## 4. Test checklist

1. `docker compose ps` shows hardhat, api, proxy up; the Blockchain tab shows the node online.
2. Log in, change the passwords (Account → Change password). Register a device with a serial.
3. Add device → run the command on a VM → it shows **Online**.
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
# built on this computer (the data volume is kept)
git pull && docker compose up -d --build
# published images: set the new version for SDW_IMAGE and SDW_CHAIN_IMAGE in .env, then
git pull && docker compose pull && docker compose up -d --no-build
# roll back: set both back to the previous version and run the last line again without `git pull`
```

Always use version tags (`1.0.0`, `1.0.1`), not only `latest`, so a bad release can be undone. Back up before upgrading:

```bash
docker compose stop api
docker run --rm -v secure-data-wipe_data:/data -v "$PWD":/backup alpine tar czf /backup/secure-data-wipe-data-$(date +%F).tgz -C /data .
docker compose start api
# restore: stop api, then: docker run --rm -v secure-data-wipe_data:/data -v "$PWD":/backup alpine sh -c "cd /data && tar xzf /backup/<file>.tgz"
```

Initial passwords are applied only when the database is first created. To start over completely: `docker compose down -v`.

## 6. Known limits

- **`http://` site addresses** send passwords and agent tokens in clear text. Use them on a closed test network only.
- **The blockchain is a dev chain** that resets when the `hardhat` container is recreated. The API detects this and re-anchors everything, but on-chain timestamps restart. It is demo-grade tamper evidence.
- The installer of the Windows background agent (`install.ps1`) is not covered by the automatic tests. Try it on a Windows VM first.

#!/usr/bin/env bash
# One-shot installer for Ubuntu (run from the unzipped project):   DOMAIN=wipe.example.org bash deploy/setup.sh
# DOMAIN is optional, but HTTPS needs one.
set -euo pipefail
APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUN_USER="${SUDO_USER:-$(id -un)}"
DOMAIN="${DOMAIN:-}"
[ -z "$DOMAIN" ] || [[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "DOMAIN must be a plain host name, such as wipe.example.org"; exit 1; }
echo "==> Installing into $APP_DIR as user $RUN_USER"

sudo apt-get update -y
sudo apt-get install -y build-essential python3 nginx curl
command -v node >/dev/null || { echo "Node.js is not installed (need v22.13+)"; exit 1; }
NODE="$(command -v node)"
node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>22||(a===22&&b>=13)?0:1)' || { echo "Node.js 22.13+ required"; exit 1; }

cd "$APP_DIR"
npm ci --omit=dev --no-audit --no-fund
npm --prefix chain ci --no-audit --no-fund
mkdir -p data wipe-zone
if [ ! -f .env ]; then
  cp .env.example .env
  sed -i "s|^JWT_SECRET=.*|JWT_SECRET=$(openssl rand -hex 32)|" .env
fi
chmod 600 .env
sudo chown -R "$RUN_USER":"$RUN_USER" "$APP_DIR"

[ -f agent-dist/install.sh ] || [ -f ../secure-data-wipe-agent/install.sh ] || echo "WARNING: the agent files are missing, so the install commands on the website will not work. Copy secure-data-wipe-agent/ next to this folder."

echo "==> Installing systemd services (replaces the old hardhat/secure-data-wipe-api units)"
sudo systemctl stop secure-data-wipe-api hardhat 2>/dev/null || true
for u in hardhat secure-data-wipe-api; do
  sed -e "s|__APP_DIR__|$APP_DIR|g" -e "s|__USER__|$RUN_USER|g" -e "s|__NODE__|$NODE|g" "deploy/$u.service" | sudo tee "/etc/systemd/system/$u.service" >/dev/null
done
sudo systemctl daemon-reload
sudo systemctl enable --now hardhat
sleep 6
sudo systemctl enable --now secure-data-wipe-api

echo "==> Configuring nginx (port 80 -> app)"
if ! sudo grep -qs "listen .*443" /etc/nginx/sites-available/secure-data-wipe; then   # keep a config that already has HTTPS
  sed "s|server_name _;|server_name ${DOMAIN:-_};|" deploy/nginx-secure-data-wipe.conf | sudo tee /etc/nginx/sites-available/secure-data-wipe >/dev/null
fi
sudo ln -sf /etc/nginx/sites-available/secure-data-wipe /etc/nginx/sites-enabled/secure-data-wipe
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl reload nginx

echo "==> Waiting for the API"
for i in $(seq 1 30); do curl -fs http://127.0.0.1:3000/api/health >/dev/null && break; sleep 1; done
curl -s http://127.0.0.1:3000/api/health; echo
echo "==> Checking blockchain connection"
curl -fs -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' http://127.0.0.1:8545 >/dev/null && echo "Blockchain online." || echo "Blockchain not reachable yet: see 'journalctl -u hardhat -n 50'"
echo
echo "DONE. On a new database, the temporary passwords are shown here:"
echo "  sudo journalctl -u secure-data-wipe-api | grep -A5 'First start'"
if [ -n "$DOMAIN" ]; then
  echo "Turn on HTTPS now, before anyone logs in:"
  echo "  sudo apt-get install -y certbot python3-certbot-nginx && sudo certbot --nginx --redirect -d $DOMAIN"
else
  echo "WARNING: this server uses unencrypted HTTP. Passwords and agent tokens can be read on the way, and agents refuse to connect by default."
  echo "Point a domain at it, run again with DOMAIN=<your domain>, and follow the HTTPS step shown."
fi

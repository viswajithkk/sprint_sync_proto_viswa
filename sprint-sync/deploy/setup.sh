#!/usr/bin/env bash
# One-shot installer for Ubuntu (run from the unzipped project):   bash deploy/setup.sh
set -euo pipefail
APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUN_USER="${SUDO_USER:-$(id -un)}"
echo "==> Installing into $APP_DIR as user $RUN_USER"

sudo apt-get update -y
sudo apt-get install -y build-essential python3 nginx curl
command -v node >/dev/null || { echo "Node.js is not installed (need v20+)"; exit 1; }
NODE="$(command -v node)"
[ "$(node -p 'process.versions.node.split(".")[0]')" -ge 20 ] || { echo "Node.js 20+ required"; exit 1; }

cd "$APP_DIR"
npm install --omit=dev --no-audit --no-fund
mkdir -p data wipe-zone
if [ ! -f .env ]; then
  cp .env.example .env
  sed -i "s|^JWT_SECRET=.*|JWT_SECRET=$(openssl rand -hex 32)|" .env
  chmod 600 .env
fi
sudo chown -R "$RUN_USER":"$RUN_USER" "$APP_DIR"

echo "==> Installing systemd services (replaces the old hardhat/sprint-sync-api units)"
sudo systemctl stop sprint-sync-api hardhat 2>/dev/null || true
for u in hardhat sprint-sync-api; do
  sed -e "s|__APP_DIR__|$APP_DIR|g" -e "s|__USER__|$RUN_USER|g" -e "s|__NODE__|$NODE|g" "deploy/$u.service" | sudo tee "/etc/systemd/system/$u.service" >/dev/null
done
sudo systemctl daemon-reload
sudo systemctl enable --now hardhat
sleep 6
sudo systemctl enable --now sprint-sync-api

echo "==> Configuring nginx (port 80 -> app)"
sudo cp deploy/nginx-sprint-sync.conf /etc/nginx/sites-available/sprint-sync
sudo ln -sf /etc/nginx/sites-available/sprint-sync /etc/nginx/sites-enabled/sprint-sync
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl reload nginx

echo "==> Waiting for the API"
for i in $(seq 1 30); do curl -fs http://127.0.0.1:3000/api/health >/dev/null && break; sleep 1; done
curl -s http://127.0.0.1:3000/api/health; echo
echo "==> Checking blockchain connection"
curl -s http://127.0.0.1:3000/api/health | grep -q '"reachable":true' && echo "Blockchain online." || echo "Blockchain not reachable yet: see 'journalctl -u hardhat -n 50'"
echo
echo "DONE. Open http://<your-server-public-ip>/  (login: admin / Admin@12345 - change it!)"

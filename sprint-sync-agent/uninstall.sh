#!/usr/bin/env bash
# Removes the Sprint Sync agent from this Linux computer. Run as root.
# Also revoke the computer on the website (Connected > Revoke) so its token stops working.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root (use sudo)." >&2; exit 1; }
DIR="${SS_DIR:-/opt/sprint-sync-agent}"
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now sprint-sync-agent 2>/dev/null || true
  rm -f /etc/systemd/system/sprint-sync-agent.service
  systemctl daemon-reload || true
fi
rm -rf "$DIR"
echo "Sprint Sync agent removed. Remember to Revoke it on the website."

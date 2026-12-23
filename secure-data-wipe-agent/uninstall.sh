#!/usr/bin/env bash
# Removes the Secure Data Wipe agent from this Linux computer. Run as root.
# Also revoke the computer on the website (Connected > Revoke) so its token stops working.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root (use sudo)." >&2; exit 1; }
DIR="${SDW_DIR:-/opt/secure-data-wipe-agent}"
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now secure-data-wipe-agent 2>/dev/null || true
  rm -f /etc/systemd/system/secure-data-wipe-agent.service
  systemctl daemon-reload || true
fi
rm -rf "$DIR"
echo "Secure Data Wipe agent removed. Remember to Revoke it on the website."

#!/usr/bin/env bash
# Removes the Secure Data Wipe agent from this Linux computer. Run as root.
# Also revoke the computer on the website (Connected > Revoke) so its token stops working.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root (use sudo)." >&2; exit 1; }
DIR="${SDW_DIR:-/opt/secure-data-wipe-agent}"
[ -d "$DIR" ] && [ ! -f "$DIR/secure_data_wipe_headless.py" ] && [ ! -d "$DIR/certificates" ] && { echo "$DIR does not look like the agent's folder. Nothing was removed." >&2; exit 1; }
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now secure-data-wipe-agent 2>/dev/null || true
  rm -f /etc/systemd/system/secure-data-wipe-agent.service
  systemctl daemon-reload || true
fi
# Certificates that the server does not have yet are the only proof of those wipes: send them now, and keep any that cannot be sent.
if [ -f "$DIR/secure_data_wipe_headless.py" ] && command -v python3 >/dev/null 2>&1; then python3 -I "$DIR/secure_data_wipe_headless.py" upload || true; fi
if ls "$DIR"/certificates/*.json >/dev/null 2>&1; then
  find "$DIR" -mindepth 1 -maxdepth 1 ! -name certificates -exec rm -rf {} +
  echo "WARNING: some certificates could not be uploaded and stay in $DIR/certificates. Install the agent again for the same device to upload them."
else
  rm -rf "$DIR"
fi
echo "Secure Data Wipe agent removed. Remember to Revoke it on the website."

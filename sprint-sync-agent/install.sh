#!/usr/bin/env bash
# Sprint Sync agent installer for Linux (systemd). Run as root:
#   curl -fsSL https://SERVER/agent/install.sh | sudo SS_SERVER=https://SERVER SS_CODE=ABCD-EFGH bash
# Optional: SS_DIR (install folder, default /opt/sprint-sync-agent), SS_FORCE=1 (re-enroll), SS_SKIP_SERVICE=1 (enroll only),
#   SS_ALLOW_HTTP=1 (permit an unencrypted http:// server; closed test networks only).
set -euo pipefail

SERVER="${SS_SERVER:-}"; CODE="${SS_CODE:-}"; DIR="${SS_DIR:-/opt/sprint-sync-agent}"
[ -n "$SERVER" ] && [ -n "$CODE" ] || { echo "Set SS_SERVER (e.g. https://wipe.example.org) and SS_CODE (from Connected > Add agent)." >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "Run as root (use sudo)." >&2; exit 1; }
SERVER="${SERVER%/}"
PROTO="=https"; ENROLL_ARGS=()
case "$SERVER" in
  https://*) ;;
  http://*)
    [ "${SS_ALLOW_HTTP:-0}" = "1" ] || { echo "Refusing $SERVER: over unencrypted HTTP, anyone on the network could replace the agent, which runs as root. Use https://, or set SS_ALLOW_HTTP=1 on a closed test network." >&2; exit 1; }
    PROTO="=http,https"; ENROLL_ARGS=(--allow-http) ;;
  *) echo "SS_SERVER must start with https://" >&2; exit 1 ;;
esac

PY="$(command -v python3 || true)"
[ -n "$PY" ] || { echo "python3 (3.8+) is required. Install it first, e.g. 'apt-get install -y python3' or 'dnf install -y python3'." >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || { echo "Python 3.8 or newer is required." >&2; exit 1; }

fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL --proto "$PROTO" "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then wget -q --max-redirect=0 -O "$2" "$1"
  else echo "curl or wget is required." >&2; exit 1; fi
}

if [ -f "$DIR/agent_state.json" ] && [ "${SS_FORCE:-0}" != "1" ]; then
  echo "This computer is already enrolled ($DIR). Uninstall first (and revoke it on the website), or set SS_FORCE=1 to enroll again." >&2
  exit 1
fi

echo "==> Installing Sprint Sync agent into $DIR"
mkdir -p "$DIR"; chmod 700 "$DIR"
fetch "$SERVER/agent/sprint_sync_headless.py" "$DIR/sprint_sync_headless.py"
chmod 700 "$DIR/sprint_sync_headless.py"

echo "==> Enrolling with $SERVER"
"$PY" -I "$DIR/sprint_sync_headless.py" enroll --server "$SERVER" --code "$CODE" ${ENROLL_ARGS[@]+"${ENROLL_ARGS[@]}"}

if [ "${SS_SKIP_SERVICE:-0}" = "1" ]; then
  echo "Enrolled. Service NOT installed (SS_SKIP_SERVICE=1). Start it with: $PY $DIR/sprint_sync_headless.py run"
  exit 0
fi
if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd not found. Enrolled, but start the agent yourself: $PY $DIR/sprint_sync_headless.py run" >&2
  exit 0
fi

cat > /etc/systemd/system/sprint-sync-agent.service <<UNIT
[Unit]
Description=Sprint Sync Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$DIR
ExecStart=$PY -I $DIR/sprint_sync_headless.py run
Restart=on-failure
RestartSec=10
User=root

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now sprint-sync-agent
sleep 2
systemctl --no-pager --lines=5 status sprint-sync-agent || true
echo
echo "Done. The computer should appear under Connected on the website within ~10 seconds."
echo "Logs: journalctl -u sprint-sync-agent -f   (or $DIR/agent.log)"
echo "Unattended wipes: on the website set 'Code on computer' to Off for this computer."

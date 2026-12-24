#!/usr/bin/env bash
# Secure Data Wipe agent installer for Linux (systemd). Run as root:
#   curl -fsSL https://SERVER/agent/install.sh | sudo SDW_SERVER=https://SERVER SDW_CODE=ABCD-EFGH bash
# Optional: SDW_DIR (install folder, default /opt/secure-data-wipe-agent), SDW_FORCE=1 (re-enroll), SDW_SKIP_SERVICE=1 (enroll only),
#   SDW_ALLOW_HTTP=1 (permit an unencrypted http:// server; closed test networks only).
set -euo pipefail

SERVER="${SDW_SERVER:-}"; CODE="${SDW_CODE:-}"; DIR="${SDW_DIR:-/opt/secure-data-wipe-agent}"
[ -n "$SERVER" ] && [ -n "$CODE" ] || { echo "Set SDW_SERVER (e.g. https://wipe.example.org) and SDW_CODE (from Devices > Add device)." >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "Run as root (use sudo)." >&2; exit 1; }
SERVER="${SERVER%/}"
PROTO="=https"; ENROLL_ARGS=()
case "$SERVER" in
  https://*) ;;
  http://*)
    [ "${SDW_ALLOW_HTTP:-0}" = "1" ] || { echo "Refusing $SERVER: over unencrypted HTTP, anyone on the network could replace the agent, which runs as root. Use https://, or set SDW_ALLOW_HTTP=1 on a closed test network." >&2; exit 1; }
    PROTO="=http,https"; ENROLL_ARGS=(--allow-http) ;;
  *) echo "SDW_SERVER must start with https://" >&2; exit 1 ;;
esac

PY="$(command -v python3 || true)"
[ -n "$PY" ] || { echo "python3 (3.8+) is required. Install it first, e.g. 'apt-get install -y python3' or 'dnf install -y python3'." >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || { echo "Python 3.8 or newer is required." >&2; exit 1; }

fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL --proto "$PROTO" "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then wget -q --max-redirect=0 -O "$2" "$1"
  else echo "curl or wget is required." >&2; exit 1; fi
}

if [ -f "$DIR/agent_state.json" ] && [ "${SDW_FORCE:-0}" != "1" ]; then
  echo "This computer is already enrolled ($DIR). Uninstall first (and revoke it on the website), or set SDW_FORCE=1 to enroll again." >&2
  exit 1
fi

echo "==> Installing Secure Data Wipe agent into $DIR"
mkdir -p "$DIR"; chmod 700 "$DIR"
fetch "$SERVER/agent/secure_data_wipe_headless.py" "$DIR/secure_data_wipe_headless.py"
chmod 700 "$DIR/secure_data_wipe_headless.py"

# Enrolling again: an old process must not run while its enrollment is replaced. If anything fails, it starts again as it was.
UNIT=secure-data-wipe-agent
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$UNIT"; then
  systemctl stop "$UNIT"
  trap '[ $? -eq 0 ] || systemctl start "$UNIT"' EXIT
fi

echo "==> Enrolling with $SERVER"
"$PY" -I "$DIR/secure_data_wipe_headless.py" enroll --server "$SERVER" --code "$CODE" ${ENROLL_ARGS[@]+"${ENROLL_ARGS[@]}"}

if [ "${SDW_SKIP_SERVICE:-0}" = "1" ]; then
  echo "Enrolled. Service NOT installed (SDW_SKIP_SERVICE=1). Start it with: $PY $DIR/secure_data_wipe_headless.py run"
  exit 0
fi
if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd not found. Enrolled, but start the agent yourself: $PY $DIR/secure_data_wipe_headless.py run" >&2
  exit 0
fi

cat > /etc/systemd/system/secure-data-wipe-agent.service <<UNIT
[Unit]
Description=Secure Data Wipe Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$DIR
ExecStart=$PY -I $DIR/secure_data_wipe_headless.py run
Restart=on-failure
RestartSec=10
User=root

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable secure-data-wipe-agent
systemctl restart secure-data-wipe-agent
sleep 2
systemctl --no-pager --lines=5 status secure-data-wipe-agent || true
echo
echo "Done. The computer should appear under Connected on the website within ~10 seconds."
echo "Logs: journalctl -u secure-data-wipe-agent -f   (or $DIR/agent.log)"
echo "Unattended wipes: on the website set 'Code on computer' to Off for this computer."

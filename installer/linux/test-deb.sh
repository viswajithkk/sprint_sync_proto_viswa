#!/usr/bin/env bash
# Installs, runs and removes dist/secure-data-wipe.deb. Run it only in a throwaway container or CI machine, as root.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
DEB="$(cd "$(dirname "$0")/../.." && pwd)/dist/secure-data-wipe.deb"
fail() { echo "FAIL: $*" >&2; exit 1; }
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends "$DEB" xvfb xauth x11-utils desktop-file-utils >/dev/null 2>&1 || fail "install"
useradd -m wipetest
as_user() { runuser -u wipetest -- "$@"; }
as_user secure-data-wipe --version
desktop-file-validate /usr/share/applications/secure-data-wipe.desktop
DATA=/home/wipetest/.local/share/secure-data-wipe

# The window opens
as_user xvfb-run -a sh -c 'secure-data-wipe & for i in 1 2 3 4 5 6 7 8 9 10; do sleep 1; xwininfo -root -tree | grep -q "\"Secure Data Wipe v" && { echo "window opened"; kill $!; exit 0; }; done; exit 1' || fail "the window did not open"
[ -d "$DATA" ] || fail "no data folder"

# A real wipe of sample files, and the app's own folders are refused
cat > /tmp/wipe.py <<'PY'
import importlib.util, sys, threading
from pathlib import Path
spec = importlib.util.spec_from_file_location("agent", "/usr/share/secure-data-wipe/secure_data_wipe_agent.py")
agent = importlib.util.module_from_spec(spec); sys.modules["agent"] = agent; spec.loader.exec_module(agent)
for bad in (agent.DATA_DIR, agent.DATA_DIR.parent, agent.CERT_DIR, agent.APP_DIR, Path.home(), Path("/")):
    try: agent.check_target(str(bad))
    except (PermissionError, FileNotFoundError) as e: continue
    raise SystemExit(f"not refused: {bad}")
print("own folders refused")
target = Path.home() / "sample"
(target / "sub").mkdir(parents=True)
for name in ("a.txt", "sub/b.bin"): (target / name).write_bytes(b"sample" * 5000)
agent.run_wipe(str(target), "ci", "", "DOD_3PASS", 2, lambda *a: None, lambda *a: None, threading.Event())
certs = list(agent.CERT_DIR.glob("SecureDataWipe-*.json"))
assert not target.exists() and len(certs) == 1, "the wipe did not finish"
c = agent.load_json(certs[0], {})
assert c["file_count"] == 2 and c["verification"] == "ALL_PASSES_VERIFIED", c
print("sample files wiped, certificate saved")
PY
as_user python3 -I /tmp/wipe.py

# Removal deletes the token and keeps the certificates; an update keeps both
as_user mkdir -p "$DATA/certificates"
as_user sh -c "echo '{}' > $DATA/agent_state.json; echo '{}' > $DATA/certificates/keep.json"
apt-get install -y -qq --reinstall "$DEB" >/dev/null 2>&1
[ -f "$DATA/agent_state.json" ] || fail "an update removed the enrollment"
apt-get remove -y -qq secure-data-wipe >/dev/null 2>&1
[ ! -e "$DATA/agent_state.json" ] || fail "the token is still there after removal"
[ -f "$DATA/certificates/keep.json" ] || fail "removal deleted the certificates"
[ ! -e /usr/bin/secure-data-wipe ] || fail "the command is still there after removal"
echo "LINUX PACKAGE OK"

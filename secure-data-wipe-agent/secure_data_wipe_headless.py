#!/usr/bin/env python3
"""
Secure Data Wipe Agent, headless / service edition (Windows + Linux, Python 3.8+, standard library only).

Runs in the background with no window, so IT teams can install it remotely:
    secure_data_wipe_headless.py enroll --server https://HOST --code ABCD-EFGH    (one time)
    secure_data_wipe_headless.py run                                              (the service loop)

What it does
  * Sends a heartbeat every 10 s (computer name, fixed drives) so the computer shows Online on the website.
  * Executes remote wipe requests created by an Admin on the website.
  * Overwrites every file (read-back verified), deletes only after ALL files verified, then uploads one
    certificate per target, which the server anchors on the blockchain.

Safety model (same rules as the desktop agent)
  * Refuses drive roots, system/program folders, the service account's home, this agent's own folder,
    and any target containing links/junctions.
  * "All data drives" is Windows-only and never includes the Windows drive.
  * A service has no screen, so it CANNOT show the on-computer code prompt. Requests that need a code
    are declined. For unattended computers, an Admin sets "Code on computer" to Off in the Connected tab.

The desktop agent (secure_data_wipe_agent.py) uses the same agent_state.json format; use one or the other
on a computer, not both.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import logging.handlers
import os
import platform
import secrets
import shutil
import signal
import socket
import stat
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

APP_VERSION = "0.9.0-beta-svc"
HEARTBEAT_SECONDS = 10
CHUNK = 1024 * 1024
BASE_DIR = Path(__file__).resolve().parent
CERT_DIR = BASE_DIR / "certificates"
STATE_FILE = BASE_DIR / "agent_state.json"
LOG_FILE = BASE_DIR / "agent.log"

# Must match the server (server/certificate.js) and the desktop agent.
METHODS = {
    "DOD_3PASS": ("DoD-style 3-pass overwrite", ["00", "FF", "RANDOM"]),
    "NIST_CLEAR_1PASS": ("NIST SP 800-88 Clear (1-pass zero overwrite)", ["00"]),
    "RANDOM_3PASS": ("Random 3-pass overwrite", ["RANDOM", "RANDOM", "RANDOM"]),
}

log = logging.getLogger("secure-data-wipe-agent")


def setup_logging():
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    log.addHandler(sh)
    try:
        fh = logging.handlers.RotatingFileHandler(LOG_FILE, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        fh.setFormatter(fmt)
        log.addHandler(fh)
    except OSError:
        pass


# ============================================================ helpers
def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_json(obj) -> str:
    return hashlib.sha256(canonical_json(obj)).hexdigest()


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def save_private_json(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(path)


class Cancelled(Exception):
    pass


# ============================================================ safety checks (same rules as the desktop agent)
def _protected_paths() -> set:
    out = set()
    if os.name == "nt":
        for k in ("SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"):
            v = os.environ.get(k)
            if v:
                out.add(Path(v).resolve())
    else:
        for d in ("/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/sbin", "/sys", "/usr", "/var",
                  "/opt", "/run", "/root", "/snap", "/System", "/Library", "/Applications", "/private"):
            out.add(Path(d))
    return out


def _is_link_like(p: Path) -> bool:
    try:
        if p.is_symlink():
            return True
        if hasattr(os.path, "isjunction") and os.path.isjunction(p):
            return True
        if os.name == "nt" and p.is_dir():
            return bool(os.stat(p, follow_symlinks=False).st_file_attributes & 0x400)
    except OSError:
        return True
    return False


def check_target(target: str) -> Path:
    raw = Path(target)
    if not raw.exists():
        raise FileNotFoundError("Target does not exist: %s" % target)
    if _is_link_like(raw):
        raise PermissionError("The target itself is a link/junction and cannot be wiped.")
    t = raw.resolve()
    if t == Path(t.anchor):
        raise PermissionError("Drive roots cannot be selected.")
    for p in _protected_paths():
        if t == p or p in t.parents:
            raise PermissionError("System/program location is protected: %s" % p)
    home = Path.home().resolve()
    if t == home or t in home.parents:
        raise PermissionError("The service account's home folder (or a parent of it) cannot be selected.")
    here = BASE_DIR.resolve()
    if t == here or t in here.parents:
        raise PermissionError("That target contains this agent.")
    return t


def scan_target(target: str):
    t = check_target(target)
    files, dirs = [], []
    if t.is_file():
        return t, [(t, t.stat().st_size)], [], "file"
    for root, dnames, fnames in os.walk(t, followlinks=False):
        rp = Path(root)
        dirs.append(rp)
        for d in dnames:
            if _is_link_like(rp / d):
                raise PermissionError("Link/junction inside target is not allowed: %s" % (rp / d))
        for f in fnames:
            fp = rp / f
            if _is_link_like(fp):
                raise PermissionError("Link inside target is not allowed: %s" % fp)
            files.append((fp, fp.stat().st_size))
    return t, files, dirs, "directory"


# ============================================================ wiping
def _writable(path: Path):
    try:
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    except OSError:
        pass


def wipe_file(path: Path, size: int, patterns, tick, cancel: threading.Event) -> dict:
    entry = {"path": str(path), "original_size": size, "original_sha256": sha256_file(path), "passes": [], "status": "verified"}
    if size == 0:
        return entry
    _writable(path)
    zero, ones = b"\x00" * CHUNK, b"\xff" * CHUNK
    for i, pat in enumerate(patterns, 1):
        wh, vh = hashlib.sha256(), hashlib.sha256()
        with path.open("r+b", buffering=0) as f:
            pos = 0
            while pos < size:
                if cancel.is_set():
                    raise Cancelled()
                n = min(CHUNK, size - pos)
                block = zero[:n] if pat == "00" else ones[:n] if pat == "FF" else secrets.token_bytes(n)
                f.seek(pos)
                if f.write(block) != n:
                    raise IOError("Short write on %s" % path.name)
                wh.update(block)
                pos += n
                tick(n)
            f.flush()
            os.fsync(f.fileno())
            f.seek(0)  # read-back verification of the whole file
            pos = 0
            while pos < size:
                data = f.read(min(CHUNK, size - pos))
                if not data:
                    raise IOError("Short read while verifying %s" % path.name)
                vh.update(data)
                pos += len(data)
        digest = wh.hexdigest()
        if vh.hexdigest() != digest:
            raise IOError("VERIFICATION FAILED for %s on pass %d" % (path.name, i))
        entry["passes"].append({"pass": i, "pattern": pat, "bytes_written": size,
                                "verification": "passed", "sha256_of_pass_data": digest})
    return entry


def destroy_file(path: Path):
    _writable(path)
    with path.open("r+b", buffering=0) as f:
        f.truncate(0)
        os.fsync(f.fileno())
    hidden = path.with_name(secrets.token_hex(12))
    path.rename(hidden)
    hidden.unlink()


def run_wipe(target, operator_id, device_id, method_id, progress, cancel):
    algorithm, patterns = METHODS[method_id]
    t, files, dirs, ttype = scan_target(target)
    total = sum(s for _, s in files)
    work = max(1, total * len(patterns))
    done = [0]

    def tick(n):
        done[0] += n
        progress(done[0], work)

    started = utc_now()
    entries = []
    for idx, (p, size) in enumerate(files, 1):
        log.info("[%d/%d] %s", idx, len(files), p)
        entries.append(wipe_file(p, size, patterns, tick, cancel))
    log.info("All files overwritten and verified. Deleting...")
    for p, _ in sorted(files, key=lambda x: len(x[0].parts), reverse=True):
        try:
            destroy_file(p)
        except Exception as e:
            raise IOError("Overwrite succeeded but deletion failed for %s: %s" % (p, e))
    for d in sorted(dirs, key=lambda x: len(x.parts), reverse=True):
        try:
            d.rmdir()
        except OSError:
            pass
    cert = {
        "certificate_id": str(uuid.uuid4()),
        "operator_id": operator_id,
        "hostname": socket.gethostname(),
        "target": str(t),
        "target_type": ttype,
        "file_count": len(files),
        "total_bytes": total,
        "algorithm": algorithm,
        "started_at": started,
        "completed_at": utc_now(),
        "status": "SUCCESS",
        "verification": "ALL_PASSES_VERIFIED",
        "files": entries,
        "tool": {"name": "Secure Data Wipe Agent (service)", "version": APP_VERSION},
    }
    if device_id:
        cert["device_id"] = device_id
    cert["certificate_hash"] = sha256_json(cert)
    try:
        CERT_DIR.mkdir(parents=True, exist_ok=True)
        (CERT_DIR / ("SecureDataWipe-%s.json" % cert["certificate_id"])).write_text(
            json.dumps(cert, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError as e:
        log.warning("Could not keep a local copy of the certificate: %s", e)
    return cert


# ============================================================ drives
def list_drives():
    out = []
    try:
        if os.name == "nt":
            import ctypes
            import string
            mask = ctypes.windll.kernel32.GetLogicalDrives()
            sysd = os.environ.get("SystemDrive", "C:").upper()
            for i, letter in enumerate(string.ascii_uppercase):
                root = "%s:\\" % letter
                if mask & (1 << i) and ctypes.windll.kernel32.GetDriveTypeW(root) == 3:  # 3 = fixed disk
                    try:
                        u = shutil.disk_usage(root)
                        total, free = u.total, u.free
                    except OSError:
                        total = free = 0
                    out.append({"path": "%s:" % letter, "label": "", "system": ("%s:" % letter) == sysd, "total": total, "free": free})
        else:
            u = shutil.disk_usage("/")
            out.append({"path": "/", "label": "", "system": True, "total": u.total, "free": u.free})
    except Exception:
        pass
    return out


SKIP_NAMES = {"system volume information", "recovery", "config.msi", "found.000"}


def data_drive_targets():
    """Top-level folders/files on every fixed NON-system drive (never the Windows drive). Windows only."""
    out = []
    for d in list_drives():
        if d["system"]:
            continue
        root = Path(d["path"] + "\\") if os.name == "nt" else Path(d["path"])
        try:
            entries = list(root.iterdir())
        except OSError:
            continue
        for e in entries:
            if e.name.lower() in SKIP_NAMES or e.name.startswith("$"):
                continue
            out.append(str(e))
    return out


# ============================================================ server client
class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def server_url(url, allow_http):
    """Normalise the server address. Plain HTTP exposes the agent token, so it needs explicit permission."""
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ApiError(0, "Not a valid server address: %s" % url)
    if p.scheme == "http" and not allow_http and p.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ApiError(0, "%s uses unencrypted HTTP. Use https://, or enroll with --allow-http on a closed test network." % url)
    return url.rstrip("/")


class Server:
    def __init__(self, url, allow_http=False):
        self.url = server_url(url, allow_http)

    def _req(self, method, path, body=None, bearer=None, timeout=30):
        headers = {"Content-Type": "application/json"}
        if bearer:
            headers["Authorization"] = "Bearer " + bearer
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read().decode("utf-8")).get("error") or "HTTP %d" % e.code
            except Exception:
                msg = "HTTP %d" % e.code
            raise ApiError(e.code, msg)
        except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as e:
            raise ApiError(0, "Cannot reach the server (%s)" % getattr(e, "reason", e))

    def enroll(self, code, hostname, os_name):
        return self._req("POST", "/api/agent/enroll", {"code": code, "hostname": hostname, "os": os_name, "agentVersion": APP_VERSION})

    def heartbeat(self, token, drives, hostname):
        return self._req("POST", "/api/agent/heartbeat", {"drives": drives, "hostname": hostname, "agentVersion": APP_VERSION}, bearer=token, timeout=15)

    def offline(self, token):
        return self._req("POST", "/api/agent/offline", {}, bearer=token, timeout=3)

    def accept(self, token, cid):
        return self._req("POST", "/api/agent/commands/%s/accept" % cid, {}, bearer=token)

    def decline(self, token, cid):
        return self._req("POST", "/api/agent/commands/%s/decline" % cid, {}, bearer=token)

    def progress(self, token, cid, percent, message):
        return self._req("POST", "/api/agent/commands/%s/progress" % cid, {"percent": percent, "message": message}, bearer=token, timeout=15)

    def certificate(self, token, cid, cert):
        return self._req("POST", "/api/agent/commands/%s/certificate" % cid, {"certificate": cert}, bearer=token, timeout=60)

    def result(self, token, cid, status, message, skipped):
        return self._req("POST", "/api/agent/commands/%s/result" % cid, {"status": status, "message": message, "skipped": skipped}, bearer=token)


# ============================================================ commands
def execute_command(srv: Server, token: str, cid: str, info: dict, device_id, cancel: threading.Event):
    """Runs an accepted remote wipe. Always reports a result to the server."""
    skipped, certs, failed = [], 0, None
    try:
        if info["scope"] == "folders":
            targets = list(info["paths"])
        elif os.name == "nt":
            targets = data_drive_targets()
        else:
            raise RuntimeError("'All data drives' is only supported on Windows computers. Use 'Specific folders' for this computer.")
        operator = "%s (remote)" % info["requestedBy"]
        total = max(1, len(targets))
        last = [0.0]
        log.info("Remote wipe %s running: %d target(s)", cid, len(targets))
        for i, t in enumerate(targets):
            def prog(done, work, i=i, t=t):
                if time.time() - last[0] > 3:
                    last[0] = time.time()
                    pct = (i + (done / work if work else 1)) * 100.0 / total
                    try:
                        srv.progress(token, cid, round(pct, 1), "Target %d of %d: %s" % (i + 1, total, t))
                    except Exception:
                        pass
            try:
                cert = run_wipe(t, operator, device_id or "", info["method"], prog, cancel)
            except (PermissionError, FileNotFoundError) as e:
                skipped.append({"path": t, "reason": str(e)[:200]})
                log.warning("Skipped %s: %s", t, e)
                continue
            certs += 1
            try:
                srv.certificate(token, cid, cert)
            except Exception as e:
                log.error("Certificate upload failed (kept locally in %s): %s", CERT_DIR, e)
    except Cancelled:
        failed = "Cancelled (the agent was stopped)"
    except Exception as e:
        failed = str(e)[:250]
        log.error("Remote wipe failed: %s", e)
    status = "failed" if failed else "completed"
    msg = failed or "%d target(s) wiped, %d skipped" % (certs, len(skipped))
    for attempt in range(5):  # the result must reach the server even over a flaky link
        try:
            srv.result(token, cid, status, msg, skipped)
            break
        except ApiError as e:
            log.error("Could not report the result (try %d): %s", attempt + 1, e)
            time.sleep(5)
    log.info("Remote wipe %s %s: %s", cid, status, msg)


# ============================================================ run loop
class Runner:
    def __init__(self, state):
        self.state = state
        self.srv = Server(state["server"], bool(state.get("allowHttp")))
        self.token = state["token"]
        self.stop = threading.Event()
        self.cancel = threading.Event()
        self.busy = threading.Event()
        self.seen = set()

    def handle(self, cmd):
        cid = cmd["id"]
        if cmd.get("requireCode"):
            log.warning("Request %s needs an on-computer code, which a service cannot show. Declining. "
                        "Set 'Code on computer' to Off for this computer on the website to allow unattended wipes.", cid)
            try:
                self.srv.decline(self.token, cid)
            except ApiError as e:
                log.error("Could not decline: %s", e)
            return
        try:
            info = self.srv.accept(self.token, cid)
        except ApiError as e:
            log.error("Request %s not accepted: %s", cid, e)
            if e.status == 0:
                self.seen.discard(cid)  # network problem: retry on the next heartbeat
            return
        self.busy.set()

        def work():
            try:
                execute_command(self.srv, self.token, cid, info, cmd.get("deviceId") or info.get("deviceId"), self.cancel)
            finally:
                self.busy.clear()
        threading.Thread(target=work, name="wipe-" + cid, daemon=True).start()

    def loop(self):
        log.info("Agent %s running (v%s) against %s", self.state.get("agentId"), APP_VERSION, self.srv.url)
        last_ok = None
        while not self.stop.is_set():
            try:
                r = self.srv.heartbeat(self.token, list_drives(), socket.gethostname())
                if last_ok is not True:
                    log.info("Heartbeat OK")
                last_ok = True
                cmd = r.get("command")
                if cmd and cmd["id"] not in self.seen and not self.busy.is_set():
                    self.seen.add(cmd["id"])
                    self.handle(cmd)
            except ApiError as e:
                if e.status == 401:
                    log.error("This computer's enrollment was revoked on the server. Removing local credentials and stopping.")
                    try:
                        STATE_FILE.unlink()
                    except OSError:
                        pass
                    return 0
                if last_ok is not False:
                    log.warning("Heartbeat failed: %s (will keep retrying)", e)
                last_ok = False
            self.stop.wait(HEARTBEAT_SECONDS)
        # graceful stop: let a running wipe finish its current file, then report
        if self.busy.is_set():
            self.cancel.set()
            for _ in range(60):
                if not self.busy.is_set():
                    break
                time.sleep(1)
        try:
            self.srv.offline(self.token)    # the website shows Offline at once instead of after 30 s
        except ApiError:
            pass
        return 0


# ============================================================ CLI
def cmd_enroll(args) -> int:
    code = args.code.strip()
    try:
        srv = Server(args.server, args.allow_http)
        r = srv.enroll(code, socket.gethostname(), "%s %s" % (platform.system(), platform.release()))
    except ApiError as e:
        print("Enrollment failed: %s" % e, file=sys.stderr)
        return 1
    save_private_json(STATE_FILE, {"agentId": r["agentId"], "deviceId": r.get("deviceId"), "token": r["token"], "server": srv.url,
                                   "allowHttp": bool(args.allow_http)})
    print("Enrolled as %s on %s" % (r["agentId"], srv.url))
    return 0


def cmd_run(_args) -> int:
    setup_logging()
    state = load_json(STATE_FILE, {})
    if not state.get("token") or not state.get("server"):
        log.error("Not enrolled. Run: %s enroll --server https://HOST --code CODE", Path(sys.argv[0]).name)
        return 3
    try:
        runner = Runner(state)
    except ApiError as e:
        log.error("%s", e)
        return 3

    def stop(*_):
        log.info("Stop requested")
        runner.stop.set()
    signal.signal(signal.SIGINT, stop)
    try:
        signal.signal(signal.SIGTERM, stop)
    except (AttributeError, ValueError):
        pass
    return runner.loop()


def cmd_info(_args) -> int:
    state = load_json(STATE_FILE, {})
    print(json.dumps({"version": APP_VERSION, "enrolled": bool(state.get("token")), "server": state.get("server"),
                      "agentId": state.get("agentId"), "host": socket.gethostname(), "os": platform.platform(),
                      "drives": list_drives(), "install_dir": str(BASE_DIR)}, indent=2))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Secure Data Wipe Agent (service edition)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll", help="enroll this computer with a one-time code")
    e.add_argument("--server", required=True)
    e.add_argument("--code", required=True)
    e.add_argument("--allow-http", action="store_true", help="permit an unencrypted http:// server (closed test networks only)")
    e.set_defaults(fn=cmd_enroll)
    r = sub.add_parser("run", help="run the agent loop (this is what the service runs)")
    r.set_defaults(fn=cmd_run)
    i = sub.add_parser("info", help="print status and detected drives")
    i.set_defaults(fn=cmd_info)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())

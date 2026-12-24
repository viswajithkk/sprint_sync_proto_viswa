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
    certificate per target, which the server anchors on the blockchain. A certificate file stays on this
    computer only until the server has it.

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
import http.client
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


def sha256_file(path: Path, tick=lambda n: None) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
            tick(0)
    return h.hexdigest()


def printable(v) -> str:
    """A file name on Linux can hold bytes that are not valid text. They are written as \\udcXX, so that a certificate can always be made."""
    return str(v).encode("utf-8", "backslashreplace").decode("utf-8")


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


class PartlyWiped(Exception):
    """The wipe stopped after it had started: some files may already be overwritten."""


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


def _mounts_inside(t: Path) -> list:
    """Other drives, network shares and bind mounts below this folder. On Windows they are junctions, which are refused anyway."""
    out = []
    try:
        with open("/proc/self/mountinfo", "rb") as f:
            for line in f:
                raw = line.split(b" ")[4]               # spaces and such are written as \\040
                for code, char in ((b"\\040", b" "), (b"\\011", b"\t"), (b"\\012", b"\n"), (b"\\134", b"\\")):
                    raw = raw.replace(code, char)
                p = Path(os.fsdecode(raw))
                if t in p.parents:
                    out.append(p)
    except OSError:
        pass                                            # not Linux: scan_target asks for each folder
    return out


def _homes() -> set:
    """The folders of all users of this computer, and the folder that holds them."""
    out = set()
    if os.name == "nt":
        base = Path(os.environ.get("PUBLIC") or os.environ.get("SystemDrive", "C:") + "\\Users\\Public").parent
    else:
        base = Path("/Users" if sys.platform == "darwin" else "/home")
        import pwd
        out.update(Path(u.pw_dir) for u in pwd.getpwall() if 1000 <= u.pw_uid < 65534 and u.pw_dir not in ("", "/"))
    out.add(base)
    try:
        out.update(p for p in base.iterdir() if p.is_dir())
    except OSError:
        pass
    return {p.resolve() for p in out if p.exists()}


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
    for h in _homes():
        if t == h or t in h.parents:
            raise PermissionError("A user's whole home folder (or a parent of it) cannot be selected: %s. Choose a folder inside it." % h)
    here = BASE_DIR.resolve()
    if t == here or t in here.parents or here in t.parents:
        raise PermissionError("That target contains or belongs to this agent.")
    return t


def _file_size(p: Path) -> int:
    """A file can have a second name in another folder (a hard link). Erasing it here would destroy it there too."""
    st = p.stat()
    if st.st_nlink > 1:
        raise PermissionError("This file also has another name elsewhere (hard link), so erasing it would destroy that copy too: %s. Nothing was erased." % p)
    return st.st_size


def _unreadable(e):
    raise PermissionError("This folder cannot be read: %s. Nothing was erased." % e.filename)


def scan_target(target: str):
    t = check_target(target)
    files, dirs, mounts = [], [], _mounts_inside(t)
    if mounts:
        raise PermissionError("Another drive or network share is mounted inside this folder: %s. Nothing was erased." % mounts[0])
    if t.is_file():
        return t, [(t, _file_size(t))], [], "file"
    for root, dnames, fnames in os.walk(t, onerror=_unreadable, followlinks=False):
        rp = Path(root)
        dirs.append(rp)
        for d in dnames:
            if _is_link_like(rp / d):
                raise PermissionError("Link/junction inside target is not allowed: %s" % (rp / d))
            if os.path.ismount(rp / d):
                raise PermissionError("Another drive or network share is mounted inside this folder: %s. Nothing was erased." % (rp / d))
        for f in fnames:
            fp = rp / f
            if _is_link_like(fp):
                raise PermissionError("Link inside target is not allowed: %s" % fp)
            files.append((fp, _file_size(fp)))
    return t, files, dirs, "directory"


# ============================================================ wiping
CERT_LIMIT = 60 * 1024 * 1024       # the server accepts certificates up to 64 MB


def check_certificate_size(files, passes):
    """The certificate lists every file. One that the server refuses for its size would leave a finished wipe without its proof."""
    size = sum(len(json.dumps(printable(p))) + 220 + 200 * passes for p, _ in files)
    if size > CERT_LIMIT:
        raise PermissionError("%d files are too many for one certificate. Choose the folders inside it one by one. Nothing was erased." % len(files))


def _writable(path: Path):
    try:
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    except OSError:
        pass


def _open_alone(path: Path):
    """Raises OSError if the file cannot be overwritten and deleted, for example because another program has it open."""
    if os.name != "nt":
        with path.open("r+b"):
            return
    import ctypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = ctypes.c_void_p
    # read, write and delete access, shared with nobody; 3 = the file must exist
    h = k.CreateFileW(str(path), 0xC0010000, 0, None, 3, 0, None)
    if h is None or h == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    k.CloseHandle(ctypes.c_void_p(h))


def check_free(files, tick, cancel: threading.Event):
    """Before anything is overwritten: every file must be free, so that a wipe does not stop halfway."""
    for p, _ in files:
        for attempt in range(4):
            if cancel.is_set():
                raise Cancelled()
            tick(0)
            try:
                _open_alone(p)
                break
            except OSError as e:
                if attempt == 3:
                    raise PermissionError("This file is in use or cannot be changed: %s (%s). Nothing was erased." % (p, e.strerror or e))
                _writable(p)                            # it may only be marked read-only
                time.sleep(.3 * attempt)                # a virus scanner lets go again after a moment


def wipe_file(path: Path, size: int, patterns, tick, cancel: threading.Event) -> dict:
    entry = {"path": printable(path), "original_size": size, "original_sha256": sha256_file(path, tick), "passes": [], "status": "verified"}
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
                if cancel.is_set():
                    raise Cancelled()
                data = f.read(min(CHUNK, size - pos))
                if not data:
                    raise IOError("Short read while verifying %s" % path.name)
                vh.update(data)
                tick(0)                                 # shows that a long check is still running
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


def run_wipe(target, operator_id, device_id, method_id, progress, cancel, command):
    """Returns the certificate and its file. The file is kept only until the server has the certificate."""
    algorithm, patterns = METHODS[method_id]
    t, files, dirs, ttype = scan_target(target)
    check_certificate_size(files, len(patterns))
    total = sum(s for _, s in files)
    work = max(1, total * len(patterns))
    done = [0]

    def tick(n):
        done[0] += n
        progress(done[0], work)

    check_free(files, tick, cancel)
    started = utc_now()
    entries = []
    for idx, (p, size) in enumerate(files, 1):
        log.info("[%d/%d] %s", idx, len(files), printable(p))
        try:
            entries.append(wipe_file(p, size, patterns, tick, cancel))
        except OSError as e:
            raise PartlyWiped("Stopped at %s: %s. Files before it are already overwritten. Nothing was deleted and no certificate was issued." % (p, e))
    log.info("All files overwritten and verified. Deleting...")
    for p, _ in sorted(files, key=lambda x: len(x[0].parts), reverse=True):
        try:
            tick(0)
            destroy_file(p)
        except Exception as e:
            raise PartlyWiped("Overwrite succeeded but deletion failed for %s: %s" % (p, e))
    for d in sorted(dirs, key=lambda x: len(x.parts), reverse=True):
        try:
            d.rmdir()
        except OSError:
            pass
    cert = {
        "certificate_id": str(uuid.uuid4()),
        "operator_id": printable(operator_id),
        "hostname": printable(socket.gethostname()),
        "target": printable(t),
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
    path = CERT_DIR / ("SecureDataWipe-%s@%s.json" % (cert["certificate_id"], command))   # the upload needs the request ID
    try:
        CERT_DIR.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(cert, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
    except OSError as e:
        log.warning("Could not keep a local copy of the certificate: %s", e)
    return cert, path


def upload(srv, token, path, cert=None):
    """Sends a certificate and deletes its file once the server has it. Raises ApiError if the server does not have it."""
    cert = cert or load_json(path, None)
    if not cert:
        raise ApiError(422, "The certificate file cannot be read")
    command = path.stem.partition("@")[2]
    try:
        if command:
            srv.certificate(token, command, cert)
        elif not srv.has(cert):                         # saved by an older version, which did not note the request
            raise ApiError(422, "The certificate has no request ID")
    except ApiError as e:
        if e.status not in REFUSED or not srv.has(cert):     # it may have it already, for example from an earlier enrollment
            raise
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError as e:
        log.warning("Uploaded, but %s could not be deleted: %s", path, e)


def waiting_certificates():
    return sorted(CERT_DIR.glob("SecureDataWipe-*.json"))


REFUSED = (400, 403, 404, 409, 413, 422)                # trying again soon will not help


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


SKIP_NAMES = {"recovery", "config.msi", "found.000"}


def _holds_deleted_files(recycle_bin: Path) -> bool:
    """desktop.ini belongs to Windows. A folder that cannot be read may hold anything."""
    unreadable = []
    names = [f for _, _, files in os.walk(recycle_bin, onerror=unreadable.append) for f in files]
    return bool(unreadable) or any(f.lower() != "desktop.ini" for f in names)


def data_drive_targets():
    """Top-level folders/files on every fixed NON-system drive (never the Windows drive), and the list of what stays on them.
    The website calls the drives wiped only if that list is empty, so nothing may be left out silently."""
    out, skipped = [], []
    for d in list_drives():
        if d["system"]:
            continue
        root = Path(d["path"] + "\\") if os.name == "nt" else Path(d["path"])
        try:
            entries = list(root.iterdir())
        except OSError as e:                            # for example locked by BitLocker
            skipped.append({"path": str(root), "reason": "This drive cannot be read: %s" % (e.strerror or e)})
            continue
        for e in entries:
            name = e.name.lower()
            if name == "system volume information":     # Windows keeps it on every drive
                continue
            if name == "$recycle.bin":
                if _holds_deleted_files(e):
                    skipped.append({"path": str(e), "reason": "Deleted files in the Recycle Bin were not erased"})
            elif name in SKIP_NAMES or name.startswith("$"):
                skipped.append({"path": str(e), "reason": "Folder of Windows, not erased"})
            else:
                out.append(str(e))
    return out, skipped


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
        except (OSError, ValueError, http.client.HTTPException) as e:   # also a cut-off reply, or a login page of the network instead of JSON
            raise ApiError(0, "Cannot reach the server (%s)" % getattr(e, "reason", e))

    def enroll(self, code, hostname, os_name):
        return self._req("POST", "/api/agent/enroll", {"code": code, "hostname": hostname, "os": os_name, "agentVersion": APP_VERSION})

    def heartbeat(self, token, drives, hostname, running=""):
        return self._req("POST", "/api/agent/heartbeat", {"drives": drives, "hostname": hostname, "agentVersion": APP_VERSION, "running": running}, bearer=token, timeout=15)

    def offline(self, token):
        return self._req("POST", "/api/agent/offline", {}, bearer=token, timeout=3)

    def accept(self, token, cid):
        return self._req("POST", "/api/agent/commands/%s/accept" % cid, {}, bearer=token)

    def decline(self, token, cid):
        return self._req("POST", "/api/agent/commands/%s/decline" % cid, {}, bearer=token)

    def progress(self, token, cid, percent, message):
        return self._req("POST", "/api/agent/commands/%s/progress" % cid, {"percent": percent, "message": message}, bearer=token, timeout=15)

    def certificate(self, token, cid, cert):
        return self._req("POST", "/api/agent/commands/%s/certificate" % cid, {"certificate": cert}, bearer=token, timeout=300)

    def has(self, cert):
        """True only if the server confirms that it has exactly this certificate."""
        try:
            return self._req("GET", "/api/verify/%s" % cert["certificate_id"])["certificate"]["hash"] == cert["certificate_hash"]
        except (ApiError, KeyError, TypeError):
            return False

    def result(self, token, cid, status, message, skipped):
        return self._req("POST", "/api/agent/commands/%s/result" % cid, {"status": status, "message": message, "skipped": skipped}, bearer=token)


# ============================================================ commands
def execute_command(srv: Server, token: str, cid: str, info: dict, device_id, cancel: threading.Event):
    """Runs an accepted remote wipe. Always reports a result to the server."""
    skipped, certs, waiting, failed = [], 0, 0, None
    try:
        if info["scope"] == "folders":
            targets = list(info["paths"])
        elif os.name == "nt":
            targets, skipped = data_drive_targets()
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
                cert, path = run_wipe(t, operator, device_id or "", info["method"], prog, cancel, cid)
            except (PermissionError, FileNotFoundError) as e:
                skipped.append({"path": t, "reason": str(e)[:200]})
                log.warning("Skipped %s: %s", t, e)
                continue
            certs += 1
            for attempt in range(3):
                try:
                    upload(srv, token, path, cert)
                    break
                except ApiError as e:
                    log.error("Certificate upload failed (try %d, kept in %s): %s", attempt + 1, CERT_DIR, e)
                    if e.status in REFUSED:
                        waiting += 1
                        break
                    time.sleep(2)
            else:
                waiting += 1                            # the run loop tries again every minute
    except Cancelled:
        failed = "Cancelled (the agent was stopped)"
    except Exception as e:
        failed = str(e)[:250]
        log.error("Remote wipe failed: %s", e)
    if not failed and not certs:
        failed = "Nothing was wiped" + (": %s" % skipped[0]["reason"] if skipped else ".")
    status = "failed" if failed else "completed"
    msg = failed or "%d target(s) wiped, %d skipped" % (certs, len(skipped))
    if waiting:
        msg += ". %d certificate(s) not uploaded yet" % waiting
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
        self.running = ""       # the ID of the remote wipe that is running
        self.refused = set()    # certificates that the server refused since the start
        self.next_upload = 0.0

    def upload_waiting(self):
        """Uploads certificates that are still on this computer, so that none stays behind."""
        if self.busy.is_set() or time.time() < self.next_upload:
            return
        for path in waiting_certificates():
            if path in self.refused:
                continue
            try:
                upload(self.srv, self.token, path)
                log.info("Uploaded %s and deleted it from this computer", path.name)
            except ApiError as e:
                log.error("Certificate upload failed (kept in %s): %s", CERT_DIR, e)
                if e.status in REFUSED:
                    self.refused.add(path)
                else:
                    self.next_upload = time.time() + 60
                    return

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
        self.running = cid
        self.busy.set()

        def work():
            try:
                execute_command(self.srv, self.token, cid, info, cmd.get("deviceId") or info.get("deviceId"), self.cancel)
            finally:
                self.running = ""
                self.busy.clear()
        threading.Thread(target=work, name="wipe-" + cid, daemon=True).start()

    def loop(self):
        log.info("Agent %s running (v%s) against %s", self.state.get("agentId"), APP_VERSION, self.srv.url)
        last_ok = None
        while not self.stop.is_set():
            try:
                r = self.srv.heartbeat(self.token, list_drives(), socket.gethostname(), self.running)
                if last_ok is not True:
                    log.info("Heartbeat OK")
                last_ok = True
                cmd = r.get("command")
                if cmd and cmd["id"] not in self.seen and not self.busy.is_set():
                    self.seen.add(cmd["id"])
                    self.handle(cmd)
                self.upload_waiting()
            except ApiError as e:
                if e.status == 401:
                    new = load_json(STATE_FILE, {})
                    if new.get("token") and new["token"] != self.token:      # enrolled again while this process was running
                        log.info("This computer was enrolled again. Going on as %s.", new.get("agentId"))
                        self.state, self.token, self.srv = new, new["token"], Server(new["server"], bool(new.get("allowHttp")))
                        self.refused.clear()
                        last_ok = None
                        continue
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


def cmd_upload(_args) -> int:
    """Used by the uninstaller: sends what is still waiting. Returns 1 if a certificate had to stay on this computer."""
    setup_logging()
    state = load_json(STATE_FILE, {})
    for path in waiting_certificates():
        try:
            if not state.get("token"):
                raise ApiError(0, "this computer is not enrolled")
            upload(Server(state["server"], bool(state.get("allowHttp"))), state["token"], path)
        except ApiError as e:
            log.error("%s was not uploaded: %s", path.name, e)
    return 1 if waiting_certificates() else 0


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
    u = sub.add_parser("upload", help="upload certificates that are still on this computer")
    u.set_defaults(fn=cmd_upload)
    i = sub.add_parser("info", help="print status and detected drives")
    i.set_defaults(fn=cmd_info)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())

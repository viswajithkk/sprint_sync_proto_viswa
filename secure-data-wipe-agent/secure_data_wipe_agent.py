"""
Secure Data Wipe Agent
Windows / Linux / macOS desktop client for the Secure Data Wipe server.

What it does
  * Securely overwrites and deletes a chosen file or folder (real overwrite + read-back verification).
  * Produces a certificate (JSON) with a SHA-256 fingerprint.
  * Logs in to the Secure Data Wipe server and registers the certificate, which records the
    fingerprint on the blockchain, and then deletes the certificate file from this computer.
    Works offline too: a certificate waits here until it can be uploaded.

Safety model
  * File/folder mode only. Drive roots, Windows/Program Files/ProgramData, your home folder itself
    and this agent's own folder are refused. Symbolic links / junctions inside a target are refused.
  * Mandatory dry-run scan, then a typed confirmation phrase (e.g.  WIPE 12 FILES) and a final dialog.
  * Files are deleted only after EVERY file has been overwritten and verified.
  * SSD/NVMe: overwriting files is not guaranteed physical erasure (wear levelling, TRIM, snapshots).
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import math
import os
import queue
import platform
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser
import zlib
from datetime import datetime, timezone
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, font as tkfont, ttk

APP_VERSION = "0.9.0-beta"
HEARTBEAT_SECONDS = 10
FROZEN = bool(getattr(sys, "frozen", False))                              # True in the installed Windows app
APP_DIR = Path(sys.executable if FROZEN else __file__).resolve().parent   # the program itself
RES_DIR = Path(getattr(sys, "_MEIPASS", APP_DIR))                         # files packed with it (icon)


def _data_dir() -> Path:
    """This user's private folder for the enrollment, settings and certificates. App updates never touch it."""
    if os.environ.get("SDW_DATA_DIR"):
        return Path(os.environ["SDW_DATA_DIR"]).resolve()
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "SecureDataWipe"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "SecureDataWipe"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "secure-data-wipe"


DATA_DIR = _data_dir()
CERT_DIR = DATA_DIR / "certificates"
CONFIG_FILE = DATA_DIR / "agent_config.json"
SUBMISSIONS_FILE = CERT_DIR / "submissions.json"
STATE_FILE = DATA_DIR / "agent_state.json"      # holds this computer's enrollment token (keep private)
LIST_FIELDS = ("target", "completed_at", "file_count", "total_bytes", "algorithm")    # what the Certificates page shows after the upload
DEFAULT_SERVER = "https://"
CHUNK = 1024 * 1024

# Method ids -> (label, algorithm string recorded in the certificate, passes). Must match the server.
METHODS = {
    "DOD_3PASS": ("DoD-style 3-pass (00, FF, random)", "DoD-style 3-pass overwrite", ["00", "FF", "RANDOM"]),
    "NIST_CLEAR_1PASS": ("NIST 800-88 Clear (1-pass zeros)", "NIST SP 800-88 Clear (1-pass zero overwrite)", ["00"]),
    "RANDOM_3PASS": ("Random 3-pass", "Random 3-pass overwrite", ["RANDOM", "RANDOM", "RANDOM"]),
}


# ============================================================ core: helpers
def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def human(n: float) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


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


class Cancelled(Exception):
    pass


class PartlyWiped(Exception):
    """The wipe stopped after it had started: some files may already be overwritten."""


# ============================================================ core: safety checks
def _protected_paths() -> set:
    out = set()
    if os.name == "nt":
        for k in ("SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"):
            v = os.environ.get(k)
            if v:
                out.add(Path(v).resolve())
    else:
        for d in ("/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/sbin", "/sys", "/usr", "/var",
                  "/opt", "/System", "/Library", "/Applications", "/private"):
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
        raise FileNotFoundError(f"Target does not exist: {target}")
    if _is_link_like(raw):
        raise PermissionError("The target itself is a link/junction and cannot be wiped.")
    t = raw.resolve()
    if t == Path(t.anchor):
        raise PermissionError("Drive roots cannot be selected.")
    for p in _protected_paths():
        if t == p or p in t.parents:
            raise PermissionError(f"System/program location is protected: {p}")
    home = Path.home().resolve()
    if t == home or t in home.parents:
        raise PermissionError("Your whole home folder (or a parent of it) cannot be selected. Choose a sub-folder.")
    for h in _homes():
        if t == h or t in h.parents:
            raise PermissionError(f"A user's whole home folder (or a parent of it) cannot be selected: {h}. Choose a folder inside it.")
    for own, what in ((APP_DIR.resolve(), "this app"), (DATA_DIR.resolve(), "this app's certificates and enrollment")):
        if t == own or t in own.parents or own in t.parents:
            raise PermissionError(f"That target contains or belongs to {what}. Choose a different folder.")
    return t


def _file_size(p: Path) -> int:
    """A file can have a second name in another folder (a hard link). Erasing it here would destroy it there too."""
    st = p.stat()
    if st.st_nlink > 1:
        raise PermissionError(f"This file also has another name elsewhere (hard link), so erasing it would destroy that copy too: {p}. Nothing was erased.")
    return st.st_size


def _unreadable(e):
    raise PermissionError(f"This folder cannot be read: {e.filename}. Nothing was erased.")


def scan_target(target: str):
    """Dry run. Returns (resolved_target, files[(Path,size)], dirs[Path], target_type)."""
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
                raise PermissionError(f"Link/junction inside target is not allowed: {rp / d}")
            if os.path.ismount(rp / d):
                raise PermissionError(f"Another drive or network share is mounted inside this folder: {rp / d}. Nothing was erased.")
        for f in fnames:
            fp = rp / f
            if _is_link_like(fp):
                raise PermissionError(f"Link inside target is not allowed: {fp}")
            files.append((fp, _file_size(fp)))
    return t, files, dirs, "directory"


# ============================================================ core: wiping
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
                    raise PermissionError(f"This file is in use or cannot be changed: {p} ({e.strerror or e}). Nothing was erased.")
                _writable(p)                            # it may only be marked read-only
                time.sleep(.3 * attempt)                # a virus scanner lets go again after a moment


def wipe_file(path: Path, size: int, patterns, tick, cancel: threading.Event, log) -> dict:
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
                    raise IOError(f"Short write on {path.name}")
                wh.update(block)
                pos += n
                tick(n)
            f.flush()
            os.fsync(f.fileno())
            f.seek(0)                                   # read-back verification of the whole file
            pos = 0
            while pos < size:
                if cancel.is_set():
                    raise Cancelled()
                data = f.read(min(CHUNK, size - pos))
                if not data:
                    raise IOError(f"Short read while verifying {path.name}")
                vh.update(data)
                tick(0)                                 # shows that a long check is still running
                pos += len(data)
        digest = wh.hexdigest()
        if vh.hexdigest() != digest:
            raise IOError(f"VERIFICATION FAILED for {path.name} on pass {i}")
        entry["passes"].append({"pass": i, "pattern": pat, "bytes_written": size,
                                "verification": "passed", "sha256_of_pass_data": digest})
        log(f"  {printable(path.name)}: pass {i}/{len(patterns)} ({pat}) verified")
    return entry


def destroy_file(path: Path):
    _writable(path)
    with path.open("r+b", buffering=0) as f:
        f.truncate(0)
        os.fsync(f.fileno())
    hidden = path.with_name(secrets.token_hex(12))
    path.rename(hidden)
    hidden.unlink()


def run_wipe(target, operator_id, device_id, method_id, expect_files, progress, log, cancel, command=""):
    label, algorithm, patterns = METHODS[method_id]
    t, files, dirs, ttype = scan_target(target)
    check_certificate_size(files, len(patterns))
    if expect_files is not None and len(files) != expect_files:
        raise RuntimeError("The target changed since the preview. Run the scan again. Nothing was modified.")
    total = sum(s for _, s in files)
    work = max(1, total * len(patterns))
    done = [0]
    last = [0.0]

    def tick(n):
        done[0] += n
        now = time.time()
        if now - last[0] > 0.1 or done[0] >= work:
            last[0] = now
            progress(done[0], work, "")

    check_free(files, tick, cancel)
    started = utc_now()
    entries = []
    for idx, (p, size) in enumerate(files, 1):
        log(f"[{idx}/{len(files)}] {printable(p)}")
        progress(done[0], work, printable(p.name))
        try:
            entries.append(wipe_file(p, size, patterns, tick, cancel, log))
        except OSError as e:
            raise PartlyWiped(f"Stopped at {p}: {e}. Files before it are already overwritten. Nothing was deleted and no certificate was issued.")
    log("All files overwritten and verified. Deleting...")
    for p, _ in sorted(files, key=lambda x: len(x[0].parts), reverse=True):
        try:
            tick(0)
            destroy_file(p)
        except Exception as e:
            raise PartlyWiped(f"Overwrite succeeded but deletion failed for {p}: {e}")
    for d in sorted(dirs, key=lambda x: len(x.parts), reverse=True):
        try:
            d.rmdir()
        except OSError:
            pass
    completed = utc_now()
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
        "completed_at": completed,
        "status": "SUCCESS",
        "verification": "ALL_PASSES_VERIFIED",
        "files": entries,
        "tool": {"name": "Secure Data Wipe Agent", "version": APP_VERSION},
    }
    if device_id:
        cert["device_id"] = device_id
    cert["certificate_hash"] = sha256_json(cert)
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    # Kept only until the server has it. A remote wipe's request ID is in the name, because the upload needs it.
    cert_path = CERT_DIR / f"SecureDataWipe-{cert['certificate_id']}{'@' + command if command else ''}.json"
    tmp = cert_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cert, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(cert_path)
    progress(work, work, "")
    return cert_path, cert


# ============================================================ drives (for the Connected list)
def list_drives():
    out = []
    try:
        if os.name == "nt":
            import ctypes
            import string
            mask = ctypes.windll.kernel32.GetLogicalDrives()
            sysd = os.environ.get("SystemDrive", "C:").upper()
            for i, letter in enumerate(string.ascii_uppercase):
                root = f"{letter}:\\"
                if mask & (1 << i) and ctypes.windll.kernel32.GetDriveTypeW(root) == 3:      # 3 = fixed disk
                    try:
                        u = shutil.disk_usage(root)
                        total, free = u.total, u.free
                    except OSError:
                        total = free = 0
                    out.append({"path": f"{letter}:", "label": "", "system": f"{letter}:" == sysd, "total": total, "free": free})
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


def server_url(url: str, allow_http: bool) -> str:
    """Normalise the server address. Plain HTTP exposes passwords and tokens, so it needs explicit permission."""
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ApiError(0, "Enter the server address, for example https://wipe.example.org")
    if p.scheme == "http" and not allow_http and p.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ApiError(0, "This address uses unencrypted HTTP. Use https://, or tick 'Allow unencrypted HTTP' on a closed test network.")
    return url.rstrip("/")


def sign_certificate(token: str, certificate_hash: str) -> str:
    """Proves to the server that this enrolled computer issued the certificate (same derivation in server/index.js)."""
    key = hmac.new(token.encode(), b"secure-data-wipe-certificate-v1", hashlib.sha256).hexdigest()
    return hmac.new(key.encode(), certificate_hash.encode(), hashlib.sha256).hexdigest()


class Server:
    def __init__(self):
        self.url = ""
        self.token = None
        self.user = None

    def _req(self, method, path, body=None, auth=True, timeout=30, bearer=None):
        headers = {"Content-Type": "application/json"}
        if bearer:
            headers["Authorization"] = "Bearer " + bearer
        elif auth and self.token:
            headers["Authorization"] = "Bearer " + self.token
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.url.rstrip("/") + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read().decode("utf-8")).get("error") or f"HTTP {e.code}"
            except Exception:
                msg = f"HTTP {e.code}"
            if e.code == 401 and auth and self.token and not bearer:
                msg = "Your sign-in has ended. Sign in again."
            raise ApiError(e.code, msg)
        except (OSError, ValueError, http.client.HTTPException) as e:   # also a cut-off reply, or a login page of the network instead of JSON
            raise ApiError(0, f"Cannot reach the server ({getattr(e, 'reason', e)})")

    def sign_in(self, agent, username, password):
        """Needs the computer's own token too, so it only works on an enrolled computer."""
        self.url, self.token = agent["server"], None
        d = self._req("POST", "/api/agent/login", {"username": username, "password": password}, bearer=agent["token"])
        self.token, self.user = d["token"], d["user"]
        return d

    def enroll(self, url, code, hostname, os_name, allow_http=False):
        self.url = server_url(url, allow_http)
        return self._req("POST", "/api/agent/enroll", {"code": code, "hostname": hostname, "os": os_name, "agentVersion": APP_VERSION}, auth=False)

    def heartbeat(self, bearer, drives, hostname, running=""):
        return self._req("POST", "/api/agent/heartbeat", {"drives": drives, "hostname": hostname, "agentVersion": APP_VERSION, "running": running}, auth=False, timeout=8, bearer=bearer)

    def offline(self, bearer):
        """Tell the website at once that this computer is going offline. Without it, the website notices after 30 s."""
        try:
            self._req("POST", "/api/agent/offline", {}, auth=False, timeout=3, bearer=bearer)
        except Exception:
            pass

    def cmd_accept(self, bearer, cid, code):
        return self._req("POST", f"/api/agent/commands/{cid}/accept", {"code": code}, auth=False, bearer=bearer)

    def cmd_decline(self, bearer, cid):
        return self._req("POST", f"/api/agent/commands/{cid}/decline", {}, auth=False, bearer=bearer)

    def cmd_progress(self, bearer, cid, percent, message):
        return self._req("POST", f"/api/agent/commands/{cid}/progress", {"percent": percent, "message": message}, auth=False, bearer=bearer, timeout=15)

    def cmd_cert(self, bearer, cid, cert):
        return self._req("POST", f"/api/agent/commands/{cid}/certificate", {"certificate": cert}, auth=False, bearer=bearer, timeout=300)

    def cmd_result(self, bearer, cid, status, message, skipped):
        return self._req("POST", f"/api/agent/commands/{cid}/result", {"status": status, "message": message, "skipped": skipped}, auth=False, bearer=bearer)

    def sign_out(self):
        self.token = self.user = None

    def health(self):
        return self._req("GET", "/api/health", timeout=10)

    def ingest(self, cert, device_id, agent):
        return self._req("POST", "/api/certificates/ingest", {
            "certificate": cert, "deviceId": device_id or None, "agentId": agent["agentId"],
            "signature": sign_certificate(agent["token"], cert["certificate_hash"])}, timeout=300)

    def verify(self, ref):
        return self._req("GET", "/api/verify/" + urllib.request.quote(ref, safe=""), auth=False)

    def has(self, cert):
        """True only if the server confirms that it has exactly this certificate."""
        try:
            return self.verify(cert["certificate_id"])["certificate"]["hash"] == cert["certificate_hash"]
        except (ApiError, KeyError, TypeError):
            return False


# ============================================================ local state files
def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def save_json(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)      # these files can hold the secret token
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(data, indent=2))
    tmp.replace(path)


def prepare_data_dir():
    """Create the private data folder. Older versions kept these files next to the program: move them over once."""
    DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    if FROZEN or APP_DIR == DATA_DIR:
        return
    for name in ("agent_state.json", "agent_config.json", "certificates"):
        old, new = APP_DIR / name, DATA_DIR / name
        if old.exists() and not new.exists():
            try:
                shutil.move(str(old), str(new))
            except OSError:
                pass


# ============================================================ GUI: look
THEMES = {
    "light": dict(bg="#ffffff", field="#ffffff", line="#d3d5da", ink="#15161a", muted="#63666d", hover="#f0f1f3", main="#2447e5", main_hover="#1a37bd",
                  danger="#d0342c", danger_hover="#ab2720", off="#eceded", off_ink="#9a9ca2", bad="#c02d25", ok="#0b7a75", warn="#8a5a12"),
    "dark": dict(bg="#111214", field="#17181b", line="#3a3c42", ink="#f5f5f3", muted="#a2a4a9", hover="#222327", main="#4562ee", main_hover="#5b75f5",
                 danger="#d0423a", danger_hover="#e0574f", off="#222327", off_ink="#6d6f76", bad="#ff8f86", ok="#3fb8ae", warn="#e0ad62"),
}
# Line icons on a 24 x 24 grid: lists of points, or (x, y, radius) for a circle
ICONS = {
    "folder": [[(3, 6), (3, 19), (21, 19), (21, 8), (12, 8), (10, 5), (3, 5), (3, 6)]],
    "down": [[(7, 10), (12, 15), (17, 10)]],
    "sun": [(12, 12, 4)] + [[(12 + a * 7, 12 + b * 7), (12 + a * 9.3, 12 + b * 9.3)] for a, b in
                            ((1, 0), (-1, 0), (0, 1), (0, -1), (.7, .7), (-.7, .7), (.7, -.7), (-.7, -.7))],
    "moon": [[(20, 14), (17, 15), (13.5, 14.5), (10.5, 12), (9.2, 8.5), (10, 4), (6.5, 6), (4.3, 9.5), (4.2, 13.5), (6, 17.3), (9.3, 19.7),
              (13.3, 20), (17, 18.2), (20, 14)]],
    "refresh": [[(20, 12), (19, 16), (16, 19), (12, 20), (8, 19), (5, 16), (4, 12), (5, 8), (8, 5), (12, 4), (16, 5), (19.5, 8.5)],
                [(20, 4), (20, 9), (15, 9)]],
}
DOTS, RINGS = 72, 3


def png(size, pixel):
    """A small PNG with smooth edges, drawn here so that the app needs no image files. pixel(x, y) -> (color, opacity)."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    w, h = size
    rows = bytearray()
    for y in range(h):
        rows.append(0)
        for x in range(w):
            color, alpha = pixel(x + .5, y + .5)
            rows += bytes((*color, round(255 * alpha)))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(bytes(rows))) + chunk(b"IEND", b"")


def rgb(color):
    return tuple(int(color[i:i + 2], 16) for i in (1, 3, 5))


def unit(v):
    return max(0.0, min(1.0, v))


def rounded_png(w, h, radius, fill, line=None, width=0.0, knob=None):
    """A rounded box with an optional outline. knob = (x, y, radius, color) adds a circle, for the switches."""
    fill, line = rgb(fill), rgb(line or fill)

    def pixel(x, y):
        dx, dy = abs(x - w / 2) - w / 2 + radius, abs(y - h / 2) - h / 2 + radius
        d = math.hypot(max(dx, 0), max(dy, 0)) + min(max(dx, dy), 0) - radius
        alpha, inner = unit(.5 - d), unit(.5 - d - width)
        color = [a + (b - a) * inner for a, b in zip(line, fill)]
        if knob:
            k = unit(knob[2] + .5 - math.hypot(x - knob[0], y - knob[1]))
            color = [a + (b - a) * k for a, b in zip(color, rgb(knob[3]))]
        return [round(c) for c in color], alpha
    return png((w, h), pixel)


def icon_png(name, size, color):
    k, half, color, shapes = size / 24, max(.8, size / 24 * .8), rgb(color), ICONS[name]

    def distance(x, y, a, b):
        vx, vy = b[0] - a[0], b[1] - a[1]
        t = unit(((x - a[0]) * vx + (y - a[1]) * vy) / ((vx * vx + vy * vy) or 1))
        return math.hypot(x - a[0] - t * vx, y - a[1] - t * vy)

    def pixel(x, y):
        x, y = x / k, y / k
        d = min(abs(math.hypot(x - s[0], y - s[1]) - s[2]) if isinstance(s, tuple) else min(distance(x, y, a, b) for a, b in zip(s, s[1:])) for s in shapes)
        return color, unit(half + .5 - d * k)
    return png((size, size), pixel)

def dot_png(size, x, y, radius, color, back):
    """Blended with the background here: hundreds of see-through images would be slow to draw."""
    return png((size, size), lambda px, py: ([round(v) for v in mix(back, color, unit(radius + .5 - math.hypot(px - x, py - y)))], 1))


def short(text, n):
    """Keeps the end, which names the file."""
    return text if len(text) <= n else "..." + text[3 - n:]


def mix(a, b, k):
    return tuple(p + (q - p) * k for p, q in zip(a, b))


def system_theme():
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as k:
                return "light" if winreg.QueryValueEx(k, "AppsUseLightTheme")[0] else "dark"
        except OSError:
            pass
    return "light"

def animations_on():
    """Follows Windows: Settings > Accessibility > Visual effects > Animation effects."""
    if os.name == "nt":
        try:
            import ctypes
            on = ctypes.c_int(1)
            ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(on), 0)
            return bool(on.value)
        except Exception:
            pass
    return True


# ============================================================ GUI: dialogs in the look of the app
def _dialog(title, message, buttons, entry=False):
    """Waits for an answer. buttons: (text, value, kind); the first one has the focus. Closing the window or Escape gives None."""
    app = tk._default_root
    win = tk.Toplevel(app, bg=app.c["bg"])
    win.withdraw()
    win.title(title)
    win.resizable(False, False)
    answer, text = [None], tk.StringVar(win)

    def close(value=None):
        answer[0] = value
        if os.name == "nt":
            app.attributes("-disabled", False)           # before the dialog closes, so that the app gets the focus back
        win.destroy()

    f = app.area(win, padding=app.px(28))
    f.pack(fill="both", expand=True)
    app.label(f, title, "Title", wraplength=app.px(400)).pack(anchor="w")
    app.label(f, message, "Text", wraplength=app.px(400), justify="left").pack(anchor="w", pady=(app.px(10), 0))
    row = app.area(f)
    focus = None
    if entry:
        focus = app.entry(f, text)
        focus.pack(fill="x", pady=(app.px(18), 0))
        focus.bind("<Return>", lambda e: close(text.get()))
    row.pack(anchor="e", fill="x", pady=(app.px(24), 0))
    for label, value, kind in reversed(buttons):
        done = (lambda v=value: close(text.get() if entry and v else v))
        b = app.button(row, label, done, kind)
        b.pack(side="right", padx=(app.px(8), 0))
        b.bind("<Return>", lambda e, done=done: done())
        if not entry:
            focus = b                                     # ends at the first one
    win.bind("<Escape>", lambda e: close())
    win.protocol("WM_DELETE_WINDOW", close)
    if app.winfo_viewable():
        win.transient(app)
    win.update_idletasks()
    w, h = win.winfo_reqwidth(), win.winfo_reqheight()
    win.geometry(f"+{max(0, app.winfo_rootx() + (app.winfo_width() - w) // 2)}+{max(0, app.winfo_rooty() + (app.winfo_height() - h) // 3)}")
    app.paint_titlebar(win)
    win.deiconify()
    win.lift()
    try:
        win.grab_set()
        if os.name == "nt":
            app.attributes("-disabled", True)
    except tk.TclError:
        pass                                              # the window is not visible yet: the dialog still works
    focus.focus_force()
    try:
        app.wait_window(win)
    finally:
        try:
            if os.name == "nt":
                app.attributes("-disabled", False)
        except tk.TclError:
            pass                                          # the app itself was closed
    return answer[0]


class messagebox:
    """Same calls as tkinter.messagebox."""
    @staticmethod
    def showinfo(title, message, **_):
        _dialog(title, message, [("OK", True, "Main")])

    showwarning = showerror = showinfo

    @staticmethod
    def askyesno(title, message, yes="Continue", **_):
        """The focus is on Cancel, so Enter never confirms by accident."""
        return bool(_dialog(title, message, [("Cancel", False, "Ghost"), (yes, True, "Danger")]))


class simpledialog:
    """Same call as tkinter.simpledialog."""
    @staticmethod
    def askstring(title, prompt, **_):
        return _dialog(title, prompt, [("Refuse", None, "Ghost"), ("Allow", True, "Danger")], entry=True)


class Ring:
    """The living circle behind every page. It breathes while it waits, turns red for the confirmation, and its dots go out as files are erased."""
    def __init__(self, app, canvas):
        self.app, self.cv, self.images = app, canvas, {}
        self.items = [canvas.create_image(-50, -50) for _ in range(DOTS * RINGS)]
        self.keys = [None] * len(self.items)
        self.radius, self.alpha, self.color, self.done, self.calm = 0.0, 0.0, None, 0.0, 1.0
        self.goal = dict(size=1.0, alpha=1.0, color="main", done=0.0, calm=1.0)
        self.moving, self.clock, self.last = animations_on(), 0.0, time.monotonic()

    def set(self, **goal):
        self.goal.update(goal)
        if not self.moving:                              # jumps to the end
            self.step(1.0)

    def settled(self):
        """Only the slow breathing is left to draw."""
        g = self.goal
        full = min(self.cv.winfo_width() * .46, self.cv.winfo_height() * .41) * g["size"]
        return (abs(self.radius - full) < 1 and abs(self.alpha - g["alpha"]) < .02 and abs(self.done - g["done"]) < .001
                and max(abs(a - b) for a, b in zip(self.color, rgb(self.app.c[g["color"]]))) < 3)

    def dot(self, x, y, radius, color, back):
        """An image of a dot at a third of a pixel, so that slow movement stays smooth."""
        fx, fy = int(x * 3) % 3, int(y * 3) % 3
        key = (fx, fy, round(radius * 2), color, back)
        if key not in self.images:
            if len(self.images) > 6000:
                self.images = {k: self.images[k] for k in set(self.keys) if k in self.images}
            r = key[2] / 2
            size = int(r * 2) + 3
            c = size // 2
            self.images[key] = tk.PhotoImage(master=self.cv, data=dot_png(size, c + fx / 3, c + fy / 3, r, color, back))
        return key

    def step(self, k=.13):
        app, cv, g = self.app, self.cv, self.goal
        w, h = cv.winfo_width(), cv.winfo_height()
        full = min(w * .46, h * .41)
        self.radius += (full * g["size"] - self.radius) * k
        self.alpha += (g["alpha"] - self.alpha) * k
        self.calm += (g["calm"] - self.calm) * k
        self.done = g["done"] if abs(g["done"] - self.done) < .001 or g["done"] < self.done else self.done + (g["done"] - self.done) * k
        self.color = mix(self.color or rgb(app.c["bg"]), rgb(app.c[g["color"]]), k)
        back = rgb(app.c["bg"])
        shades = [tuple(round(v / 12) * 12 for v in mix(back, self.color, self.alpha * s)) for s in (1, .68, .42, .2)]
        now = time.monotonic()
        self.clock += min(.1, now - self.last) if self.moving else 0       # goes on where it paused
        self.last, t = now, self.clock
        u, call, name = app.unit, cv.tk.call, str(cv)
        for i in range(DOTS):
            for ring in range(RINGS):
                share = i / DOTS
                a = share * math.tau - math.pi / 2 + (0 if g["done"] else (ring - 1) * t * .03)
                gone = share < self.done
                edge = max(0.0, 1 - abs(share - self.done) * 16) if 0 < self.done < 1 else 0.0
                r = self.radius - ring * 11 * u + math.sin(a * 3 + t * 1.4 + ring) * 5 * u * self.calm + edge * 10 * u
                x, y = w / 2 + math.cos(a) * r, h / 2 + math.sin(a) * r
                key = self.dot(x, y, (1.1 if gone else 2.6 - ring * .4 + edge * 1.6) * u, shades[3 if gone else ring], back)
                n = i * RINGS + ring
                item = self.items[n]
                if key != self.keys[n]:
                    call(name, "itemconfigure", item, "-image", self.images[key])
                    self.keys[n] = key
                call(name, "coords", item, int(x), int(y))


class Pages:
    """The pages of the window. A hidden page is not available yet."""
    def __init__(self, app, canvas):
        self.app, self.cv, self.info, self.current = app, canvas, {}, None

    def add(self, page, text, wide=False):
        self.info[page] = {"state": "normal", "text": text, "wide": wide, "item": self.cv.create_window(0, 0, window=page, state="hidden")}

    def tab(self, page, option=None, **changes):
        if option:
            return self.info[page][option]
        self.info[page].update(changes)
        self.app.show_nav()

    def select(self, page):
        if page is self.current or self.info[page]["state"] == "hidden":
            return
        self.current = page
        for p, info in self.info.items():
            self.cv.itemconfigure(info["item"], state="normal" if p is page else "hidden")
        self.app.show_nav()
        self.app.settle(slide=True)


# ============================================================ GUI: app
class App(tk.Tk):
    def __init__(self):
        super().__init__(className="Secure-data-wipe")
        self.withdraw()
        try:
            self.logo = tk.PhotoImage(file=str(RES_DIR / "icon.png"))
            self.iconphoto(True, self.logo)
        except tk.TclError:
            pass
        self.title(f"Secure Data Wipe v{APP_VERSION}")
        self.unit = max(1.0, self.winfo_fpixels("1i") / 96)               # screen scaling: 1.5 at 150%
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = min(self.px(980), sw - 60), min(self.px(740), sh - 100)
        self.geometry(f"{w}x{h}+{max(0, (sw - w) // 2)}+{max(0, (sh - h) // 3)}")
        self.minsize(min(self.px(780), sw - 60), min(self.px(640), sh - 100))
        self.cfg = load_json(CONFIG_FILE, {})
        self.server = Server()
        self.q = queue.Queue()
        self.scan = None            # dict with preview results
        self.cancel = threading.Event()
        self.busy = False
        self.sub = load_json(SUBMISSIONS_FILE, {})
        self.agent_state = load_json(STATE_FILE, {})
        self.online = False
        self.hb_stop = threading.Event()        # a new one for every sign-in
        self.cmd_seen = set()
        self.cmd_running = ""                   # the ID of the remote wipe that is running
        self.up_lock = threading.Lock()
        self.up_thread = None
        self.up_next = 0.0
        self.refused = set()                    # certificates that the server refused since the last sign-in
        self.auto_on = True
        self.frame_id = None
        self.closing = False                    # close as soon as the running wipe has stopped
        self.offset = 0.0                       # the page glides up from here
        self.style_ui()
        self.build()
        self.set_theme(self.mode)
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.pump()
        self.refresh_certs()
        self.show_account()
        self.deiconify()
        self.animate()

    # ---------- plumbing
    def post(self, fn, *a):
        self.q.put((fn, a))

    def pump(self):
        try:
            while True:
                fn, a = self.q.get_nowait()
                fn(*a)
        except queue.Empty:
            pass
        self.pump_id = self.after(80, self.pump)

    def log(self, text):
        self.logbox.configure(state="normal")
        self.logbox.insert("end", f"{time.strftime('%H:%M:%S')}  {text}\n")
        self.logbox.see("end")
        self.logbox.configure(state="disabled")

    # ---------- look
    def px(self, n):
        return round(n * self.unit)

    def style_ui(self):
        """One ttk theme for each of light and dark. Switching between them recolors every ttk widget."""
        have = set(tkfont.families(self))

        def first(*names):
            return next((n for n in names if n in have), None)
        sans = first("Segoe UI Variable Text", "Segoe UI", "Inter", "Ubuntu", "Noto Sans", "DejaVu Sans") or "TkDefaultFont"
        semi = first("Segoe UI Variable Text Semibold", "Segoe UI Semibold")
        show = first("Segoe UI Variable Display Semib", "Segoe UI Semibold")
        mono = first("Cascadia Mono", "Consolas", "Ubuntu Mono", "DejaVu Sans Mono") or "TkFixedFont"
        self.f = {"body": (sans, 10), "small": (sans, 9), "mono": (mono, 9), "bold": (semi, 10) if semi else (sans, 10, "bold"),
                  "title": (show, 21) if show else (sans, 21, "bold"), "huge": (show, 54) if show else (sans, 54, "bold")}
        self.img, self.icon_users, self.nav = {}, [], {}
        self.st = ttk.Style(self)
        self.use_theme(self.cfg.get("theme") if self.cfg.get("theme") in THEMES else system_theme())

    def use_theme(self, mode):
        self.mode, self.c = mode, THEMES[mode]
        if mode not in self.img:
            self.make_theme(mode, self.c)
        self.st.theme_use("sdw-" + mode)

    def make_theme(self, name, c):
        s, px, f, keep = self.st, self.px, self.f, []
        self.img[name] = keep                                              # Tk needs the images kept alive

        def box(radius, fill, line=None, width=1.0, w=None, h=None, knob=None):
            r = px(radius)
            keep.append(tk.PhotoImage(master=self, data=rounded_png(w or 2 * r + 24, h or 2 * r + 24, r, fill, line, width * self.unit if line else 0, knob)))
            return keep[-1]

        def face(style, kind, radius, normal, *states, inside="Button"):
            s.element_create(style + ".face", "image", normal, *states, border=px(radius) + 1, padding=0, sticky="nswe")
            part = "Entry.textarea" if inside == "Entry" else inside + ".label"
            s.layout(f"{style}.{kind}", [(style + ".face", {"sticky": "nswe", "children": [(inside + ".padding", {"sticky": "nswe", "children": [
                (part, {"sticky": "nswe"})]})]})])

        s.theme_create("sdw-" + name, parent="clam")
        s.theme_use("sdw-" + name)
        s.configure(".", font=f["body"], background=c["bg"], foreground=c["ink"], borderwidth=0, focuscolor=c["bg"], troughcolor=c["bg"],
                    selectbackground=c["main"], selectforeground="#ffffff", insertcolor=c["ink"], insertwidth=px(1))
        for kind, font, ink in (("Muted", "small", "muted"), ("Text", "body", "muted"), ("Bold", "bold", "ink"), ("Title", "title", "ink"), ("Huge", "huge", "ink"),
                                ("Ok", "body", "ok"), ("Bad", "body", "bad"), ("Online", "small", "ok")):
            s.configure(kind + ".TLabel", foreground=c[ink], font=f[font])
        s.configure("Hint.TLabel", background=c["field"], foreground=c["muted"])
        for kind, fill, hover in (("Main", c["main"], c["main_hover"]), ("Danger", c["danger"], c["danger_hover"])):
            face(kind, "TButton", 11, box(11, fill), ("disabled", box(11, c["off"])), ("focus", box(11, hover, c["ink"], 2)), ("active", box(11, hover)))
            s.configure(kind + ".TButton", foreground="#ffffff", font=f["bold"], anchor="center", padding=(px(20), px(9)))
            s.map(kind + ".TButton", foreground=[("disabled", c["off_ink"])])
        for style, kind, inside in (("Ghost", "TButton", "Button"), ("Pick", "TMenubutton", "Menubutton")):
            face(style, kind, 11, box(11, c["bg"]), ("disabled", box(11, c["bg"])), ("focus", box(11, c["hover"], c["main"], 2)), ("active", box(11, c["hover"])), inside=inside)
            s.configure(f"{style}.{kind}", foreground=c["muted"], anchor="center", padding=(px(12), px(9)))
            s.map(f"{style}.{kind}", foreground=[("disabled", c["off_ink"]), ("active", c["ink"])])
        s.configure("Here.Ghost.TButton", foreground=c["ink"], font=f["bold"])
        face("Field", "TEntry", 11, box(11, c["field"], c["line"]), ("focus", box(11, c["field"], c["main"], 1.5)), inside="Entry")
        s.configure("Field.TEntry", fieldbackground=c["field"], padding=(px(12), px(9)))
        s.map("TEntry", fieldbackground=[], foreground=[("disabled", c["off_ink"])])
        w, h = px(32), px(18)
        r = h / 2
        s.element_create("Switch.box", "image", box(9, c["line"], w=w, h=h, knob=(r, r, r - px(3), "#ffffff")),
                         ("selected", box(9, c["main"], w=w, h=h, knob=(w - r, r, r - px(3), "#ffffff"))), sticky="")
        s.layout("TCheckbutton", [("Checkbutton.padding", {"sticky": "nswe", "children": [
            ("Switch.box", {"side": "left", "sticky": ""}), ("Checkbutton.label", {"side": "left", "sticky": "nswe"})]})])
        s.configure("TCheckbutton", foreground=c["muted"], font=f["small"], padding=px(2))
        s.map("TCheckbutton", background=[], foreground=[("focus", c["ink"])])
        s.element_create("Thumb", "image", box(3, c["line"], w=px(6), h=px(6) + 24), ("active", box(3, c["muted"], w=px(6), h=px(6) + 24)), border=(0, px(3)), sticky="ns")
        s.layout("Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {"sticky": "ns", "children": [("Thumb", {"expand": 1, "sticky": "ns"})]})])
        s.configure("Vertical.TScrollbar", background=c["bg"], bordercolor=c["bg"], lightcolor=c["bg"], darkcolor=c["bg"])
        s.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        s.configure("Treeview", rowheight=px(34), background=c["bg"], fieldbackground=c["bg"], foreground=c["ink"])
        s.configure("Small.Treeview", rowheight=px(24), font=f["small"], foreground=c["muted"])
        s.map("Treeview", background=[("selected", c["hover"])], foreground=[])
        s.layout("Treeview.Heading", [("Treeheading.padding", {"sticky": "nswe", "children": [("Treeheading.text", {"sticky": "we"})]})])
        s.configure("Treeview.Heading", background=c["bg"], foreground=c["muted"], font=f["small"], padding=(px(4), px(6)))

    def set_theme(self, mode):
        self.use_theme(mode)
        c = self.c
        self.configure(bg=c["bg"])
        self.cv.configure(bg=c["bg"])
        self.logbox.configure(bg=c["bg"], fg=c["muted"], selectbackground=c["main"], selectforeground="#ffffff")
        self.menu.configure(bg=c["bg"], fg=c["ink"], activebackground=c["hover"], activeforeground=c["ink"], selectcolor=c["main"])
        self.ctree.tag_configure("ok", foreground=c["ink"])
        self.ctree.tag_configure("pending", foreground=c["warn"])
        for widget, icon in self.icon_users:
            self.set_icon(widget, icon)
        self.set_icon(self.theme_btn, "sun" if mode == "dark" else "moon")
        self.set_status()
        self.paint_titlebar(self)

    def toggle_theme(self):
        self.set_theme("light" if self.mode == "dark" else "dark")
        self.cfg["theme"] = self.mode
        try:
            save_json(CONFIG_FILE, self.cfg)
        except OSError:
            pass

    def paint_titlebar(self, win):
        """Windows 11: the title bar gets the color of the window. Older versions ignore it."""
        if os.name != "nt":
            return
        try:
            import ctypes
            win.update_idletasks()
            hwnd = ctypes.c_void_p(int(win.wm_frame(), 16))
            r, g, b = rgb(self.c["bg"])
            for attribute, value in ((20, int(self.mode == "dark")), (35, r | g << 8 | b << 16)):
                ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attribute, ctypes.byref(ctypes.c_int(value)), 4)
        except Exception:
            pass

    def set_icon(self, widget, icon):
        key = (self.mode, icon)
        if key not in self.img:
            self.img[key] = tk.PhotoImage(master=self, data=icon_png(icon, self.px(18), self.c["muted"]))
        widget.configure(image=self.img[key])

    def area(self, parent, **kw):
        return ttk.Frame(parent, **kw)

    def label(self, parent, text="", kind="Text", **kw):
        return ttk.Label(parent, text=text, style=kind + ".TLabel", **kw)

    def button(self, parent, text, command, kind="Ghost", icon=None, **kw):
        b = ttk.Button(parent, text=text, command=command, style=kind + ".TButton", **kw)
        if icon:
            b.configure(compound="image")
            self.icon_users.append((b, icon))
        return b

    def entry(self, parent, variable, hint="", **kw):
        """A text field. The hint shows while it is empty."""
        e = ttk.Entry(parent, textvariable=variable, font=self.f["body"], style="Field.TEntry", **kw)
        if hint:
            e.hint = ttk.Label(e, text=hint, style="Hint.TLabel", cursor="xterm")
            e.hint.bind("<Button-1>", lambda ev: e.focus_set())

            def show(*_):
                e.hint.place_forget() if variable.get() else e.hint.place(x=self.px(13), rely=.5, anchor="w")
            variable.trace_add("write", show)
            show()
        return e

    def switch(self, parent, text, variable):
        return ttk.Checkbutton(parent, text="  " + text, variable=variable)

    def scrolled(self, parent, widget):
        """Puts widget in parent with a scrollbar that hides when everything fits."""
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(0, weight=1)
        sb = ttk.Scrollbar(parent, orient="vertical", command=widget.yview)

        def moved(a, b):
            sb.set(a, b)
            sb.grid_remove() if float(a) <= 0 and float(b) >= 1 else sb.grid()
        widget.configure(yscrollcommand=moved)
        widget.grid(row=0, column=0, sticky="nsew")
        sb.grid(row=0, column=1, sticky="ns", padx=(self.px(6), 0))

    # ---------- movement
    def animate(self):
        """Quick while something changes, calm while the circle only breathes, and still when nobody can see it."""
        began, ring = time.monotonic(), self.ring
        front = self.focus_displayof() is not None
        wait = 200
        if self.winfo_viewable() and ring.moving:
            rest = not self.offset and ring.color and ring.settled()
            if not rest or (front or self.busy) and ring.goal["size"] < 2:
                ring.step()
                wait = 42 if rest else 24
            if self.offset:
                self.offset = 0 if self.offset < 1 else self.offset * .66
                self.settle()
            self.update_idletasks()                      # draws it now, so that the pause below is real and clicks never wait
        self.took = (time.monotonic() - began) * 1000
        self.frame_id = self.after(max(10, int(wait - self.took)), self.animate)

    def settle(self, slide=False):
        """Places the open page and tells the circle what to show."""
        page = self.nb.current
        if not page:
            return
        if slide:
            self.offset = float(self.px(26)) if self.ring.moving else 0.0
            if self.frame_id:                            # start now, not at the next picture
                self.after_cancel(self.frame_id)
                self.frame_id = self.after(10, self.animate)
        w, h, info = self.cv.winfo_width(), self.cv.winfo_height(), self.nb.info[page]
        self.cv.coords(info["item"], w // 2, h // 2 + round(self.offset))
        if info["wide"]:
            self.cv.itemconfigure(info["item"], width=w - self.px(72), height=h - self.px(124))
        calm = "main" if self.online else "muted"
        if info["wide"]:
            look = dict(size=2.2, alpha=.3, color=calm, done=0.0, calm=1.0)
        elif page is self.tab_account:
            look = dict(size=1.0, alpha=1.0 if self.online else .45, color=calm, done=0.0, calm=1.0)
        else:
            look = {"pick": dict(size=1.0, alpha=1.0, color=calm, done=0.0, calm=1.0), "ask": dict(size=1.0, alpha=1.0, color="danger", done=0.0, calm=.25),
                    "run": dict(size=1.0, alpha=1.0, color="main", done=self.progress, calm=.6), "done": dict(size=1.0, alpha=1.0, color="ok", done=0.0, calm=1.0),
                    "fail": dict(size=1.0, alpha=.5, color="danger", done=0.0, calm=.25)}[self.stage]
        self.ring.set(**look)

    def show_stage(self, name):
        """The steps of a wipe: pick, ask, run, then done or fail."""
        if name == self.stage:
            return
        if self.stage:
            self.stages[self.stage].pack_forget()
        self.stage = name
        self.stages[name].pack()
        self.settle(slide=self.nb.current is self.tab_wipe)

    # ---------- layout
    def build(self):
        px = self.px
        self.cv = tk.Canvas(self, highlightthickness=0, borderwidth=0)
        self.cv.pack(fill="both", expand=True)
        self.ring = Ring(self, self.cv)
        self.stage, self.stages, self.progress = None, {}, 0.0
        self.nb = Pages(self, self.cv)
        self.top = self.area(self.cv)
        self.low = self.area(self.cv)
        bars = [self.cv.create_window(0, 0, window=self.top, anchor="ne"), self.cv.create_window(0, 0, window=self.low, anchor="se")]
        self.pill = self.label(self.cv, "", "Muted", compound="left", cursor="hand2")
        self.pill.bind("<Button-1>", lambda e: self.nb.select(self.tab_account))
        bars.append(self.cv.create_window(0, 0, window=self.pill, anchor="sw"))
        self.theme_btn = self.button(self.low, "", self.toggle_theme, compound="image")
        self.theme_btn.pack()
        self.tab_wipe, self.tab_certs, self.tab_log, self.tab_account = (self.area(self.cv) for _ in range(4))
        for page, text, wide in ((self.tab_wipe, "Erase", False), (self.tab_certs, "Certificates", True), (self.tab_log, "Activity", True), (self.tab_account, "Sign in", False)):
            self.nav[page] = self.button(self.top, text, lambda p=page: self.nb.select(p))
        for page, text, wide in ((self.tab_wipe, "Erase", False), (self.tab_certs, "Certificates", True), (self.tab_log, "Activity", True), (self.tab_account, "Sign in", False)):
            self.nb.add(page, text, wide)
        self.build_wipe()
        self.build_certs()
        self.build_log()
        self.build_account()

        def resized(e):
            self.cv.coords(bars[0], e.width - px(16), px(12))
            self.cv.coords(bars[1], e.width - px(16), e.height - px(12))
            self.cv.coords(bars[2], px(24), e.height - px(20))
            self.settle()
        self.cv.bind("<Configure>", resized)

    def show_nav(self):
        """The pages at the top right, without the ones that are not available yet."""
        for page, b in self.nav.items():
            info = self.nb.info.get(page)
            b.pack_forget()
            if info and info["state"] != "hidden":
                b.configure(text=info["text"], style="Here.Ghost.TButton" if page is self.nb.current else "Ghost.TButton")
                b.pack(side="left")

    def build_wipe(self):
        px = self.px
        self.target = tk.StringVar()
        self.operator = tk.StringVar(value=self.cfg.get("operator", ""))
        self.device = tk.StringVar()
        self.method = tk.StringVar(value=METHODS["DOD_3PASS"][0])
        self.auto = tk.BooleanVar(value=True)
        self.auto.trace_add("write", lambda *a: setattr(self, "auto_on", self.auto.get()))   # other threads may not ask Tk
        self.confirm = tk.StringVar()

        # choose
        f = self.stages["pick"] = self.area(self.tab_wipe)
        self.label(f, "What should be erased?", "Title").pack(pady=(0, px(18)))
        row = self.area(f)
        row.pack()
        self.scan_btn = self.button(row, "Choose folder", self.pick_folder, "Main")
        self.scan_btn.pack(side="left")
        self.button(row, "File", self.pick_file).pack(side="left", padx=(px(4), 0))
        e = self.entry(f, self.target, "or type a path and press Enter", width=36)
        e.pack(pady=(px(14), px(6)))
        e.bind("<Return>", lambda ev: self.do_scan())
        self.target.trace_add("write", lambda *a: self.reset_scan())
        m = ttk.Menubutton(f, textvariable=self.method, style="Pick.TMenubutton", compound="right")
        self.menu = tk.Menu(m, tearoff=False, relief="flat", font=self.f["body"])
        for label, _, _ in METHODS.values():
            self.menu.add_radiobutton(label=label, value=label, variable=self.method)
        m.configure(menu=self.menu)
        m.pack()
        self.icon_users.append((m, "down"))
        self.switch(f, "Upload the certificate", self.auto).pack(pady=(px(6), 0))

        # preview and confirmation
        f = self.stages["ask"] = self.area(self.tab_wipe)
        self.ask_lbl = self.label(f, "", "Title")
        self.ask_lbl.pack()
        self.target_lbl = self.label(f, "", "Text", wraplength=px(330), justify="center")
        self.target_lbl.pack(pady=(px(4), px(8)))
        wrap = self.area(f)
        wrap.pack()
        self.tree = ttk.Treeview(wrap, columns=("file", "size"), show="", height=4, selectmode="none", style="Small.Treeview")
        self.tree.column("file", width=px(250), anchor="w")
        self.tree.column("size", width=px(80), anchor="e", stretch=False)
        self.scrolled(wrap, self.tree)
        g = self.area(f)
        g.pack(pady=(px(10), 0))
        self.label(g, "Operator ID", "Muted").grid(row=0, column=0, sticky="w", pady=(0, px(3)))
        self.phrase_lbl = self.label(g, "", "Muted")
        self.phrase_lbl.grid(row=0, column=1, sticky="w", padx=(px(8), 0), pady=(0, px(3)))
        self.entry(g, self.operator, width=11).grid(row=1, column=0)
        self.confirm_entry = self.entry(g, self.confirm, width=21)
        self.confirm_entry.grid(row=1, column=1, padx=(px(8), 0))
        self.confirm_entry.bind("<Return>", lambda ev: self.go.invoke())
        row = self.area(f)
        row.pack(pady=(px(12), 0))
        self.go = self.button(row, "Erase", self.start_wipe, "Danger", state="disabled")
        self.go.pack(side="left")
        self.button(row, "Cancel", self.reset_scan).pack(side="left", padx=(px(4), 0))
        self.confirm.trace_add("write", lambda *a: self.update_start())
        self.operator.trace_add("write", lambda *a: self.update_start())

        # progress
        f = self.stages["run"] = self.area(self.tab_wipe)
        self.pct = self.label(f, "0%", "Huge")
        self.pct.pack()
        self.detail = self.label(f, "", "Text", justify="center", anchor="center", width=44)
        self.detail.pack(pady=(0, px(12)))
        self.cancel_btn = self.button(f, "Cancel", self.stop_wipe, state="disabled")
        self.cancel_btn.pack()

        # result
        for name, title in (("done", "Erased"), ("fail", "Not finished")):
            f = self.stages[name] = self.area(self.tab_wipe)
            self.label(f, title, "Title").pack()
            text = self.label(f, "", "Text" if name == "done" else "Bad", wraplength=px(330), justify="center")
            text.pack(pady=(px(8), px(18)))
            if name == "done":
                self.result = text
                self.button(f, "Erase more", self.reset_scan, "Main").pack()
                self.server_btn = self.button(f, "View on server", lambda: webbrowser.open(self.cert_url))
                self.server_btn.pack(pady=(px(6), 0))
                self.button(f, "View certificate", self.show_certificate).pack()
            else:
                self.problem = text
                self.button(f, "Back", self.reset_scan, "Main").pack()
        self.show_stage("pick")

    def stop_wipe(self):
        self.cancel.set()
        self.cancel_btn.config(state="disabled")
        self.detail.config(text="Stopping...")

    def heading(self, page, text):
        """The title row of a wide page. Returns it for the buttons."""
        page.columnconfigure(0, weight=1)
        page.rowconfigure(1, weight=1)
        bar = self.area(page)
        bar.grid(row=0, column=0, sticky="ew", pady=(0, self.px(14)))
        self.label(bar, text, "Title").pack(side="left")
        body = self.area(page)
        body.grid(row=1, column=0, sticky="nsew")
        return bar, body

    def build_certs(self):
        px = self.px
        bar, f = self.heading(self.tab_certs, "Certificates")
        self.button(bar, "Upload all", self.submit_pending, "Main").pack(side="right", padx=(px(6), 0))
        self.up_btn = self.button(bar, "Upload", self.submit_selected, state="disabled")
        self.up_btn.pack(side="right")
        self.check_btn = self.button(bar, "Verify", self.verify_selected, state="disabled")
        self.check_btn.pack(side="right")
        self.button(bar, "", self.refresh_certs, icon="refresh").pack(side="right")
        self.button(bar, "", lambda: self.open_path(CERT_DIR), icon="folder").pack(side="right")
        cols = ("target", "date", "files", "size", "gap", "method", "status")
        self.ctree = ttk.Treeview(f, columns=cols, show="headings", selectmode="extended")
        for c_, text, w, anc in (("target", "Target", 170, "w"), ("date", "Completed", 128, "w"), ("files", "Files", 48, "e"), ("size", "Size", 72, "e"),
                                 ("gap", "", 20, "w"), ("method", "Method", 160, "w"), ("status", "Status", 130, "w")):
            self.ctree.heading(c_, text=text, anchor=anc)
            self.ctree.column(c_, width=px(w), minwidth=px(20), anchor=anc, stretch=(c_ == "target"))
        self.scrolled(f, self.ctree)
        self.ctree.bind("<<TreeviewSelect>>", lambda e: [b.config(state="normal" if self.ctree.selection() else "disabled") for b in (self.up_btn, self.check_btn)])
        self.no_certs = self.label(f, "No certificates yet. Each finished wipe adds one here.")

    def build_log(self):
        _, f = self.heading(self.tab_log, "Activity")
        self.logbox = tk.Text(f, wrap="word", state="disabled", font=self.f["mono"], relief="flat", borderwidth=0, highlightthickness=0, height=5, width=10,
                              spacing1=self.px(3), spacing3=self.px(3))
        self.scrolled(f, self.logbox)
        self.log(f"Agent v{APP_VERSION} ready. Certificates that are not uploaded yet: {CERT_DIR}")

    def build_account(self):
        """Not enrolled: only the enrollment form. Enrolled: only the sign-in form, or the account once signed in."""
        px, t = self.px, self.tab_account
        self.url = tk.StringVar(value=self.cfg.get("server", DEFAULT_SERVER))
        self.code = tk.StringVar()
        self.user = tk.StringVar(value=self.cfg.get("username", ""))
        self.pw = tk.StringVar()
        self.allow_http = tk.BooleanVar(value=bool(self.cfg.get("allow_http", False)))

        def field(f, text, variable, enter, **kw):
            self.label(f, text, "Muted").pack(anchor="w", pady=(0, px(3)))
            e = self.entry(f, variable, width=34, **kw)
            e.pack(pady=(0, px(10)))
            e.bind("<Return>", lambda ev: enter())
            return e

        f = self.enroll_card = self.area(t)
        f.grid(row=0, column=0)
        self.label(f, "Enroll this computer", "Title").pack(pady=(0, px(6)))
        self.label(f, "An Admin adds it on the website under Devices and gets a one-time code.", wraplength=px(290), justify="center").pack(pady=(0, px(14)))
        field(f, "Server address", self.url, self.do_enroll)
        field(f, "Enrollment code", self.code, self.do_enroll)
        self.enroll_btn = self.button(f, "Enroll", self.do_enroll, "Main")
        self.enroll_btn.pack(pady=(px(4), 0))
        self.enr_lbl = self.label(f, wraplength=px(290), justify="center")
        self.enr_lbl.pack(pady=px(6))
        self.switch(f, "Allow unencrypted HTTP", self.allow_http).pack()
        self.label(f, "Closed test networks only: passwords can be read.", "Muted").pack(pady=(px(2), 0))

        f = self.signin_card = self.area(t)
        f.grid(row=1, column=0)
        self.account_title = self.label(f, "", "Title")
        self.account_title.pack(pady=(0, px(6)))
        self.pc_lbl = self.label(f, wraplength=px(300), justify="center")
        self.pc_lbl.pack(pady=(0, px(16)))
        body = self.area(f)
        body.pack()
        self.signin_form = self.area(body)
        self.signin_form.grid(row=0, column=0)
        self.user_entry = field(self.signin_form, "Username", self.user, self.do_sign_in)
        self.pw_entry = field(self.signin_form, "Password (never saved)", self.pw, self.do_sign_in, show="\u2022")
        self.in_btn = self.button(self.signin_form, "Sign in", self.do_sign_in, "Main")
        self.in_btn.pack(pady=(px(4), 0))
        self.out_btn = self.button(body, "Sign out", self.do_sign_out, "Main")
        self.out_btn.grid(row=1, column=0)
        self.conn_lbl = self.label(f, wraplength=px(300), justify="center")
        self.conn_lbl.pack(pady=px(10))
        row = self.area(f)
        row.pack()
        self.button(row, "Open website", lambda: webbrowser.open(self.agent_state.get("server", ""))).pack(side="left")
        self.forget_btn = self.button(row, "Forget enrollment", self.forget_enroll)
        self.forget_btn.pack(side="left")

    def say(self, label, text, kind="Text"):
        label.config(text=text, style=kind + ".TLabel")

    # ---------- actions: target / scan
    def pick_folder(self):
        p = filedialog.askdirectory(title="Select folder to securely wipe")
        if p:
            self.target.set(os.path.normpath(p))
            self.do_scan()

    def pick_file(self):
        p = filedialog.askopenfilename(title="Select file to securely wipe")
        if p:
            self.target.set(os.path.normpath(p))
            self.do_scan()

    def reset_scan(self):
        self.scan = None
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.scan_btn.config(text="Choose folder", state="normal")
        self.confirm.set("")
        self.update_start()
        if not self.busy:
            self.show_stage("pick")

    def do_scan(self):
        target = self.target.get().strip()
        if not target:
            return messagebox.showwarning("Select a target", "Choose a folder or file first.")
        self.scan_btn.config(text="Scanning...", state="disabled")
        threading.Thread(target=self._scan_worker, args=(target,), daemon=True).start()

    def _scan_worker(self, target):
        try:
            t, files, dirs, ttype = scan_target(target)
            self.post(self.scan_done, {"target": str(t), "files": files, "type": ttype, "total": sum(s for _, s in files)})
        except Exception as e:
            self.post(self.scan_failed, str(e))

    def scan_failed(self, msg):
        self.reset_scan()
        messagebox.showerror("Target not allowed", msg)

    def scan_done(self, s):
        self.scan = s
        for i in self.tree.get_children():
            self.tree.delete(i)
        root = Path(s["target"])
        for p, size in s["files"][:500]:
            try:
                name = str(p.relative_to(root)) if s["type"] == "directory" else p.name
            except ValueError:
                name = str(p)
            self.tree.insert("", "end", values=(printable(name), human(size)))
        extra = len(s["files"]) - 500
        if extra > 0:
            self.tree.insert("", "end", values=(f"... and {extra} more files", ""))
        n = len(s["files"])
        s["phrase"] = f"WIPE {n} {'FILE' if n == 1 else 'FILES'}"
        self.scan_btn.config(text="Choose folder", state="normal")
        self.ask_lbl.config(text=f"Erase {n} {'file' if n == 1 else 'files'}?")
        self.target_lbl.config(text=f"{short(printable(s['target']), 80)}\n{human(s['total'])}")
        self.phrase_lbl.config(text=f"Type {s['phrase']}")
        self.confirm.set("")
        self.update_start()
        if not self.busy:
            self.show_stage("ask")
            self.confirm_entry.focus_set()

    def update_start(self):
        ok = (self.scan and not self.busy and self.confirm.get().strip() == self.scan["phrase"] and self.operator.get().strip())
        self.go.config(state="normal" if ok else "disabled")

    # ---------- actions: wipe
    def start_wipe(self):
        s = self.scan
        if not s:
            return
        op = self.operator.get().strip()
        if not op:
            return messagebox.showerror("Operator required", "Enter an Operator ID.")
        n = len(s["files"])
        if not messagebox.askyesno(f"Erase {n} {'file' if n == 1 else 'files'} permanently?",
                                   f"{human(s['total'])} in:\n{s['target']}\n\nThis cannot be undone.", yes="Erase"):
            return
        if self.busy or self.scan is not s:              # something else started, or the target changed, while the question was open
            return
        method_id = next(k for k, v in METHODS.items() if v[0] == self.method.get())
        device = self.device.get()
        self.cfg["operator"] = op
        self.save_cfg()
        self.busy = True
        self.cancel.clear()
        self.update_start()
        self.start_progress("Starting...")
        self.log(f"Starting wipe of {s['target']} ({METHODS[method_id][0]})")
        threading.Thread(target=self._wipe_worker, args=(s["target"], op, device, method_id, len(s["files"]), self.auto.get()), daemon=True).start()

    def _wipe_worker(self, target, op, device, method_id, expect, auto):
        try:
            path, cert = run_wipe(target, op, device, method_id, expect,
                                  lambda d, t, n: self.post(self.on_progress, d, t, n),
                                  lambda s: self.post(self.log, s), self.cancel)
            self.post(self.log, f"SUCCESS. Certificate saved: {path}")
            self.post(self.log, f"Certificate SHA-256: {cert['certificate_hash']}")
            msg = None
            if auto and self.server.token:
                self.post(self.log, "Uploading certificate to the server...")
                msg = self.submit_one(path, cert)
            elif auto:
                msg = "Not signed in: the certificate waits on this computer and is uploaded when you sign in."
            self.post(self.wipe_ok, path, cert, msg)
        except Cancelled:
            self.post(self.wipe_fail, "Cancelled. Files already processed were overwritten (not recoverable); nothing was deleted and no certificate was issued.")
        except Exception as e:
            self.post(self.wipe_fail, str(e))

    def on_progress(self, done, work, name):
        pct = min(100.0, done * 100.0 / work) if work else 100.0
        self.progress = pct / 100
        self.pct.config(text=f"{pct:.0f}%")
        if not self.cancel.is_set():
            self.detail.config(text=f"{human(done)} of {human(work)}\n{short(name or '', 44)}")
        self.settle()

    def start_progress(self, text):
        self.progress = 0.0
        self.pct.config(text="0%")
        self.detail.config(text=text)
        self.cancel_btn.config(state="normal")
        self.show_stage("run")
        self.nb.select(self.tab_wipe)

    def finish_ui(self):
        self.busy = False
        self.cancel_btn.config(state="disabled")
        self.reset_scan()
        self.refresh_certs()

    def wipe_ok(self, path, cert, msg):
        self.finish_ui()
        self.target.set("")
        n = cert["file_count"]
        self.result.config(text=f"{n} {'file' if n == 1 else 'files'}, {human(cert['total_bytes'])}, overwritten and checked.\n{msg or 'Certificate saved on this computer.'}")
        self.cert_item = cert["certificate_id"]
        self.cert_url = f"{self.server.url}/#verify={cert['certificate_id']}"
        self.server_btn.config(state="normal" if self.server.token else "disabled")
        self.show_result("done")

    def wipe_fail(self, msg):
        self.log("FAILED: " + msg)
        self.finish_ui()
        self.problem.config(text=msg)
        self.show_result("fail")

    def show_certificate(self):
        """Opens the Certificates page with the certificate of this wipe selected."""
        self.nb.select(self.tab_certs)
        if self.ctree.exists(self.cert_item):
            self.ctree.selection_set(self.cert_item)
            self.ctree.see(self.cert_item)

    def show_result(self, stage):
        self.show_stage(stage)
        self.nb.select(self.tab_wipe)
        self.bell()

    # ---------- enroll, sign in, submit
    def save_cfg(self):
        self.cfg.update({"server": self.url.get().strip(), "username": self.user.get().strip(), "allow_http": bool(self.allow_http.get())})
        try:
            save_json(CONFIG_FILE, self.cfg)
        except OSError:
            pass

    def show_account(self):
        """Shows what fits the state of this computer: not enrolled, signed out or signed in."""
        st, signed_in = self.agent_state, bool(self.server.token)
        enrolled = bool(st.get("token"))
        self.online = self.online and signed_in
        for tab in (self.tab_wipe, self.tab_certs, self.tab_log):
            self.nb.tab(tab, state="normal" if enrolled else "hidden")
        self.nb.tab(self.tab_account, text="Account" if signed_in else "Sign in" if enrolled else "Enroll")
        if enrolled:
            self.enroll_card.grid_remove()
            self.signin_card.grid()
        else:
            self.signin_card.grid_remove()
            self.enroll_card.grid()
        self.device.set(st.get("deviceId") or "")
        self.pc_lbl.config(text=f"{st.get('deviceId') or st.get('agentId')} on {st.get('server')}")
        self.account_title.config(text="You are signed in" if signed_in else "Sign in")
        self.signin_form.grid_remove() if signed_in else self.signin_form.grid()
        self.out_btn.grid() if signed_in else self.out_btn.grid_remove()
        for w in (self.user_entry, self.pw_entry, self.in_btn, self.forget_btn):
            w.config(state="disabled" if signed_in else "normal")
        self.out_btn.config(state="normal" if signed_in else "disabled")
        self.set_status()
        if not signed_in:
            self.nb.select(self.tab_account)
            (self.pw_entry if self.user.get() else self.user_entry).focus_set()

    def set_status(self):
        """The one status of this computer. The website shows the same."""
        if self.online:
            self.pill.config(text=f"Online: {self.server.user['username']}", style="Online.TLabel")
        else:
            self.pill.config(text="Offline", style="Muted.TLabel")
        r = self.px(4)
        self.light = tk.PhotoImage(master=self, data=rounded_png(r * 4, r * 2, r, self.c["bg"], knob=(r, r, r - .5, self.c["ok" if self.online else "off_ink"])))
        self.pill.config(image=self.light)
        self.settle()

    def do_sign_in(self):
        user, pw, agent = self.user.get().strip(), self.pw.get(), dict(self.agent_state)
        if not user or not pw:
            return messagebox.showwarning("Sign in", "Enter your username and password.")
        if str(self.in_btn["state"]) == "disabled":
            return
        self.say(self.conn_lbl, "Signing in...")
        self.in_btn.config(state="disabled")
        self.forget_btn.config(state="disabled")

        def work():
            srv = Server()
            try:
                r = srv.sign_in(agent, user, pw)
            except ApiError as e:
                self.post(self.agent_revoked) if e.status == 401 else self.post(self.sign_in_failed, str(e))
                return
            except Exception as e:
                self.post(self.sign_in_failed, str(e))
                return
            self.post(self.signed_in, srv, r)
            try:
                chain = srv.health().get("blockchain", {})
                self.post(self.log, "Blockchain: " + (f"online, block {chain.get('block')}" if chain.get("reachable") else "offline"))
            except Exception:
                pass
        threading.Thread(target=work, daemon=True).start()

    def signed_in(self, srv, r):
        self.server, self.online = srv, True
        self.refused.clear()
        self.up_next = 0.0
        self.pw.set("")
        if r.get("deviceId") != self.agent_state.get("deviceId"):
            self.agent_state["deviceId"] = r.get("deviceId")
            self.save_state()
        self.operator.set(r["user"]["username"])
        self.say(self.conn_lbl, f"Signed in as {r['user']['name']} ({r['user']['role']}). You stay signed in for up to 8 hours, or until you close the app.", "Ok")
        self.log(f"Signed in as {r['user']['username']}")
        self.save_cfg()
        self.show_account()
        self.nb.select(self.tab_wipe)
        self.start_heartbeat()

    def sign_in_failed(self, msg):
        self.say(self.conn_lbl, msg, "Bad")
        self.show_account()

    def do_sign_out(self):
        if self.busy:
            return messagebox.showinfo("Wipe running", "Wait until the wipe has finished, or cancel it, before you sign out.")
        self.say_offline()
        self.session_ended("Signed out.", self.hb_stop)

    def session_ended(self, msg, stop):
        if stop is not self.hb_stop:                     # an older sign-in
            return
        stop.set()
        self.server.sign_out()
        self.log(msg)
        self.say(self.conn_lbl, msg)
        self.show_account()

    def submit_one(self, path: Path, cert: dict | None = None) -> str:
        """Runs in a worker thread. Returns a human-readable result and records it."""
        with self.up_lock:                               # one at a time: the automatic upload may want the same file
            cert = cert or load_json(path, None)
            if not path.exists():
                st = self.sub.get((cert or {}).get("certificate_id"), {}).get("status", "registered")
                return f"Registered on server - blockchain status: {st}."
            if not cert:
                return "Could not read certificate file."
            agent = dict(self.agent_state)
            if not agent.get("token"):
                return "Not uploaded: enroll this computer first, then submit it from the Certificates page."
            command, srv = path.stem.partition("@")[2], self._srv()
            try:
                if command:                              # from a remote wipe
                    status = "anchored" if srv.cmd_cert(agent["token"], command, cert).get("anchored") else "pending"
                else:
                    status = self.server.ingest(cert, cert.get("device_id") or agent.get("deviceId"), agent).get("anchor_status", "registered")
            except ApiError as e:
                refused = e.status in (400, 403, 404, 409, 413, 422)
                if not refused or not srv.has(cert):     # it may have it already, for example from an earlier enrollment
                    if refused:
                        self.refused.add(path)
                    return f"Upload failed: {e}"
                status = self.sub.get(cert["certificate_id"], {}).get("status", "registered")
            except Exception as e:
                return f"Upload failed: {e}"
            # The server has it now. Keep only a line for the list, without the names of the erased files.
            self.sub[cert["certificate_id"]] = {"status": status, "at": utc_now(), **{k: cert.get(k) for k in LIST_FIELDS}}
            try:
                save_json(SUBMISSIONS_FILE, self.sub)
                path.unlink()
            except OSError as e:
                return f"Uploaded, but the copy on this computer could not be deleted: {e}"
            return f"Registered on server - blockchain status: {status}."

    def upload_waiting(self):
        """Called after each heartbeat: uploads what is still on this computer, so that no certificate file stays behind."""
        if not self.auto_on or self.busy or self.cmd_running or time.time() < self.up_next or (self.up_thread and self.up_thread.is_alive()):
            return
        waiting = [p for p in self.list_cert_files() if p not in self.refused]
        if not waiting:
            return
        self.up_next = time.time() + 60

        def work():
            for p in waiting:
                if not self.server.token:
                    break
                self.post(self.log, f"{p.name}: {self.submit_one(p)}")
            self.post(self.refresh_certs)
        self.up_thread = threading.Thread(target=work, daemon=True)
        self.up_thread.start()

    # ---------- enrollment and online status
    def on_close(self):
        if self.busy or self.cmd_running:
            if self.closing or not messagebox.askyesno("A wipe is running", "Files that were already overwritten are lost, and an unfinished wipe gives no certificate.\n\n"
                                                       "Stop the wipe and close the app?", yes="Stop and close"):
                return
            self.closing = True
            self.stop_wipe()
        self.close_when_idle()

    def close_when_idle(self):
        """Waits for a running wipe: it may already be deleting files, and then it still has to save its certificate."""
        if self.busy or self.cmd_running:
            self.after(100, self.close_when_idle)
            return
        self.hb_stop.set()
        self.after_cancel(self.pump_id)
        self.after_cancel(self.frame_id)
        self.withdraw()
        if self.server.token:
            self.say_offline()
        self.destroy()

    def say_offline(self):
        st = self.agent_state
        if st.get("token"):
            srv = Server()
            srv.url = st["server"]
            srv.offline(st["token"])

    def save_state(self):
        try:
            save_json(STATE_FILE, self.agent_state)
        except OSError as e:
            self.log(f"Could not save the enrollment: {e}")

    def do_enroll(self):
        code, url = self.code.get().strip(), self.url.get().strip()
        if not code or not url:
            return messagebox.showwarning("Enrollment", "Enter the server address and the enrollment code.")
        try:
            url, allow_http = server_url(url, bool(self.allow_http.get())), bool(self.allow_http.get())
        except ApiError as e:
            return self.enroll_failed(str(e))
        if str(self.enroll_btn["state"]) == "disabled":
            return
        self.enroll_btn.config(state="disabled")
        self.say(self.enr_lbl, "Enrolling...")

        def work():
            try:
                r = Server().enroll(url, code, socket.gethostname(), f"{platform.system()} {platform.release()}", allow_http)
                self.post(self.enrolled, r, url)
            except Exception as e:
                self.post(self.enroll_failed, str(e))
        threading.Thread(target=work, daemon=True).start()

    def enrolled(self, r, url):
        self.agent_state = {"agentId": r["agentId"], "deviceId": r.get("deviceId"), "token": r["token"], "server": url}
        self.url.set(url)
        self.save_state()
        self.save_cfg()
        self.code.set("")
        self.enr_lbl.config(text="")
        self.enroll_btn.config(state="normal")
        self.log(f"Enrolled as {r.get('deviceId') or r['agentId']}")
        self.say(self.conn_lbl, "This computer is enrolled. Now sign in.", "Ok")
        self.show_account()

    def enroll_failed(self, msg):
        self.enroll_btn.config(state="normal")
        self.say(self.enr_lbl, msg, "Bad")

    def forget_enroll(self):
        if messagebox.askyesno("Forget enrollment", "Remove the enrollment from this computer? You then need a new code from an Admin to use it again.\n"
                                                    "(An Admin should also revoke this computer on the website.)", yes="Forget"):
            self.not_enrolled("")

    def not_enrolled(self, msg):
        self.hb_stop.set()
        self.server.sign_out()
        self.agent_state = {}
        try:
            STATE_FILE.unlink()
        except OSError:
            pass
        self.conn_lbl.config(text="")
        self.say(self.enr_lbl, msg, "Bad")
        self.show_account()

    def agent_revoked(self):
        if self.agent_state.get("token"):
            self.log("This computer's enrollment was revoked on the server.")
            self.not_enrolled("An Admin revoked this computer on the website. Ask for a new code to enroll it again.")

    def start_heartbeat(self):
        self.hb_stop = threading.Event()
        threading.Thread(target=self._hb_loop, args=(self.hb_stop, dict(self.agent_state)), daemon=True).start()

    def _hb_loop(self, stop, agent):
        """Runs while somebody is signed in. The server ends the sign-in after 8 hours, or when the account changes."""
        srv, last = Server(), None
        srv.url = agent["server"]
        while not stop.is_set():
            try:
                cmd = srv.heartbeat(agent["token"], list_drives(), socket.gethostname(), self.cmd_running).get("command")
                ok, msg = True, "Online."
                self.upload_waiting()
                if cmd and cmd["id"] not in self.cmd_seen and not self.cmd_running and not self.busy:
                    self.post(self.on_command, cmd)
            except ApiError as e:
                if e.status == 401:
                    return self.post(self.agent_revoked)
                if e.status == 403:
                    return self.post(self.session_ended, "Your sign-in has ended. Sign in again.", stop)
                ok, msg = False, str(e)
            except Exception as e:
                ok, msg = False, str(e)
            if ok != last:
                last = ok
                self.post(self.hb_status, stop, ok, msg)
            stop.wait(HEARTBEAT_SECONDS)

    def hb_status(self, stop, ok, msg):
        if stop is not self.hb_stop or stop.is_set():    # signed out in the meantime
            return
        self.log(msg if ok else f"Offline: {msg}. Trying again every {HEARTBEAT_SECONDS} seconds.")
        self.online = ok
        self.set_status()

    # ---------- remote wipe requests from the website
    def on_command(self, cmd):                       # runs in the GUI thread
        if cmd["id"] in self.cmd_seen or self.cmd_running or self.busy or not self.server.token:
            return
        self.cmd_seen.add(cmd["id"])
        what = ("ALL data on every non-system fixed drive (the Windows drive is never touched)" if cmd["scope"] == "data_drives"
                else "These folders:\n" + "\n".join(cmd["paths"]))
        self.log(f"Remote wipe request {cmd['id']} from {cmd['requestedBy']} ({cmd['scope']})")
        self.bell()
        if cmd.get("requireCode"):
            code = simpledialog.askstring(
                "Remote wipe requested",
                f"{cmd['requestedBy']} requested a REMOTE WIPE of this computer.\n\nThis will PERMANENTLY DESTROY:\n{what}\n\n"
                "Enter the code your administrator gave you to allow it, or refuse.", parent=self)
            if not code:
                threading.Thread(target=self._cmd_decline, args=(cmd["id"],), daemon=True).start()
                return
        else:
            code = None
            self.log("This computer is set to run remote wipes without a confirmation code.")
        threading.Thread(target=self._cmd_accept, args=(cmd, code), daemon=True).start()

    def _cmd_decline(self, cid):
        try:
            Server_ = self._srv()
            Server_.cmd_decline(self.agent_state["token"], cid)
            self.post(self.log, "Remote wipe declined.")
        except Exception as e:
            self.post(self.log, f"Could not report the refusal: {e}")

    def _srv(self):
        s_ = Server()
        s_.url = self.agent_state.get("server", "")
        return s_

    def _cmd_accept(self, cmd, code):
        try:
            info = self._srv().cmd_accept(self.agent_state["token"], cmd["id"], code)
        except ApiError as e:
            self.cmd_seen.discard(cmd["id"])             # allows another attempt on the next heartbeat
            self.post(messagebox.showerror, "Remote wipe", str(e))
            self.post(self.log, f"Remote wipe not accepted: {e}")
            return
        except Exception as e:
            self.cmd_seen.discard(cmd["id"])
            self.post(self.log, f"Could not reach the server: {e}")
            return
        self._cmd_run(cmd["id"], info, cmd.get("deviceId") or info.get("deviceId"))

    def _cmd_run(self, cid, info, device_id):
        srv, token = self._srv(), self.agent_state["token"]
        self.cmd_running = cid
        self.post(self.set_remote_busy, True)
        self.cancel.clear()
        targets, skipped = (info["paths"], []) if info["scope"] == "folders" else data_drive_targets()
        operator = f"{info['requestedBy']} (remote)"
        certs, waiting, failed = 0, 0, None
        total = max(1, len(targets))
        self.post(self.log, f"Remote wipe running: {len(targets)} target(s)")
        last = [0.0]
        try:
            for i, t in enumerate(targets):
                def prog(done, work, name, i=i):
                    pct = (i + (done / work if work else 1)) * 100.0 / total
                    self.post(self.on_progress, done, work, name)
                    if time.time() - last[0] > 3:
                        last[0] = time.time()
                        try:
                            srv.cmd_progress(token, cid, round(pct, 1), f"Target {i + 1} of {total}: {name or t}")
                        except Exception:
                            pass
                try:
                    path, cert = run_wipe(t, operator, device_id or "", info["method"], None, prog, lambda s_: self.post(self.log, s_), self.cancel, cid)
                except (PermissionError, FileNotFoundError) as e:
                    skipped.append({"path": t, "reason": str(e)[:200]})
                    self.post(self.log, f"Skipped {t}: {e}")
                    continue
                certs += 1
                for attempt in range(3):
                    result = self.submit_one(path, cert)
                    if not path.exists() or path in self.refused:
                        break
                    time.sleep(2)
                if path.exists():                        # upload_waiting tries again every minute
                    waiting += 1
                self.post(self.log, f"{path.name}: {result}")
        except Cancelled:
            failed = "Cancelled on the computer"
        except Exception as e:
            failed = str(e)[:250]
        if not failed and not certs:
            failed = "Nothing was wiped" + (f": {skipped[0]['reason']}" if skipped else ".")
        status = "failed" if failed else "completed"
        msg = failed or f"{certs} target(s) wiped, {len(skipped)} skipped"
        if waiting:
            msg += f". {waiting} certificate(s) not uploaded yet"
        for attempt in range(5):                         # the result must reach the server even over a flaky link
            try:
                srv.cmd_result(token, cid, status, msg, skipped)
                break
            except Exception as e:
                self.post(self.log, f"Could not report the result: {e}")
                if getattr(e, "status", 0):
                    break
                time.sleep(5)
        self.cmd_running = ""
        self.post(self.set_remote_busy, False)
        self.post(self.log, f"Remote wipe {status}: {msg}")
        self.post(self.refresh_certs)

    def set_remote_busy(self, on):
        self.busy = on
        self.update_start()
        if on:
            self.start_progress("Remote wipe running...")
        else:
            self.cancel_btn.config(state="disabled")
            self.show_stage("ask" if self.scan else "pick")

    # ---------- certificates tab
    def list_cert_files(self):
        return sorted((p for p in CERT_DIR.glob("*.json") if p != SUBMISSIONS_FILE), key=lambda p: p.stat().st_mtime, reverse=True) if CERT_DIR.exists() else []

    def refresh_certs(self):
        self.sub = load_json(SUBMISSIONS_FILE, {})
        for i in self.ctree.get_children():
            self.ctree.delete(i)
        here = [c for c in (load_json(p, None) for p in self.list_cert_files()) if c and c.get("certificate_id")]
        gone = [{**v, "certificate_id": k} for k, v in self.sub.items() if v.get("completed_at") and k not in {c["certificate_id"] for c in here}]
        for c in sorted(here + gone, key=lambda c: c.get("completed_at") or "", reverse=True):
            st = c.get("status") if c in gone else None
            label = {"anchored": "On blockchain", "pending": "Blockchain pending", "registered": "On server"}.get(st, "Not uploaded" if not st else st)
            self.ctree.insert("", "end", iid=c["certificate_id"], tags=("ok" if st else "pending",),
                              values=(c.get("target", ""), c.get("completed_at", "")[:16].replace("T", " "), c.get("file_count", ""),
                                      human(c.get("total_bytes", 0)), "", c.get("algorithm", "").split(" (")[0].replace(" overwrite", ""), label))
        self.no_certs.place_forget() if self.ctree.get_children() else self.no_certs.place(relx=.5, rely=.45, anchor="center")

    def _need_conn(self):
        if not self.server.token:
            messagebox.showinfo("Offline", "Sign in first.")
            self.nb.select(self.tab_account)
            return False
        return True

    def _submit_paths(self, paths):
        if not paths or not self._need_conn():
            return

        def work():
            for p in paths:
                msg = self.submit_one(Path(p))
                self.post(self.log, f"{Path(p).name}: {msg}")
            self.post(self.refresh_certs)
            self.post(messagebox.showinfo, "Upload finished", "Details are on the Activity page.")
        threading.Thread(target=work, daemon=True).start()

    def submit_selected(self):
        chosen = set(self.ctree.selection())
        self._submit_waiting([p for p in self.list_cert_files() if (load_json(p, None) or {}).get("certificate_id") in chosen])

    def submit_pending(self):
        self._submit_waiting(self.list_cert_files())

    def _submit_waiting(self, pend):
        if not pend:
            return messagebox.showinfo("Nothing to do", "Already uploaded.")
        self._submit_paths(pend)

    def verify_selected(self):
        sel = self.ctree.selection()
        if not sel:
            return messagebox.showinfo("Select a certificate", "Select a certificate in the list first.")
        cid = sel[0]
        srv = self._srv()

        def work():
            try:
                r = srv.verify(cid)
                self.post(messagebox.showinfo, "Verification result", f"Status: {r['status']}\nHash matches: {r.get('hashMatches')}\nOn blockchain: {r.get('onChain')}")
            except Exception as e:
                self.post(messagebox.showerror, "Verification failed", str(e))
        threading.Thread(target=work, daemon=True).start()

    @staticmethod
    def open_path(p: Path):
        p.mkdir(parents=True, exist_ok=True)
        try:
            if os.name == "nt":
                os.startfile(str(p))  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(p)])
            else:
                subprocess.Popen(["xdg-open", str(p)])
        except Exception:
            pass


def main():
    if "--version" in sys.argv[1:]:
        print(f"Secure Data Wipe {APP_VERSION}")
        return
    prepare_data_dir()
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.kernel32.CreateMutexW(None, False, "SecureDataWipeAgent")    # lets the installer see that the app is open
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    App().mainloop()


if __name__ == "__main__":
    main()

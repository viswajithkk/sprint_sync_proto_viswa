"""
Secure Data Wipe Agent
Windows / Linux / macOS desktop client for the Secure Data Wipe server.

What it does
  * Securely overwrites and deletes a chosen file or folder (real overwrite + read-back verification).
  * Produces a certificate (JSON) with a SHA-256 fingerprint.
  * Logs in to the Secure Data Wipe server and registers the certificate, which records the
    fingerprint on the blockchain. Works offline too: certificates are kept locally and can
    be submitted later from the Certificates tab.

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
import json
import os
import queue
import platform
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

APP_VERSION = "2.6.0"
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


class Cancelled(Exception):
    pass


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
    for own, what in ((APP_DIR.resolve(), "this app"), (DATA_DIR.resolve(), "this app's certificates and enrollment")):
        if t == own or t in own.parents or own in t.parents:
            raise PermissionError(f"That target contains or belongs to {what}. Choose a different folder.")
    return t


def scan_target(target: str):
    """Dry run. Returns (resolved_target, files[(Path,size)], dirs[Path], target_type)."""
    t = check_target(target)
    files, dirs = [], []
    if t.is_file():
        return t, [(t, t.stat().st_size)], [], "file"
    for root, dnames, fnames in os.walk(t, followlinks=False):
        rp = Path(root)
        dirs.append(rp)
        for d in dnames:
            if _is_link_like(rp / d):
                raise PermissionError(f"Link/junction inside target is not allowed: {rp / d}")
        for f in fnames:
            fp = rp / f
            if _is_link_like(fp):
                raise PermissionError(f"Link inside target is not allowed: {fp}")
            files.append((fp, fp.stat().st_size))
    return t, files, dirs, "directory"


# ============================================================ core: wiping
def _writable(path: Path):
    try:
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    except OSError:
        pass


def wipe_file(path: Path, size: int, patterns, tick, cancel: threading.Event, log) -> dict:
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
                    raise IOError(f"Short write on {path.name}")
                wh.update(block)
                pos += n
                tick(n)
            f.flush()
            os.fsync(f.fileno())
            f.seek(0)                                   # read-back verification of the whole file
            pos = 0
            while pos < size:
                data = f.read(min(CHUNK, size - pos))
                if not data:
                    raise IOError(f"Short read while verifying {path.name}")
                vh.update(data)
                pos += len(data)
        digest = wh.hexdigest()
        if vh.hexdigest() != digest:
            raise IOError(f"VERIFICATION FAILED for {path.name} on pass {i}")
        entry["passes"].append({"pass": i, "pattern": pat, "bytes_written": size,
                                "verification": "passed", "sha256_of_pass_data": digest})
        log(f"  {path.name}: pass {i}/{len(patterns)} ({pat}) verified")
    return entry


def destroy_file(path: Path):
    _writable(path)
    with path.open("r+b", buffering=0) as f:
        f.truncate(0)
        os.fsync(f.fileno())
    hidden = path.with_name(secrets.token_hex(12))
    path.rename(hidden)
    hidden.unlink()


def run_wipe(target, operator_id, device_id, method_id, expect_files, progress, log, cancel):
    label, algorithm, patterns = METHODS[method_id]
    t, files, dirs, ttype = scan_target(target)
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

    started = utc_now()
    entries = []
    for idx, (p, size) in enumerate(files, 1):
        log(f"[{idx}/{len(files)}] {p}")
        progress(done[0], work, p.name)
        entries.append(wipe_file(p, size, patterns, tick, cancel, log))
    log("All files overwritten and verified. Deleting...")
    for p, _ in sorted(files, key=lambda x: len(x[0].parts), reverse=True):
        try:
            destroy_file(p)
        except Exception as e:
            raise IOError(f"Overwrite succeeded but deletion failed for {p}: {e}")
    for d in sorted(dirs, key=lambda x: len(x.parts), reverse=True):
        try:
            d.rmdir()
        except OSError:
            pass
    completed = utc_now()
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
    cert_path = CERT_DIR / f"SecureDataWipe-{cert['certificate_id']}.json"
    cert_path.write_text(json.dumps(cert, indent=2, ensure_ascii=False), encoding="utf-8")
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


SKIP_NAMES = {"system volume information", "recovery", "config.msi", "found.000"}


def data_drive_targets():
    """Top-level folders/files on every fixed NON-system drive (never the Windows drive)."""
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
        except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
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

    def heartbeat(self, bearer, drives, hostname):
        return self._req("POST", "/api/agent/heartbeat", {"drives": drives, "hostname": hostname, "agentVersion": APP_VERSION}, auth=False, timeout=8, bearer=bearer)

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
        return self._req("POST", f"/api/agent/commands/{cid}/certificate", {"certificate": cert}, auth=False, bearer=bearer, timeout=60)

    def cmd_result(self, bearer, cid, status, message, skipped):
        return self._req("POST", f"/api/agent/commands/{cid}/result", {"status": status, "message": message, "skipped": skipped}, auth=False, bearer=bearer)

    def sign_out(self):
        self.token = self.user = None

    def health(self):
        return self._req("GET", "/api/health", timeout=10)

    def ingest(self, cert, device_id, agent):
        return self._req("POST", "/api/certificates/ingest", {
            "certificate": cert, "deviceId": device_id or None, "agentId": agent["agentId"],
            "signature": sign_certificate(agent["token"], cert["certificate_hash"])}, timeout=60)

    def verify(self, ref):
        return self._req("GET", "/api/verify/" + urllib.request.quote(ref, safe=""), auth=False)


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


# ============================================================ GUI
BG, CARD, LINE, INK, MUTED = "#eef3f7", "#ffffff", "#d9e0e8", "#17202a", "#687385"
NAVY, ACCENT, DANGER, OK, WARN = "#14213d", "#0b7a75", "#b42318", "#157347", "#b15f12"


class App(tk.Tk):
    def __init__(self):
        super().__init__(className="Secure-data-wipe")
        try:
            self.iconphoto(True, tk.PhotoImage(file=str(RES_DIR / "icon.png")))
        except tk.TclError:
            pass
        self.title(f"Secure Data Wipe v{APP_VERSION}")
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = min(1240, sw - 60), min(800, sh - 100)
        self.geometry(f"{w}x{h}+{max(0, (sw - w) // 2)}+{max(0, (sh - h) // 3)}")
        self.minsize(980, 620)
        self.configure(bg=BG)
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
        self.cmd_running = False
        self.style_ui()
        self.build()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.pump()
        self.refresh_certs()
        self.show_account()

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

    def style_ui(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", font=("Segoe UI", 10), background=BG, foreground=INK)
        s.configure("TFrame", background=BG)
        s.configure("Card.TFrame", background=CARD)
        s.configure("Card.TLabel", background=CARD, foreground=INK)
        s.configure("Muted.TLabel", background=CARD, foreground=MUTED)
        s.configure("Card.TCheckbutton", background=CARD)
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", padding=(22, 9), font=("Segoe UI", 10, "bold"), background="#dde5ee")
        s.map("TNotebook.Tab", background=[("selected", CARD)])
        s.configure("TEntry", padding=6, fieldbackground="white")
        s.configure("TCombobox", padding=6, fieldbackground="white")
        s.map("TCombobox", fieldbackground=[("readonly", "white")], background=[("readonly", "white")])
        s.configure("TButton", padding=(12, 7), background="#e8eef5", bordercolor="#cad4df")
        s.map("TButton", background=[("active", "#dbe4ee")])
        for name, col, dark in (("Accent", ACCENT, "#096661"), ("Danger", DANGER, "#8f1a11"), ("Warn", WARN, "#8e4b0d")):
            s.configure(f"{name}.TButton", background=col, foreground="white", padding=(16, 9), font=("Segoe UI", 10, "bold"), borderwidth=0)
            s.map(f"{name}.TButton", background=[("disabled", "#c3ccd6"), ("active", dark)], foreground=[("disabled", "#f5f5f5")])
        s.configure("Treeview", rowheight=26, font=("Segoe UI", 10), fieldbackground="white", background="white")
        s.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"), background="#f4f7fa", padding=6)
        s.configure("Wipe.Horizontal.TProgressbar", troughcolor="#e6edf4", background=ACCENT, thickness=16, bordercolor="#d7e0ea")

    def card(self, parent, title, **grid):
        outer = tk.Frame(parent, bg=CARD, highlightbackground=LINE, highlightthickness=1)
        tk.Label(outer, text=title, bg=CARD, fg=INK, font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=14, pady=(10, 4))
        inner = ttk.Frame(outer, style="Card.TFrame")
        inner.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        if grid:
            outer.grid(sticky="nsew", **grid)
        return outer, inner

    # ---------- layout
    def build(self):
        head = tk.Frame(self, bg=NAVY)
        head.pack(fill="x")
        tk.Label(head, text="SECURE DATA WIPE", bg=NAVY, fg="white", font=("Segoe UI", 18, "bold")).pack(side="left", padx=(20, 8), pady=12)
        tk.Label(head, text="Verified erasure with a blockchain certificate", bg=NAVY, fg="#b7c6dc",
                 font=("Segoe UI", 10)).pack(side="left")
        self.pill = tk.Label(head, text="", font=("Segoe UI", 10, "bold"), padx=14, pady=5, cursor="hand2")
        self.pill.pack(side="right", padx=20)
        self.pill.bind("<Button-1>", lambda e: self.nb.select(self.tab_account))

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=14, pady=(12, 12))
        self.tab_wipe = ttk.Frame(self.nb)
        self.tab_certs = ttk.Frame(self.nb)
        self.tab_account = ttk.Frame(self.nb)
        self.nb.add(self.tab_wipe, text="  Secure Wipe  ")
        self.nb.add(self.tab_certs, text="  Certificates  ")
        self.nb.add(self.tab_account, text="  Sign in  ")
        self.build_wipe()
        self.build_certs()
        self.build_account()

    def build_wipe(self):
        t = self.tab_wipe
        t.columnconfigure(0, weight=11, uniform="c")
        t.columnconfigure(1, weight=9, uniform="c")
        t.rowconfigure(0, weight=1)
        left = ttk.Frame(t)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8), pady=(8, 0))
        right = ttk.Frame(t)
        right.grid(row=0, column=1, sticky="nsew", padx=(8, 0), pady=(8, 0))
        left.columnconfigure(0, weight=1)
        left.rowconfigure(2, weight=1)
        right.columnconfigure(0, weight=1)
        right.rowconfigure(1, weight=1)

        # 1 target
        c, f = self.card(left, "1. Choose what to destroy")
        c.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        f.columnconfigure(0, weight=1)
        self.target = tk.StringVar()
        ttk.Entry(f, textvariable=self.target).grid(row=0, column=0, sticky="ew", padx=(0, 8))
        ttk.Button(f, text="Folder...", command=self.pick_folder).grid(row=0, column=1, padx=(0, 6))
        ttk.Button(f, text="File...", command=self.pick_file).grid(row=0, column=2)
        self.target.trace_add("write", lambda *a: self.reset_scan())

        # 2 details
        c, f = self.card(left, "2. Details")
        c.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        f.columnconfigure(0, weight=1)
        f.columnconfigure(1, weight=1)
        self.operator = tk.StringVar(value=self.cfg.get("operator", ""))
        self.device = tk.StringVar()
        self.method = tk.StringVar(value=METHODS["DOD_3PASS"][0])
        ttk.Label(f, text="Operator ID", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(f, text="Device ID (this computer)", style="Card.TLabel").grid(row=0, column=1, sticky="w", padx=(10, 0))
        ttk.Entry(f, textvariable=self.operator).grid(row=1, column=0, sticky="ew", pady=(2, 8))
        ttk.Entry(f, textvariable=self.device, state="readonly").grid(row=1, column=1, sticky="ew", padx=(10, 0), pady=(2, 8))
        ttk.Label(f, text="Wipe method", style="Card.TLabel").grid(row=2, column=0, sticky="w")
        ttk.Combobox(f, textvariable=self.method, values=[m[0] for m in METHODS.values()], state="readonly").grid(
            row=3, column=0, columnspan=2, sticky="ew", pady=(2, 0))

        # 3 preview + confirm
        c, f = self.card(left, "3. Dry-run preview and confirmation")
        c.grid(row=2, column=0, sticky="nsew")
        f.columnconfigure(0, weight=1)
        f.rowconfigure(1, weight=1)
        top = ttk.Frame(f, style="Card.TFrame")
        top.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        ttk.Button(top, text="Scan target (dry run)", command=self.do_scan).pack(side="left")
        self.scan_lbl = ttk.Label(top, text="  Nothing scanned yet.", style="Muted.TLabel")
        self.scan_lbl.pack(side="left")
        tree_wrap = ttk.Frame(f, style="Card.TFrame")
        tree_wrap.grid(row=1, column=0, sticky="nsew")
        tree_wrap.columnconfigure(0, weight=1)
        tree_wrap.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(tree_wrap, columns=("file", "size"), show="headings", height=6)
        self.tree.heading("file", text="File")
        self.tree.heading("size", text="Size")
        self.tree.column("file", width=380, anchor="w")
        self.tree.column("size", width=90, anchor="e", stretch=False)
        sb = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        sb.grid(row=0, column=1, sticky="ns")
        conf = ttk.Frame(f, style="Card.TFrame")
        conf.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        conf.columnconfigure(1, weight=1)
        self.phrase_lbl = ttk.Label(conf, text="Run the scan to get the confirmation phrase.", style="Muted.TLabel")
        self.phrase_lbl.grid(row=0, column=0, columnspan=3, sticky="w")
        self.confirm = tk.StringVar()
        self.confirm.trace_add("write", lambda *a: self.update_start())
        ttk.Entry(conf, textvariable=self.confirm).grid(row=1, column=0, columnspan=2, sticky="ew", padx=(0, 8), pady=(4, 0))
        self.go = ttk.Button(conf, text="START WIPE", style="Danger.TButton", command=self.start_wipe, state="disabled")
        self.go.grid(row=1, column=2, pady=(4, 0))

        # right: progress + log
        c, f = self.card(right, "Progress")
        c.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        f.columnconfigure(0, weight=1)
        self.bar = ttk.Progressbar(f, style="Wipe.Horizontal.TProgressbar", maximum=100)
        self.bar.grid(row=0, column=0, sticky="ew")
        self.pct = ttk.Label(f, text="Idle", style="Card.TLabel", font=("Segoe UI", 10, "bold"))
        self.pct.grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.cancel_btn = ttk.Button(f, text="Cancel", command=lambda: self.cancel.set(), state="disabled")
        self.cancel_btn.grid(row=0, column=1, rowspan=2, padx=(10, 0))
        self.result = tk.Label(f, text="", bg=CARD, fg=OK, font=("Segoe UI", 10, "bold"), anchor="w", justify="left", wraplength=470)
        self.result.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        self.result_btns = ttk.Frame(f, style="Card.TFrame")
        self.result_btns.grid(row=3, column=0, columnspan=2, sticky="w")

        c, f = self.card(right, "Activity log")
        c.grid(row=1, column=0, sticky="nsew")
        f.columnconfigure(0, weight=1)
        self.auto = tk.BooleanVar(value=True)
        ttk.Checkbutton(f, text="Upload the certificate automatically", variable=self.auto,
                        style="Card.TCheckbutton").grid(row=0, column=0, sticky="w", pady=(0, 6))
        self.logbox = tk.Text(f, wrap="word", state="disabled", font=("Consolas", 9), bg="#0f1b2d", fg="#d7e2ef",
                              relief="flat", padx=10, pady=8, height=8)
        self.logbox.grid(row=1, column=0, sticky="nsew")
        f.rowconfigure(1, weight=1)
        ttk.Label(right, text="WARNING: wiping permanently destroys data. Test on a disposable folder first.",
                  foreground=DANGER, wraplength=480).grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.log(f"Agent v{APP_VERSION} ready. Certificates are saved in: {CERT_DIR}")

    def build_certs(self):
        t = self.tab_certs
        t.columnconfigure(0, weight=1)
        t.rowconfigure(0, weight=1)
        c, f = self.card(t, "Local certificates")
        c.grid(row=0, column=0, sticky="nsew", pady=(8, 0))
        f.columnconfigure(0, weight=1)
        f.rowconfigure(1, weight=1)
        bar = ttk.Frame(f, style="Card.TFrame")
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        for text, cmd, style in (("Refresh", self.refresh_certs, "TButton"),
                                 ("Submit selected", self.submit_selected, "Accent.TButton"),
                                 ("Submit all pending", self.submit_pending, "Accent.TButton"),
                                 ("Verify selected", self.verify_selected, "TButton"),
                                 ("Open folder", lambda: self.open_path(CERT_DIR), "TButton")):
            ttk.Button(bar, text=text, command=cmd, style=style).pack(side="left", padx=(0, 8))
        cols = ("date", "target", "files", "size", "method", "status")
        self.ctree = ttk.Treeview(f, columns=cols, show="headings", selectmode="extended")
        for c_, text, w, anc in (("date", "Completed", 150, "w"), ("target", "Target", 360, "w"), ("files", "Files", 60, "e"),
                                 ("size", "Size", 90, "e"), ("method", "Method", 230, "w"), ("status", "Server status", 190, "w")):
            self.ctree.heading(c_, text=text)
            self.ctree.column(c_, width=w, anchor=anc, stretch=(c_ == "target"))
        sb = ttk.Scrollbar(f, orient="vertical", command=self.ctree.yview)
        self.ctree.configure(yscrollcommand=sb.set)
        self.ctree.grid(row=1, column=0, sticky="nsew")
        sb.grid(row=1, column=1, sticky="ns")
        self.ctree.tag_configure("ok", foreground=OK)
        self.ctree.tag_configure("pending", foreground=WARN)

    def build_account(self):
        """Not enrolled: only the enrollment card. Enrolled: only the sign-in card."""
        t = self.tab_account
        t.columnconfigure(0, weight=1)
        self.url = tk.StringVar(value=self.cfg.get("server", DEFAULT_SERVER))
        self.code = tk.StringVar()
        self.user = tk.StringVar(value=self.cfg.get("username", ""))
        self.pw = tk.StringVar()
        self.allow_http = tk.BooleanVar(value=bool(self.cfg.get("allow_http", False)))

        self.enroll_card, f = self.card(t, "Enroll this computer", row=0, column=0, pady=(8, 0))
        f.columnconfigure(0, weight=1)
        ttk.Label(f, text="An Admin adds this computer on the website (Devices > Add device) and gets a one-time code. Enter that code here. "
                          "After that you can sign in.", style="Muted.TLabel", wraplength=700).grid(row=0, column=0, sticky="w", pady=(0, 12))
        ttk.Label(f, text="Server address (https://...)", style="Card.TLabel").grid(row=1, column=0, sticky="w")
        ttk.Entry(f, textvariable=self.url).grid(row=2, column=0, sticky="ew", pady=(2, 10))
        ttk.Label(f, text="Enrollment code", style="Card.TLabel").grid(row=3, column=0, sticky="w")
        e = ttk.Entry(f, textvariable=self.code, width=24)
        e.grid(row=4, column=0, sticky="w", pady=(2, 12))
        e.bind("<Return>", lambda ev: self.do_enroll())
        self.enroll_btn = ttk.Button(f, text="Enroll this computer", style="Accent.TButton", command=self.do_enroll)
        self.enroll_btn.grid(row=5, column=0, sticky="w")
        self.enr_lbl = ttk.Label(f, text="", style="Card.TLabel", wraplength=700)
        self.enr_lbl.grid(row=6, column=0, sticky="w", pady=(10, 0))
        ttk.Checkbutton(f, text="Allow unencrypted HTTP (closed test networks only: passwords and tokens can be read on the way)",
                        variable=self.allow_http, style="Card.TCheckbutton").grid(row=7, column=0, sticky="w", pady=(10, 0))

        self.signin_card, f = self.card(t, "Sign in", row=1, column=0, pady=(8, 0))
        f.columnconfigure(0, weight=1)
        self.pc_lbl = ttk.Label(f, text="", style="Muted.TLabel", wraplength=700)
        self.pc_lbl.grid(row=0, column=0, sticky="w", pady=(0, 12))
        ttk.Label(f, text="Username (Technician or Admin account)", style="Card.TLabel").grid(row=1, column=0, sticky="w")
        self.user_entry = ttk.Entry(f, textvariable=self.user)
        self.user_entry.grid(row=2, column=0, sticky="ew", pady=(2, 10))
        ttk.Label(f, text="Password (never saved)", style="Card.TLabel").grid(row=3, column=0, sticky="w")
        self.pw_entry = ttk.Entry(f, textvariable=self.pw, show="*")
        self.pw_entry.grid(row=4, column=0, sticky="ew", pady=(2, 12))
        self.pw_entry.bind("<Return>", lambda e: self.do_sign_in())
        row = ttk.Frame(f, style="Card.TFrame")
        row.grid(row=5, column=0, sticky="w")
        self.in_btn = ttk.Button(row, text="Sign in", style="Accent.TButton", command=self.do_sign_in)
        self.in_btn.pack(side="left")
        self.out_btn = ttk.Button(row, text="Sign out", command=self.do_sign_out)
        self.out_btn.pack(side="left", padx=8)
        ttk.Button(row, text="Open website", command=lambda: webbrowser.open(self.agent_state.get("server", ""))).pack(side="left")
        self.forget_btn = ttk.Button(row, text="Forget enrollment", command=self.forget_enroll)
        self.forget_btn.pack(side="left", padx=8)
        self.conn_lbl = ttk.Label(f, text="", style="Card.TLabel", wraplength=700)
        self.conn_lbl.grid(row=6, column=0, sticky="w", pady=(10, 0))

    # ---------- actions: target / scan
    def pick_folder(self):
        p = filedialog.askdirectory(title="Select folder to securely wipe")
        if p:
            self.target.set(os.path.normpath(p))

    def pick_file(self):
        p = filedialog.askopenfilename(title="Select file to securely wipe")
        if p:
            self.target.set(os.path.normpath(p))

    def reset_scan(self):
        self.scan = None
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.scan_lbl.config(text="  Nothing scanned yet.")
        self.phrase_lbl.config(text="Run the scan to get the confirmation phrase.")
        self.confirm.set("")
        self.update_start()

    def do_scan(self):
        target = self.target.get().strip()
        if not target:
            return messagebox.showwarning("Select a target", "Choose a folder or file first.")
        self.scan_lbl.config(text="  Scanning...")
        threading.Thread(target=self._scan_worker, args=(target,), daemon=True).start()

    def _scan_worker(self, target):
        try:
            t, files, dirs, ttype = scan_target(target)
            self.post(self.scan_done, {"target": str(t), "files": files, "type": ttype, "total": sum(s for _, s in files)})
        except Exception as e:
            self.post(self.scan_failed, str(e))

    def scan_failed(self, msg):
        self.reset_scan()
        self.scan_lbl.config(text="  Scan refused.")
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
            self.tree.insert("", "end", values=(name, human(size)))
        extra = len(s["files"]) - 500
        if extra > 0:
            self.tree.insert("", "end", values=(f"... and {extra} more files", ""))
        n = len(s["files"])
        s["phrase"] = f"WIPE {n} {'FILE' if n == 1 else 'FILES'}"
        self.scan_lbl.config(text=f"  {n} file(s), {human(s['total'])}  -  {s['target']}")
        self.phrase_lbl.config(text=f"To enable the wipe, type exactly:   {s['phrase']}")
        self.confirm.set("")
        self.update_start()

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
        if not messagebox.askyesno("FINAL CONFIRMATION",
                                   f"PERMANENTLY DESTROY {len(s['files'])} file(s) ({human(s['total'])}) in:\n\n{s['target']}\n\n"
                                   "This cannot be undone. Continue?", icon="warning", default="no"):
            return
        method_id = next(k for k, v in METHODS.items() if v[0] == self.method.get())
        device = self.device.get()
        self.cfg["operator"] = op
        self.save_cfg()
        self.busy = True
        self.cancel.clear()
        self.update_start()
        self.cancel_btn.config(state="normal")
        self.result.config(text="")
        for w in self.result_btns.winfo_children():
            w.destroy()
        self.bar["value"] = 0
        self.pct.config(text="Starting...")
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
                msg = "Not signed in: the certificate is saved on this computer. Sign in and submit it from the Certificates tab."
            self.post(self.wipe_ok, path, cert, msg)
        except Cancelled:
            self.post(self.wipe_fail, "Cancelled. Files already processed were overwritten (not recoverable); nothing was deleted and no certificate was issued.")
        except Exception as e:
            self.post(self.wipe_fail, str(e))

    def on_progress(self, done, work, name):
        pct = min(100.0, done * 100.0 / work) if work else 100.0
        self.bar["value"] = pct
        self.pct.config(text=f"{pct:.0f}%   ({human(done)} of {human(work)} to write/verify)" + (f"   -   {name}" if name else ""))

    def finish_ui(self):
        self.busy = False
        self.cancel_btn.config(state="disabled")
        self.reset_scan()
        self.refresh_certs()

    def wipe_ok(self, path, cert, msg):
        self.bar["value"] = 100
        self.pct.config(text="Completed")
        self.result.config(fg=OK, text=f"Wipe verified: {cert['file_count']} file(s), {human(cert['total_bytes'])}.\n{msg or 'Certificate saved locally.'}")
        ttk.Button(self.result_btns, text="Open certificate folder", command=lambda: self.open_path(CERT_DIR)).pack(side="left", pady=6, padx=(0, 8))
        if self.server.token:
            ttk.Button(self.result_btns, text="View on server", command=lambda: webbrowser.open(
                f"{self.server.url}/#verify={cert['certificate_id']}")).pack(side="left", pady=6)
        self.finish_ui()
        messagebox.showinfo("Wipe completed", f"Wipe verified.\n\nCertificate:\n{path}\n\n{msg or ''}")

    def wipe_fail(self, msg):
        self.pct.config(text="Failed")
        self.result.config(fg=DANGER, text=msg)
        self.log("FAILED: " + msg)
        self.finish_ui()
        messagebox.showerror("Wipe failed", msg)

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
        for tab in (self.tab_wipe, self.tab_certs):
            self.nb.tab(tab, state="normal" if enrolled else "hidden")
        self.nb.tab(self.tab_account, text="  Account  " if signed_in else "  Sign in  " if enrolled else "  Enroll  ")
        if enrolled:
            self.enroll_card.grid_remove()
            self.signin_card.grid()
        else:
            self.signin_card.grid_remove()
            self.enroll_card.grid()
        self.device.set(st.get("deviceId") or "")
        self.pc_lbl.config(text=f"This computer: {st.get('deviceId') or st.get('agentId')} on {st.get('server')}")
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
            self.pill.config(text=f"Online: {self.server.user['username']}", bg="#157347", fg="white")
        else:
            self.pill.config(text="Offline", bg="#5b6577", fg="white")

    def do_sign_in(self):
        user, pw, agent = self.user.get().strip(), self.pw.get(), dict(self.agent_state)
        if not user or not pw:
            return messagebox.showwarning("Sign in", "Enter your username and password.")
        if str(self.in_btn["state"]) == "disabled":
            return
        self.conn_lbl.config(text="Signing in...", foreground=MUTED)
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
        self.pw.set("")
        if r.get("deviceId") != self.agent_state.get("deviceId"):
            self.agent_state["deviceId"] = r.get("deviceId")
            self.save_state()
        self.operator.set(r["user"]["username"])
        self.conn_lbl.config(foreground=OK, text=f"Signed in as {r['user']['name']} ({r['user']['role']}). You stay signed in for up to 8 hours, or until you close the app.")
        self.log(f"Signed in as {r['user']['username']}")
        self.save_cfg()
        self.show_account()
        self.nb.select(self.tab_wipe)
        self.start_heartbeat()

    def sign_in_failed(self, msg):
        self.conn_lbl.config(foreground=DANGER, text=msg)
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
        self.conn_lbl.config(foreground=MUTED, text=msg)
        self.show_account()

    def submit_one(self, path: Path, cert: dict | None = None) -> str:
        """Runs in a worker thread. Returns a human-readable result and records it."""
        cert = cert or load_json(path, None)
        if not cert:
            return "Could not read certificate file."
        cid = cert.get("certificate_id", path.stem)
        agent = dict(self.agent_state)
        if not agent.get("token"):
            return "Not uploaded: enroll this computer first, then submit it from the Certificates tab."
        try:
            r = self.server.ingest(cert, cert.get("device_id") or agent.get("deviceId"), agent)
            self.sub[cid] = {"status": r.get("anchor_status", "submitted"), "at": utc_now(), "tx": r.get("tx_hash")}
            save_json(SUBMISSIONS_FILE, self.sub)
            return f"Registered on server - blockchain status: {r.get('anchor_status')}."
        except ApiError as e:
            if e.status == 409:
                self.sub[cid] = {"status": "registered", "at": utc_now()}
                save_json(SUBMISSIONS_FILE, self.sub)
                return "Server already has this certificate."
            return f"Upload failed: {e}"
        except Exception as e:
            return f"Upload failed: {e}"

    # ---------- enrollment and online status
    def on_close(self):
        self.hb_stop.set()
        self.after_cancel(self.pump_id)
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
        self.enr_lbl.config(text="Enrolling...", foreground=MUTED)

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
        self.conn_lbl.config(foreground=OK, text="This computer is enrolled. Now sign in.")
        self.show_account()

    def enroll_failed(self, msg):
        self.enroll_btn.config(state="normal")
        self.enr_lbl.config(foreground=DANGER, text=msg)

    def forget_enroll(self):
        if messagebox.askyesno("Forget enrollment", "Remove the enrollment from this computer? You then need a new code from an Admin to use it again.\n"
                                                    "(An Admin should also revoke this computer on the website.)"):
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
        self.enr_lbl.config(foreground=DANGER, text=msg)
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
                cmd = srv.heartbeat(agent["token"], list_drives(), socket.gethostname()).get("command")
                ok, msg = True, "Online."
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
                "Enter the code your administrator gave you to allow it.\nPress Cancel to refuse.", parent=self)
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
        self.cmd_running = True
        self.post(self.set_remote_busy, True)
        self.cancel.clear()
        targets = info["paths"] if info["scope"] == "folders" else data_drive_targets()
        operator = f"{info['requestedBy']} (remote)"
        skipped, certs, failed = [], 0, None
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
                    path, cert = run_wipe(t, operator, device_id or "", info["method"], None, prog, lambda s_: self.post(self.log, s_), self.cancel)
                except (PermissionError, FileNotFoundError) as e:
                    skipped.append({"path": t, "reason": str(e)[:200]})
                    self.post(self.log, f"Skipped {t}: {e}")
                    continue
                certs += 1
                try:
                    srv.cmd_cert(token, cid, cert)
                except Exception as e:
                    self.post(self.log, f"Certificate upload failed for {path.name} (kept locally): {e}")
        except Cancelled:
            failed = "Cancelled on the computer"
        except Exception as e:
            failed = str(e)[:250]
        status = "failed" if failed else "completed"
        msg = failed or f"{certs} target(s) wiped, {len(skipped)} skipped"
        try:
            srv.cmd_result(token, cid, status, msg, skipped)
        except Exception as e:
            self.post(self.log, f"Could not report the result: {e}")
        self.cmd_running = False
        self.post(self.set_remote_busy, False)
        self.post(self.log, f"Remote wipe {status}: {msg}")
        self.post(self.refresh_certs)

    def set_remote_busy(self, on):
        self.busy = on
        self.update_start()
        self.cancel_btn.config(state="normal" if on else "disabled")
        self.pct.config(text="Remote wipe running..." if on else "Idle")
        if not on:
            self.bar["value"] = 0

    # ---------- certificates tab
    def list_cert_files(self):
        return sorted((p for p in CERT_DIR.glob("*.json") if p != SUBMISSIONS_FILE), key=lambda p: p.stat().st_mtime, reverse=True) if CERT_DIR.exists() else []

    def refresh_certs(self):
        self.sub = load_json(SUBMISSIONS_FILE, {})
        for i in self.ctree.get_children():
            self.ctree.delete(i)
        for p in self.list_cert_files():
            c = load_json(p, None)
            if not c:
                continue
            st = self.sub.get(c.get("certificate_id"), {}).get("status")
            label = {"anchored": "Submitted - on blockchain", "pending": "Submitted - chain pending", "registered": "Already on server"}.get(st, "Not submitted" if not st else st)
            self.ctree.insert("", "end", iid=str(p), tags=("ok" if st else "pending",),
                              values=(c.get("completed_at", "")[:19].replace("T", " "), c.get("target", ""), c.get("file_count", ""),
                                      human(c.get("total_bytes", 0)), c.get("algorithm", ""), label))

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
            self.post(messagebox.showinfo, "Submission finished", "Finished. See the Activity log for details.")
        threading.Thread(target=work, daemon=True).start()

    def submit_selected(self):
        self._submit_paths(list(self.ctree.selection()))

    def submit_pending(self):
        pend = [str(p) for p in self.list_cert_files()
                if (load_json(p, {}) or {}).get("certificate_id") not in self.sub]
        if not pend:
            return messagebox.showinfo("Nothing to do", "All certificates are already submitted.")
        self._submit_paths(pend)

    def verify_selected(self):
        sel = self.ctree.selection()
        if not sel:
            return messagebox.showinfo("Select a certificate", "Select a certificate in the list first.")
        cid = (load_json(Path(sel[0]), {}) or {}).get("certificate_id")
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

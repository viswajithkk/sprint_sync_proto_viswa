#!/usr/bin/env python3
"""
Applies the small edits that the Docker + unattended-agent update needs to your EXISTING files.
Safe to run more than once (already-applied edits are skipped). Exact-match only: if a file differs
from what this script expects, it reports it and changes nothing in that file.

Usage (from the repo root, the folder that contains sprint-sync/ and sprint-sync-agent/):
    python apply_update.py            # apply
    python apply_update.py --check    # only report what would change
    python apply_update.py --app-dir some/other/folder   # if the server lives somewhere else
"""
import argparse, pathlib, sys

EDITS = []
def edit(path, old, new, why):
    EDITS.append((path, old, new, why))

# 1. Honour TRUST_PROXY (needed behind the nginx container so rate limits use the real client IP)
edit("server/index.js",
     'app.set("trust proxy", "loopback");',
     'app.set("trust proxy", process.env.TRUST_PROXY || "loopback");',
     "TRUST_PROXY setting")

# 2. Serve the agent installers/files from the server at /agent/...
edit("server/index.js",
     'app.use(express.static(path.join(cfg.ROOT, "public"), { index: "index.html", maxAge: 0 }));',
     '''// Agent installers and files (public on purpose: they contain no secrets; the enrollment code is the secret).
// .ps1/.sh/.py are sent as text/plain so that `irm ... | iex` receives text, not bytes.
app.use("/agent", express.static(path.join(cfg.ROOT, "agent-dist"), {
  index: false, maxAge: 0,
  setHeaders: (res, p) => { if (/\\.(ps1|sh|py|md|txt)$/i.test(p)) res.setHeader("Content-Type", "text/plain; charset=utf-8"); }
}));
app.use(express.static(path.join(cfg.ROOT, "public"), { index: "index.html", maxAge: 0 }));''',
     "serve /agent downloads")

# 3. Show install commands after generating an enrollment code
edit("public/app.js",
     r'''${r.deviceId ? ". Linked to device " + esc(r.deviceId) : ""}.</p>`; refreshConnected(); },''',
     r'''${r.deviceId ? ". Linked to device " + esc(r.deviceId) : ""}.</p>
    <h3 style="margin:22px 0 8px;font-size:16px">Or install remotely (IT admins)</h3>
    <p class="mute" style="margin:0 0 6px;font-size:13px">Windows, PowerShell as Administrator (click a line to select it):</p>
    <div class="mono" style="user-select:all;padding:10px;background:var(--soft);border-radius:10px;margin-bottom:14px">$env:SS_SERVER='${esc(location.origin)}'; $env:SS_CODE='${esc(r.code)}'; iex (irm '${esc(location.origin)}/agent/install.ps1')</div>
    <p class="mute" style="margin:0 0 6px;font-size:13px">Linux, as root:</p>
    <div class="mono" style="user-select:all;padding:10px;background:var(--soft);border-radius:10px;margin-bottom:14px">curl -fsSL ${esc(location.origin)}/agent/install.sh | sudo SS_SERVER=${esc(location.origin)} SS_CODE=${esc(r.code)} bash</div>
    <p class="mute" style="margin:0;font-size:13px">This installs a background service with no window. A service has no screen for a code prompt, so after the computer appears here set <b>Code on computer</b> to Off for it, or remote wipes will be declined.</p>`; refreshConnected(); },''',
     "remote install commands in the Add agent dialog")

# 4. Correct the "only the fingerprint is on-chain" claims (device ID, operator, method, status are on-chain too)
edit("public/app.js",
     "Only the fingerprint is stored on the blockchain.",
     "File names and contents are never stored on the blockchain.",
     "accurate on-chain wording (certificate view)")
edit("public/index.html",
     "Only the fingerprint goes on-chain. File names and contents never leave your systems.",
     "On-chain: the fingerprint, device ID, operator ID, method and status. File names and contents never leave your systems.",
     "accurate on-chain wording (landing card)")
edit("public/index.html",
     "A prototype: only cryptographic fingerprints are stored on the blockchain.",
     "A prototype: file names and contents are never stored on the blockchain.",
     "accurate on-chain wording (footer)")

# 5. setup.sh: the self-test needs ENABLE_WEB_WIPE=true, so it always failed on a default install
edit("deploy/setup.sh",
     '''echo "==> Running self-test"
BASE=http://127.0.0.1:3000 npm test || echo "Self-test reported problems: see 'journalctl -u sprint-sync-api -n 50'"''',
     '''echo "==> Checking blockchain connection"
curl -s http://127.0.0.1:3000/api/health | grep -q '"reachable":true' && echo "Blockchain online." || echo "Blockchain not reachable yet: see 'journalctl -u hardhat -n 50'"''',
     "replace the self-test that failed by default")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app-dir", default="sprint-sync", help="folder containing server/, public/, deploy/")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    base = pathlib.Path(a.app_dir)
    if not (base / "server" / "index.js").exists():
        sys.exit(f"Cannot find {base}/server/index.js. Run from the repo root or pass --app-dir.")
    problems = 0
    by_file = {}
    for p, old, new, why in EDITS: by_file.setdefault(p, []).append((old, new, why))
    for rel, items in by_file.items():
        f = base / rel
        if not f.exists():
            print(f"MISSING  {f}"); problems += 1; continue
        text = f.read_text(encoding="utf-8"); orig = text; ok = True; notes = []
        for old, new, why in items:
            if new in text: notes.append(f"  already applied: {why}"); continue
            n = text.count(old)
            if n != 1: notes.append(f"  CANNOT APPLY ({n} matches): {why}"); ok = False; continue
            text = text.replace(old, new, 1); notes.append(f"  {'would apply' if a.check else 'applied'}: {why}")
        print(("OK       " if ok else "PROBLEM  ") + str(f)); print("\n".join(notes))
        if not ok: problems += 1; continue
        if text != orig and not a.check: f.write_text(text, encoding="utf-8", newline="")
    print("\nDone." if not problems else f"\n{problems} file(s) need attention (nothing was written for those).")
    sys.exit(1 if problems else 0)

if __name__ == "__main__": main()

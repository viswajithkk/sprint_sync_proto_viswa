"""End-to-end test of both REAL agents against a RUNNING test server: enrollment, connection status, remote wipe, signed upload.
Only for a throwaway server. It wipes sample files that it creates itself in a temporary folder.
    BASE=http://127.0.0.1:3000 ADMIN_PASSWORD=... TECH_PASSWORD=... python3 test_agents.py        (Linux without a screen: xvfb-run -a python3 ...)
"""
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
BASE = os.environ["BASE"].rstrip("/")
TMP = Path(tempfile.mkdtemp(prefix="sdw-agents-")).resolve()
os.environ["SDW_DATA_DIR"] = str(TMP / "desktop-data")      # never the real enrollment of this computer
TOKEN = None


def web(path, body=None, method=None):
    """The website's API, signed in as Admin."""
    req = urllib.request.Request(BASE + "/api" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + TOKEN} if TOKEN else {})})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read())


def until(check, what, seconds=30, tick=lambda: time.sleep(.2)):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = check()
        if value:
            return value
        tick()
    raise AssertionError("Timed out: " + what)


def online(agent_id):
    """The status on the Connected page. The Devices page and the blockchain map must agree with it."""
    def connected():
        return next(x for x in web("/agents") if x["id"] == agent_id)
    while True:
        a = connected()
        pages = [next(x for x in page if x["id"] == a["device_id"])["connection"]["online"] for page in (web("/devices"), web("/blockchain/map")["devices"])]
        if connected()["online"] == a["online"]:            # otherwise it changed while reading: read again
            assert pages == [a["online"]] * 2, "the pages disagree"
            return a["online"]


def sample(name):
    d = TMP / name
    (d / "sub").mkdir(parents=True)
    for f in ("a.txt", "sub/b.bin"):
        (d / f).write_bytes(b"sample" * 5000)
    return d


def new_code(device):
    web("/devices", {"id": device, "serial": "SN-" + device, "model": "Test PC"})
    return web("/agents/enroll-code", {"deviceId": device})["code"]


def request_wipe(agent_id, device, *paths):
    r = web(f"/agents/{agent_id}/commands", {"scope": "folders", "paths": [str(p) for p in paths], "method": "DOD_3PASS", "confirmText": "SN-" + device})
    return r["command"]["id"], r["code"]


def command(cid):
    return next(c for c in web("/commands") if c["id"] == cid)


class Agents(unittest.TestCase):
    def assert_wiped(self, cid, folder, seconds=60, tick=lambda: time.sleep(.2)):
        c = until(lambda: (lambda x: x if x["status"] in ("completed", "failed", "cancelled") else None)(command(cid)), "remote wipe", seconds, tick)
        self.assertEqual(c["status"], "completed", c["message"])
        self.assertFalse(folder.exists())
        self.assertEqual(len(c["certificate_ids"]), 1)
        self.assertEqual(web("/verify/" + c["certificate_ids"][0])["status"], "VALID")
        return c

    def test_background_agent(self):
        app = TMP / "service"
        app.mkdir()
        script = str(shutil.copy(HERE / "secure_data_wipe_headless.py", app))
        run = [sys.executable, "-I", script]
        code = new_code("SVC-1")
        subprocess.run(run + ["enroll", "--server", BASE, "--code", code, "--allow-http"], check=True, timeout=60)
        agent_id = json.loads((app / "agent_state.json").read_text())["agentId"]
        self.assertFalse(online(agent_id))
        p = subprocess.Popen(run + ["run"])
        try:
            until(lambda: online(agent_id), "background agent online")

            keep = sample("svc-keep")                         # "Code required": a service has no screen, so it must refuse
            cid, wipe_code = request_wipe(agent_id, "SVC-1", keep)
            self.assertTrue(wipe_code)
            until(lambda: command(cid)["status"] == "cancelled", "refusal")
            self.assertTrue((keep / "a.txt").exists())

            web("/agents/" + agent_id, {"requireConfirm": False}, "PATCH")
            with self.assertRaises(urllib.error.HTTPError) as e:   # wrong confirmation text on the website
                web(f"/agents/{agent_id}/commands", {"scope": "folders", "paths": [str(keep)], "confirmText": "wrong"})
            self.assertEqual(e.exception.code, 400)
            gone = sample("svc-gone")
            cid, wipe_code = request_wipe(agent_id, "SVC-1", gone, app)   # the agent's own folder must be skipped
            self.assertIsNone(wipe_code)
            c = self.assert_wiped(cid, gone)
            self.assertEqual([s["path"] for s in c["result"]["skipped"]], [str(app)])
            self.assertTrue(Path(script).exists() and (keep / "a.txt").exists())

            if os.name != "nt":
                p.send_signal(signal.SIGTERM)
                self.assertEqual(p.wait(20), 0)
                self.assertFalse(online(agent_id), "still online after the service stopped")
        finally:
            p.kill()
            p.wait()

    def test_desktop_agent(self):
        spec = importlib.util.spec_from_file_location("agent", HERE / "secure_data_wipe_agent.py")
        agent = importlib.util.module_from_spec(spec)
        sys.modules["agent"] = agent
        spec.loader.exec_module(agent)
        url = agent.server_url(BASE, True)
        r = agent.Server().enroll(url, new_code("DESK-1"), "TEST-PC", "Test", True)
        agent.save_json(agent.STATE_FILE, {"agentId": r["agentId"], "token": r["token"], "server": url})
        agent_id, prompts = r["agentId"], []
        app = agent.App()
        tick = lambda: (app.update(), time.sleep(.05))
        errors = mock.patch.object(agent.messagebox, "showerror", side_effect=lambda t, m, **k: prompts.append(m))
        try:
            until(lambda: app.pc_pill.cget("text") == "This PC: Online", "app shows online", tick=tick)
            self.assertTrue(online(agent_id))

            folder = sample("desk-local")                     # wipe at the keyboard, then a signed upload
            path, cert = agent.run_wipe(str(folder), "tech", "DESK-1", "DOD_3PASS", 2, lambda *a: None, lambda *a: None, agent.threading.Event())
            app.server.connect(BASE, "tech", os.environ["TECH_PASSWORD"], True)
            self.assertIn("anchored", app.submit_one(path, cert))
            self.assertEqual(web("/verify/" + cert["certificate_id"])["status"], "VALID")

            folder = sample("desk-remote")                    # remote wipe: a wrong code first, then the right one
            cid, code = request_wipe(agent_id, "DESK-1", folder)
            answers = ["000-000" if code != "000-000" else "111-111", code]
            with errors, mock.patch.object(agent.simpledialog, "askstring", side_effect=lambda *a, **k: (prompts.append(a[1]), answers.pop(0))[1]):
                until(lambda: any("Wrong code" in m for m in prompts), "wrong code refused", tick=tick)
                self.assertTrue((folder / "a.txt").exists())
                self.assert_wiped(cid, folder, tick=tick)
            self.assertIn(str(folder), prompts[0])            # the person sees what will be erased

            app.on_close()
            self.assertFalse(online(agent_id), "still online after the app closed")
        finally:
            app.hb_stop.set()


if __name__ == "__main__":
    TOKEN = web("/auth/login", {"username": "admin", "password": os.environ["ADMIN_PASSWORD"]})["token"]
    try:
        unittest.main(verbosity=2)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)

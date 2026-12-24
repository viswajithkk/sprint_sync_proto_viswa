"""End-to-end test of both REAL agents against a RUNNING test server: enrollment, connection status, remote wipe, signed upload.
Only for a throwaway server. It wipes sample files that it creates itself in a temporary folder.
    BASE=http://127.0.0.1:3000 ADMIN_PASSWORD=... TECH_PASSWORD=... python3 test_agents.py        (Linux without a screen: xvfb-run -a python3 ...)
"""
import http.server
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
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
    return web("/devices", {"id": device, "serial": "SN-" + device, "model": "Test PC"})["enrollment"]["code"]


def request_wipe(agent_id, device, *paths):
    r = web(f"/agents/{agent_id}/commands", {"scope": "folders", "paths": [str(p) for p in paths], "method": "DOD_3PASS", "confirmText": "SN-" + device})
    return r["command"]["id"], r["code"]


def command(cid):
    return next(c for c in web("/commands") if c["id"] == cid)


def load_agent(name, file):
    spec = importlib.util.spec_from_file_location(name, file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def cert_files(folder):
    return sorted(p.name for p in folder.glob("SecureDataWipe-*.json"))


class Engine(unittest.TestCase):
    """What may never happen in a wipe, checked in both agents."""

    @classmethod
    def setUpClass(cls):
        app = TMP / "engine"
        app.mkdir()
        cls.service = load_agent("engine_service", shutil.copy(HERE / "secure_data_wipe_headless.py", app))
        cls.desktop = load_agent("engine_desktop", HERE / "secure_data_wipe_agent.py")
        go = cls.service.threading.Event()
        cls.wipes = {
            "service": (cls.service, lambda t: cls.service.run_wipe(str(t), "op", "D", "DOD_3PASS", lambda *a: None, go, "CMD-1")),
            "desktop": (cls.desktop, lambda t: cls.desktop.run_wipe(str(t), "op", "D", "DOD_3PASS", None, lambda *a: None, lambda *a: None, go))}

    def untouched(self, folder):
        self.assertEqual([(folder / f).read_bytes() for f in ("a.txt", "sub/b.bin")], [b"sample" * 5000] * 2)

    def test_hard_link(self):
        for name, (module, wipe) in self.wipes.items():
            with self.subTest(name):
                folder, outside = sample("link-" + name), TMP / ("outside-" + name)
                outside.write_bytes(b"keep me")
                os.link(outside, folder / "sub" / "second-name")
                with self.assertRaisesRegex(PermissionError, "hard link"):
                    wipe(folder)
                self.untouched(folder)
                self.assertEqual(outside.read_bytes(), b"keep me")

    def test_file_in_use(self):
        for name, (module, wipe) in self.wipes.items():
            with self.subTest(name):
                folder = sample("use-" + name)
                real, busy = module._open_alone, folder / "sub" / "b.bin"
                if os.name == "nt":
                    with open(busy, "rb"):                # really open in another place
                        with self.assertRaisesRegex(PermissionError, "in use"):
                            wipe(folder)
                else:                                     # Linux does not lock files: act as if it did
                    def locked(p):
                        if p == busy:
                            raise PermissionError(13, "locked")
                        real(p)
                    with mock.patch.object(module, "_open_alone", locked), self.assertRaisesRegex(PermissionError, "in use"):
                        wipe(folder)
                self.untouched(folder)

    def test_stopped_halfway_is_a_failure(self):
        for name, (module, wipe) in self.wipes.items():
            with self.subTest(name):
                folder, real = sample("half-" + name), module.wipe_file

                def fails(path, *a):
                    if path.name == "b.bin":
                        raise PermissionError(13, "taken by another program")
                    return real(path, *a)
                with mock.patch.object(module, "wipe_file", fails), self.assertRaisesRegex(module.PartlyWiped, "already overwritten"):
                    wipe(folder)
        srv = mock.Mock()                                 # and the website hears "failed", not "completed, 1 skipped"
        folder = sample("half-report")
        with mock.patch.object(self.service, "wipe_file", side_effect=PermissionError(13, "taken")):
            self.command(srv, folder)
        self.assertEqual(srv.result.call_args[0][2:3] + (srv.result.call_args[0][4],), ("failed", []))

    def command(self, srv, folder):
        info = {"scope": "folders", "paths": [str(folder)], "method": "DOD_3PASS", "requestedBy": "admin"}
        self.service.execute_command(srv, "token", "CMD-1", info, "D", self.service.threading.Event())

    def test_a_garbled_reply_is_a_network_error(self):
        class Garbled(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "500" if self.path.endswith("cut") else "7")
                self.end_headers()
                self.wfile.write(b"<html/>")

            def log_message(self, *a):
                pass
        web_server = http.server.HTTPServer(("127.0.0.1", 0), Garbled)
        threading.Thread(target=web_server.serve_forever, daemon=True).start()
        try:
            desktop = self.desktop.Server()
            desktop.url = "http://127.0.0.1:%d" % web_server.server_port
            for name, module, srv in (("desktop", self.desktop, desktop), ("service", self.service, self.service.Server(desktop.url, True))):
                for path in ("/html", "/cut"):
                    with self.subTest(name + path), self.assertRaises(module.ApiError) as caught:
                        srv._req("GET", path)
                    self.assertEqual(caught.exception.status, 0)
        finally:
            web_server.shutdown()
            web_server.server_close()

    def test_nothing_wiped_is_a_failure(self):
        srv = mock.Mock()
        self.command(srv, TMP / "does-not-exist")
        self.assertEqual(srv.result.call_args[0][2], "failed")

    def test_certificate_waits_until_the_server_has_it(self):
        s, srv, folder = self.service, mock.Mock(), sample("upload")
        shutil.rmtree(s.CERT_DIR, ignore_errors=True)
        srv.certificate.side_effect = s.ApiError(0, "no network")
        with mock.patch.object(s.time, "sleep"):
            self.command(srv, folder)
        self.assertEqual((srv.certificate.call_count, len(cert_files(s.CERT_DIR))), (3, 1))
        self.assertIn("not uploaded yet", srv.result.call_args[0][3])
        runner = s.Runner({"server": "https://example.org", "token": "token"})
        runner.srv = srv
        srv.certificate.side_effect, srv.has.return_value = s.ApiError(409, "Already registered"), False
        runner.upload_waiting()                           # "already there", but the server cannot show it: keep the file
        self.assertEqual(len(cert_files(s.CERT_DIR)), 1)
        runner.refused.clear()
        srv.certificate.side_effect = None
        runner.upload_waiting()
        self.assertEqual(cert_files(s.CERT_DIR), [])
        self.assertEqual(srv.certificate.call_args[0][1], "CMD-1")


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
            self.assertEqual(cert_files(app / "certificates"), [], "the server has the certificate, so its file must be gone")

            if os.name != "nt":
                p.send_signal(signal.SIGTERM)
                self.assertEqual(p.wait(20), 0)
                self.assertFalse(online(agent_id), "still online after the service stopped")
        finally:
            p.kill()
            p.wait()

    def test_desktop_agent(self):
        agent = load_agent("agent", HERE / "secure_data_wipe_agent.py")
        shutil.rmtree(agent.CERT_DIR, ignore_errors=True)
        url = agent.server_url(BASE, True)
        prompts, app = [], agent.App()
        tick = lambda: (app.update(), time.sleep(.05))
        status, tabs = lambda: app.pill.cget("text"), lambda: [app.nb.tab(t, "state") for t in (app.tab_wipe, app.tab_certs, app.tab_account)]

        def sign_in(password=os.environ["TECH_PASSWORD"]):
            app.user.set("tech")
            app.pw.set(password)
            app.do_sign_in()
        errors = mock.patch.object(agent.messagebox, "showerror", side_effect=lambda t, m, **k: prompts.append(m))
        try:
            app.update()                                      # not enrolled: only the enrollment screen, no sign-in
            self.assertEqual((status(), tabs()), ("Offline", ["hidden", "hidden", "normal"]))
            self.assertTrue(app.enroll_card.winfo_ismapped() and not app.signin_card.winfo_ismapped())
            app.url.set(url)
            app.allow_http.set(True)
            app.code.set("AAAA-AAAA")
            app.do_enroll()
            until(lambda: "Invalid" in app.enr_lbl.cget("text"), "wrong enrollment code refused", tick=tick)
            app.code.set(new_code("DESK-1"))
            app.do_enroll()
            until(lambda: app.agent_state.get("token"), "enrolled in the app", tick=tick)
            app.update()
            self.assertTrue(app.signin_card.winfo_ismapped() and not app.enroll_card.winfo_ismapped())
            self.assertEqual((status(), tabs(), app.device.get()), ("Offline", ["normal"] * 3, "DESK-1"))
            agent_id = app.agent_state["agentId"]
            self.assertFalse(online(agent_id), "online before anybody signed in")

            sign_in("wrong password")
            until(lambda: "Invalid" in app.conn_lbl.cget("text"), "wrong password refused", tick=tick)
            self.assertEqual((status(), online(agent_id)), ("Offline", False))
            sign_in()
            until(lambda: status() == "Online: tech", "app shows online", tick=tick)
            self.assertTrue(online(agent_id))
            app.do_sign_out()
            self.assertEqual((status(), online(agent_id)), ("Offline", False))

            sign_in()                                         # a network failure shows Offline, and it recovers without a new sign-in
            until(lambda: status() == "Online: tech", "online again", tick=tick)
            with mock.patch.object(agent, "HEARTBEAT_SECONDS", .5):
                app.do_sign_out()
                sign_in()
                until(lambda: status() == "Online: tech", "online with a fast heartbeat", tick=tick)
                with mock.patch.object(agent.Server, "heartbeat", side_effect=agent.ApiError(0, "no network")):
                    until(lambda: status() == "Offline", "offline without a network", tick=tick)
                until(lambda: status() == "Online: tech", "online when the network is back", tick=tick)

            folder = sample("desk-local")                     # wipe at the keyboard, then a signed upload
            path, cert = agent.run_wipe(str(folder), "tech", "DESK-1", "DOD_3PASS", 2, lambda *a: None, lambda *a: None, agent.threading.Event())
            self.assertIn("anchored", app.submit_one(path, cert))
            self.assertEqual(web("/verify/" + cert["certificate_id"])["status"], "VALID")

            self.assertEqual(cert_files(agent.CERT_DIR), [], "uploaded, so the file must be gone")
            app.refresh_certs()
            self.assertTrue(app.ctree.exists(cert["certificate_id"]), "still in the list")

            folder = sample("desk-later")                    # wiped without an upload: the app sends it by itself
            app.up_next = 0
            path, cert = agent.run_wipe(str(folder), "tech", "DESK-1", "DOD_3PASS", 2, lambda *a: None, lambda *a: None, agent.threading.Event())
            until(lambda: not path.exists(), "automatic upload", tick=tick)
            self.assertEqual(web("/verify/" + cert["certificate_id"])["status"], "VALID")

            folder = sample("desk-old")                      # uploaded before this computer was enrolled as another device
            path, cert = agent.run_wipe(str(folder), "tech", "OLD-1", "DOD_3PASS", 2, lambda *a: None, lambda *a: None, agent.threading.Event())
            self.assertIn("Upload failed", app.submit_one(path, cert))
            self.assertTrue(path.exists(), "the server does not have it, so the file must stay")
            with mock.patch.object(agent.Server, "has", return_value=True):
                self.assertIn("Registered", app.submit_one(path, cert))
            self.assertFalse(path.exists())

            folder = sample("desk-remote")                    # remote wipe: a wrong code first, then the right one
            cid, code = request_wipe(agent_id, "DESK-1", folder)
            answers = ["000-000" if code != "000-000" else "111-111", code]
            with errors, mock.patch.object(agent.simpledialog, "askstring", side_effect=lambda *a, **k: (prompts.append(a[1]), answers.pop(0))[1]):
                until(lambda: any("Wrong code" in m for m in prompts), "wrong code refused", tick=tick)
                self.assertTrue((folder / "a.txt").exists())
                self.assert_wiped(cid, folder, tick=tick)
            self.assertIn(str(folder), prompts[0])            # the person sees what will be erased
            self.assertEqual(cert_files(agent.CERT_DIR), [])

            app.on_close()
            self.assertFalse(online(agent_id), "still online after the app closed")
            app = agent.App()                                 # opened again: Offline until somebody signs in
            app.update()
            self.assertEqual((status(), online(agent_id)), ("Offline", False))
            sign_in()
            until(lambda: status() == "Online: tech", "online after opening again", tick=tick)
            self.assertTrue(online(agent_id))
            web("/agents/" + agent_id, method="DELETE")       # revoked on the website: back to the enrollment screen
            until(lambda: not app.agent_state, "revoked", tick=tick)
            app.update()
            self.assertEqual((status(), tabs(), app.enroll_card.winfo_ismapped()), ("Offline", ["hidden", "hidden", "normal"], 1))
            app.on_close()
        finally:
            app.hb_stop.set()


if __name__ == "__main__":
    TOKEN = web("/auth/login", {"username": "admin", "password": os.environ["ADMIN_PASSWORD"]})["token"]
    try:
        unittest.main(verbosity=2)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)

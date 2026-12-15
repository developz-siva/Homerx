import http.server, json, os, tempfile, threading, unittest, urllib.request
import reboot as rb, wifi_monitor as w


class Sim:
    """A fake AP + clients on a fake clock: power off/on, a boot time, then radios, association and ping come back one by one."""
    def __init__(self, clients, boot=30, assoc=(5, 12, 20), cut_works=True, never=(), noping=()):
        self.t, self.power, self.t_on, self.boot, self.cut_works = 1000.0, True, None, boot, cut_works
        self.cl = {f"aa:bb:cc:00:00:0{i}": {"ip": f"10.0.0.{i + 1}", "host": f"dev{i}", "assoc": assoc[i % len(assoc)]} for i in range(clients)}
        self.never, self.noping, self.session_ok, self.rc_calls, self.fast_poll = set(never), set(noping), True, 0, False
        self.calls = []
        self.hook = None
    # clock
    def clock(self): return self.t
    def sleep(self, s):
        self.t += s
        if self.hook: self.hook(self)
    # AP state
    def up(self): return self.power and (self.t_on is None or self.t >= self.t_on + self.boot)
    def client_up(self, mac): return self.up() and (mac not in self.never or self.t_on is None) and (self.t_on is None or self.t >= self.t_on + self.boot + self.cl[mac]["assoc"])
    def ping(self, ip):
        for mac, c in self.cl.items():
            if c["ip"] == ip: return 4.0 if (self.client_up(mac) and mac not in self.noping and (self.t_on is None or self.t >= self.t_on + self.boot + c["assoc"] + 2)) else None
        return 8.0 if (ip == "8.8.8.8" and self.up()) else None
    # what Monitor offers
    @property
    def state(self):
        cl = [{"mac": m, "host": c["host"], "ips": [c["ip"]], "band": "5G"} for m, c in self.cl.items() if self.client_up(m)] if self.session_ok else []
        return {"ts": self.t, "clients": cl, "radios": [{"iface": "wl0"}] if self.up() and self.session_ok else []}
    def dut_alive(self): return self.up() and self.session_ok
    def reconnect_device(self):
        self.rc_calls += 1
        if self.up(): self.session_ok = True
        return self.up()
    # controller
    manual = False
    def off(self):
        self.calls.append("off")
        if self.cut_works: self.power = False; self.session_ok = False
    def on(self):
        self.calls.append("on"); self.power = True; self.t_on = self.t
    def describe(self): return "fake switch"


def run(sim, **o):
    opts = {"off_secs": 10, "timeout": 200, "limit": 120, "cycles": 1, "pause": 5, "streak": 2, "wan_host": "8.8.8.8", **o}
    t = rb.RebootTest(sim, sim, opts, sim.ping, clock=sim.clock, sleep=sim.sleep)
    t.run(); return t.snapshot()


class Reboot(unittest.TestCase):
    def test_pass_and_times(self):
        s = run(Sim(3))
        self.assertEqual(s["state"], "done", s.get("error")); r = s["results"][0]
        self.assertEqual(r["verdict"], "PASS", r["reasons"]); self.assertEqual(r["tracked"], 3)
        self.assertTrue(all(c["status"] == "OK" for c in r["clients"]))
        self.assertTrue(30 + 20 <= r["recovery_s"] <= 30 + 20 + 8, r["recovery_s"])       # boot 30 + slowest client 20 (+ ping streak)
        self.assertIsNotNone(r["t_down_s"]); self.assertIsNotNone(r["t_dut_s"]); self.assertIsNotNone(r["t_wan_s"]); self.assertGreater(r["outage_s"], r["recovery_s"])
        self.assertEqual(s["summary"]["verdict"], "PASS")
        self.assertTrue(any("associated" in e[1] for e in r["events"]))

    def test_client_never_returns_fails(self):
        sim = Sim(3, never=["aa:bb:cc:00:00:01"]); s = run(sim, timeout=90)
        r = s["results"][0]; self.assertEqual(r["verdict"], "FAIL"); self.assertIsNone(r["recovery_s"])
        self.assertEqual([c["status"] for c in r["clients"]].count("MISSING"), 1); self.assertIn("did not come back", r["reasons"][0]); self.assertIn("dev1", r["reasons"][0])

    def test_slow_recovery_fails_limit(self):
        r = run(Sim(2, boot=60), limit=40)["results"][0]
        self.assertEqual(r["verdict"], "FAIL"); self.assertTrue(all(c["status"] == "SLOW" for c in r["clients"])); self.assertIn("limit", r["reasons"][0])

    def test_switch_that_does_nothing_is_an_invalid_test(self):
        sim = Sim(2, cut_works=False); s = run(sim)
        r = s["results"][0]; self.assertEqual(r["verdict"], "FAIL"); self.assertIn("never went down", r["reasons"][0]); self.assertEqual(sim.calls, ["off", "on"])   # power is always restored

    def test_client_that_does_not_ping_is_judged_on_association(self):
        sim = Sim(2, noping=["aa:bb:cc:00:00:01"]); r = run(sim)["results"][0]
        self.assertEqual(r["verdict"], "PASS", r["reasons"]); self.assertEqual({c["name"]: c["mode"] for c in r["clients"]}, {"dev0": "traffic", "dev1": "assoc"})

    def test_selected_clients_only(self):
        r = run(Sim(3), macs=["aa:bb:cc:00:00:02"])["results"][0]; self.assertEqual([c["name"] for c in r["clients"]], ["dev2"])

    def test_no_clients_is_an_error(self):
        s = run(Sim(0)); self.assertEqual(s["state"], "error"); self.assertIn("No clients", s["error"])

    def test_manual_mode_measures_from_power_loss(self):
        sim = Sim(2)
        def hook(sm):                                                  # "Alexa": off at +12 s, on at +40 s (after the test starts)
            if sm.t >= 1012 and sm.power and sm.t_on is None and not sm.calls: sm.calls.append("hand-off"); sm.power = False; sm.session_ok = False
            if sm.t >= 1040 and not sm.power: sm.power = True; sm.t_on = sm.t
        sim.hook = hook; sim.manual = True
        r = run(sim)["results"][0]
        self.assertEqual(r["verdict"], "PASS", r["reasons"]); self.assertEqual(r["basis"], "power loss"); self.assertNotIn("off", sim.calls)

    def test_cancel_restores_power(self):
        sim = Sim(2)
        t = rb.RebootTest(sim, sim, {"off_secs": 10, "timeout": 100, "limit": 60, "wan_host": ""}, sim.ping, clock=sim.clock, sleep=sim.sleep)
        sim.hook = lambda sm: t.cancel() if sm.t > 1004 else None
        t.run(); s = t.snapshot(); self.assertEqual(s["state"], "cancelled"); self.assertTrue(sim.power); self.assertEqual(sim.calls[-1], "on")

    def test_cycles_and_summary(self):
        s = run(Sim(2), cycles=2, pause=5)
        self.assertEqual(len(s["results"]), 2); m = s["summary"]; self.assertEqual((m["cycles"], m["pass"]), (2, 2)); self.assertLessEqual(m["min_s"], m["max_s"])


class Controllers(unittest.TestCase):
    def test_http_switch(self):
        seen = []
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self): seen.append((self.path, self.headers.get("Authorization"))); self.send_response(200 if "ok" in self.path else 500); self.end_headers(); self.wfile.write(b"x")
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start(); base = f"http://127.0.0.1:{srv.server_port}"
        try:
            c = rb.make_controller({"type": "http", "url_off": base + "/ok?off", "url_on": base + "/ok?on", "user": "u", "password": "p"}); c.off(); c.on()
            self.assertEqual([p for p, _ in seen], ["/ok?off", "/ok?on"]); self.assertTrue(seen[0][1].startswith("Basic "))
            with self.assertRaises(rb.PowerError): rb.make_controller({"type": "http", "url_off": base + "/bad", "url_on": base + "/bad"}).off()
        finally: srv.shutdown()
        with self.assertRaises(rb.PowerError): rb.make_controller({"type": "http", "url_off": "ftp://x", "url_on": "http://y"})

    def test_command_manual_and_errors(self):
        f = os.path.join(tempfile.mkdtemp(), "log.txt")
        c = rb.make_controller({"type": "command", "cmd_off": f"echo off >> {f}", "cmd_on": f"echo on >> {f}"}); c.off(); c.on()
        self.assertEqual(open(f).read().split(), ["off", "on"])
        with self.assertRaises(rb.PowerError): rb.make_controller({"type": "command", "cmd_off": "exit 3", "cmd_on": "true"}).off()
        with self.assertRaises(rb.PowerError): rb.make_controller({"type": "command", "cmd_off": "", "cmd_on": ""})
        self.assertTrue(rb.make_controller({"type": "manual"}).manual)
        with self.assertRaises(rb.PowerError): rb.make_controller({"type": "nope"})

    def test_tapo_needs_fields_and_package(self):
        with self.assertRaises(rb.PowerError): rb.make_controller({"type": "tapo", "ip": "1.2.3.4"})
        c = rb.make_controller({"type": "tapo", "model": "P110", "ip": "192.168.1.5", "user": "a@b.c", "password": "x"})
        try: import tapo; self.skipTest("tapo installed")
        except ImportError:
            with self.assertRaises(rb.PowerError) as e: c.on()
            self.assertIn("pip install tapo", str(e.exception))
        self.assertNotIn("password", rb.public_spec({"type": "tapo", "ip": "1", "password": "x"}))


class Outputs(unittest.TestCase):
    def test_csv_json_pdf(self):
        s = run(Sim(2)); d = tempfile.mkdtemp(); rb.save_run(s, d)
        self.assertTrue(any(f.endswith(".json") for f in os.listdir(d))); self.assertIn("reboot_cycles.csv", os.listdir(d))
        self.assertIn(b"dev0", rb.to_csv(s)); pdf = rb.build_pdf(s); self.assertTrue(pdf.startswith(b"%PDF") and len(pdf) > 1500)
        import re, zlib
        txt = b" ".join(zlib.decompress(m) for m in re.findall(rb"stream\n(.*?)\nendstream", pdf, re.S)); self.assertIn(b"REBOOT TEST: PASS", txt)


class MonitorHooks(unittest.TestCase):
    def test_dut_alive_and_start_errors(self):
        m = w.Monitor.__new__(w.Monitor); m.runner, m.be, m.tests, m.reboot, m.settings_path, m.log_dir = None, None, [], None, None, None
        self.assertFalse(m.dut_alive()); self.assertIn("Connect", m.start_reboot({"power": {"type": "manual"}})["error"])
        class R:
            ok = True
            def run(self, c, timeout=0):
                if not self.ok: raise OSError("down")
                return "hx_ok\n"
        m.runner, m.be = R(), object(); self.assertTrue(m.dut_alive()); m.runner.ok = False; self.assertFalse(m.dut_alive())
        self.assertIn("error", m.test_power({"type": "http", "url_off": "x", "url_on": "y"}))

    def test_pages_served(self):
        import urllib.error
        srv_port = 8095
        import subprocess, sys, time
        p = subprocess.Popen([sys.executable, "wifi_monitor.py", "--backend", "sim", "--port", str(srv_port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(40):
                try: urllib.request.urlopen(f"http://127.0.0.1:{srv_port}/api/reboot", timeout=1); break
                except Exception: time.sleep(0.25)
            page = urllib.request.urlopen(f"http://127.0.0.1:{srv_port}/reboot", timeout=3).read().decode(); self.assertIn("Reboot tests", page); self.assertIn("api/reboot/start", page)
            j = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{srv_port}/api/reboot", timeout=3).read()); self.assertEqual(j["status"]["state"], "idle")
            with self.assertRaises(urllib.error.HTTPError) as e: urllib.request.urlopen(f"http://127.0.0.1:{srv_port}/api/reboot/report.pdf", timeout=3)
            self.assertEqual(e.exception.code, 404)
            rq = urllib.request.Request(f"http://127.0.0.1:{srv_port}/api/reboot/start", data=b'{"power":{"type":"manual"}}', headers={"Content-Type": "application/json"})
            self.assertIn("error", json.loads(urllib.request.urlopen(rq, timeout=3).read()))              # sim has no real connection to reboot
        finally: p.terminate()


if __name__ == "__main__": unittest.main()

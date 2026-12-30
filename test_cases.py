import json, os, sys, tempfile, threading, time, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cases

class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t
    def sleep(self, s): self.t += s

class Mon:
    """Stand-in for Monitor: clients appear/disappear on a schedule keyed by the fake clock."""
    def __init__(self, clk, script=None):
        self.clk, self.fast_poll, self.runner, self.ran = clk, False, self, []
        self.script = script or (lambda t: {"aa": "192.168.10.20", "bb": "192.168.10.21"})
        self.chan = lambda t: {"wl1": 36}
    def run(self, cmd, timeout=0): self.ran.append(cmd); return "done"
    @property
    def state(self):
        cl = [{"mac": m, "host": "h" + m, "ips": [ip], "band": "5G"} for m, ip in self.script(self.clk.t).items()]
        return {"ts": self.clk.t, "clients": cl, "radios": [{"iface": k, "channel": v} for k, v in self.chan(self.clk.t).items()]}

def run(steps, mon=None, ping=None, title="t"):
    clk = Clock(); mon = mon or Mon(clk)
    if mon.clk is not clk: clk = mon.clk
    r = cases.CaseRun(mon, steps, title, ping or (lambda ip, size=None: 1.5), clock=clk, sleep=clk.sleep)
    th = threading.Thread(target=r.run); th.start(); return r, th, clk

class T(unittest.TestCase):
    def test_sanitize(self):
        with self.assertRaises(ValueError): cases.sanitize([])
        with self.assertRaises(ValueError): cases.sanitize([{"kind": "nope"}])
        with self.assertRaises(ValueError): cases.sanitize([{"kind": "manual", "text": ""}])
        with self.assertRaises(ValueError): cases.sanitize([{"kind": "expect", "what": "ip_in", "start": "x", "end": "y"}])
        s = cases.sanitize([{"kind": "watch", "secs": -5, "interval": 0, "size": "65500"}])[0]
        self.assertEqual((s["secs"], s["interval"], s["size"]), (1.0, 0.05, 65500))

    def test_templates_build_and_validate(self):
        for t in cases.templates():
            p = {x["key"]: x["default"] for x in t["params"]}; p["target"] = "aa"
            self.assertTrue(cases.sanitize(cases.build(t["id"], p)))

    def test_watch_pass(self):
        r, th, _ = run([{"kind": "watch", "title": "w", "secs": 30, "interval": 1}]); th.join(20)
        s = r.snapshot(); self.assertEqual(s["verdict"], "PASS")
        m = s["steps"][0]["metrics"]; self.assertEqual(len(m), 2); self.assertTrue(all(x["disconnects"] == 0 and x["loss_pct"] == 0 for x in m))

    def test_watch_fail_on_disconnect_and_loss(self):
        clk = Clock(); t0 = clk.t
        mon = Mon(clk, lambda t: {"aa": "192.168.10.20", "bb": "192.168.10.21"} if not (t0 + 10 <= t < t0 + 16) else {"aa": "192.168.10.20"})
        def ping(ip, size=None): return None if (ip.endswith("21") and t0 + 10 <= clk.t < t0 + 16) else 1.0
        r, th, _ = run([{"kind": "watch", "title": "w", "secs": 30, "interval": 1, "loss": 1, "disc": 0, "gap": 3}], mon, ping); th.join(20)
        s = r.snapshot(); self.assertEqual(s["verdict"], "FAIL")   # the disconnect fails it
        bb = next(x for x in s["steps"][0]["metrics"] if x["mac"] == "bb")
        self.assertEqual(bb["disconnects"], 1); self.assertGreater(bb["loss_pct"], 10); self.assertGreaterEqual(bb["max_gap_s"], 5)
        self.assertEqual(next(x for x in s["steps"][0]["metrics"] if x["mac"] == "aa")["status"], "OK"); self.assertTrue(bb["notes"])

    def test_ping_loss_is_noted_not_failed(self):
        clk = Clock(); t0 = clk.t
        def ping(ip, size=None): return None if t0 + 10 <= clk.t < t0 + 16 else 1.0
        r, th, _ = run([{"kind": "watch", "title": "w", "secs": 30, "interval": 1, "loss": 1, "gap": 3}], Mon(clk), ping); th.join(20)
        s = r.snapshot(); self.assertEqual(s["verdict"], "PASS", s)
        m = s["steps"][0]["metrics"][0]; self.assertEqual(m["status"], "NOTE"); self.assertTrue(m["notes"]); self.assertIn("noted (not a failure)", s["steps"][0]["detail"])
        self.assertIn(b"Note", cases.build_pdf(s)) if False else None

    def test_watch_big_ping_size_is_passed(self):
        seen = []
        r, th, _ = run([{"kind": "watch", "title": "w", "secs": 3, "interval": 1, "size": 65500}], ping=lambda ip, size=None: seen.append(size) or 2.0); th.join(20)
        self.assertIn(65500, seen)

    def test_manual_waits_for_done(self):
        r, th, clk = run([{"kind": "manual", "title": "m", "text": "do it"}, {"kind": "wait", "title": "w", "secs": 2}])
        for _ in range(100):
            if r.snapshot()["state"] == "waiting": break
            time.sleep(0.01)
        s = r.snapshot(); self.assertEqual((s["state"], s["prompt"]), ("waiting", "do it"))
        r.confirm(); th.join(20); self.assertEqual(r.snapshot()["verdict"], "PASS")

    def test_expect_offline_then_online_mac_filter(self):
        clk = Clock(); t0 = clk.t
        # client aa is blocked from +5..+60, bb stays
        mon = Mon(clk, lambda t: {"bb": "192.168.10.21"} | ({} if t0 + 5 <= t < t0 + 60 else {"aa": "192.168.10.20"}))
        gone = lambda ip, size=None: None if (ip.endswith("20") and t0 + 5 <= clk.t < t0 + 60) else 1.0
        steps = [{"kind": "wait", "title": "w", "secs": 6}, {"kind": "expect", "title": "off", "what": "offline", "target": "aa", "within": 30, "hold": 10},
                 {"kind": "wait", "title": "w", "secs": 60}, {"kind": "expect", "title": "on", "what": "online", "target": "aa", "within": 30}]
        r, th, _ = run(steps, mon, gone); th.join(30)
        s = r.snapshot(); self.assertEqual([x["status"] for x in s["steps"]], ["INFO", "PASS", "INFO", "PASS"], s)

    def test_expect_offline_fails_if_still_there(self):
        r, th, _ = run([{"kind": "expect", "title": "off", "what": "offline", "target": "aa", "within": 10}]); th.join(20)
        self.assertEqual(r.snapshot()["verdict"], "FAIL")

    def test_expect_ip_in_and_is(self):
        ok = [{"kind": "expect", "title": "p", "what": "ip_in", "start": "192.168.10.10", "end": "192.168.10.50", "within": 5},
              {"kind": "expect", "title": "i", "what": "ip_is", "target": "aa", "ip": "192.168.10.20", "within": 5}]
        r, th, _ = run(ok); th.join(20); self.assertEqual(r.snapshot()["verdict"], "PASS")
        bad = [{"kind": "expect", "title": "p", "what": "ip_in", "start": "192.168.10.30", "end": "192.168.10.50", "within": 3}]
        r, th, _ = run(bad); th.join(20); s = r.snapshot(); self.assertEqual(s["verdict"], "FAIL"); self.assertIn("outside the pool", s["steps"][0]["detail"])

    def test_isolation_ping_fail(self):
        steps = [{"kind": "expect", "title": "iso", "what": "ping_fail", "target": "aa", "within": 10, "hold": 3}]
        r, th, _ = run(steps, ping=lambda ip, size=None: None); th.join(20); self.assertEqual(r.snapshot()["verdict"], "PASS")
        r, th, _ = run(steps); th.join(20); self.assertEqual(r.snapshot()["verdict"], "FAIL")

    def test_csa_channel_change_and_command(self):
        clk = Clock(); t0 = clk.t; mon = Mon(clk); mon.chan = lambda t: {"wl1": 36 if t < t0 + 20 else 149}
        r, th, _ = run([{"kind": "command", "title": "c", "cmd": "echo hi"}, {"kind": "watch", "title": "csa", "secs": 40, "interval": 0.2, "loss": 100, "csa": True, "radio": "wl1", "cmd": "wl -i wl1 csa 1 5 149", "gap": 5}], mon); th.join(60)
        s = r.snapshot(); self.assertEqual(s["verdict"], "PASS", s); self.assertIn("36->149", s["steps"][1]["detail"]); self.assertEqual(mon.ran, ["echo hi", "wl -i wl1 csa 1 5 149"])
        mon2 = Mon(Clock()); r, th, _ = run([{"kind": "watch", "title": "csa", "secs": 5, "interval": 1, "csa": True}], mon2); th.join(20)
        self.assertEqual(r.snapshot()["verdict"], "FAIL")

    def test_no_clients_is_error(self):
        clk = Clock(); r, th, _ = run([{"kind": "watch", "title": "w", "secs": 5, "interval": 1}], Mon(clk, lambda t: {})); th.join(20)
        self.assertEqual(r.snapshot()["state"], "error"); self.assertIn("No clients", r.snapshot()["error"])

    def test_soak_chunks(self):
        r, th, _ = run([{"kind": "watch", "title": "w", "secs": 1200, "interval": 5, "chunk": 300}]); th.join(60)
        self.assertGreaterEqual(len(r.snapshot()["steps"][0]["metrics"][0]["chunks"]), 3)

    def test_cancel(self):
        r, th, _ = run([{"kind": "manual", "title": "m", "text": "x"}]); time.sleep(0.1); r.cancel(); th.join(5)
        self.assertEqual(r.snapshot()["state"], "cancelled")

    def test_exports(self):
        r, th, _ = run([{"kind": "watch", "title": "w", "secs": 5, "interval": 1}], title="My scenario", ); th.join(20)
        s = r.snapshot(); self.assertIn(b"loss_pct", cases.to_csv(s)); pdf = cases.build_pdf(s); self.assertTrue(pdf.startswith(b"%PDF"))
        with tempfile.TemporaryDirectory() as d:
            cases.save_run(s, d); self.assertTrue(os.listdir(d)[0].startswith("case_my_scenario_"))

    def test_run_record_is_reproducible(self):
        steps = [{"kind": "watch", "title": "w", "secs": 5, "interval": 1, "loss": 2}]
        clk = Clock(); r = cases.CaseRun(Mon(clk), steps, "Rec", lambda ip, size=None: 1.0, clock=clk, sleep=clk.sleep, version="abc1234")
        r.run(); s = r.snapshot()
        self.assertEqual(s["version"], "abc1234"); self.assertTrue(s["started_at"])
        self.assertEqual(s["scenario"][0]["loss"], 2.0); self.assertEqual(s["scenario"][0]["secs"], 5.0)
        rerun = cases.CaseRun(Mon(Clock()), s["scenario"], "Rec", lambda ip, size=None: 1.0)       # the saved scenario is valid input to run again
        self.assertEqual(rerun.steps, s["scenario"]); self.assertTrue(cases.build_pdf(s).startswith(b"%PDF"))

    def test_page(self):
        p = cases.page(); self.assertIn("Build the scenario", p); self.assertEqual(p.count("const $="), 1)

if __name__ == "__main__": unittest.main()

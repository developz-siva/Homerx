import unittest, time
import scorecard as sc, report, wifi_monitor as w

def row(traffic, grade="GOOD", ip="10.0.0.5", conn=None, ok=True, **kw):
    r = {"state": "done", "traffic": traffic, "ip": ip, "host": "dev-" + ip.split(".")[-1], "label": traffic, "started": 100.0,
         "result": {"ok": ok, "mbps": 5, "conn": conn or {"polls": 30, "missed": 0, "runs": [], "max_gap_s": 0}, "verdict": {"grade": grade, "reasons": ["why"], "required": 5, "ratio": 1.0}}}
    r["result"].update(kw); return r

def ping(ip, loss=0.0, p95=20, jit=3):
    return {"targets": [{"name": ip, "host": ip, "group": "client", "stats": {"sent": 30, "lost": 0, "loss_pct": loss, "p95": p95, "jitter": jit, "avg": 10, "min": 5, "max": 30}}]}

class Score(unittest.TestCase):
    def test_ping_loss_is_noted_not_failed(self):
        c = sc.evaluate({"tests": [row("teams", ip="10.0.0.7"), row("video"), row("game", ip="10.0.0.8")], "ping": {"targets": ping("10.0.0.7", loss=20)["targets"] + ping("10.0.0.5", loss=20)["targets"] + ping("10.0.0.8", loss=20)["targets"]}})
        self.assertNotIn("FAIL", [s["status"] for s in c["steps"]], c["text"]); self.assertIn("noted, not a failure", str(c["steps"]))
    def test_gap_runs(self):
        self.assertEqual(sc.gap_runs([10, 12, 14, 40], 2.0), [3, 1]); self.assertEqual(sc.gap_runs([], 2.0), [])
    def test_all_pass(self):
        c = sc.evaluate({"tests": [row("video"), row("iperf3", ip="10.0.0.6", grade="GOOD"), row("teams", ip="10.0.0.7"), row("game", ip="10.0.0.8")],
                         "ping": {"targets": ping("10.0.0.7")["targets"] + ping("10.0.0.8")["targets"]}})
        self.assertEqual(c["overall"], "PASS", c["text"]); self.assertEqual([s["status"] for s in c["steps"]], ["PASS"] * 4)
    def test_disconnect_fails_step1_and_overall(self):
        c = sc.evaluate({"tests": [row("video", conn={"polls": 30, "missed": 4, "runs": [4], "max_gap_s": 8})]})
        self.assertEqual(c["steps"][0]["status"], "FAIL"); self.assertEqual(c["overall"], "FAIL"); self.assertIn("connected", c["text"])
    def test_single_blip_is_pass_with_note(self):
        c = sc.evaluate({"tests": [row("video", conn={"polls": 30, "missed": 1, "runs": [1], "max_gap_s": 2})]})
        self.assertEqual(c["steps"][0]["status"], "PASS"); self.assertIn("blip", c["steps"][0]["items"][0]["notes"][0])
    def test_video_stall_from_player_fails(self):
        c = sc.evaluate({"tests": [row("video")]}, yt={"10.0.0.5": {"stalls": 2, "stalled_s": 3.5, "qchg": 1, "quality": "hd720", "t": 200}})
        self.assertEqual(c["steps"][1]["status"], "FAIL"); self.assertIn("stalled 2", c["steps"][1]["summary"])
    def test_video_no_stalls_passes_and_stale_report_ignored(self):
        ok = sc.evaluate({"tests": [row("video")]}, yt={"10.0.0.5": {"stalls": 0, "stalled_s": 0.0, "qchg": 0, "quality": "hd1080", "t": 200}})
        self.assertEqual(ok["steps"][1]["status"], "PASS")
        old = sc.evaluate({"tests": [row("video")]}, yt={"10.0.0.5": {"stalls": 9, "stalled_s": 9.0, "qchg": 0, "quality": "x", "t": 50}})
        self.assertEqual(old["steps"][1]["status"], "PASS")        # report from before this test started
    def test_marginal_throughput_or_no_traffic_fails_streaming(self):
        for g in ("MARGINAL", "BAD", "NO TRAFFIC"): self.assertEqual(sc.evaluate({"tests": [row("video", grade=g)]})["steps"][1]["status"], "FAIL")
    def test_game_ping_limits(self):
        c = sc.evaluate({"tests": [row("game")], "ping": ping("10.0.0.5", loss=3.0, p95=80, jit=20)})
        self.assertEqual(c["steps"][1]["status"], "FAIL"); n = " ".join(c["steps"][1]["items"][0]["notes"]); self.assertIn("loss", n); self.assertIn("p95", n); self.assertIn("jitter", n)
    def test_call_needs_good_network(self):
        self.assertEqual(sc.evaluate({"tests": [row("teams")], "ping": ping("10.0.0.5")})["steps"][3]["status"], "PASS")
        self.assertEqual(sc.evaluate({"tests": [row("teams")], "ping": ping("10.0.0.5", jit=45)})["steps"][3]["status"], "FAIL")
        self.assertEqual(sc.evaluate({"tests": [row("zoom", grade="BAD")]})["steps"][3]["status"], "FAIL")
    def test_transfer(self):
        self.assertEqual(sc.evaluate({"tests": [row("iperf3")]})["steps"][2]["status"], "PASS")
        self.assertEqual(sc.evaluate({"tests": [row("iperf3", grade="BAD")]})["steps"][2]["status"], "FAIL")
        t = row("iperf3", ok=False); t["state"] = "error"; t["result"]["error"] = "refused"
        self.assertEqual(sc.evaluate({"tests": [t]})["steps"][2]["status"], "FAIL")
    def test_untested_steps_are_na(self):
        c = sc.evaluate({"tests": [row("iperf3")]}); self.assertEqual([s["status"] for s in c["steps"]], ["PASS", "N/A", "PASS", "N/A"]); self.assertEqual(c["overall"], "PASS")
        self.assertEqual(sc.evaluate({"tests": []})["overall"], "NOT RUN")
    def test_pdf_has_result_banner(self):
        st = {"state": "done", "multi": True, "tests": [dict(row("video"), secs=20)], "summary": {"grade": "GOOD", "good": 1}, "scorecard": sc.evaluate({"tests": [row("video")]})}
        pdf = report.build_report(st, {}); self.assertTrue(pdf.startswith(b"%PDF")); import re, zlib; txt = b" ".join(zlib.decompress(m) for m in re.findall(rb"stream\n(.*?)\nendstream", pdf, re.S)); self.assertIn(b"TEST RESULT: PASS", txt)
    def test_note_yt(self):
        m = w.Monitor.__new__(w.Monitor); m.yt = {}
        w.Monitor.note_yt(m, "10.0.0.5", "STATUS stalls=2 stalled_s=1.5 quality_changes=3 last_quality=hd720")
        self.assertEqual((m.yt["10.0.0.5"]["stalls"], m.yt["10.0.0.5"]["stalled_s"], m.yt["10.0.0.5"]["quality"]), (2, 1.5, "hd720"))
if __name__ == "__main__": unittest.main()


class MemoryEnable(unittest.TestCase):
    def test_enable_needs_connection_then_starts_without_clients(self):
        import tempfile
        m = w.Monitor.__new__(w.Monitor); m.runner, m.mem, m.conn, m.settings_path, m.mem_dir = None, None, {"info": {"transport": "serial"}}, None, tempfile.mkdtemp()
        m.tests = []; m.saved_form = lambda: {}
        self.assertIn("Connect", m.enable_memory()["error"])
        class R:
            def run(self, cmd, timeout=0): return ""
        m.runner = R(); r = m.enable_memory(30)
        try: self.assertEqual(r, {"ok": True, "interval": 30}); self.assertIsNotNone(m.mem)
        finally:
            if m.mem: m.mem.stopped = True


class ClientSetup(unittest.TestCase):
    def test_launcher_gets_the_dashboard_address_and_crlf(self):
        b = w.client_file("start-client.bat", "192.168.10.76:8080").decode()
        self.assertIn("set DASH=http://192.168.10.76:8080", b); self.assertNotIn("@DASHBOARD@", b); self.assertIn("\r\n", b)
        self.assertIn("http://192.168.10.76:8080", w.client_file("start-client.command", "192.168.10.76:8080").decode())
        self.assertIn(b"def main", w.client_file("iperf_client.py", "x"))
    def test_page_lists_downloads(self):
        p = w.client_page("192.168.10.76:8080"); self.assertIn("/client/start-client.bat", p); self.assertIn("python iperf_client.py --dashboard http://192.168.10.76:8080", p)


class Roster(unittest.TestCase):
    def test_online_offline_counts(self):
        ro = {}; mk = lambda m, a=True: {"mac": m, "host": "h" + m[-1], "ips": ["10.0.0." + m[-1]], "band": "5", "active": a}
        r = w.roster_update(ro, [mk("aa:01"), mk("aa:02", False), mk("aa:03")], [], 100.0)
        self.assertEqual((r["online"], r["active"], r["idle"], r["offline"], r["total"]), (3, 2, 1, 0, 3))
        r = w.roster_update(ro, [mk("aa:01")], ["ghost"], 160.0)
        self.assertEqual((r["online"], r["offline"], r["total"]), (1, 3, 4))
        self.assertEqual([o["name"] for o in r["offline_list"]][:2], ["h2", "h3"]); self.assertEqual(r["offline_list"][0]["ago_s"], 60); self.assertTrue(r["offline_list"][-1]["never"])
        r = w.roster_update(ro, [mk("aa:01"), mk("aa:02")], ["h3", "10.0.0.2"], 200.0)           # declared names already in the roster are not counted twice
        self.assertEqual((r["online"], r["offline"]), (2, 1))
        ro.clear(); self.assertEqual(w.roster_update(ro, [], [], 1.0)["total"], 0)

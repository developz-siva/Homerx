"""reboot.py - automatic power-cycle (reboot) test of the AP/router.

A smart switch / IP power switch cuts and restores power to the AP (or you do it by voice - "manual" mode).  Homerx records every
client that is online before, then times how long the AP, its radios and each client take to come back, and proves that traffic really
flows again by pinging every client from this PC.  Results: PASS/FAIL per cycle, a timeline, per-client times, CSV / JSON / PDF.

Power controllers (type):  manual | http | command | tapo
"""
import asyncio, csv, json, os, re, shlex, subprocess, threading, time, urllib.parse, urllib.request, base64
from concurrent.futures import ThreadPoolExecutor

IPV4 = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
DEFAULTS = {"off_secs": 10, "timeout": 300, "limit": 180, "cycles": 1, "pause": 60, "streak": 3, "wan_host": "8.8.8.8", "macs": []}
SECRET_FIELDS = ("password", "pass", "tapo_password")


class PowerError(Exception):
    pass


# --------------------------------------------------------------------------------------------- power controllers
class Manual:
    manual = True
    def off(self): pass
    def on(self): pass
    def describe(self): return "manual (voice / button)"


class Http:
    """Any switch that is driven by URLs: IP power switches, Tasmota, Shelly, Home Assistant / IFTTT webhooks, ..."""
    manual = False
    def __init__(self, s):
        self.u_off, self.u_on = (s.get("url_off") or "").strip(), (s.get("url_on") or "").strip()
        self.method = "POST" if (s.get("method") or "GET").upper() == "POST" else "GET"
        self.user, self.pw = s.get("user") or "", s.get("password") or ""
        for u in (self.u_off, self.u_on):
            if not u.lower().startswith(("http://", "https://")): raise PowerError("The off and on URLs must start with http:// or https://")
    def _call(self, url):
        rq = urllib.request.Request(url, method=self.method, data=b"" if self.method == "POST" else None)
        if self.user: rq.add_header("Authorization", "Basic " + base64.b64encode(f"{self.user}:{self.pw}".encode()).decode())
        try:
            with urllib.request.urlopen(rq, timeout=8) as r:
                r.read(2000)
        except urllib.error.HTTPError as e: raise PowerError(f"the switch answered HTTP {e.code} for {url}")
        except Exception as e: raise PowerError(f"could not reach the switch at {url}: {e}")
    def off(self): self._call(self.u_off)
    def on(self): self._call(self.u_on)
    def describe(self): return f"HTTP switch ({urllib.parse.urlparse(self.u_off).netloc})"


class Command:
    """Runs a command you give (a vendor CLI, a script, curl ...). Only ever started from this PC's own browser."""
    manual = False
    def __init__(self, s):
        self.c_off, self.c_on = (s.get("cmd_off") or "").strip(), (s.get("cmd_on") or "").strip()
        if not self.c_off or not self.c_on: raise PowerError("Give both the off command and the on command.")
    def _run(self, cmd):
        try: p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=40)
        except subprocess.TimeoutExpired: raise PowerError(f"the command did not finish in 40 s: {cmd}")
        if p.returncode: raise PowerError(f"command failed ({p.returncode}): {(p.stderr or p.stdout).strip()[:200]}")
    def off(self): self._run(self.c_off)
    def on(self): self._run(self.c_on)
    def describe(self): return "command"


class Tapo:
    """TP-Link Tapo plug through the optional `tapo` package (pip install tapo): P100 / P105 / P110 / P115."""
    manual = False
    def __init__(self, s):
        self.model = (s.get("model") or "p100").lower()
        if self.model not in ("p100", "p105", "p110", "p115"): raise PowerError("Plug model must be P100, P105, P110 or P115.")
        self.ip, self.user, self.pw = (s.get("ip") or "").strip(), s.get("user") or "", s.get("password") or ""
        if not (self.ip and self.user and self.pw): raise PowerError("Tapo needs the plug's IP address and your Tapo account e-mail and password.")
    async def _go(self, action):
        try: from tapo import ApiClient
        except ImportError: raise PowerError("The Tapo plug needs a small package on this PC:  py -m pip install tapo")
        client = ApiClient(self.user, self.pw)
        plug = await getattr(client, "p110" if self.model in ("p110", "p115") else "p100")(self.ip)
        await getattr(plug, action)()
    def _do(self, action):
        try: asyncio.run(self._go(action))
        except PowerError: raise
        except Exception as e: raise PowerError(f"Tapo plug {self.ip}: {e}")
    def off(self): self._do("off")
    def on(self): self._do("on")
    def describe(self): return f"Tapo {self.model.upper()} ({self.ip})"


def make_controller(spec):
    t = (spec or {}).get("type") or "manual"
    if t == "manual": return Manual()
    if t == "http": return Http(spec)
    if t == "command": return Command(spec)
    if t == "tapo": return Tapo(spec)
    raise PowerError(f"unknown power control type '{t}'")


def public_spec(spec):
    """The controller settings without passwords (what is remembered between runs)."""
    return {k: v for k, v in (spec or {}).items() if k not in SECRET_FIELDS}


# --------------------------------------------------------------------------------------------- the test
def first_ip(c):
    return next((i for i in (c.get("ips") or []) if IPV4.match(str(i))), "")


class RebootTest:
    def __init__(self, mon, ctrl, opts, ping_fn, clock=time.time, sleep=time.sleep, save_dir=None):
        self.mon, self.ctrl, self.ping_fn, self.clock, self.sleep, self.save_dir = mon, ctrl, ping_fn, clock, sleep, save_dir
        o = {**DEFAULTS, **{k: v for k, v in (opts or {}).items() if v not in (None, "")}}
        for k, lo, hi in (("off_secs", 3, 300), ("timeout", 30, 1800), ("limit", 10, 1800), ("cycles", 1, 50), ("pause", 0, 3600), ("streak", 1, 10)):
            try: o[k] = max(lo, min(int(float(o[k])), hi))
            except (TypeError, ValueError): o[k] = DEFAULTS[k]
        o["wan_host"] = str(o.get("wan_host") or "").strip()
        self.o, self.cancel_ev, self.lock = o, threading.Event(), threading.Lock()
        self.status = {"state": "idle", "phase": "", "cycle": 0, "cycles": o["cycles"], "started": None, "events": [], "clients": [], "results": [],
                       "summary": None, "error": "", "opts": o, "power": ctrl.describe(), "manual": ctrl.manual}
        self.thread = None

    # -- helpers
    def _set(self, **kw):
        with self.lock: self.status.update(kw)

    def _event(self, T0, text):
        with self.lock: self.status["events"].append([round(self.clock() - T0, 1) if T0 else 0.0, text])

    def _nap(self, secs):
        end = self.clock() + secs
        while self.clock() < end and not self.cancel_ev.is_set(): self.sleep(min(0.5, max(0.05, end - self.clock())))
        return self.cancel_ev.is_set()

    def _ping_many(self, ips):
        ips = [i for i in ips if i]
        if not ips: return {}
        with ThreadPoolExecutor(max_workers=min(16, len(ips))) as ex:
            return dict(zip(ips, ex.map(self.ping_fn, ips)))

    def _burst(self, ips, n=5):
        got = {i: 0 for i in ips if i}; lat = {i: [] for i in got}
        for k in range(n):
            for ip, r in self._ping_many(list(got)).items():
                if r is not None: got[ip] += 1; lat[ip].append(r)
            if k < n - 1: self.sleep(0.3)
        return {ip: {"ok": got[ip] >= max(1, n - 1), "loss_pct": round(100 * (n - got[ip]) / n, 1), "ms": round(sum(lat[ip]) / len(lat[ip]), 1) if lat[ip] else None} for ip in got}

    def _live(self, cl):
        with self.lock:
            self.status["clients"] = [{"name": c["name"], "ip": c["ip"], "mode": c["mode"], "before": c["before_ok"], "assoc_s": c.get("t_assoc"), "traffic_s": c.get("t_traffic")} for c in cl.values()]

    # -- one power cycle
    def _cycle(self, n):
        o, mon, clock = self.o, self.mon, self.clock
        with self.lock: self.status["events"] = []; self.status["clients"] = []
        self._set(phase="Checking the clients before the reboot")
        st = mon.state or {}; online = st.get("clients") or []
        if not online: raise PowerError("No clients are online. Connect clients to the AP, wait until they show in the dashboard, then start again.")
        chosen = set(o.get("macs") or [])
        tracked = [c for c in online if not chosen or c["mac"] in chosen]
        if not tracked: raise PowerError("None of the selected clients is online right now.")
        cl = {c["mac"]: {"mac": c["mac"], "name": c.get("host") or first_ip(c) or c["mac"], "ip": first_ip(c), "band": c.get("band"), "mode": "traffic", "before_ok": None,
                         "streak": 0} for c in tracked}
        before = self._burst([c["ip"] for c in cl.values() if c["ip"]], 5)
        for c in cl.values():
            b = before.get(c["ip"])
            c["before_ok"] = bool(b and b["ok"]); c["before_ms"] = b["ms"] if b else None
            if not c["before_ok"]: c["mode"] = "assoc"            # does not answer ping now: judged on association only
        wan_before = self._burst([o["wan_host"]], 5).get(o["wan_host"]) if o["wan_host"] else None
        self._live(cl)
        ips = [c["ip"] for c in cl.values() if c["mode"] == "traffic"]
        if self.cancel_ev.is_set(): return None

        # ---- power off
        T0 = clock(); self._event(T0, f"{len(cl)} client(s) online before the reboot ({len(ips)} answer ping)")
        manual = self.ctrl.manual
        if manual: self._set(phase="Switch the AP off now (voice command or button) - waiting to see it go down"); self._event(T0, "waiting for you to switch the AP off")
        else:
            self._set(phase="Powering the AP off"); self.ctrl.off(); self._event(T0, f"power off sent ({self.ctrl.describe()})")
        down_limit = 300 if manual else o["off_secs"] + 30
        t_down = None
        while not self.cancel_ev.is_set():
            el = clock() - T0
            sample = ips[:4]
            res = self._ping_many(sample) if sample else {}
            if (not mon.dut_alive()) and (not sample or all(r is None for r in res.values())):
                t_down = round(clock() - T0, 1); self._event(T0, "AP is down (device and clients unreachable)"); break
            if el >= down_limit: break
            self._nap(1.0)
        if self.cancel_ev.is_set():
            if not manual: self._safe_on(T0)
            return None
        # ---- power on
        if manual:
            T_on = clock(); basis = "power loss"
        else:
            self._set(phase="AP is off - waiting before powering it back on")
            while clock() - T0 < o["off_secs"] and not self.cancel_ev.is_set(): self._nap(0.5)
            self._set(phase="Powering the AP on"); self.ctrl.on(); T_on = clock(); basis = "power on"
            self._event(T0, "power on sent")
        invalid = t_down is None
        if invalid and not manual: self._event(T0, "WARNING: the AP was never seen going down - is the switch really powering the AP?")
        if self.cancel_ev.is_set(): return None

        # ---- recovery
        self._set(phase="Waiting for the AP, the radios and every client to come back")
        deadline = T_on + o["timeout"] + (300 if manual else 0)
        t_dut = t_radio = t_wan = None; wan_streak = 0; last_rc = 0.0; rel = lambda: round(clock() - T_on, 1)
        mon.fast_poll = True
        try:
            while clock() < deadline and not self.cancel_ev.is_set():
                alive = mon.dut_alive()
                if not alive and clock() - last_rc >= 8:
                    last_rc = clock(); self._set(phase="Reconnecting to the AP")
                    alive = bool(mon.reconnect_device())
                if alive and t_dut is None: t_dut = rel(); self._event(T0, f"AP answers again ({t_dut} s after {basis})")
                st = mon.state or {}; fresh = alive and (st.get("ts") or 0) > T_on
                now_clients = {c["mac"]: c for c in (st.get("clients") or [])} if fresh else {}
                if fresh and st.get("radios") and t_radio is None: t_radio = rel(); self._event(T0, f"radios up ({t_radio} s)")
                for mac, c in cl.items():
                    cur = now_clients.get(mac)
                    if cur:
                        ip = first_ip(cur)
                        if ip: c["ip"] = ip
                        if "t_assoc" not in c: c["t_assoc"] = rel(); self._event(T0, f"{c['name']} associated ({c['t_assoc']} s)")
                pending = [c for c in cl.values() if "t_traffic" not in c]
                res = self._ping_many([c["ip"] for c in pending if c["mode"] == "traffic" and c["ip"]] + ([o["wan_host"]] if o["wan_host"] and t_wan is None else []))
                for c in pending:
                    if c["mode"] == "assoc":
                        if "t_assoc" in c: c["t_traffic"] = c["t_assoc"]
                    elif c["ip"] and res.get(c["ip"]) is not None:
                        c["streak"] += 1
                        if c["streak"] >= o["streak"]: c["t_traffic"] = rel(); self._event(T0, f"{c['name']} passing traffic ({c['t_traffic']} s)")
                    else: c["streak"] = 0
                if o["wan_host"] and t_wan is None:
                    if res.get(o["wan_host"]) is not None:
                        wan_streak += 1
                        if wan_streak >= o["streak"]: t_wan = rel(); self._event(T0, f"internet reachable ({t_wan} s)")
                    else: wan_streak = 0
                self._live(cl)
                if all("t_traffic" in c for c in cl.values()): break
                self._nap(1.0)
        finally: mon.fast_poll = False
        if self.cancel_ev.is_set(): return None

        # ---- after check, verdict
        self._set(phase="Checking traffic after the recovery")
        okc = [c for c in cl.values() if "t_traffic" in c]
        after = self._burst([c["ip"] for c in okc if c["mode"] == "traffic" and c["ip"]], 5)
        reasons = []
        if invalid and not manual: reasons.append("The AP never went down, so this is not a valid reboot test. Check that the switch really powers the AP.")
        for c in cl.values():
            a = after.get(c["ip"]); c["after_ok"] = (bool(a and a["ok"]) if c["mode"] == "traffic" and "t_traffic" in c else None); c["after_loss"] = a["loss_pct"] if a else None
            if "t_traffic" not in c: c["status"] = "MISSING"
            elif c["t_traffic"] > o["limit"]: c["status"] = "SLOW"
            elif c["after_ok"] is False: c["status"] = "UNSTABLE"
            else: c["status"] = "OK"
        miss = [c["name"] for c in cl.values() if c["status"] == "MISSING"]
        slow = [f"{c['name']} {c['t_traffic']} s" for c in cl.values() if c["status"] == "SLOW"]
        flaky = [c["name"] for c in cl.values() if c["status"] == "UNSTABLE"]
        if miss: reasons.append(f"{len(miss)} client(s) did not come back within {o['timeout']} s: " + ", ".join(miss))
        if slow: reasons.append(f"slower than the {o['limit']} s limit: " + ", ".join(slow))
        if flaky: reasons.append("traffic was lossy right after recovery: " + ", ".join(flaky))
        times = [c["t_traffic"] for c in cl.values() if "t_traffic" in c]
        recovery = max(times) if times and not miss else None
        outage = round(T_on + recovery - (T0 + t_down), 1) if recovery is not None and t_down is not None else None
        post = (mon.state or {}).get("clients") or []
        res = {"cycle": n, "verdict": "PASS" if not reasons else "FAIL", "reasons": reasons, "basis": basis, "t_down_s": t_down, "off_secs": o["off_secs"],
               "t_dut_s": t_dut, "t_radio_s": t_radio, "t_wan_s": t_wan, "recovery_s": recovery, "outage_s": outage, "limit_s": o["limit"], "timeout_s": o["timeout"],
               "online_before": len(online), "online_after": len(post), "tracked": len(cl), "wan_before_ok": bool(wan_before and wan_before["ok"]) if wan_before else None,
               "started": T0, "events": list(self.status["events"]),
               "clients": [{k: c.get(k) for k in ("mac", "name", "ip", "band", "mode", "before_ok", "before_ms", "t_assoc", "t_traffic", "after_ok", "after_loss", "status")} for c in cl.values()]}
        self._event(T0, f"cycle result: {res['verdict']}" + (f" - all clients back in {recovery} s" if res["verdict"] == "PASS" else ""))
        res["events"] = list(self.status["events"])
        return res

    def _safe_on(self, T0):
        try: self.ctrl.on(); self._event(T0, "power restored (test cancelled)")
        except PowerError: pass

    # -- whole run
    def start(self):
        self.thread = threading.Thread(target=self.run, daemon=True); self.thread.start()

    def cancel(self): self.cancel_ev.set()

    def run(self):
        self._set(state="running", started=self.clock())
        try:
            for i in range(1, self.o["cycles"] + 1):
                self._set(cycle=i)
                r = self._cycle(i)
                if r is None: break
                with self.lock: self.status["results"].append(r)
                if i < self.o["cycles"]:
                    self._set(phase=f"Waiting {self.o['pause']} s before the next cycle")
                    if self._nap(self.o["pause"]): break
            self._set(summary=summarize(self.status["results"]), state="cancelled" if self.cancel_ev.is_set() else "done", phase="Finished" if not self.cancel_ev.is_set() else "Cancelled")
        except PowerError as e: self._set(state="error", error=str(e), phase="Stopped")
        except Exception as e: self._set(state="error", error=f"unexpected error: {e}", phase="Stopped")
        finally:
            self.mon.fast_poll = False
            if self.save_dir and self.status["results"]:
                try: save_run(self.snapshot(), self.save_dir)
                except OSError: pass

    def snapshot(self):
        with self.lock: s = json.loads(json.dumps(self.status))
        s["elapsed"] = round(self.clock() - s["started"], 1) if s.get("started") else 0
        return s


def summarize(results):
    if not results: return None
    rec = [r["recovery_s"] for r in results if r.get("recovery_s") is not None]
    p = sum(1 for r in results if r["verdict"] == "PASS")
    return {"cycles": len(results), "pass": p, "fail": len(results) - p, "verdict": "PASS" if p == len(results) else "FAIL",
            "min_s": min(rec) if rec else None, "max_s": max(rec) if rec else None, "avg_s": round(sum(rec) / len(rec), 1) if rec else None}


# --------------------------------------------------------------------------------------------- files
CSV_COLS = ["run", "cycle", "verdict", "basis", "recovery_s", "outage_s", "t_down_s", "t_dut_s", "t_radio_s", "t_wan_s", "tracked", "online_before", "online_after", "reasons"]

def to_csv(run):
    import io
    out = io.StringIO(); w = csv.writer(out); w.writerow(["cycle", "verdict", "client", "ip", "band", "mode", "ping_before", "associated_after_s", "traffic_after_s", "ping_after", "status"])
    for r in run.get("results", []):
        for c in r["clients"]:
            w.writerow([r["cycle"], r["verdict"], c["name"], c["ip"], c["band"], c["mode"], c["before_ok"], c["t_assoc"], c["t_traffic"], c["after_ok"], c["status"]])
    return out.getvalue().encode()

def save_run(run, folder):
    os.makedirs(folder, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S", time.localtime(run.get("started") or time.time()))
    with open(os.path.join(folder, f"reboot_{stamp}.json"), "w") as f: json.dump(run, f, indent=1)
    path = os.path.join(folder, "reboot_cycles.csv"); new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLS, extrasaction="ignore")
        if new: w.writeheader()
        for r in run.get("results", []): w.writerow({"run": stamp, **r, "reasons": "; ".join(r["reasons"])})


def build_pdf(run):
    import report, textwrap
    from memwatch import Pdf
    pdf, W, H = Pdf(), Pdf.W, Pdf.H; gen = time.strftime("%Y-%m-%d %H:%M"); y = [0]; pg = [None]
    res, sm, o = run.get("results") or [], run.get("summary") or {}, run.get("opts") or {}
    GREEN, RED = (18, 183, 106), (217, 45, 32)
    def header(sub):
        p = pdf.page(); pg[0] = p; p.rect(0, H - 54, W, 54, fill=report.NAVY); report._logo(p, 40, H - 46, 36)
        p.text(86, H - 28, "Homerx  |  Reboot test", 16, "F2", (255, 255, 255)); p.text(86, H - 44, sub, 8.5, "F1", (205, 215, 235)); y[0] = H - 80
    def need(h):
        if y[0] - h < 50: header(f"generated {gen} (continued)")
    header(f"generated {gen} - power control: {report._a(run.get('power', ''))}")
    p = pg[0]
    v = sm.get("verdict", "-")
    p.rect(40, y[0] - 26, 515, 26, fill=GREEN if v == "PASS" else RED if v == "FAIL" else report.GREY); p.text(48, y[0] - 18, f"REBOOT TEST: {v}", 13, "F2", (255, 255, 255)); y[0] -= 40
    line = f"{sm.get('pass', 0)} of {sm.get('cycles', 0)} cycle(s) passed"
    if sm.get("max_s") is not None: line += f"; every client was back and passing traffic within {sm['max_s']} s at worst (best {sm['min_s']} s, average {sm['avg_s']} s)"
    for ln in report._wrap(line, 100): p.text(40, y[0], ln, 9.5, "F1"); y[0] -= 12
    for ln in report._wrap(f"Pass rule: every client that was online before is associated and answering ping within {o.get('limit')} s of power-on ({o.get('streak', 3)} straight replies), with a clean traffic check afterwards. Off time {o.get('off_secs')} s, give-up timeout {o.get('timeout')} s.", 100): p.text(40, y[0], ln, 8.5, "F1", (90, 90, 90)); y[0] -= 11
    y[0] -= 8
    for r in res:
        need(120 + 11 * len(r["clients"])); p = pg[0]
        p.rect(40, y[0] - 3, 46, 14, fill=GREEN if r["verdict"] == "PASS" else RED); p.text(44, y[0], r["verdict"], 9, "F2", (255, 255, 255))
        rec = f"recovery {r['recovery_s']} s after {r['basis']}" if r.get("recovery_s") is not None else "did not fully recover"
        p.text(94, y[0], f"Cycle {r['cycle']}: {rec}", 10, "F2"); y[0] -= 15
        bits = [("down seen", r.get("t_down_s")), ("AP back", r.get("t_dut_s")), ("radios up", r.get("t_radio_s")), ("internet", r.get("t_wan_s")), ("outage", r.get("outage_s"))]
        p.text(40, y[0], "  |  ".join(f"{k} {v} s" for k, v in bits if v is not None) + f"   (clients {r['online_before']} before, {r['online_after']} after)", 8.5, "F1", (80, 80, 80)); y[0] -= 13
        for rs in r["reasons"]:
            for ln in report._wrap(rs, 105): p.text(48, y[0], ln, 8.5, "F2", RED); y[0] -= 11
        p.text(40, y[0], "Client", 8.5, "F2"); p.text(190, y[0], "IP", 8.5, "F2"); p.text(280, y[0], "Check", 8.5, "F2"); p.text(335, y[0], "Associated", 8.5, "F2"); p.text(405, y[0], "Traffic", 8.5, "F2"); p.text(460, y[0], "After", 8.5, "F2"); p.text(505, y[0], "Result", 8.5, "F2"); y[0] -= 4
        p.line(40, y[0], 555, y[0]); y[0] -= 10
        for c in r["clients"]:
            need(14); p = pg[0]
            f = lambda x: "-" if x is None else f"{x} s"
            p.text(40, y[0], report._a(c["name"])[:30], 8.5, "F1"); p.text(190, y[0], c["ip"] or "-", 8.5, "F1"); p.text(280, y[0], "ping" if c["mode"] == "traffic" else "assoc", 8.5, "F1")
            p.text(335, y[0], f(c["t_assoc"]), 8.5, "F1"); p.text(405, y[0], f(c["t_traffic"]), 8.5, "F1")
            p.text(460, y[0], "-" if c["after_ok"] is None else "ok" if c["after_ok"] else "lossy", 8.5, "F1")
            p.text(505, y[0], c["status"], 8.5, "F2", GREEN if c["status"] == "OK" else RED); y[0] -= 11
        y[0] -= 10
    return pdf.build()


# --------------------------------------------------------------------------------------------- page
def page():
    import memwatch
    m = re.search(r"<header><h1>(<svg.*?</svg>)", memwatch.PAGE, re.S)
    return PAGE.replace("@LOGO@", m.group(1) if m else "")


PAGE = r"""<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Homerx - Reboot tests</title>
<style>:root{--bg:#f6f8fb;--card:#fff;--fg:#1c2430;--mut:#667085;--line:#e3e8ef;--acc:#2563eb}
@media(prefers-color-scheme:dark){:root{--bg:#0f141b;--card:#171e28;--fg:#e6ebf2;--mut:#93a0b3;--line:#2a3442;--acc:#5b8def}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,Segoe UI,sans-serif}
header{padding:14px 18px;display:flex;gap:14px;align-items:center;flex-wrap:wrap;border-bottom:1px solid var(--line);background:var(--card)}
h1{font-size:18px;margin:0}main{padding:16px 18px;max-width:1100px;margin:0 auto}.mut{color:var(--mut)}a{color:var(--acc)}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;margin-bottom:14px}h2{font-size:15px;margin:0 0 8px}
label{display:inline-flex;flex-direction:column;font-size:12px;color:var(--mut);margin:0 12px 8px 0}input,select{font:inherit;padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);min-width:120px}
input[type=checkbox]{min-width:0}button{font:inherit;padding:8px 18px;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer}button.p{background:var(--acc);color:#fff;border-color:var(--acc)}button.d{background:#d92d20;color:#fff;border-color:#d92d20}
table{border-collapse:collapse;width:100%}td,th{padding:5px 8px;border-bottom:1px solid var(--line);text-align:left;font-size:13px}.chip{display:inline-block;padding:1px 9px;border-radius:10px;color:#fff;font-weight:600;font-size:12px}
.PASS,.OK{background:#12b76a}.FAIL,.MISSING,.SLOW,.UNSTABLE{background:#d92d20}.tiles{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0}.tile{border:1px solid var(--line);border-radius:8px;padding:8px 12px;min-width:120px}.tile b{display:block;font-size:18px}
pre{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:8px;max-height:230px;overflow:auto;font-size:12px;margin:6px 0}.grp{display:none}.grp.on{display:block}</style></head><body>
<header><h1>@LOGO@Reboot tests</h1><a href="/">Wi-Fi monitor</a><a href="/mem">Device memory</a><span class=mut id=ps></span></header><main>
<div class=card><h2>1. Power control for the AP</h2>
<label>How is the AP powered off and on?<select id=type><option value=tapo>Tapo smart plug (P100 / P105 / P110 / P115)</option><option value=http>IP power switch / web hook (URLs)</option><option value=command>Command or script</option><option value=manual>Manual - I switch it by voice or by hand</option></select></label>
<div class=grp id=g_tapo><label>Plug model<select id=model><option>P100</option><option>P105</option><option>P110</option><option>P115</option></select></label><label>Plug IP address<input id=ip placeholder=192.168.10.50></label><label>Tapo account e-mail<input id=tuser autocomplete=off></label><label>Tapo password<input id=tpass type=password autocomplete=off></label>
<div class=mut>Needs <code>py -m pip install tapo</code> on this PC once. The password is used for this run only and is not saved.</div></div>
<div class=grp id=g_http><label>Off URL<input id=url_off size=44 placeholder="http://192.168.10.60/outlet?1=OFF"></label><label>On URL<input id=url_on size=44 placeholder="http://192.168.10.60/outlet?1=ON"></label><label>Method<select id=method><option>GET</option><option>POST</option></select></label><label>User (optional)<input id=huser autocomplete=off></label><label>Password (optional)<input id=hpass type=password autocomplete=off></label>
<div class=mut>Works with IP power switches, Tasmota, Shelly, Home Assistant or IFTTT web hooks - anything that switches power when a URL is opened.</div></div>
<div class=grp id=g_command><label>Off command<input id=cmd_off size=44></label><label>On command<input id=cmd_on size=44></label><div class=mut>Runs on this PC, for example a vendor command-line tool or a script.</div></div>
<div class=grp id=g_manual><div class=mut>Start the test, then switch the AP off and on yourself (for example by voice through Alexa). Homerx notices the AP going down and measures everything from that moment, because it cannot know when you switched it back on.</div></div>
<div style="margin-top:6px"><button id=tpw>Test the switch (turns the AP ON)</button> <span id=tpm class=mut></span></div></div>
<div class=card><h2>2. Test settings</h2>
<label>Off time (s)<input id=off_secs type=number value=10 style="min-width:80px"></label><label>Pass if all back within (s)<input id=limit type=number value=180 style="min-width:80px"></label><label>Give up after (s)<input id=timeout type=number value=300 style="min-width:80px"></label>
<label>Cycles<input id=cycles type=number value=1 style="min-width:80px"></label><label>Pause between cycles (s)<input id=pause type=number value=60 style="min-width:80px"></label><label>Ping replies in a row<input id=streak type=number value=3 style="min-width:80px"></label><label>Internet check host (blank = off)<input id=wan_host value=8.8.8.8></label>
<div class=mut style="margin-bottom:6px">Clients to track (none ticked = every client that is online when the test starts):</div><div id=cl class=mut>loading clients...</div>
<div style="margin-top:10px"><button class=p id=go>Start reboot test</button> <button class=d id=stop style="display:none">Cancel (restores power)</button> <span id=gm class=mut></span></div></div>
<div class=card id=live style="display:none"><h2>Progress</h2><div id=ph style="font-size:16px"></div><div id=lt class=mut></div><div id=ct></div><pre id=ev></pre></div>
<div class=card id=res style="display:none"><h2>Results</h2><div id=sm></div><div id=cy></div><p><a href="api/reboot/report.pdf" download>Download PDF report</a> &middot; <a href="api/reboot/export.csv" download>CSV</a> &middot; <a href="api/reboot/export.json" download>JSON</a></p></div>
</main><script>
const $=id=>document.getElementById(id),esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));let formLoaded=false;
const F=['model','ip','tuser','url_off','url_on','method','huser','cmd_off','cmd_on','off_secs','limit','timeout','cycles','pause','streak','wan_host'];
function grp(){document.querySelectorAll('.grp').forEach(g=>g.classList.toggle('on',g.id==='g_'+$('type').value))}$('type').onchange=grp;
function spec(){const t=$('type').value;if(t=='tapo')return{type:t,model:$('model').value,ip:$('ip').value,user:$('tuser').value,password:$('tpass').value};
if(t=='http')return{type:t,url_off:$('url_off').value,url_on:$('url_on').value,method:$('method').value,user:$('huser').value,password:$('hpass').value};
if(t=='command')return{type:t,cmd_off:$('cmd_off').value,cmd_on:$('cmd_on').value};return{type:'manual'}}
function opts(){const o={};['off_secs','limit','timeout','cycles','pause','streak','wan_host'].forEach(k=>o[k]=$(k).value);o.macs=[...document.querySelectorAll('.cm:checked')].map(c=>c.value);return o}
async function post(p,b){return (await fetch(p,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})})).json()}
$('tpw').onclick=async()=>{$('tpm').textContent='sending...';const j=await post('api/reboot/test-power',{power:spec()});$('tpm').textContent=j.ok?'OK - the switch answered':(j.error||'failed')};
$('go').onclick=async()=>{$('gm').textContent='';const j=await post('api/reboot/start',{power:spec(),opts:opts()});if(j.error)$('gm').textContent=j.error;else tick()};
$('stop').onclick=async()=>{await post('api/reboot/cancel');tick()};
function chip(v){return `<span class="chip ${esc(v)}">${esc(v)}</span>`}
function fmt(x){return x==null?'-':x+' s'}
async function tick(){let j;try{j=await (await fetch('api/reboot')).json()}catch(e){return}
if(!formLoaded&&j.form){formLoaded=true;const f=j.form;if(f.power&&f.power.type)$('type').value=f.power.type;const p=f.power||{};$('model').value=(p.model||'P100').toUpperCase();$('ip').value=p.ip||'';$('tuser').value=p.type=='tapo'?(p.user||''):'';$('url_off').value=p.url_off||'';$('url_on').value=p.url_on||'';$('method').value=p.method||'GET';$('huser').value=p.type=='http'?(p.user||''):'';$('cmd_off').value=p.cmd_off||'';$('cmd_on').value=p.cmd_on||'';
const o=f.opts||{};['off_secs','limit','timeout','cycles','pause','streak'].forEach(k=>{if(o[k]!=null)$(k).value=o[k]});if(o.wan_host!=null)$('wan_host').value=o.wan_host;grp()}
if(!$('cl').dataset.set||!document.querySelector('.cm')){const cs=j.clients||[];$('cl').innerHTML=cs.length?cs.map(c=>`<label style="flex-direction:row;gap:6px;align-items:center;color:var(--fg)"><input type=checkbox class=cm value="${esc(c.mac)}">${esc(c.host||c.ip||c.mac)} <span class=mut>${esc(c.ip||'')}</span></label>`).join(''):'No clients online yet - connect in the Wi-Fi monitor first.';$('cl').dataset.set=cs.length?1:''}
const s=j.status;const run=s&&s.state=='running';$('go').disabled=run;$('stop').style.display=run?'':'none';
$('live').style.display=s&&s.state!='idle'?'':'none';$('res').style.display=s&&s.results&&s.results.length?'':'none';
if(s&&s.state!='idle'){$('ph').innerHTML=(run?'Cycle '+s.cycle+' of '+s.cycles+': ':'')+esc(s.phase)+(s.error?' <b style="color:#d92d20">'+esc(s.error)+'</b>':'');$('lt').textContent='elapsed '+Math.round(s.elapsed)+' s  -  power: '+s.power;
$('ct').innerHTML=s.clients.length?'<table><tr><th>Client<th>IP<th>Check<th>Associated<th>Traffic</tr>'+s.clients.map(c=>`<tr><td>${esc(c.name)}<td>${esc(c.ip||'-')}<td>${c.mode=='traffic'?'ping':'association only'}<td>${fmt(c.assoc_s)}<td>${fmt(c.traffic_s)}</tr>`).join('')+'</table>':'';
$('ev').textContent=s.events.map(e=>String(e[0]).padStart(6)+' s  '+e[1]).join('\n')}
if(s&&s.results&&s.results.length){const m=s.summary;$('sm').innerHTML=m?`<div style="font-size:18px">${chip(m.verdict)} ${m.pass} of ${m.cycles} cycle(s) passed</div><div class=tiles><div class=tile><b>${fmt(m.min_s)}</b>fastest</div><div class=tile><b>${fmt(m.avg_s)}</b>average</div><div class=tile><b>${fmt(m.max_s)}</b>slowest</div></div>`:'';
$('cy').innerHTML=s.results.map(r=>`<h2 style="margin-top:12px">Cycle ${r.cycle} ${chip(r.verdict)} <span class=mut style="font-weight:400">recovery ${fmt(r.recovery_s)} after ${esc(r.basis)} &middot; AP back ${fmt(r.t_dut_s)} &middot; radios ${fmt(r.t_radio_s)}${r.t_wan_s!=null?' &middot; internet '+fmt(r.t_wan_s):''}</span></h2>`+r.reasons.map(x=>`<div style="color:#d92d20">${esc(x)}</div>`).join('')+'<table><tr><th>Client<th>IP<th>Check<th>Before<th>Associated<th>Traffic<th>After<th>Result</tr>'+r.clients.map(c=>`<tr><td>${esc(c.name)}<td>${esc(c.ip||'-')}<td>${c.mode=='traffic'?'ping':'assoc'}<td>${c.before_ok?'ok':'-'}<td>${fmt(c.t_assoc)}<td>${fmt(c.t_traffic)}<td>${c.after_ok==null?'-':c.after_ok?'ok':'lossy'}<td>${chip(c.status)}</tr>`).join('')+'</table>').join('')}
$('ps').textContent=run?'running...':''}
grp();tick();setInterval(tick,2000);
</script></body></html>"""

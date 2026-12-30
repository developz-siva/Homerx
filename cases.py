"""cases.py - scenario runner ("Test cases" tab). A scenario is a list of steps you assemble and edit (the built-in cases are only starting templates); the AP settings are changed by hand, so a step can
pause with 'do this, then click Done'. Other steps watch the clients (association + ping) and check what the case expects.
Every case ends in PASS / FAIL with a reason per step, and exports to PDF / CSV / JSON."""
import csv, io, ipaddress, json, os, re, threading, time
from concurrent.futures import ThreadPoolExecutor

IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
MAX_WAIT = 3600

# ----------------------------------------------------------------------------------------------- catalogue
def P(key, label, default="", kind="text", hint=""): return {"key": key, "label": label, "default": default, "kind": kind, "hint": hint}
TARGET = P("target", "Client under test", "", "client")

CASES = {
    "idle30": {"title": "Idle stability (30 min)", "group": "Stability and soak",
               "about": "All associated stations stay connected and keep answering ping while nothing else is running.",
               "params": [P("minutes", "Minutes", 30, "number")]},
    "soak12": {"title": "Overnight soak (12 h, VLC stream)", "group": "Stability and soak",
               "about": "Start a looping VLC stream on the client(s), then let Homerx watch for the whole run: disconnects, ping loss and gaps, in 5-minute chunks.",
               "params": [P("hours", "Hours", 12, "number")]},
    "bigping": {"title": "Fast ping with 65500-byte packets", "group": "Stability and soak",
                "about": "Heavy fragmented ping at a short interval to every client; passes if loss stays below the limit and nobody drops off.",
                "params": [P("secs", "Seconds", 300, "number"), P("size", "Payload bytes", 65500, "number"), P("interval", "Interval (s)", 0.2, "number")]},
    "guest_inet": {"title": "Guest network - Internet only", "group": "Network features",
                   "about": "A guest client must get an address and be isolated from the home LAN (the PC running Homerx must not reach it).",
                   "params": [TARGET]},
    "guest_home": {"title": "Guest network - Home LAN + Internet", "group": "Network features",
                   "about": "A guest client must get an address and be reachable from the home LAN.", "params": [TARGET]},
    "mac_black": {"title": "MAC filter - blacklist", "group": "Network features",
                  "about": "After the client's MAC is blocked it must drop off and stay off; after it is removed it must come back and pass traffic.",
                  "params": [TARGET, P("within", "Allow (s)", 120, "number")]},
    "mac_white": {"title": "MAC filter - whitelist", "group": "Network features",
                  "about": "With a whitelist that leaves the client out it must drop off; after it is added it must come back and pass traffic.",
                  "params": [TARGET, P("within", "Allow (s)", 120, "number")]},
    "dhcp_pool": {"title": "DHCP pool change", "group": "Network features",
                  "about": "After the pool is changed and the clients reconnect, every client address must be inside the new pool.",
                  "params": [P("start", "New pool start", "192.168.10.100"), P("end", "New pool end", "192.168.10.150"), P("within", "Allow (s)", 180, "number")]},
    "fixed_ip": {"title": "Fixed IP allocation", "group": "Network features",
                 "about": "After a DHCP reservation is added and the client reconnects it must get exactly that address.",
                 "params": [TARGET, P("ip", "Reserved IP", "192.168.10.60"), P("within", "Allow (s)", 180, "number")]},
    "csa": {"title": "Channel switch (CSA)", "group": "Mobility and resilience",
            "about": "Trigger a channel switch while the clients are pinged every 200 ms; checks the radio really changed channel, nobody disconnected and the longest ping gap is small. Packet check of the CSA element: capture on the Capture card and open it there.",
            "params": [P("radio", "Radio (interface, e.g. wl1 / wlan1)", ""), P("cmd", "Trigger command on the AP (optional, e.g. wl -i wl1 csa 1 5 149; blank = you trigger it)", ""),
                       P("secs", "Watch seconds", 90, "number"), P("gap", "Max ping gap (s)", 5, "number")]},
}

def num(v, lo, hi, d):
    try: return max(lo, min(float(v), hi))
    except (TypeError, ValueError): return d

def build(case, p):
    """Steps for a case. kinds: manual | watch | expect"""
    p = p or {}; t = p.get("target") or ""; w = lambda k, d: num(p.get(k), 1, MAX_WAIT * 4, d)
    if case == "idle30":
        return [S("manual", "Make sure nothing is running", text="Leave the clients connected and idle (no downloads, no video). Click Done to start the watch."),
                S("watch", "Watch idle clients", secs=w("minutes", 30) * 60, interval=1.0, loss=1.0, disc=0)]
    if case == "soak12":
        return [S("manual", "Start the VLC stream", text="On each client start the looping stream in VLC (or any video that never ends), then click Done to start the watch."),
                S("watch", "Overnight watch", secs=w("hours", 12) * 3600, interval=2.0, loss=1.0, disc=0, chunk=300)]
    if case == "bigping":
        return [S("watch", "Big-packet ping", secs=w("secs", 300), interval=num(p.get("interval"), 0.05, 10, 0.2), size=int(w("size", 65500)), loss=2.0, disc=0)]
    if case in ("guest_inet", "guest_home"):
        inet = case == "guest_inet"
        return [S("manual", "Set up the guest network", text="On the AP turn the guest network on in '%s' mode, connect the guest client to it, then click Done." % ("Internet only" if inet else "Home LAN + Internet")),
                S("expect", "Guest client joins and gets an address", what="online", target=t, within=120),
                S("expect", "Guest client is isolated from the LAN" if inet else "Guest client is reachable from the LAN", what="ping_fail" if inet else "ping_ok", target=t, within=60, hold=15),
                S("manual", "Restore", text="Turn the guest network off again if you want, then click Done.")]
    if case in ("mac_black", "mac_white"):
        bl = case == "mac_black"; within = w("within", 120)
        return [S("manual", "Block the client", text=("Add the client's MAC to the blacklist." if bl else "Turn the whitelist on with the client NOT in it (other clients listed).") + " Click Done."),
                S("expect", "Client is kicked off and stays off", what="offline", target=t, within=within, hold=20),
                S("manual", "Allow the client again", text=("Remove the MAC from the blacklist." if bl else "Add the client's MAC to the whitelist.") + " Click Done."),
                S("expect", "Client comes back", what="online", target=t, within=within),
                S("expect", "Client passes traffic again", what="ping_ok", target=t, within=60, hold=5)]
    if case == "dhcp_pool":
        return [S("manual", "Change the DHCP pool", text=f"Set the DHCP pool to {p.get('start')} - {p.get('end')} on the AP, then reconnect the clients (disconnect/reconnect Wi-Fi or renew the lease). Click Done."),
                S("expect", "Every client address is inside the new pool", what="ip_in", target="", start=p.get("start"), end=p.get("end"), within=w("within", 180))]
    if case == "fixed_ip":
        return [S("manual", "Add the reservation", text=f"Reserve {p.get('ip')} for the client's MAC on the AP, then reconnect the client. Click Done."),
                S("expect", "Client got the reserved address", what="ip_is", target=t, ip=p.get("ip"), within=w("within", 180))]
    if case == "csa":
        return [S("watch", "Channel switch", secs=w("secs", 90), interval=0.2, loss=100.0, disc=0, csa=True, radio=str(p.get("radio") or ""), cmd=str(p.get("cmd") or "").strip(),
                  gap=w("gap", 5), notice="" if p.get("cmd") else "Trigger the channel switch on the AP NOW (for example wl csa ...).")]
    raise ValueError("unknown case " + str(case))

def S(kind, title, **kw): return {"kind": kind, "title": title, **kw}

WHATS = ("online", "offline", "ping_ok", "ping_fail", "ip_in", "ip_is")
FIELDS = {   # step kind -> editable fields: (key, label, type, default)
    "manual": [("text", "What the user must do on the AP / client", "text", "")],
    "wait": [("secs", "Seconds", "number", 60)],
    "command": [("cmd", "Command to run on the AP", "text", "")],
    "watch": [("secs", "Seconds", "number", 300), ("interval", "Ping interval (s)", "number", 1), ("size", "Ping payload bytes (0 = normal)", "number", 0), ("loss", "Note loss above % (never fails)", "number", 1),
              ("disc", "Max disconnects", "number", 0), ("gap", "Note ping gap above s (never fails; 0 = ignore)", "number", 0), ("chunk", "Report every s (0 = off)", "number", 0),
              ("cmd", "Command to run on the AP at start (optional)", "text", ""), ("notice", "Banner while watching (optional)", "text", ""),
              ("csa", "Check a channel change", "bool", False), ("radio", "Radio for the channel check (blank = any)", "text", ""), ("target", "Client", "client", "")],
    "expect": [("what", "Expect", "what", "online"), ("target", "Client", "client", ""), ("within", "Within s", "number", 120), ("hold", "Hold for s", "number", 0),
               ("start", "Pool start", "text", ""), ("end", "Pool end", "text", ""), ("ip", "Address", "text", "")],
}

def sanitize(steps):
    """Validate and clamp a scenario coming from the browser. Raises ValueError with a message the user can act on."""
    if not isinstance(steps, list) or not steps: raise ValueError("Add at least one step.")
    if len(steps) > 60: raise ValueError("A scenario can have at most 60 steps.")
    out = []
    for n, s in enumerate(steps, 1):
        k = (s or {}).get("kind")
        if k not in FIELDS: raise ValueError(f"Step {n}: unknown step type.")
        d = {"kind": k, "title": str(s.get("title") or k.capitalize())[:80]}
        for key, label, typ, dflt in FIELDS[k]:
            v = s.get(key, dflt)
            if typ == "number":
                v = num(v, 0, 12 * 3600 if key in ("secs", "within", "hold", "chunk") else 65500, float(dflt))
                if key == "interval": v = max(0.05, v)
                if key == "secs" and k == "watch": v = max(1.0, v)
                if key == "size": v = int(v)
            elif typ == "bool": v = bool(v)
            elif typ == "what":
                if v not in WHATS: raise ValueError(f"Step {n}: choose what to expect.")
            else: v = str(v or "").strip()[:300]
            d[key] = v
        if k == "manual" and not d["text"]: raise ValueError(f"Step {n}: write what the user must do.")
        if k == "command" and not d["cmd"]: raise ValueError(f"Step {n}: enter the command to run.")
        if k == "expect":
            if d["what"] == "ip_in" and not (IPV4.match(d["start"]) and IPV4.match(d["end"])): raise ValueError(f"Step {n}: enter the pool start and end addresses.")
            if d["what"] == "ip_is" and not IPV4.match(d["ip"]): raise ValueError(f"Step {n}: enter the address the client should get.")
            if d["what"] in ("online", "offline", "ip_is", "ping_ok", "ping_fail") and not d["target"]: raise ValueError(f"Step {n}: choose the client.")
        if k == "watch" and d.get("size"): d["size"] = int(d["size"])
        elif k == "watch": d["size"] = None
        out.append(d)
    return out

def templates():
    return [{"id": k, "title": v["title"], "group": v["group"], "about": v["about"], "params": v["params"]} for k, v in CASES.items()]

# ----------------------------------------------------------------------------------------------- run
class CaseRun:
    def __init__(self, mon, steps, title, ping_fn, clock=time.time, sleep=time.sleep, save_dir=None, about="", version=""):
        self.mon, self.case, self.params, self.ping_fn, self.clock, self.sleep, self.save_dir = mon, re.sub(r"[^a-z0-9]+", "_", (title or "scenario").lower()).strip("_")[:40] or "scenario", {}, ping_fn, clock, sleep, save_dir
        self.steps = sanitize(steps); self.about = about
        self.memo = {}
        self.cancel_ev, self.confirm_ev, self.lock, self.thread = threading.Event(), threading.Event(), threading.Lock(), None
        self.status = {"state": "idle", "case": self.case, "title": title or "Scenario", "about": about, "params": {}, "version": version, "scenario": self.steps, "started_at": "", "started": None, "prompt": "", "notice": "", "progress": "", "error": "", "verdict": None, "targets": [],
                       "steps": [{"title": s["title"], "kind": s["kind"], "status": "pending", "detail": "", "metrics": None} for s in self.steps], "elapsed": 0}

    def _set(self, **kw):
        with self.lock: self.status.update(kw)
    def _step(self, i, **kw):
        with self.lock: self.status["steps"][i].update(kw)
    def snapshot(self):
        with self.lock:
            s = json.loads(json.dumps(self.status))
        if s["started"] and s["state"] in ("running", "waiting"): s["elapsed"] = round(self.clock() - s["started"], 1)
        return s
    def cancel(self): self.cancel_ev.set(); self.confirm_ev.set()
    def confirm(self): self.confirm_ev.set()
    def start(self):
        self.thread = threading.Thread(target=self.run, daemon=True); self.thread.start(); return self
    def _nap(self, secs):
        end = self.clock() + secs
        while self.clock() < end and not self.cancel_ev.is_set(): self.sleep(min(0.5, max(0.02, end - self.clock())))
        return self.cancel_ev.is_set()

    # -- clients
    def _online(self):
        st = self.mon.state or {}
        now = {c["mac"]: c for c in (st.get("clients") or [])}
        for m_, c_ in now.items():
            ip_ = self._ip(c_)
            if ip_: self.memo[m_] = ip_
        return st, now
    def _ip(self, c):
        return next((i for i in (c.get("ips") or []) if IPV4.match(str(i))), "")
    def _targets(self, only=""):
        st, now = self._online()
        macs = [only] if only else (self.params.get("macs") or list(now))
        out = []
        for m in macs:
            c = now.get(m)
            if c: out.append({"mac": m, "name": c.get("host") or self._ip(c) or m, "ip": self._ip(c), "band": c.get("band")})
        return out
    def _ping(self, ip, size=None):
        try: return self.ping_fn(ip, size=size) if size else self.ping_fn(ip)
        except TypeError: return self.ping_fn(ip)

    def run(self):
        self._set(state="running", started=self.clock(), started_at=time.strftime("%Y-%m-%d %H:%M:%S"))
        try:
            ok_all = True
            for i, s in enumerate(self.steps):
                if self.cancel_ev.is_set(): break
                self._step(i, status="running"); self._set(progress=s["title"])
                r = getattr(self, "_do_" + s["kind"])(i, s)
                if self.cancel_ev.is_set(): self._step(i, status="CANCELLED"); break
                self._step(i, status=r["status"], detail=r.get("detail", ""), metrics=r.get("metrics"))
                if r["status"] == "FAIL": ok_all = False
            if self.cancel_ev.is_set(): self._set(state="cancelled", verdict=None, prompt="", notice="")
            else: self._set(state="done", verdict="PASS" if ok_all else "FAIL", prompt="", notice="")
        except Exception as e:
            self._set(state="error", error=str(e) or e.__class__.__name__, prompt="", notice="")
        if self.save_dir and self.status["state"] == "done":
            try: save_run(self.snapshot(), self.save_dir)
            except OSError: pass

    # -- steps
    def _do_wait(self, i, s):
        end = self.clock() + float(s["secs"])
        while self.clock() < end and not self.cancel_ev.is_set():
            self._set(progress=f"{s['title']}: {round(end - self.clock())} s left"); self._nap(1.0)
        return {"status": "INFO", "detail": f"waited {round(float(s['secs']))} s"}

    def _do_command(self, i, s):
        if not self.mon.runner: return {"status": "FAIL", "detail": "not connected to the AP"}
        try: out = (self.mon.runner.run(s["cmd"], timeout=30) or "").strip()
        except Exception as e: return {"status": "FAIL", "detail": f"command failed: {e}"}
        return {"status": "INFO", "detail": "ran: " + s["cmd"] + (" -> " + out[:300].replace("\n", " | ") if out else "")}

    def _do_manual(self, i, s):
        self.confirm_ev.clear(); self._set(state="waiting", prompt=s["text"])
        end = time.monotonic() + MAX_WAIT                      # a person answers in real time, whatever clock the test injects
        while not self.confirm_ev.is_set() and time.monotonic() < end: self.confirm_ev.wait(0.2)
        self._set(state="running", prompt="")
        return {"status": "INFO", "detail": "confirmed" if self.confirm_ev.is_set() else "no answer"}

    def _do_expect(self, i, s):
        what, within, hold = s["what"], float(s.get("within") or 60), float(s.get("hold") or 0)
        t0 = self.clock(); good_since = None; last = ""
        self.mon.fast_poll = True
        try:
            while not self.cancel_ev.is_set():
                ok, last = self._check(s)
                if ok:
                    good_since = good_since if good_since is not None else self.clock()
                    if self.clock() - good_since >= hold: return {"status": "PASS", "detail": f"{last} (after {round(good_since - t0, 1)} s)"}
                else:
                    good_since = None
                    if what in ("ping_fail",) and "answered" in last: return {"status": "FAIL", "detail": last}
                if self.clock() - t0 >= within:
                    return {"status": "FAIL", "detail": last or "condition not met in time"}
                self._nap(1.0)
        finally: self.mon.fast_poll = False
        return {"status": "CANCELLED"}

    def _check(self, s):
        what = s["what"]; st, now = self._online(); tgt = s.get("target") or ""
        c = now.get(tgt) if tgt else None
        if what == "online":
            if not c: return False, "client not seen on the AP yet"
            return True, f"client associated, address {self._ip(c) or 'none yet'}"
        if what == "offline":
            if c: return False, "client is still associated"
            ip = self.memo.get(tgt, "")
            if ip and self._ping(ip) is not None: return False, "client is off the AP list but still answers ping"
            return True, "client is off the AP and silent"
        if what in ("ping_ok", "ping_fail"):
            ip = self._ip(c) if c else ""
            if not ip: return False, "client has no address"
            r = self._ping(ip)
            if what == "ping_ok": return r is not None, ("client answers ping (%s ms)" % r) if r is not None else "client does not answer ping"
            return (r is None), "client did not answer ping from this PC" if r is None else "client answered ping from the home LAN"
        if what == "ip_in":
            try: lo, hi = ipaddress.ip_address(s["start"]), ipaddress.ip_address(s["end"])
            except ValueError: raise ValueError("DHCP pool start/end must be IPv4 addresses")
            if not now: return False, "no clients online"
            bad = [(c2.get("host") or c2["mac"], self._ip(c2)) for c2 in now.values() if not self._ip(c2) or not (lo <= ipaddress.ip_address(self._ip(c2)) <= hi)]
            return (not bad), "all %d client(s) inside %s - %s" % (len(now), s["start"], s["end"]) if not bad else "outside the pool: " + ", ".join(f"{n} {ip or 'no address'}" for n, ip in bad)
        if what == "ip_is":
            if not c: return False, "client not seen on the AP"
            ip = self._ip(c); return ip == s["ip"], f"client address is {ip or 'none'} (wanted {s['ip']})"
        raise ValueError(what)

    def _channels(self):
        st = self.mon.state or {}
        return {r.get("iface"): r.get("channel") for r in (st.get("radios") or [])}

    def _do_watch(self, i, s):
        secs, iv, size, chunk = float(s["secs"]), max(0.05, float(s["interval"])), s.get("size") or None, float(s.get("chunk") or 0)
        tg = self._targets(s.get("target") or "")
        if not tg: raise ValueError("No clients are online. Connect the clients, wait until they show in the dashboard, then start again.")
        self._set(targets=tg)
        base = {t["ip"]: self._ping(t["ip"]) is not None for t in tg if t["ip"]}
        for t in tg: t["mode"] = "ping" if base.get(t["ip"]) else "assoc"
        m = {t["mac"]: {"sent": 0, "lost": 0, "run": 0, "gap_s": 0.0, "fail_t": None, "rtt": [], "miss": 0, "disc": 0, "down": False, "chunks": [], "c_sent": 0, "c_lost": 0, "c_disc": 0} for t in tg}
        ch0 = self._channels(); notice = s.get("notice") or ""
        if s.get("cmd"):
            try: out = self.mon.runner.run(s["cmd"], timeout=20) if self.mon.runner else ""; self._set(notice="ran: " + s["cmd"])
            except Exception as e: return {"status": "FAIL", "detail": f"could not run the trigger command: {e}"}
        elif notice: self._set(notice=notice)
        t0 = self.clock(); last_ts = 0; last_chunk = t0; self.mon.fast_poll = True
        def one(t):
            return t, (self._ping(t["ip"], size) if t["ip"] and t["mode"] == "ping" else None)
        try:
            with ThreadPoolExecutor(max_workers=min(16, len(tg))) as ex:
                while self.clock() - t0 < secs and not self.cancel_ev.is_set():
                    tick = self.clock(); res = list(ex.map(one, tg)); st, now = self._online(); fresh = (st.get("ts") or 0) != last_ts; last_ts = st.get("ts") or 0
                    for t, r in res:
                        a = m[t["mac"]]
                        if t["mode"] == "ping":
                            a["sent"] += 1; a["c_sent"] += 1
                            if r is None:
                                a["lost"] += 1; a["c_lost"] += 1; a["run"] += 1
                                if a["fail_t"] is None: a["fail_t"] = tick
                                a["gap_s"] = max(a["gap_s"], tick - a["fail_t"] + iv)
                            else:
                                a["fail_t"] = None; a["run"] = 0
                                if len(a["rtt"]) >= 20000: del a["rtt"][::2]
                                a["rtt"].append(r)
                        if fresh:
                            if t["mac"] in now: a["miss"] = 0; a["down"] = False
                            else:
                                a["miss"] += 1
                                if a["miss"] >= 2 and not a["down"]: a["down"] = True; a["disc"] += 1; a["c_disc"] += 1
                    if chunk and self.clock() - last_chunk >= chunk:
                        for a in m.values():
                            a["chunks"].append({"t": round(self.clock() - t0), "sent": a["c_sent"], "lost": a["c_lost"], "disc": a["c_disc"]}); a["c_sent"] = a["c_lost"] = a["c_disc"] = 0
                        last_chunk = self.clock()
                    self._set(progress=f"{s['title']}: {round(self.clock() - t0)} of {round(secs)} s")
                    self._nap(max(0.0, iv - (self.clock() - tick)))
        finally: self.mon.fast_poll = False
        if self.cancel_ev.is_set(): return {"status": "CANCELLED"}
        rows, fails, noted = [], [], []
        for t in tg:
            a = m[t["mac"]]; loss = round(100 * a["lost"] / a["sent"], 2) if a["sent"] else None
            rt = sorted(a["rtt"]); p95 = rt[int(0.95 * (len(rt) - 1))] if rt else None
            row = {"name": t["name"], "ip": t["ip"], "mac": t["mac"], "band": t["band"], "check": t["mode"], "sent": a["sent"], "loss_pct": loss, "p95_ms": round(p95, 1) if p95 is not None else None,
                   "max_gap_s": round(a["gap_s"], 1), "disconnects": a["disc"], "chunks": a["chunks"]}
            why, notes = [], []                                   # a disconnect fails the test; ping loss / gaps are only noted
            if a["disc"] > int(s.get("disc") or 0): why.append(f"disconnected {a['disc']} time(s)")
            if loss is not None and loss > float(s.get("loss") or 0): notes.append(f"ping loss {loss}% (noted above {s['loss']}%)")
            if float(s.get("gap") or 0) and a["gap_s"] > float(s["gap"]): notes.append(f"ping gap {round(a['gap_s'], 1)} s (noted above {s['gap']} s)")
            row["status"] = "FAIL" if why else "NOTE" if notes else "OK"; row["reasons"] = why; row["notes"] = notes; rows.append(row)
            if why: fails.append(f"{t['name']}: " + "; ".join(why))
            if notes: noted.append(f"{t['name']}: " + "; ".join(notes))
        extra = ""
        if s.get("csa"):
            ch1 = self._channels(); chg = {k: (ch0.get(k), ch1.get(k)) for k in ch1 if ch0.get(k) != ch1.get(k)}
            want = s.get("radio")
            hit = {k: v for k, v in chg.items() if not want or k == want}
            extra = "channel changed: " + ", ".join(f"{k} {a}->{b}" for k, (a, b) in hit.items()) if hit else "no channel change seen"
            if not hit: fails.append("the radio did not change channel" + (f" ({want})" if want else ""))
        parts = list(fails)
        if not fails: parts.append("all %d client(s) stayed connected" % len(tg))
        if extra: parts.append(extra)
        if noted: parts.append("noted (not a failure): " + " | ".join(noted))
        return {"status": "FAIL" if fails else "PASS", "detail": "; ".join(parts), "metrics": rows}

# ----------------------------------------------------------------------------------------------- export
def to_csv(run):
    out = io.StringIO(); w = csv.writer(out)
    w.writerow(["case", "step", "status", "detail"])
    for s in run.get("steps", []): w.writerow([run.get("title"), s["title"], s["status"], s.get("detail", "")])
    rows = [r for s in run.get("steps", []) for r in (s.get("metrics") or [])]
    if rows:
        w.writerow([]); w.writerow(["client", "ip", "band", "check", "sent", "loss_pct", "p95_ms", "max_gap_s", "disconnects", "status"])
        for r in rows: w.writerow([r["name"], r["ip"], r["band"], r["check"], r["sent"], r["loss_pct"], r["p95_ms"], r["max_gap_s"], r["disconnects"], r["status"]])
    return out.getvalue().encode()

def save_run(run, folder):
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, f"case_{run['case']}_{time.strftime('%Y%m%d_%H%M%S')}.json"), "w") as f: json.dump(run, f, indent=1)

def build_pdf(run):
    import report
    from memwatch import Pdf
    pdf, W, H = Pdf(), Pdf.W, Pdf.H; gen = time.strftime("%Y-%m-%d %H:%M"); y = [0]; pg = [None]
    GREEN, RED = (18, 183, 106), (217, 45, 32)
    def header(sub):
        p = pdf.page(); pg[0] = p; p.rect(0, H - 54, W, 54, fill=report.NAVY); report._logo(p, 40, H - 46, 36)
        p.text(86, H - 28, "Homerx  |  Test case", 16, "F2", (255, 255, 255)); p.text(86, H - 44, sub, 8.5, "F1", (205, 215, 235)); y[0] = H - 80
    def need(h):
        if y[0] - h < 50: header(f"generated {gen} (continued)")
    header(f"generated {gen}" + (f"  |  run started {run.get('started_at')}" if run.get("started_at") else "") + (f"  |  Homerx {run.get('version')}" if run.get("version") else "")); p = pg[0]; v = run.get("verdict") or "-"
    p.rect(40, y[0] - 26, 515, 26, fill=GREEN if v == "PASS" else RED if v == "FAIL" else report.GREY)
    p.text(48, y[0] - 18, f"{report._a(run.get('title', ''))}: {v}", 13, "F2", (255, 255, 255)); y[0] -= 40
    about = run.get("about", "")
    for ln in report._wrap(about, 105): p.text(40, y[0], ln, 9, "F1", (80, 80, 80)); y[0] -= 12
    y[0] -= 6
    for s in run.get("steps", []):
        need(40 + 12 * len(s.get("metrics") or [])); p = pg[0]
        col = GREEN if s["status"] in ("PASS", "OK") else RED if s["status"] == "FAIL" else report.GREY
        p.rect(40, y[0] - 3, 44, 14, fill=col); p.text(44, y[0], s["status"][:5], 8.5, "F2", (255, 255, 255)); p.text(92, y[0], report._a(s["title"]), 10, "F2"); y[0] -= 14
        for ln in report._wrap(report._a(s.get("detail", "")), 105): need(12); p = pg[0]; p.text(92, y[0], ln, 8.5, "F1", (60, 60, 60)); y[0] -= 11
        rows = s.get("metrics") or []
        if rows:
            p.text(92, y[0], "Client", 8, "F2"); p.text(220, y[0], "IP", 8, "F2"); p.text(300, y[0], "Sent", 8, "F2"); p.text(340, y[0], "Loss %", 8, "F2"); p.text(385, y[0], "p95 ms", 8, "F2"); p.text(430, y[0], "Max gap", 8, "F2"); p.text(480, y[0], "Disc.", 8, "F2"); y[0] -= 10
            for r in rows:
                need(12); p = pg[0]
                p.text(92, y[0], report._a(r["name"])[:24], 8, "F1"); p.text(220, y[0], r["ip"] or "-", 8, "F1"); p.text(300, y[0], str(r["sent"]), 8, "F1")
                p.text(340, y[0], "-" if r["loss_pct"] is None else str(r["loss_pct"]), 8, "F1"); p.text(385, y[0], "-" if r["p95_ms"] is None else str(r["p95_ms"]), 8, "F1")
                p.text(430, y[0], f"{r['max_gap_s']} s", 8, "F1"); p.text(480, y[0], str(r["disconnects"]), 8, "F2", RED) if r["disconnects"] else p.text(480, y[0], "0", 8, "F1"); y[0] -= 10
                for nt in r.get("notes") or []:
                    for ln in report._wrap("Note: " + report._a(nt), 100): need(11); p = pg[0]; p.text(100, y[0], ln, 8, "F1", (181, 71, 8)); y[0] -= 10
        y[0] -= 6
    return pdf.build()


# ----------------------------------------------------------------------------------------------- page
def page():
    import memwatch
    m = re.search(r"<header><h1>(<svg.*?</svg>)", memwatch.PAGE, re.S)
    return PAGE.replace("@LOGO@", m.group(1) if m else "")

PAGE = r"""<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Homerx - Test cases</title>
<style>:root{--bg:#f6f8fb;--card:#fff;--fg:#1c2430;--mut:#667085;--line:#e3e8ef;--acc:#2563eb}
@media(prefers-color-scheme:dark){:root{--bg:#0f141b;--card:#171e28;--fg:#e6ebf2;--mut:#93a0b3;--line:#2a3442;--acc:#5b8def}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,Segoe UI,sans-serif}
header{padding:14px 18px;display:flex;gap:14px;align-items:center;flex-wrap:wrap;border-bottom:1px solid var(--line);background:var(--card)}
h1{font-size:18px;margin:0}main{padding:16px 18px;max-width:1100px;margin:0 auto}.mut{color:var(--mut)}a{color:var(--acc)}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;margin-bottom:14px}h2{font-size:15px;margin:0 0 8px}
label{display:inline-flex;flex-direction:column;font-size:12px;color:var(--mut);margin:0 12px 8px 0}input,select{font:inherit;padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);min-width:150px}
button{font:inherit;padding:8px 18px;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer}button.p{background:var(--acc);color:#fff;border-color:var(--acc)}button:disabled{opacity:.5}
table{border-collapse:collapse;width:100%}td,th{padding:5px 8px;border-bottom:1px solid var(--line);text-align:left;font-size:13px;vertical-align:top}
.chip{display:inline-block;padding:1px 9px;border-radius:10px;color:#fff;font-weight:600;font-size:12px;background:#667085}.PASS,.OK{background:#12b76a}.NOTE{background:#f79009}.FAIL{background:#d92d20}.running{background:var(--acc)}
.prompt{border:2px solid var(--acc);border-radius:10px;padding:12px;margin:8px 0;background:var(--bg)}.warn{color:#b54708}</style></head><body>
<header><h1>@LOGO@Test cases</h1><a href="/">Wi-Fi monitor</a><a href="/reboot">Reboot tests</a><a href="/mem">Device memory</a><span class=mut id=ps></span></header><main>
<div class=card><h2>1. Build the scenario</h2>
<div class=mut style="margin-bottom:8px">Describe what you want to cover as a list of steps - what the user does, what Homerx watches, what must be true. Start from a template or from scratch, edit anything, and save it under your own name.</div>
<label>Start from<select id=tp style="min-width:300px"></select></label><label>Saved scenarios<select id=sv style="min-width:220px"></select></label>
<label>Scenario name<input id=nm size=34></label><label>Short description<input id=ab size=50></label>
<div id=steps></div>
<div style="margin:8px 0"><select id=addk style="min-width:200px"><option value=manual>Ask the user to do something</option><option value=watch>Watch clients (ping + connection)</option><option value=expect>Check a condition</option><option value=command>Run a command on the AP</option><option value=wait>Wait</option></select> <button id=add>+ Add step</button>
 <button id=save>Save scenario</button> <button id=del>Delete saved</button></div>
<div class=mut style="margin-bottom:8px">AP settings are changed by you: a step stops and shows what to do, then you click <b>Done</b> (here or from your phone on the same network). <span class=warn>Start, Stop and Save work on the dashboard PC only.</span></div>
<button class=p id=go>Start scenario</button> <button id=stop style="display:none">Stop</button> <span id=gm class=warn></span></div>
<div class=card id=live style="display:none"><h2>2. Progress <span id=vd></span></h2><div id=pr class=mut></div>
<div id=pbox class=prompt style="display:none"><div id=ptxt></div><div style="margin-top:8px"><button class=p id=done>Done</button></div></div>
<div id=nt class=prompt style="display:none"></div><table id=st></table></div>
<div class=card id=res style="display:none"><h2>3. Results</h2><div id=mt></div>
<div style="margin-top:8px"><a href="api/cases/report.pdf">PDF report</a> &middot; <a href="api/cases/export.csv">CSV</a> &middot; <a href="api/cases/export.json">JSON</a></div></div>
<div class=card><h2>Coming next</h2><div class=mut>Roaming AP &harr; extender &middot; multicast (VLC) plus unicast &middot; SSDP / mDNS casting discovery &middot; Home Assistant voice-control timing &middot; soft reboot with mixed security.</div></div>
</main><script>
const $=id=>document.getElementById(id);const esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
let J=null,clients=[],steps=[],cur='';
async function post(p,b){return (await fetch(p,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})})).json()}
function chip(v){return `<span class="chip ${esc(v)}">${esc(v)}</span>`}
const WL={online:'client is online',offline:'client is off the AP and silent',ping_ok:'client answers ping',ping_fail:'client does NOT answer ping (isolated)',ip_in:'all client addresses inside a pool',ip_is:'client has this exact address'};
function field(f,i,v){const[k,l,t]=f;const id=`data-i="${i}" data-k="${k}"`;
if(t=='bool')return`<label><span>${esc(l)}</span><input type=checkbox ${id} ${v?'checked':''}></label>`;
if(t=='client')return`<label>${esc(l)}<select ${id}><option value="">all online clients</option>${clients.map(c=>`<option value="${esc(c.mac)}" ${c.mac==v?'selected':''}>${esc(c.host||c.ip||c.mac)} ${esc(c.ip||'')} ${esc(c.band||'')}</option>`).join('')}${v&&!clients.find(c=>c.mac==v)?`<option value="${esc(v)}" selected>${esc(v)} (offline)</option>`:''}</select></label>`;
if(t=='what')return`<label>${esc(l)}<select ${id}>${J.whats.map(w=>`<option value=${w} ${w==v?'selected':''}>${esc(WL[w])}</option>`).join('')}</select></label>`;
return`<label>${esc(l)}<input ${id} value="${esc(v)}" ${t=='number'?'type=number step=any style="min-width:90px;width:110px"':'size='+(k=='text'||k=='cmd'||k=='notice'?60:16)}></label>`}
function draw(){document.getElementById('steps').innerHTML=steps.map((s,i)=>{const fl=J.fields[s.kind].filter(f=>{if(s.kind!='expect')return true;const w=s.what;if(f[0]=='start'||f[0]=='end')return w=='ip_in';if(f[0]=='ip')return w=='ip_is';if(f[0]=='target')return w!='ip_in';if(f[0]=='hold'||f[0]=='within')return true;return true});
return`<div style="border:1px solid var(--line);border-radius:8px;padding:8px 10px;margin-bottom:8px"><b>${i+1}. ${esc(s.kind)}</b> <label style="margin:0 8px"><input data-i="${i}" data-k="title" value="${esc(s.title)}" size=40></label> <button data-up=${i}>&uarr;</button> <button data-dn=${i}>&darr;</button> <button data-rm=${i}>Remove</button><div style="margin-top:6px">${fl.map(f=>field(f,i,s[f[0]]!=null?s[f[0]]:f[3])).join('')}</div></div>`}).join('')||'<div class=mut>No steps yet.</div>'}
function pull(){document.querySelectorAll('#steps [data-k]').forEach(e=>{const i=+e.dataset.i,k=e.dataset.k;steps[i][k]=e.type=='checkbox'?e.checked:e.value})}
document.getElementById('steps').addEventListener('change',e=>{pull();if(e.target.dataset.k=='what')draw()});
document.getElementById('steps').addEventListener('click',e=>{const d=e.target.dataset;if(d.rm!=null){pull();steps.splice(+d.rm,1);draw()}else if(d.up!=null&&+d.up>0){pull();const i=+d.up;[steps[i-1],steps[i]]=[steps[i],steps[i-1]];draw()}else if(d.dn!=null&&+d.dn<steps.length-1){pull();const i=+d.dn;[steps[i+1],steps[i]]=[steps[i],steps[i+1]];draw()}});
function blank(k){const o={kind:k,title:{manual:'Ask the user',watch:'Watch clients',expect:'Check',command:'Run command',wait:'Wait'}[k]};J.fields[k].forEach(f=>o[f[0]]=f[3]);return o}
$('add').onclick=()=>{pull();steps.push(blank($('addk').value));draw()};
$('tp').onchange=()=>{const t=J.templates.find(x=>x.id==$('tp').value);if(!t)return;steps=JSON.parse(JSON.stringify(t.steps));$('nm').value=t.title;$('ab').value=t.about;$('sv').value='';const m=clients[0];steps.forEach(s=>{if(s.kind!='manual'&&s.target==='')s.target=(s.kind=='expect'&&s.what!='ip_in')&&m?m.mac:s.target});draw()};
$('sv').onchange=()=>{const s=J.saved[$('sv').value];if(!s)return;steps=JSON.parse(JSON.stringify(s.steps));$('nm').value=$('sv').value;$('ab').value=s.about||'';$('tp').value='';draw()};
$('save').onclick=async()=>{pull();const j=await post('api/cases/save',{name:$('nm').value,about:$('ab').value,steps});$('gm').textContent=j.error||'Saved.'};
$('del').onclick=async()=>{if(!$('sv').value)return;await post('api/cases/delete',{name:$('sv').value});$('sv').value='';$('gm').textContent='Deleted.'};
$('go').onclick=async()=>{pull();$('gm').textContent='';const j=await post('api/cases/start',{title:$('nm').value||'Scenario',about:$('ab').value,steps});if(j.error)$('gm').textContent=j.error;else tick()};
$('stop').onclick=async()=>{await post('api/cases/cancel');tick()};$('done').onclick=async()=>{await post('api/cases/confirm');tick()};
async function tick(){let j;try{j=await (await fetch('api/cases')).json()}catch(e){return}
const first=!J;J=j;const key=JSON.stringify(j.clients.map(c=>c.mac));if(key!=cur){cur=key;clients=j.clients;if(!first){pull();draw()}}
const tv=$('tp').value;$('tp').innerHTML='<option value="">- blank -</option>'+[...new Set(j.templates.map(c=>c.group))].map(g=>`<optgroup label="${esc(g)}">${j.templates.filter(c=>c.group==g).map(c=>`<option value="${c.id}">${esc(c.title)}</option>`).join('')}</optgroup>`).join('');
const sv=$('sv').value;$('sv').innerHTML='<option value="">- none -</option>'+Object.keys(j.saved).map(n=>`<option ${n==sv?'selected':''}>${esc(n)}</option>`).join('');
$('tp').value=tv;if(first)draw()
const s=j.status,act=s.state=='running'||s.state=='waiting';$('go').disabled=act;$('stop').style.display=act?'':'none';
$('live').style.display=s.state!='idle'?'':'none';$('res').style.display=(s.state=='done'||s.state=='cancelled')?'':'none';
if(s.state!='idle'){$('vd').innerHTML=s.verdict?chip(s.verdict):(act?chip('running'):esc(s.state));$('pr').innerHTML=esc(s.title)+' &middot; '+esc(s.progress||'')+' &middot; elapsed '+Math.round(s.elapsed)+' s'+(s.error?' <b class=warn>'+esc(s.error)+'</b>':'');
$('pbox').style.display=s.state=='waiting'?'':'none';$('ptxt').textContent=s.prompt||'';$('nt').style.display=act&&s.notice?'':'none';$('nt').textContent=s.notice||'';
$('st').innerHTML='<tr><th>Step<th>Result<th>Detail</tr>'+s.steps.map(x=>`<tr><td>${esc(x.title)}<td>${x.status=='pending'?'<span class=mut>waiting</span>':x.status=='INFO'?'<span class=mut>done</span>':chip(x.status)}<td>${esc(x.detail)}${(x.metrics||[]).length?'<table>'+'<tr><th>Client<th>IP<th>Check<th>Sent<th>Loss %<th>p95 ms<th>Max gap<th>Disconnects<th>Notes</tr>'+x.metrics.map(r=>`<tr><td>${esc(r.name)}<td>${esc(r.ip||'-')}<td>${esc(r.check)}<td>${r.sent}<td>${r.loss_pct==null?'-':r.loss_pct}<td>${r.p95_ms==null?'-':r.p95_ms}<td>${r.max_gap_s} s<td>${r.disconnects}<td>${esc((r.notes||[]).join('; '))}`).join('')+'</table>':''}</tr>`).join('')}
if(s.state=='done')$('mt').innerHTML='<div style="font-size:18px">'+chip(s.verdict)+' '+esc(s.title)+'</div>';else if(s.state=='cancelled')$('mt').textContent='Stopped before the end.';
$('ps').textContent=act?'running...':''}
tick();setInterval(tick,2000);
</script></body></html>"""

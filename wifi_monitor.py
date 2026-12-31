#!/usr/bin/env python3
"""
wifi_monitor.py - per-client Wi-Fi traffic / Tx rate / app-QoS and per-radio channel utilization, AP side.

Runs on your PC and talks to the AP over SSH (--host), or run it ON the AP (python3 needed) with no --host.
No third-party Python packages needed.

Backends (--backend):
  iw   OpenWrt, prplOS, RDK-B on mac80211 (uses `iw station dump`, `iw survey dump`)   [parsers unit-tested]
  wl   Broadcom (`wl assoclist`, `wl sta_info`, `wl chanim_stats`)                      [best effort, verify on HW]
  qca  Qualcomm/Atheros (`wlanconfig <if> list sta`, survey via iw if available)       [best effort, verify on HW]
  sim  Simulated AP for trying the dashboard

Traffic per client + app/QoS class comes from conntrack byte counters (needs nf_conntrack_acct=1, see README).
"""
import argparse, csv, json, os, random, re, shlex, socket, subprocess, sys, threading, time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import capture, cases, discovery, memwatch, pingmon, planner, reboot, report, scorecard, speedtools
from transport import Runner, SerialRunner, SshPasswordRunner, TelnetRunner, ssh_shell_runner, UbusHttpRunner
import urllib.parse
from html import escape as html_escape
from urllib.parse import urlparse, parse_qs
from advisor import advise, advise_radio, resolve_type, norm_type, PROFILES

# ----------------------------------------------------------------------------- command runner (see transport.py)
# ----------------------------------------------------------------------------- parsers (pure, testable)
def band_of(freq):
    return "2.4G" if freq < 3000 else ("5G" if freq < 5925 else "6G")

def parse_iw_dev(text):
    out, cur = [], None
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"Interface (\S+)", s)
        if m:
            cur = {"iface": m.group(1)}; out.append(cur); continue
        if cur is None: continue
        m = re.match(r"type (\S+)", s)
        if m: cur["type"] = m.group(1)
        m = re.match(r"channel (\d+) \((\d+) MHz\)", s)
        if m: cur["channel"], cur["freq"] = int(m.group(1)), int(m.group(2))
        m = re.match(r"ssid (.*)", s)
        if m: cur["ssid"] = m.group(1)
    res = []
    for d in out:
        if d.get("type") == "AP" and "freq" in d:
            d["band"] = band_of(d["freq"]); res.append(d)
    return res

def _rate(v):
    m = re.match(r"([\d.]+) MBit/s", v)
    return (float(m.group(1)), v[m.end():].strip()) if m else (None, "")

def parse_iw_stations(text):
    sts, cur = [], None
    for line in text.splitlines():
        m = re.match(r"Station ([0-9a-f:]{17})", line, re.I)
        if m:
            cur = {"mac": m.group(1).lower()}; sts.append(cur); continue
        if cur is None: continue
        k, _, v = line.strip().partition(":"); v = v.strip()
        try:
            if k == "inactive time": cur["inactive_ms"] = int(v.split()[0])
            elif k == "rx bytes": cur["rx_bytes"] = int(v)
            elif k == "tx bytes": cur["tx_bytes"] = int(v)
            elif k == "tx packets": cur["tx_packets"] = int(v)
            elif k == "tx retries": cur["tx_retries"] = int(v)
            elif k == "tx failed": cur["tx_failed"] = int(v)
            elif k == "signal": cur["rssi"] = int(v.split()[0])
            elif k == "tx bitrate": cur["ap_tx_mbps"], cur["ap_tx_phy"] = _rate(v)      # AP -> client
            elif k == "rx bitrate": cur["sta_tx_mbps"], cur["sta_tx_phy"] = _rate(v)    # client -> AP
            elif k == "connected time": cur["connected_s"] = int(v.split()[0])
        except (ValueError, IndexError):
            pass
    return sts

def parse_iw_survey(text):
    """Return the in-use channel's cumulative counters (ms): freq, active, busy, rx, tx."""
    cur = res = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Survey data"):
            cur = {}
        elif s.startswith("frequency:") and cur is not None:
            cur["freq"] = int(re.search(r"(\d+) MHz", s).group(1))
            if "[in use]" in s: res = cur
        elif cur is not None and ":" in s:
            k, _, v = s.partition(":"); m = re.match(r"(\d+) ms", v.strip())
            if m:
                key = {"channel active time": "active", "channel busy time": "busy",
                       "channel receive time": "rx", "channel transmit time": "tx"}.get(k.strip())
                if key: cur[key] = int(m.group(1))
    if res and "active" in res and "busy" in res:
        res.setdefault("rx", 0); res.setdefault("tx", 0)
        return res
    return None

def parse_neigh(text):
    out = {}
    for line in text.splitlines():
        m = re.match(r"(\S+) dev \S+ lladdr ([0-9a-f:]{17})", line, re.I)
        if m: out[m.group(1)] = m.group(2).lower()
    return out

ALIVE_STATES = ("REACHABLE", "DELAY", "PROBE", "PERMANENT")

def parse_neigh_states(text):
    """`ip neigh` -> {ip: state}. STALE / FAILED / INCOMPLETE entries are leftovers: the device may be long gone (e.g. it was on the previous AP)."""
    out = {}
    for line in text.splitlines():
        p = line.split()
        if p and re.match(r"[0-9a-f.:]+$", p[0], re.I) and p[-1].isupper(): out[p[0]] = p[-1]
    return out

def parse_leases(text):  # dnsmasq: expiry mac ip hostname clientid
    out = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) >= 4 and p[3] != "*": out[p[1].lower()] = p[3]
    return out

def parse_conntrack(text):
    """-> list of {key, proto, src, dport, up, down} (cumulative bytes; up = client->WAN)."""
    flows = []
    for line in text.splitlines():
        proto = next((t for t in line.split()[:4] if t in ("tcp", "udp")), None)
        if not proto: continue
        o, r = {}, {}
        for k, v in re.findall(r"\b(src|dst|sport|dport|bytes)=(\S+)", line):
            d = o if k not in o else (r if k not in r else None)
            if d is not None: d[k] = v
        if "bytes" not in o or "bytes" not in r or "sport" not in o: continue
        flows.append({"key": (proto, o["src"], o["sport"], o["dst"], o["dport"]), "proto": proto,
                      "src": o["src"], "dport": int(o["dport"]),
                      "up": int(o["bytes"]), "down": int(r["bytes"])})
    return flows

def _kbps(pat, text):
    m = re.search(pat, text)
    return int(m.group(1)) / 1000 if m else None

def parse_wl_sta_info(text):
    """One `wl sta_info <mac>` block. Prefers the *median* rates: 'rate of last rx pkt' is often a 6 Mbps legacy
    control/null frame on an idle client (seen on real hardware), which is not the client's real uplink rate."""
    d = {}
    last_tx = _kbps(r"rate of last tx pkt:\s*(\d+) kbps", text); last_rx = _kbps(r"rate of last rx pkt:\s*(\d+) kbps", text)
    med_tx = _kbps(r"median tx rate:\s*(\d+) kbps", text); med_rx = _kbps(r"median rx rate:\s*(\d+) kbps", text)
    d["ap_tx_mbps"] = med_tx if med_tx else last_tx
    d["sta_tx_mbps"] = med_rx if med_rx else last_rx
    d = {k: v for k, v in d.items() if v is not None}
    m = re.search(r"smoothed rssi:\s*(-?\d+)", text) or re.search(r"\brssi:\s*(-?\d+)", text)
    if m: d["rssi"] = int(m.group(1))
    m = re.search(r"per antenna noise floor:\s*(-\d+)", text)
    if m: d["noise_dbm"] = int(m.group(1))
    for key, pat in (("tx_bytes", r"tx total bytes:\s*(\d+)"), ("rx_bytes", r"rx data bytes:\s*(\d+)"),
                     ("tx_packets", r"tx total pkts sent:\s*(\d+)|tx total pkts:\s*(\d+)"), ("tx_retries", r"tx pkts retries:\s*(\d+)"),
                     ("tx_failed", r"tx failures:\s*(\d+)"), ("connected_s", r"in network\s+(\d+)\s+seconds")):
        m = re.search(pat, text)
        if m: d[key] = int(next(g for g in m.groups() if g))
    m = re.search(r"idle\s+(\d+)\s+seconds", text)
    if m: d["inactive_ms"] = int(m.group(1)) * 1000
    m = re.search(r"chanspec\s+(\S+)", text)
    if m: d["chanspec"] = m.group(1)
    m = re.search(r"link bandwidth = (\d+)", text)
    if m: d["width_mhz"] = int(m.group(1))
    return d

def parse_wl_sta_info_all(text):
    """`wl sta_info all` -> list of station dicts (one serial round-trip instead of one per client)."""
    out = []
    parts = re.split(r"\[VER \d+\]\s+STA\s+([0-9a-fA-F:]{17}):", text)
    for i in range(1, len(parts) - 1, 2):
        d = parse_wl_sta_info(parts[i + 1]); d["mac"] = parts[i].lower(); out.append(d)
    return out

def parse_wl_chanspec(text):
    """'6g101/320-2 (0x7043)' | '36/80 (0xe02a)' | '11l (0x1b0b)' -> (band, channel, width_mhz|None)"""
    m = re.search(r"(?:^|\s)(?:(\d)g)?(\d+)(?:/(\d+))?", text.strip())
    if not m: return None
    ch = int(m.group(2))
    return ("6G" if m.group(1) == "6" else ("2.4G" if ch <= 14 else "5G")), ch, int(m.group(3)) if m.group(3) else None

def parse_wl_chanim(text):
    """`wl chanim_stats` (header says chanspec or chspec; some builds also have idle/busy columns, others only txop)."""
    lines = [l.split() for l in text.splitlines() if l.strip()]
    for i, l in enumerate(lines):
        if l and l[0] in ("chanspec", "chspec") and i + 1 < len(lines):
            row = dict(zip(l, lines[i + 1]))
            try:
                if "busy" in row: busy = float(row["busy"])
                elif "idle" in row: busy = 100 - float(row["idle"])
                else: busy = 100 - float(row["txop"])
                return {"util_pct": round(busy, 1), "tx_pct": float(row.get("tx", 0)),
                        "rx_pct": float(row.get("inbss", 0)), "other_pct": float(row.get("obss", 0))}
            except (KeyError, ValueError):
                return None
    return None

def parse_qca_sta_list(text):
    out = []
    for line in text.splitlines():
        p = line.split()
        if len(p) > 5 and re.fullmatch(r"[0-9a-f:]{17}", p[0], re.I):
            f = lambda x: float(re.match(r"(\d+)", x).group(1)) if re.match(r"\d+", x) else None
            out.append({"mac": p[0].lower(), "ap_tx_mbps": f(p[3]), "sta_tx_mbps": f(p[4]),
                        "rssi": int(p[5]) - 95})  # wlanconfig reports SNR; ~-95 dBm noise floor assumed
    return out

# ----------------------------------------------------------------------------- traffic classification
IOT_HOST = re.compile(r"esp|tuya|nest|hue|ecobee|wyze|shelly|tasmota|sensor|thermostat|plug|cam|ring|iot|lutron|sonoff", re.I)
WMM = {"Conferencing": "VO/VI", "Video Streaming": "VI", "Web/Cloud": "BE", "Bulk": "BK", "IoT": "BE", "Infra": "BE"}

def classify(proto, dport, up_bps, down_bps, iot_client):
    if iot_client and max(up_bps, down_bps) < 3e6: return "IoT", "IoT device"
    if proto == "udp" and 3478 <= dport <= 3481: return "Conferencing", "Teams"
    if proto == "udp" and 19302 <= dport <= 19309: return "Conferencing", "Meet"
    if 8801 <= dport <= 8810: return "Conferencing", "Zoom"
    if dport in (1883, 8883, 5683, 5684): return "IoT", "MQTT/CoAP"
    if dport in (53, 853, 123, 67): return "Infra", "DNS/NTP"
    if proto == "udp" and dport == 443:
        return ("Video Streaming", "QUIC video") if down_bps > 1.5e6 else ("Web/Cloud", "QUIC")
    if proto == "tcp" and dport in (80, 443, 8080):
        if down_bps > 2e6: return "Video Streaming", "HTTPS stream"
        if up_bps > 2e6: return "Bulk", "Upload"
        return "Web/Cloud", "Web"
    return ("Bulk", "Other") if up_bps + down_bps > 2e6 else ("Web/Cloud", "Other")

# ----------------------------------------------------------------------------- backends
class Backend:
    def __init__(self, runner, ifaces=None):
        self.r, self.ifaces = runner, ifaces
    max_flows = 2000      # cap lines read from conntrack (slow serial / ubus size limits); 0 = skip traffic classification
    def flows(self):
        if not self.max_flows: return []
        n = int(self.max_flows)
        txt = self.r.run(f"head -n {n} /proc/net/nf_conntrack 2>/dev/null || conntrack -L -o extended 2>/dev/null | head -n {n}", timeout=30)
        return parse_conntrack(txt)
    def ip_to_mac(self):
        text = self.r.run("ip neigh"); self.neigh_state = parse_neigh_states(text); return parse_neigh(text)
    def hostnames(self):
        return parse_leases(self.r.run("cat /tmp/dhcp.leases /var/lib/misc/dnsmasq.leases 2>/dev/null"))

class IwBackend(Backend):
    def radios(self):
        r = parse_iw_dev(self.r.run("iw dev"))
        return [x for x in r if not self.ifaces or x["iface"] in self.ifaces]
    def stations(self, iface): return parse_iw_stations(self.r.run(f"iw dev {shlex.quote(iface)} station dump"))
    def survey(self, iface): return parse_iw_survey(self.r.run(f"iw dev {shlex.quote(iface)} survey dump"))

class WlBackend(Backend):
    def radios(self):
        out = []
        for i in self.ifaces or []:
            q = shlex.quote(i)
            cs = parse_wl_chanspec(self.r.run(f"wl -i {q} chanspec"))
            if cs: band, ch, width = cs
            else:
                m = re.search(r"current mac channel\s+(\d+)", self.r.run(f"wl -i {q} channel"))
                ch = int(m.group(1)) if m else 0; band = "2.4G" if 0 < ch <= 14 else "5G"; width = None
            out.append({"iface": i, "channel": ch, "band": band, "width_mhz": width})
        return out
    def stations(self, iface):
        q = shlex.quote(iface)
        out = parse_wl_sta_info_all(self.r.run(f"wl -i {q} sta_info all", timeout=30))
        if out: return out
        for mac in re.findall(r"([0-9a-f:]{17})", self.r.run(f"wl -i {q} assoclist"), re.I):   # older firmware: no 'sta_info all'
            d = parse_wl_sta_info(self.r.run(f"wl -i {q} sta_info {mac}")); d["mac"] = mac.lower(); out.append(d)
        return out
    def survey(self, iface): return parse_wl_chanim(self.r.run(f"wl -i {shlex.quote(iface)} chanim_stats"))

class QcaBackend(IwBackend):
    def radios(self):
        out = []
        for i in self.ifaces or []:
            d = next((x for x in parse_iw_dev(self.r.run(f"iw dev {shlex.quote(i)} info")) if True), None)
            out.append(d or {"iface": i, "channel": 0, "band": "?"})
        return out
    def stations(self, iface): return parse_qca_sta_list(self.r.run(f"wlanconfig {shlex.quote(iface)} list sta"))

class SimBackend(Backend):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.t = time.time(); self.surv = {}; self.cnt = {}
        self.rssi = {"01": -52, "02": -71, "03": -58, "04": -70, "05": -60, "06": -49, "07": -55}
        # mac, ip, host, band, flows[(proto,dport,up_bps,down_bps)], base phy
        self.cl = [
            ("a4:83:e7:00:00:01", "192.168.1.10", "siva-macbook", "5G", [("udp", 3478, 2.2e6, 2.6e6), ("tcp", 443, 3e5, 1e6)], 866),
            ("a4:83:e7:00:00:02", "192.168.1.11", "livingroom-tv", "5G", [("udp", 443, 6e4, 9e6)], 650),
            ("a4:83:e7:00:00:03", "192.168.1.12", "pixel-8", "5G", [("tcp", 443, 2e5, 1.5e6)], 433),
            ("a4:83:e7:00:00:04", "192.168.1.13", "esp32-sensor", "2.4G", [("tcp", 8883, 2e3, 1e3)], 72),
            ("a4:83:e7:00:00:05", "192.168.1.14", "driveway-cam", "2.4G", [("tcp", 443, 1.4e6, 5e4)], 144),
            ("a4:83:e7:00:00:06", "192.168.1.15", "hue-bridge", "2.4G", [("tcp", 1883, 3e3, 3e3)], 72),
            ("a4:83:e7:00:00:07", "192.168.1.16", "ipad", "2.4G", [("tcp", 443, 1e4, 2e4)], 433)]
    def radios(self):
        return [{"iface": "wlan0", "channel": 6, "freq": 2437, "band": "2.4G"},
                {"iface": "wlan1", "channel": 36, "freq": 5180, "band": "5G"}]
    def survey(self, iface):
        now = time.time()
        s = self.surv.setdefault(iface, {"freq": 2437 if iface == "wlan0" else 5180, "active": 0, "busy": 0, "rx": 0, "tx": 0, "_t": now})
        dt = (now - s["_t"]) * 1000; s["_t"] = now
        u = 0.35 if iface == "wlan0" else 0.18; u = min(0.95, max(0.02, u + random.uniform(-.05, .05)))
        s["active"] += dt; s["busy"] += dt * u; s["rx"] += dt * u * .45; s["tx"] += dt * u * .3
        return {k: int(v) for k, v in s.items() if k != "_t"}
    def stations(self, iface):
        band = "2.4G" if iface == "wlan0" else "5G"
        return [{"mac": m, "rssi": self.rssi[m[-2:]] + random.randint(-2, 2), "inactive_ms": random.randint(0, 300),
                 "ap_tx_mbps": phy * random.uniform(.6, 1), "sta_tx_mbps": phy * random.uniform(.5, .9),
                 "tx_packets": self._pk(m, 1000), "tx_retries": self._pk(m + "r", random.randint(20, 120)),
                 "tx_bytes": self._pk(m + "tb", sum(f[3] for f in fl) / 8), "rx_bytes": self._pk(m + "rb", sum(f[2] for f in fl) / 8)}
                for m, _, _, b, fl, phy in self.cl if b == band]
    def _pk(self, key, rate):
        c = self.cnt.setdefault(("pk", key), [0, time.time()]); now = time.time()
        c[0] += int(rate * (now - c[1])); c[1] = now; return c[0]
    WIRED = [("b8:27:eb:00:00:50", "192.168.1.50", "nas-synology"), ("b8:27:eb:00:00:51", "192.168.1.51", "printer-hp")]
    def ip_to_mac(self): return {**{ip: m for m, ip, *_ in self.cl}, **{ip: m for m, ip, _ in self.WIRED}}
    def hostnames(self): return {**{m: h for m, _, h, *_ in self.cl}, **{m: h for m, _, h in self.WIRED}}
    def flows(self):
        now = time.time(); out = []
        for m, ip, h, b, fl, _ in self.cl:
            for proto, dport, up, down in fl:
                k = (proto, ip, "40000", "203.0.113.5", str(dport))
                c = self.cnt.setdefault(k, [0, 0, now]); dt = now - c[2]; c[2] = now
                c[0] += up / 8 * dt * random.uniform(.7, 1.3); c[1] += down / 8 * dt * random.uniform(.7, 1.3)
                out.append({"key": k, "proto": proto, "src": ip, "dport": dport, "up": int(c[0]), "down": int(c[1])})
        return out

class LocalBackend(Backend):
    """Run on the MacBook itself, no AP access: lists every LAN host (ping sweep + ARP) and reads THIS Mac's Wi-Fi link.
    Other devices' PHY rate/RSSI/traffic are not visible from a client - use --backend iw/wl/qca with --host for those."""
    TTL = 45
    def __init__(self, runner, ifaces=None, subnet=None):
        super().__init__(runner, ifaces); self.subnet, self.t = subnet, 0; self.wifi = None; self.arp = {}; self.names = {}
    def _refresh(self):
        if time.time() - self.t < self.TTL: return
        self.t = time.time()
        self.wifi = discovery.parse_mac_wifi(self.r.run("system_profiler SPAirPortDataType", timeout=30))
        self.arp = discovery.scan(self.subnet)
        me = discovery.local_ip()
        if me and self.wifi and self.wifi.get("mac"): self.arp[me] = self.wifi["mac"]
        rn = discovery.rdns(list(self.arp))
        self.names = {self.arp[ip]: n for ip, n in rn.items()}
        if self.wifi and self.wifi.get("mac"): self.names[self.wifi["mac"]] = socket.gethostname().split(".")[0] + " (this Mac)"
    def radios(self):
        self._refresh(); w = self.wifi
        return [{"iface": w["iface"], "channel": w["channel"], "band": w["band"]}] if w else []
    def stations(self, iface):
        w = self.wifi
        return [{"mac": w["mac"] or "00:00:00:00:00:01", "rssi": w["rssi"], "ap_tx_mbps": w["tx_rate"], "sta_tx_mbps": w["tx_rate"],
                 "inactive_ms": 0}] if w else []
    def survey(self, iface): return None
    def flows(self): return []
    def ip_to_mac(self): self._refresh(); return self.arp
    def hostnames(self): return self.names

BACKENDS = {"local": LocalBackend, "iw": IwBackend, "wl": WlBackend, "qca": QcaBackend, "sim": SimBackend}

# ----------------------------------------------------------------------------- connection setup (shared by the CLI and the dashboard)
TRANSPORTS = ("serial", "telnet", "ssh", "ubus", "local", "sim")
DEFAULT_FLOWS = {"serial": 300, "telnet": 400, "ubus": 400}
SECRET_KEYS = ("password", "mem_password")

def list_serial_ports():
    try: from serial.tools import list_ports
    except ImportError: return {"ok": False, "ports": [], "error": "pyserial is not installed on this PC:  pip install pyserial"}
    return {"ok": True, "ports": [{"device": p.device, "desc": p.description or ""} for p in sorted(list_ports.comports(), key=lambda p: p.device)]}

def close_runner(r):
    for name in ("close",):
        f = getattr(r, name, None)
        if f:
            try: f()
            except Exception: pass
            return
    s = getattr(r, "s", None)
    if s is not None:
        try: s.close()
        except Exception: pass

def make_ap_runner(cfg):
    """Open the connection the user chose. Raises ConnectionError with a message meant to be shown to them."""
    t = cfg.get("transport") or "ssh"
    host, user, pw = (cfg.get("host") or "").strip(), (cfg.get("user") or "").strip() or None, cfg.get("password") or None
    port = int(cfg["port"]) if str(cfg.get("port") or "").strip() else None
    try:
        if t == "serial":
            if not (cfg.get("serial_port") or "").strip(): raise ConnectionError("choose the serial port (for example COM6, or /dev/cu.usbserial-0001)")
            return SerialRunner(cfg["serial_port"].strip(), int(cfg.get("baud") or 115200), user, pw, shell_cmd=(cfg.get("shell_cmd") or "").strip() or None)
        if t == "telnet":
            if not host: raise ConnectionError("enter the device's IP address for telnet")
            return TelnetRunner(host, port or 23, user, pw, shell_cmd=(cfg.get("shell_cmd") or "").strip() or None)
        if t == "ubus":
            if not (cfg.get("http_url") or "").strip(): raise ConnectionError("enter the web address of the device, e.g. http://192.168.1.1")
            return UbusHttpRunner(cfg["http_url"].strip(), user or "root", pw or "")
        if t == "ssh":
            if not host:
                if cfg.get("ssh_local") and os.name != "nt": return Runner(None)       # CLI only: dashboard is running on the AP itself
                raise ConnectionError("enter the device's IP address for SSH (leaving it blank would run the commands on this PC, which has no Wi-Fi AP tools)")
            if pw: return SshPasswordRunner(host, user or "root", port or 22, pw)      # password login (needs paramiko)
            r = subprocess.run(["ssh", "-p", str(port or 22), "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", f"{user or 'root'}@{host}", "echo wm_ok"],
                               capture_output=True, text=True, timeout=20)
            if "wm_ok" not in r.stdout:
                err = (r.stderr or "").strip().splitlines()[-1:] or ["no answer"]
                hint = " - no key is installed on the device: enter the password here, or use Telnet / Serial" if "denied" in err[0].lower() else ""
                raise ConnectionError(f"ssh to {host} failed: {err[0]}{hint}")
            return Runner(host, user or "root", port or 22)
    except ConnectionError: raise
    except subprocess.TimeoutExpired: raise ConnectionError(f"ssh to {host} timed out")
    except FileNotFoundError: raise ConnectionError("the 'ssh' program is not installed on this PC")
    except (OSError, ValueError) as e: raise ConnectionError(f"{t} connection failed: {e}")
    raise ConnectionError(f"unknown connection type '{t}'")

def detect_backend(r):
    """Ask the device which Wi-Fi tool set it has: Broadcom `wl`, `iw` (nl80211) or Qualcomm `wlanconfig`."""
    out = r.run("wl ver 2>&1", timeout=15).lower()
    if out.strip() and "not found" not in out and "applet" not in out and re.search(r"\d+\.\d+", out): return "wl"
    if "interface" in r.run("iw dev 2>&1", timeout=15).lower(): return "iw"
    if "wlanconfig" in r.run("which wlanconfig 2>&1", timeout=15): return "qca"
    return None

def detect_ifaces(r, backend):
    if backend == "wl":
        return [i for i in ("wl0", "wl1", "wl2", "wl3") if parse_wl_chanspec(r.run(f"wl -i {i} chanspec", timeout=15))]
    if backend == "qca":
        return [x for x in r.run("ls /sys/class/net 2>/dev/null").split() if x.startswith(("ath", "wifi")) and not x.startswith("wifi")]
    return None

def build_backend(cfg):
    """cfg -> (backend, runner, info). Raises ConnectionError with a user-readable message."""
    t, b = cfg.get("transport") or "ssh", cfg.get("backend") or "auto"
    ifaces = [x.strip() for x in str(cfg.get("ifaces") or "").replace(" ", ",").split(",") if x.strip()] or None
    info = {"ifaces": ifaces or []}
    if t == "sim": return SimBackend(None, ifaces), None, {**info, "backend": "sim"}
    if t == "local": return LocalBackend(Runner(None), ifaces, subnet=(cfg.get("subnet") or None)), None, {**info, "backend": "local"}
    r = make_ap_runner(cfg)
    try:
        if b == "auto":
            b = detect_backend(r)
            if not b and hasattr(r, "_raw") and (cfg.get("shell_cmd") or "").strip().lower() != "none":      # still at a '>' CLI? type sh once and look again
                try: r._raw(((cfg.get("shell_cmd") or "").strip() or "sh") + "\n", 1.5)
                except Exception: pass
                b = detect_backend(r)
            if not b and isinstance(r, SshPasswordRunner):      # SSH login may land on a '>' CLI where one-shot commands fail: use an interactive session and type sh
                try:
                    r.close(); r = ssh_shell_runner(r.host, r.user, r.port, r.password, (cfg.get("shell_cmd") or "").strip() or None)
                    b = detect_backend(r)
                except ConnectionError: raise
                except Exception: pass
            if not b:
                try: seen = " ".join(r.run("echo shell=$0; which wl iw wlanconfig 2>&1; wl ver 2>&1 | head -3", timeout=12).split())[:300]
                except Exception as e: seen = f"(could not read the device: {e})"
                seen += (" | Console transcript: " + getattr(r, "transcript", "")[-700:]) if getattr(r, "transcript", "") else ""
                raise ConnectionError(f"Device replied: {seen} | " + "connected, but this device has none of wl / iw / wlanconfig. If the console shows a '>' prompt, set Shell command to sh (so the dashboard reaches the # shell). Otherwise pick the backend by hand under Connection (wl for Broadcom, iw, or qca) and enter the radios, e.g. wl0,wl1")
        if b not in BACKENDS or b in ("sim", "local"): raise ConnectionError(f"unknown backend '{b}'")
        if b in ("wl", "qca") and not ifaces:
            ifaces = detect_ifaces(r, b)
            if not ifaces: raise ConnectionError(f"connected and found {b}, but no Wi-Fi interfaces answered - enter them (e.g. wl0,wl1)")
        be = BACKENDS[b](r, ifaces)
        be.max_flows = int(cfg["max_flows"]) if str(cfg.get("max_flows") or "").strip() else DEFAULT_FLOWS.get(t, 2000)
        return be, r, {"backend": b, "ifaces": ifaces or []}
    except Exception:
        close_runner(r); raise

# ----------------------------------------------------------------------------- monitor
class Monitor:
    def __init__(self, backend, interval, log_dir=None, types=None, offset=8.0):
        self.be, self.interval, self.log_dir = backend, interval, log_dir
        self.types, self.offset = {k.lower(): v for k, v in (types or {}).items()}, offset
        self.rssi_hist, self.mix_hist = {}, {}
        self.prev_surv, self.prev_flow, self.prev_sta, self.prev_bytes = {}, None, {}, {}
        self.cap = {"state": "idle"}
        self.pingmon = pingmon.PingMonitor(); self.yt = {}
        self.last_t = None
        self.test, self.tests, self.iperf_from, self.allow_remote_tests, self.iperf_port = None, [], "host", False, 5201
        self.iperf_src, self.bind_client, self.iperf_bin = None, True, None      # iperf_src: -B for tests run from the dashboard; bind_client: put -B <client IP> in the client command
        self.iperf_server, self.iperf_token, self.iperf_server_ip, self.arm_timeout = None, None, None, 180
        self.roster = {}                                               # mac -> last seen (online / offline card)
        self.fast_poll, self.last_cfg, self.reboot, self.case = False, None, None, None
        self.mem = None                                         # memwatch.MemCollector when --mem-host is given      # server-PC mode: base URL of iperf_agent.py
        self.state = {"ts": 0, "radios": [], "clients": [], "summary": {}}
        self.lock = threading.Lock()
        self.lan_seen, self.lan_ttl = {}, 600.0                       # mac -> last time a wired/other device looked alive (stale neighbour entries are hidden)
        self.conn_lock, self.runner, self.mem_dir, self.settings_path = threading.Lock(), None, "memlogs", None
        self.conn = {"state": "connected" if backend else "setup", "error": "", "info": {}, "label": ""}

    def _util(self, iface, s):
        if not s: return {}
        if "util_pct" in s: return s
        prev, self.prev_surv[iface] = self.prev_surv.get(iface), s
        if not prev or prev["freq"] != s["freq"]: return {}
        da = s["active"] - prev["active"]
        if da <= 0: return {}
        p = lambda k: round(100 * max(0, s[k] - prev[k]) / da, 1)
        busy, tx, rx = p("busy"), p("tx"), p("rx")
        # "other" = busy time not explained by our own tx/rx (neighbour BSS, non-Wi-Fi interference)
        return {"util_pct": busy, "tx_pct": tx, "rx_pct": rx, "other_pct": round(max(0, busy - tx - rx), 1)}

    def poll(self):
        be = self.be
        if be is None: return
        now = time.time(); dt = now - self.last_t if self.last_t else None; self.last_t = now
        radios, stas = [], {}
        for r in be.radios():
            radios.append({**r, **self._util(r["iface"], be.survey(r["iface"]))})
            for s in be.stations(r["iface"]):
                s.update(iface=r["iface"], band=r.get("band"), channel=r.get("channel")); stas[s["mac"]] = s

        ip2mac, hosts = be.ip_to_mac(), be.hostnames()
        cur = {f["key"]: f for f in be.flows()}
        per = {}  # mac -> {up, down, cats{(cat,app): bps}}
        if self.prev_flow is not None and dt:
            for k, f in cur.items():
                mac = ip2mac.get(f["src"])
                if not mac: continue
                p = self.prev_flow.get(k)
                du = max(0, f["up"] - (p["up"] if p else 0)); dd = max(0, f["down"] - (p["down"] if p else 0))
                if not du and not dd: continue
                ub, db = du * 8 / dt, dd * 8 / dt
                cat = classify(f["proto"], f["dport"], ub, db, bool(IOT_HOST.search(hosts.get(mac, ""))))
                e = per.setdefault(mac, {"up": 0, "down": 0, "cats": {}})
                e["up"] += ub; e["down"] += db; e["cats"][cat] = e["cats"].get(cat, 0) + ub + db
        self.prev_flow = cur

        mac2ips = {}
        for ip, m in ip2mac.items(): mac2ips.setdefault(m, []).append(ip)
        radio_by_if = {r["iface"]: r for r in radios}
        clients = []
        for mac, s in stas.items():
            t = per.get(mac, {"up": 0, "down": 0, "cats": {}})
            ps = self.prev_sta.get(mac); retry = None
            if ps and s.get("tx_packets") and s["tx_packets"] > ps[0]:
                retry = min(100.0, round(100 * max(0, s.get("tx_retries", 0) - ps[1]) / (s["tx_packets"] - ps[0]), 1))
            self.prev_sta[mac] = (s.get("tx_packets", 0), s.get("tx_retries", 0))
            air_dn = air_up = None                                  # real wire-to-air rate from the AP's own per-station byte counters (works without conntrack)
            if s.get("tx_bytes") is not None and s.get("rx_bytes") is not None:
                pb = self.prev_bytes.get(mac)
                if pb and now - pb[2] > 0.2 and s["tx_bytes"] >= pb[0] and s["rx_bytes"] >= pb[1]:
                    air_dn, air_up = round((s["tx_bytes"] - pb[0]) * 8 / 1e6 / (now - pb[2]), 3), round((s["rx_bytes"] - pb[1]) * 8 / 1e6 / (now - pb[2]), 3)
                self.prev_bytes[mac] = (s["tx_bytes"], s["rx_bytes"], now)
            cats = sorted(t["cats"].items(), key=lambda x: -x[1])
            clients.append({
                "mac": mac, "host": hosts.get(mac, ""), "iface": s["iface"], "band": s.get("band"), "channel": s.get("channel"),
                "rssi": s.get("rssi"), "ap_tx_phy_mbps": _r1(s.get("ap_tx_mbps")),
                "sta_tx_phy_mbps": _r1(s.get("sta_tx_mbps")),
                "up_mbps": round(t["up"] / 1e6, 3), "down_mbps": round(t["down"] / 1e6, 3),
                "retry_pct": retry, "active": (t["up"] + t["down"]) > 10_000, "air_down_mbps": air_dn, "air_up_mbps": air_up,
                "apps": [{"class": c, "app": a, "mbps": round(b / 1e6, 3), "wmm": WMM.get(c, "BE")} for (c, a), b in cats]})
            cl = clients[-1]; cl["ips"] = mac2ips.get(mac, [])
            if s.get("rssi") is not None: self.rssi_hist.setdefault(mac, deque(maxlen=8)).append(s["rssi"])
            mh = self.mix_hist.setdefault(mac, deque(maxlen=12))
            mh.append({}); 
            for (c_, a_), b_ in cats: mh[-1][c_] = mh[-1].get(c_, 0) + b_
            tot = {}
            for d in mh:
                for k_, v_ in d.items(): tot[k_] = tot.get(k_, 0) + v_
            T = sum(tot.values()); mix = {k_: v_ / T for k_, v_ in tot.items()} if T > 50_000 else {}
            cl["mix"] = {k_: round(v_, 3) for k_, v_ in mix.items()}
            cl["type"] = resolve_type(self.types, mac, cl["host"], cl["ips"]) if self.types else None
            if cl["type"]:
                cl["insights"], cl["band_advice"] = advise(cl, cl["type"], list(self.rssi_hist.get(mac, [])), mix, radio_by_if, self.offset)
            else:
                cl["insights"], cl["band_advice"] = [], None
        clients.sort(key=lambda c: (c["type"] is None, -(c["up_mbps"] + c["down_mbps"])))
        for r in radios: r["insights"] = advise_radio(r)
        seen = {i for c in clients for i in c["ips"]} | {c["mac"] for c in clients} | {c["host"].lower() for c in clients if c["host"]}
        missing = [k for k in self.types if k not in seen]
        lan = {}
        nst = getattr(be, "neigh_state", None) or {}
        for ip, m in ip2mac.items():
            if m in stas: continue
            if nst.get(ip) is None or nst[ip] in ALIVE_STATES or m in per: self.lan_seen[m] = now      # no state info = trust it
            if now - self.lan_seen.get(m, 0) > self.lan_ttl: continue                                # stale leftover (previous AP, powered off, ...)
            e = lan.setdefault(m, {"mac": m, "ips": [], "host": hosts.get(m, ""), "wifi": False}); e["ips"].append(ip)
            e["type"] = resolve_type(self.types, m, e["host"], e["ips"]) if self.types else None
        by_class = {}
        for c in clients:
            for a in c["apps"]: by_class[a["class"]] = round(by_class.get(a["class"], 0) + a["mbps"], 3)
        with self.lock:
            self.state = {"ts": now, "interval": self.interval, "radios": radios, "clients": clients, "lan": list(lan.values()), "not_associated": missing,
                          "roster": roster_update(self.roster, clients, missing, now),
                          "summary": {"clients": len(clients), "active": sum(c["active"] for c in clients),
                                      "mbps_by_class": by_class}}
        for t in self.active():                                  # sample each tested client's link while its test runs (or is armed)
            if t["tool"] == "observe" and t["state"] != "running": continue
            c = next((c for c in clients if c["mac"] == t["mac"]), None)
            if c:
                r = radio_by_if.get(c["iface"], {})
                dn = c["air_down_mbps"] if c.get("air_down_mbps") is not None else c["down_mbps"]; up = c["air_up_mbps"] if c.get("air_up_mbps") is not None else c["up_mbps"]
                t["samples"].append({"rssi": c["rssi"], "ap_tx": c["ap_tx_phy_mbps"], "sta_tx": c["sta_tx_phy_mbps"],
                                     "retry": c["retry_pct"], "util": r.get("util_pct"), "t": now, "down": dn, "up": up, "band": c["band"], "iface": c["iface"]})
            elif len(t.setdefault("miss_t", [])) < 5000: t["miss_t"].append(now)       # client not in the AP's station list at this poll
        if self.log_dir: self._log(now, radios, clients)

    def _log(self, ts, radios, clients):
        os.makedirs(self.log_dir, exist_ok=True)
        def w(name, rows, cols):
            path = os.path.join(self.log_dir, name); new = not os.path.exists(path)
            with open(path, "a", newline="") as f:
                cw = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
                if new: cw.writeheader()
                for r in rows: cw.writerow(r)
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts))
        w("radios.csv", [{"ts": stamp, **r} for r in radios],
          ["ts", "iface", "band", "channel", "util_pct", "tx_pct", "rx_pct", "other_pct"])
        w("clients.csv", [{"ts": stamp, **c, "top_app": c["apps"][0]["app"] if c["apps"] else "",
                           "top_class": c["apps"][0]["class"] if c["apps"] else "",
                           "advice": " | ".join(i["title"] for i in c["insights"] if i["sev"] != "ok")} for c in clients],
          ["ts", "mac", "host", "iface", "band", "rssi", "ap_tx_phy_mbps", "sta_tx_phy_mbps",
           "up_mbps", "down_mbps", "retry_pct", "active", "top_class", "top_app", "type", "advice"])

    def active(self): return [t for t in self.tests if t["state"] in ("running", "waiting")]

    def sleep_for(self):          # sample faster (every <=2 s) while a throughput test is running
        return min(self.interval, 2.0) if (self.active() or self.fast_poll) else self.interval

    def loop(self):
        while True:
            try: self.poll()
            except Exception as e: sys.stderr.write(f"[error] poll failed: {e}\n")
            time.sleep(self.sleep_for())

    # ---- measured tests: iperf3 / speedtest ------------------------------------------------------------
    def _find(self, st, mac):
        return next((c for c in st["clients"] if c["mac"] == mac), None) or next((l for l in st.get("lan", []) if l["mac"] == mac), None)

    def start_test(self, req):
        if self.be is None: return {"error": "Not connected to a device - open Connection and connect first."}
        with self.lock:
            if self.active(): return {"error": "A test is already running."}
            st = self.state
        mac, spec = req.get("mac", ""), planner.CATALOG.get(req.get("traffic", ""))
        if not spec or not spec.get("test"): return {"error": "That traffic type is not a measured test."}
        qd = spec["qualities"].get(req.get("quality")) or spec["qualities"][spec["default"]]
        try: secs, streams, rate = int(req.get("secs", 10)), int(req.get("streams", 1)), float(req.get("rate", 50))
        except (TypeError, ValueError): return {"error": "Duration, streams and rate must be numbers."}
        secs, streams, rate = max(3, min(secs, 86400)), max(1, min(streams, 16)), max(0.1, min(rate, 10000.0))
        client, ip = self._find(st, mac), None
        typed = str(req.get("ip") or "").strip()
        if typed and not mac:                                           # the user typed the client's IP instead of picking from the list
            try: import ipaddress; typed = str(ipaddress.ip_address(typed))
            except ValueError: return {"error": f"'{typed}' is not a valid IP address."}
            known = next((c for c in st["clients"] + st.get("lan", []) if typed in (c.get("ips") or [])), None)
            client = known or {"mac": "ip:" + typed, "ips": [typed], "host": "", "iface": None}
            mac = client["mac"]
        server = bool(self.iperf_server) and spec["test"] == "iperf3"
        if spec["test"] == "iperf3":
            if not client or not client.get("ips"): return {"error": "No IP is known for that client yet; it must show an IP in the client list."}
            ip = client["ips"][0]
        if server:
            try: ag = self._agent("/status")
            except Exception as e: return {"error": self._agent_err(e)}
            if ag.get("state") == "error": return {"error": "The iperf3 server PC reports: " + (ag.get("last_error") or "error")}
            sip = self.iperf_server_ip or ag.get("server_ip")
            if not sip: return {"error": "Could not work out the server PC's LAN IP; pass --iperf-server-ip."}
            t = {"state": "waiting", "tool": "iperf3", "mode": qd.get("mode"), "mac": mac, "ip": ip, "ips": list(client["ips"]), "secs": secs, "streams": streams,
                 "rate": rate, "started": time.time(), "samples": [], "result": None, "server": True, "server_ip": sip, "port": ag.get("iperf_port", 5201),
                 "after": ag.get("last_id", 0), "others": [], "cancel": False, "claimed": False, "deadline": time.time() + self.arm_timeout,
                 "util_before": next((r.get("util_pct") for r in st["radios"] if r["iface"] == client.get("iface")), None)}
            t["bind"] = ip if self.bind_client else None
            t["cmd"] = speedtools.client_cmd(sip, t["port"], t["mode"], secs, streams, rate, t["bind"])
            self.test, self.tests = t, [t]
            threading.Thread(target=self._wait_test, args=(t,), daemon=True).start()
            return {"ok": True}
        t = {"state": "running", "tool": spec["test"], "mode": qd.get("mode"), "mac": mac, "ip": ip, "secs": secs, "streams": streams,
             "rate": rate, "started": time.time(), "samples": [], "result": None,
             "util_before": (next((r.get("util_pct") for r in st["radios"] if client and r["iface"] == client.get("iface")), None))}
        self.test, self.tests = t, [t]
        threading.Thread(target=self._run_test, args=(t,), daemon=True).start()
        return {"ok": True}

    def start_multi(self, req):
        """One row per client, all started together. Row = {mac | ip, traffic, quality, streams, method}.
        method 'observe' (default for audio / video / call / game rows): nothing is sent - the AP's own counters record what the client's REAL traffic did
        for `secs`, and the link (RSSI, PHY rate, retries, airtime) is judged against what that activity needs. Use it for phones, TVs, IoT: no software needed.
        method 'iperf' (and traffic 'iperf3'): armed iperf3 test through its own server slot on the server PC (client must run iperf_client.py or the command)."""
        if self.be is None: return {"error": "Not connected to a device - open Connection and connect first."}
        items = req.get("items") or []
        if not isinstance(items, list) or not 1 <= len(items) <= 64: return {"error": "Add between 1 and 64 clients."}
        with self.lock:
            if self.active(): return {"error": "A test is already running."}
            st = self.state
        try: secs = max(5, min(int(req.get("secs", 15)), 86400))
        except (TypeError, ValueError): return {"error": "Duration must be a number."}
        demand = "max" if req.get("demand") == "max" else "target"
        plan_rows, seen = [], set()
        for i, it in enumerate(items):
            row = f"Client {i + 1}: "
            key = it.get("traffic"); spec = planner.CATALOG.get(key)
            if not spec or spec.get("test") not in (None, "iperf3"): return {"error": row + "choose what this client will be doing (video, call, game, max throughput, ...)."}
            quality = it.get("quality") if it.get("quality") in spec["qualities"] else spec["default"]
            try: n = max(1, min(int(it.get("streams", 1)), 20))
            except (TypeError, ValueError): return {"error": row + "streams must be a number."}
            mac, typed = it.get("mac") or "", str(it.get("ip") or "").strip()
            client = self._find(st, mac) if mac and not typed else None
            if typed:
                try: import ipaddress; typed = str(ipaddress.ip_address(typed))
                except ValueError: return {"error": row + f"'{typed}' is not a valid IP address."}
                client = next((c for c in st["clients"] + st.get("lan", []) if typed in (c.get("ips") or [])), None) or {"mac": "ip:" + typed, "ips": [typed], "host": "", "iface": None}
            if not client: return {"error": row + "choose a client, or type its IP."}
            ip = (client.get("ips") or [""])[0]
            observe = spec.get("test") is None and it.get("method") != "iperf"
            if not observe and not ip: return {"error": row + "an iperf3 row needs a client that shows an IP, or type its IP."}
            ident = client["mac"] if observe else ip
            if ident in seen: return {"error": row + f"{ip or client['mac']} is already in the list."}
            seen.add(ident)
            try: dscp = speedtools.parse_dscp(it.get("dscp"))
            except ValueError as e: return {"error": row + str(e)}
            if dscp is not None and observe: return {"error": row + "a DSCP marking needs 'Generate with iperf3' (Observe mode sends no traffic of its own)."}
            plan_rows.append((row, it, key, spec, quality, n, client, ip, observe, dscp))
        gen = [r for r in plan_rows if not r[8]]
        ag, ports, sip = {}, [], None
        if gen:
            if not self.iperf_server: return {"error": "iperf3 rows need the iperf agent: run iperf_agent.py on the server PC and start the dashboard with --iperf-server. (Audio / video / call rows set to 'Observe real traffic' need no agent.)"}
            try: ag = self._agent("/status")
            except Exception as e: return {"error": self._agent_err(e)}
            if ag.get("state") == "error": return {"error": "The iperf3 server PC reports: " + (ag.get("last_error") or "error")}
            ports = ag.get("ports") or [ag.get("iperf_port", 5201)]
            if len(gen) > len(ports): return {"error": f"The iperf agent serves {len(ports)} client(s) at a time. Restart it with --slots {len(gen)} (or test fewer clients with iperf3)."}
            sip = self.iperf_server_ip or ag.get("server_ip")
            if not sip: return {"error": "Could not work out the server PC's LAN IP; pass --iperf-server-ip."}
        tests, gi, now = [], 0, time.time()
        for row, it, key, spec, quality, n, client, ip, observe, dscp in plan_rows:
            util_before = next((r.get("util_pct") for r in st["radios"] if r["iface"] == client.get("iface")), None)
            if spec.get("test") == "iperf3":                        # a plain iperf3 throughput run: no requirement to judge against, it is also the load on the others
                mode = spec["qualities"][quality].get("mode") or "tcp_down"; dl = mode.endswith("down"); udp = mode.startswith("udp")
                try: rate = max(0.1, min(float(it.get("rate") or 50), 10000.0))
                except (TypeError, ValueError): return {"error": row + "the UDP rate must be a number."}
                req_mbps, tcp_rate = None, None
            else:
                need = planner.plan(None, key, quality, n)["required"]
                dl = need["down_mbps"] >= need["up_mbps"]
                req_mbps = max(0.05, need["down_mbps"] if dl else need["up_mbps"])
                udp = bool(spec.get("rt")) and not dl              # real-time uploads: UDP, so the server can measure loss + jitter
                mode = ("udp_" if udp else "tcp_") + ("down" if dl else "up")
                rate = round(req_mbps * (1.5 if demand == "max" else 1.0), 3) if udp else req_mbps
                tcp_rate = req_mbps if (demand == "target" and not udp) else None
            label = f"{spec['label']} - {quality}" + (f" x{n}" if n > 1 and spec.get("test") is None else "") + (f" [DSCP {dscp}]" if dscp is not None else "")
            base = {"mac": client["mac"], "ip": ip, "ips": list(client.get("ips") or []), "host": client.get("host") or "", "secs": secs, "started": now, "samples": [], "result": None,
                    "cancel": False, "required": round(req_mbps, 2) if req_mbps else None, "required_dir": "down" if dl else "up", "traffic": key, "quality": quality, "n": n, "label": label,
                    "loss_limit": spec.get("loss_pct"), "jitter_limit": spec.get("jitter_ms"), "util_before": util_before, "iface": client.get("iface")}
            if observe:
                t = {**base, "state": "running", "tool": "observe", "mode": "observe", "streams": n, "rate": 0, "server": False, "demand": "observe"}
            else:
                streams = n if spec.get("test") == "iperf3" else 1
                t = {**base, "state": "waiting", "tool": "iperf3", "mode": mode, "streams": streams, "rate": rate, "server": True, "server_ip": sip, "port": ports[gi], "after": ag.get("last_id", 0),
                     "others": [], "claimed": False, "deadline": now + self.arm_timeout, "demand": demand, "tcp_rate": tcp_rate, "dscp": dscp}
                t["bind"] = ip if self.bind_client else None
                t["cmd"] = speedtools.client_cmd(sip, t["port"], mode, secs, streams, rate, t["bind"], tcp_rate, dscp); gi += 1
            tests.append(t)
        for t in tests: t["multi"] = True
        pn = self._start_ping(req.get("ping"), tests)
        self.test, self.tests = tests[0], tests
        gate = [t for t in tests if t["tool"] == "iperf3"]
        for t in tests:
            if t["tool"] == "observe":
                t["state"] = "waiting" if gate else "running"          # with iperf rows, watching starts once the armed clients have started
                threading.Thread(target=self._observe, args=(t, gate), daemon=True).start()
            else: threading.Thread(target=self._wait_test, args=(t,), daemon=True).start()
        return {"ok": True, "count": len(tests), "observing": sum(t["tool"] == "observe" for t in tests), "iperf": len(gate), "ping_targets": pn}

    HOST_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$")

    def _start_ping(self, cfg, tests):
        """Ping the gateway / AP, WAN hosts and every client in the run for as long as the run lasts (see pingmon.py). cfg = {"on", "lan": [...], "wan": [...]}."""
        self.pingmon.stop()
        if not isinstance(cfg, dict) or not cfg.get("on"): return 0
        if self.pingmon.ping_fn is pingmon.ping_once and not pingmon.have_ping(): return 0          # no `ping` program on this PC
        def hosts(v): return [h.strip() for h in (v if isinstance(v, list) else re.split(r"[,\s;]+", str(v or ""))) if h and h.strip() and self.HOST_OK.match(h.strip())]
        lan = hosts(cfg.get("lan"))
        if not lan:
            gw = pingmon.default_gateway()
            if gw: lan.append(gw)
            ap = (self.conn or {}).get("host")
            if ap and self.HOST_OK.match(str(ap)) and ap not in lan: lan.append(ap)
        wan = hosts(cfg.get("wan")) if cfg.get("wan") not in (None, "") else ["8.8.8.8", "1.1.1.1"]
        targets = [("Gateway " + h if i == 0 and len(lan) > 1 else "LAN " + h, h, "lan") for i, h in enumerate(lan)] + [("WAN " + h, h, "wan") for h in wan]
        targets += [(t.get("host") or t["ip"], t["ip"], "client") for t in tests if t.get("ip") and self.HOST_OK.match(t["ip"])]
        n = self.pingmon.start(targets)
        pm = self.pingmon
        def guard():                                                    # stop pinging once every test of this run has finished
            while pm.running and any(t["state"] in ("waiting", "running") for t in tests): time.sleep(0.5)
            time.sleep(1.0); pm.stop() if pm.running else None
        threading.Thread(target=guard, daemon=True).start()
        return n

    def _observe(self, t, gate):
        while gate and not t["cancel"] and any(g["state"] == "waiting" and not g["claimed"] for g in gate) and time.time() < max(g["deadline"] for g in gate): time.sleep(0.5)
        if t["cancel"]: t["state"], t["finished"] = "cancelled", time.time(); return
        t["state"], t["started"] = "running", time.time()
        while time.time() < t["started"] + t["secs"] and not t["cancel"]: time.sleep(0.5)
        if t["cancel"]: t["state"], t["finished"] = "cancelled", time.time(); return
        self._finish_test(t, self._observe_result(t))

    def _observe_result(self, t):
        S = t["samples"]
        if not S: return {"ok": False, "tool": "observe", "error": "No link data for this client during the window: it is not associated to the AP being monitored (wired, or on another AP / radio)."}
        def avg(k):
            v = [x[k] for x in S if x.get(k) is not None]; return sum(v) / len(v) if v else None
        dn, up = avg("down") or 0.0, avg("up") or 0.0
        ser = sorted((x["down"] if t["required_dir"] == "down" else x["up"]) or 0 for x in S)
        got = dn if t["required_dir"] == "down" else up
        mb = {"mb_down": 0.0, "mb_up": 0.0}
        for a, b in zip(S, S[1:]):
            dt = (b.get("t") or 0) - (a.get("t") or 0)
            if 0 < dt < 60: mb["mb_down"] += (b.get("down") or 0) * dt / 8; mb["mb_up"] += (b.get("up") or 0) * dt / 8
        mb = {k: round(v, 3) for k, v in mb.items()}
        return {"ok": True, "tool": "observe", "mode": "observe", "samples": len(S), **mb, "mbps": round(got, 2), "avg_down_mbps": round(dn, 2), "avg_up_mbps": round(up, 2),
                "peak_mbps": round(ser[min(len(ser) - 1, int(0.95 * len(ser)))], 2), "secs": t["secs"], "band": S[-1].get("band"), "iface": S[-1].get("iface")}

    def _observe_verdict(self, res, t):
        need, L = t["required"], res["link"]; dn, up = res["avg_down_mbps"], res["avg_up_mbps"]; got = res["mbps"]
        if (dn + up) < max(0.02, 0.05 * need):
            return {"grade": "NO TRAFFIC", "required": need, "measured": got, "ratio": 0, "reasons": [f"Almost no traffic from this client: {dn:.3f} down / {up:.3f} up Mbps on average over {res.get('samples', '?')} AP reading(s) in {t['secs']} s ({res.get('mb_down', 0):.2f} MB down, {res.get('mb_up', 0):.2f} MB up). Start the {t['label']} on it before the window; audio apps download a track in a short burst and then go quiet, so press Run all just as a NEW song starts (skip to the next track) and use a longer window."]}
        ratio = got / need; why = [f"Saw {dn:g} down / {up:g} up Mbps on the air against {need:g} Mbps needed ({ratio * 100:.0f}%)."]
        ap_tx, sta_tx, util = L.get("ap_tx_avg"), L.get("sta_tx_avg"), L.get("util_avg")
        own = (dn / ap_tx if ap_tx else 0) + (up / sta_tx if sta_tx else 0)          # this client's own share of airtime
        base = None if util is None else max(0.0, util - 100 * own)
        client = {"rssi": L.get("rssi_avg"), "band": res.get("band"), "ap_tx_phy_mbps": ap_tx, "sta_tx_phy_mbps": sta_tx, "retry_pct": L.get("retry_avg"), "iface": res.get("iface"), "active": True}
        pl = planner.plan(client, t["traffic"], t["quality"], t["n"], {res.get("iface"): {"util_pct": base}} if base is not None else {}, self.offset)
        grade = {"good": "GOOD", "marginal": "MARGINAL", "poor": "BAD"}.get(pl["verdict"]["level"])
        cap = pl.get("capacity")
        if grade is None:                                                                # no PHY data: judge only on what was delivered
            grade = "GOOD" if ratio >= 0.95 else "MARGINAL" if ratio >= 0.8 else "BAD"; why.append("No PHY-rate data from the AP, so only the delivered rate was judged.")
        else:
            if pl["verdict"]["text"] and grade != "GOOD": why.append(pl["verdict"]["text"])
            if cap: why.append(f"Under the load seen ({L.get('util_avg', '?')}% radio busy, {L.get('retry_avg', '?')}% retries, {L.get('rssi_avg', '?')} dBm) the link could carry about {cap['usable_down_mbps']:g} down / {cap['usable_up_mbps']:g} up Mbps (model).")
            stressed = grade != "GOOD" or (L.get("retry_avg") or 0) >= 10 or (L.get("util_max") or 0) >= 70
            if ratio < 0.8 and stressed:
                grade = ORDER[max(ORDER.index(grade), ORDER.index("BAD" if ratio < 0.5 else "MARGINAL"))]; why.append("It got less than it needs while the link was under stress.")
            elif ratio < 0.8: why.append("The link looks healthy, so the app probably asked for less (lower quality, paused or buffered).")
        if (L.get("util_max") or 0) >= 85: why.append(f"The radio reached {L['util_max']}% busy: no airtime left for more.")
        return {"grade": grade, "required": need, "measured": got, "ratio": round(ratio, 2), "reasons": why}

    def _agent(self, path):
        import urllib.request
        rq = urllib.request.Request(self.iperf_server.rstrip("/") + path, headers={"X-Token": self.iperf_token} if self.iperf_token else {})
        with urllib.request.urlopen(rq, timeout=4) as r: return json.loads(r.read())

    def _agent_err(self, e):
        if getattr(e, "code", None) == 401: return "The iperf3 server PC rejected the token (check --iperf-token)."
        return f"Cannot reach the iperf3 server PC at {self.iperf_server} ({e}). On that PC run `py iperf_agent.py` and allow TCP {self.iperf_server.rsplit(':', 1)[-1]} and 5201 through its firewall."

    def _wait_test(self, t):
        """Armed: wait for the selected client's iperf3 run to show up on the server PC, then score it."""
        fails, res = 0, None
        while t["state"] == "waiting":
            if t["cancel"]: t["state"] = "cancelled"; t["finished"] = time.time(); return
            if time.time() > t["deadline"]:
                res = {"ok": False, "error": f"No iperf3 test from {t['ip']} arrived within {self.arm_timeout}s." + (
                    " Tests were seen from " + ", ".join(t["others"]) + " instead; if that is the router's address the client is behind NAT and cannot be matched." if t["others"] else
                    " Check the client can reach the server PC on that port (firewall, same subnet, Wi-Fi client isolation).")}
                break
            try:
                r = self._agent(f"/results?after={t['after']}" + (f"&port={t['port']}" if t.get("port") else "")); fails = 0
                for x in r.get("results", []):
                    t["after"] = max(t["after"], x["id"])
                    p = speedtools.parse_iperf3_server(x["raw"])
                    if t.get("port") and x.get("port") and x["port"] != t["port"]: continue      # another client's server slot
                    host = p.get("remote_host")
                    if not p.get("ok") and not host: continue          # aborted/garbled run: nothing to match
                    if host and host not in t["ips"]:
                        if host not in t["others"]: t["others"].append(host)
                        continue
                    res = p; res["_finish"] = time.time() - x.get("age_s", 0); break
            except Exception as e:
                fails += 1
                if fails >= 5: res = {"ok": False, "error": self._agent_err(e)}
            if res: break
            time.sleep(1.0)
        if t["state"] != "waiting": return
        if res.get("ok"):
            fin = res.pop("_finish", time.time()); win = (res.get("secs") or t["secs"]) + 3                # test length + slack for omit/ramp and clock jitter
            t["n_raw"] = len(t["samples"])
            t["samples"] = [x for x in t["samples"] if fin - win <= x.get("t", fin) <= fin + 1]
            t["mode"], t["secs"] = res["mode"], res.get("secs") or t["secs"]
            t["win"] = (fin - t["secs"] - 1, fin)
            if res.get("target_mbps"): t["rate"] = res["target_mbps"]
        self._finish_test(t, res)

    def _run_test(self, t):
        try:
            if t["tool"] == "iperf3":
                res = speedtools.run_iperf3(t["ip"], t["mode"], t["secs"], t["streams"], t["rate"],
                                            runner=self.be.r if self.iperf_from == "ap" else None, port=self.iperf_port, bind=self.iperf_src, iperf_bin=self.iperf_bin)
            else:
                res = speedtools.run_speedtest()
        except Exception as e:
            res = {"ok": False, "error": f"test failed: {e}"}
        self._finish_test(t, res)

    def note_yt(self, ip, line):
        """Latest stall / quality numbers reported by the /yt page of a client (matched to that client's test by IP)."""
        m = re.search(r"stalls=(\d+) stalled_s=([\d.]+) quality_changes=(\d+)(?: last_quality=(\w+))?", line)
        if m: self.yt[ip] = {"stalls": int(m.group(1)), "stalled_s": float(m.group(2)), "qchg": int(m.group(3)), "quality": m.group(4) or "", "t": time.time()}

    def _conn_summary(self, t, end):
        """Was the client in the AP's station list for every poll of its test window? (feeds the 'stays connected' result)"""
        w0, w1 = t.get("win") or (t["started"], end)
        miss = [x for x in t.get("miss_t", []) if w0 <= x <= w1 + 1]; got = [x for x in t["samples"] if w0 <= x.get("t", w1) <= w1 + 1]
        runs = scorecard.gap_runs(miss, min(self.interval, 2.0))
        return {"polls": len(got) + len(miss), "missed": len(miss), "runs": runs, "max_gap_s": round(max(runs) * min(self.interval, 2.0), 1) if runs else 0}

    def _finish_test(self, t, res):
        res["conn"] = self._conn_summary(t, time.time())
        if res.get("ok"):
            res["link"] = _summarise(t["samples"], t.get("util_before"))
            if t["tool"] == "observe":
                res["verdict"] = self._observe_verdict(res, t); res["insights"] = []
            else:
                if t["tool"] == "iperf3" and t["mode"].startswith("udp"): res["target_mbps"] = res.get("target_mbps") or t["rate"]
                res["insights"] = _test_insights(res, t)
                res["verdict"] = _verdict(res, t)
            if self.log_dir: self._log_test(t, res)
        t["result"], t["finished"] = res, time.time()
        if self.mem and res.get("ok"):                           # show the test as a shaded window on the memory graphs
            w0, w1 = t.get("win") or (t["started"], t["finished"])
            what = (f"iperf3 {res['mode'].replace('_', ' ')} {res['mbps']:g} Mbps" if res.get("tool") == "iperf3" else f"observed {t['label']}" if res.get("tool") == "observe" else f"speedtest {res.get('down_mbps')} down")
            try: self.mem.add_event(f"{what} ({(t.get('ip') or 'local')})", w0, w1, "test")
            except Exception as e: sys.stderr.write(f"[warn] could not record the test on the memory graph: {e}\n")
        t["state"] = "done" if res.get("ok") else "error"

    def _one_status(self, t):
        out = {k: t[k] for k in ("state", "tool", "mode", "mac", "ip", "secs", "streams", "rate", "result")} | {
            "elapsed": round((t.get("finished") or time.time()) - t["started"]), "samples": len(t["samples"])}
        if t.get("server"): out |= {"server": True, "cmd": t["cmd"], "server_ip": t["server_ip"], "others": t["others"], "remaining": max(0, round(t["deadline"] - time.time())), "claimed": t["claimed"], "port": t.get("port")}
        out |= {"traffic": t.get("traffic"), "started": t.get("started"), "finished": t.get("finished")}
        if t.get("label"): out |= {"required": t["required"], "required_dir": t["required_dir"], "label": t["label"], "host": t.get("host", ""), "demand": t["demand"]}
        if t["tool"] == "observe":
            run = t["state"] == "running"
            out |= {"observe": True, "remaining": max(0, round(t["started"] + t["secs"] - time.time())) if run else None, "gated": t["state"] == "waiting",
                    "live_down": t["samples"][-1].get("down") if t["samples"] else None, "live_up": t["samples"][-1].get("up") if t["samples"] else None}
        return out

    def test_status(self):
        if not self.tests: return {"state": "idle"}
        if len(self.tests) == 1 and not self.tests[0].get("multi"): return self._one_status(self.tests[0])
        rows = [self._one_status(t) for t in self.tests]
        states = [t["state"] for t in self.tests]
        agg = "waiting" if "waiting" in states else "running" if "running" in states else "done"
        return {"state": agg, "multi": True, "tests": rows, "summary": _multi_summary(self.tests) if agg == "done" else None,
                "scorecard": scorecard.evaluate({"tests": rows, "ping": self.pingmon.snapshot(series=False) if self.pingmon.targets else None}, self.yt) if agg == "done" else None,
                "remaining": max([r.get("remaining") or 0 for r in rows] or [0]), "ping": self.pingmon.snapshot() if self.pingmon.targets else None}

    def start_capture(self, path, name, remove=True):
        """Analyse an uploaded pcap / pcapng in the background (see capture.py). One at a time; progress via capture_status()."""
        if self.cap.get("state") == "analysing": return {"error": "A capture is already being analysed."}
        self.cap = {"state": "analysing", "name": name, "frames": 0, "started": time.time()}
        def run():
            try:
                self.cap["result"] = capture.analyse_file(path, name, progress=lambda n: self.cap.update(frames=n))
                self.cap["state"] = "done"
            except Exception as e:
                self.cap["state"], self.cap["error"] = "error", ("This does not look like a pcap / pcapng capture file." if isinstance(e, ValueError) else f"Could not analyse the capture: {e}")
            finally:
                if remove:
                    try: os.remove(path)
                    except OSError: pass
        threading.Thread(target=run, daemon=True).start()
        return {"ok": True}

    def capture_status(self):
        c = dict(self.cap); c["frames"] = c.get("frames") or (c.get("result") or {}).get("frames", 0)
        return c

    def pending_for(self, ip, ident=None):
        """What an iperf_client.py helper should do now. Matched on the requester's source IP, or on the Wi-Fi IP it states itself
        (`ident`) when it reaches the dashboard over another network (e.g. a management address)."""
        for t in self.tests:
            if t.get("server") and t["state"] == "waiting" and (ip in t["ips"] or ident in t["ips"]) and not t["claimed"]:
                t["claimed"] = True; t["deadline"] = time.time() + t["secs"] + 120      # claimed: allow the whole test plus slack, not just the arm timeout
                return {"pending": True, "server_ip": t["server_ip"], "port": t["port"], "mode": t["mode"], "secs": t["secs"], "streams": t["streams"], "rate": t["rate"],
                        "bind": t.get("bind"), "tcp_rate": t.get("tcp_rate"), "dscp": t.get("dscp")}
        return {"pending": False}

    def cancel_test(self):
        armed = [t for t in self.tests if t["state"] == "waiting" or (t["tool"] == "observe" and t["state"] == "running")]
        for t in armed: t["cancel"] = True
        self.pingmon.stop()
        return {"ok": True} if armed else {"error": "No armed test to cancel."}

    def config(self):
        return {"iperf_server": bool(self.iperf_server)}

    def _log_test(self, t, res):
        os.makedirs(self.log_dir, exist_ok=True)
        path = os.path.join(self.log_dir, "tests.csv"); new = not os.path.exists(path)
        cols = ["ts", "mac", "ip", "tool", "mode", "mbps", "down_mbps", "up_mbps", "retransmits", "jitter_ms", "loss_pct", "ping_ms",
                "rssi_avg", "ap_tx_avg", "sta_tx_avg", "retry_avg", "util_avg", "util_max"]
        row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "mac": t["mac"], "ip": t["ip"], "tool": res.get("tool"), "mode": t["mode"], **res, **res.get("link", {})}
        with open(path, "a", newline="") as f:
            cw = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
            if new: cw.writeheader()
            cw.writerow(row)

    def plan(self, mac, traffic, quality, n):
        with self.lock: st = self.state
        client = next((c for c in st["clients"] if c["mac"] == mac), None) or next((l for l in st.get("lan", []) if l["mac"] == mac), None)
        return planner.plan(client, traffic, quality, n, {r["iface"]: r for r in st["radios"]}, self.offset, client.get("type") if client else None)

    def snapshot(self):
        with self.lock: return json.dumps({**self.state, "connection": self.conn_public()})

    # ---- connection set-up from the dashboard ------------------------------------------------------------
    def conn_public(self):
        c = dict(self.conn); c["memory"] = self.mem.status() if self.mem else {"enabled": False}
        c["iperf_server"] = self.iperf_server or ""
        return c

    def safe_poll(self):
        try: self.poll(); self.conn["error"] = ""
        except Exception as e:
            self.conn["error"] = f"poll failed: {e}"; raise

    def saved_form(self):
        try:
            with open(self.settings_path) as f: return json.load(f)
        except Exception: return {}

    def _save_form(self, cfg):
        if not self.settings_path: return
        keep = {k: v for k, v in cfg.items() if k not in SECRET_KEYS}
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.settings_path)), exist_ok=True)
            with open(self.settings_path, "w") as f: json.dump(keep, f, indent=1)
        except OSError: pass

    def set_memory(self, cfg, runner=None):
        """Start / replace / stop the memory collector according to cfg['mem_mode']: off | same | telnet | ssh."""
        old = self.mem
        if old: old.stopped = True
        self.mem = None
        mode = cfg.get("mem_mode") or ("same" if runner is not None and (cfg.get("transport") or "ssh") in ("serial", "telnet", "ssh") else "off")
        if mode == "off": return
        if mode == "same":
            if runner is None: raise ConnectionError("memory collection over the same connection needs a device connection (not Demo / This computer)")
            mr = runner
        else:
            host = (cfg.get("mem_host") or "").strip()
            mport = int(cfg["mem_port"]) if str(cfg.get("mem_port") or "").strip() else None
            if not host:                                                         # blank = same device as the AP link
                host = (cfg.get("host") or "").strip()
                if mport is None and mode == cfg.get("transport") and str(cfg.get("port") or "").strip(): mport = int(cfg["port"])
            if not host: raise ConnectionError("enter the device address for memory collection")
            mr = memwatch.make_runner(mode, host, mport, (cfg.get("mem_user") or "").strip() or None, cfg.get("mem_password") or None)
        try: iv = int(cfg.get("mem_interval") or 60)
        except ValueError: iv = 60
        col = memwatch.MemCollector(mr, iv, self.mem_dir, (cfg.get("mem_label") or cfg.get("host") or "").strip())
        col.fast_check = lambda: bool(self.active())
        self.mem = col
        threading.Thread(target=col.loop, daemon=True).start()

    # ---- reboot tests --------------------------------------------------------------------------------
    def dut_alive(self):
        """Does the AP answer a command right now?"""
        r = self.runner
        if r is None or self.be is None: return False
        try: return "hx_ok" in (r.run("echo hx_ok", timeout=4) or "")
        except Exception: return False

    def reconnect_device(self):
        """Open the saved connection again (the AP has restarted; a serial console needs a fresh login, ssh/telnet a new session)."""
        cfg = self.last_cfg
        if not cfg: return False
        with self.conn_lock:
            old, self.be, self.runner = self.runner, None, None          # frees the serial port first
            if self.mem: self.mem.stopped = True; self.mem = None
            if old: close_runner(old)
        try: return bool(self.connect(cfg, save=False).get("ok"))
        except Exception: return False

    def _reboot_form_path(self): return os.path.join(os.path.dirname(os.path.abspath(self.settings_path)), "reboot_form.json") if self.settings_path else None

    def reboot_state(self):
        form = {}
        try:
            with open(self._reboot_form_path()) as f: form = json.load(f)
        except Exception: pass
        st = self.state or {}
        return {"status": self.reboot.snapshot() if self.reboot else {"state": "idle"}, "form": form,
                "clients": [{"mac": c["mac"], "host": c.get("host"), "ip": reboot.first_ip(c)} for c in st.get("clients", [])], "connected": self.runner is not None}

    def start_reboot(self, req):
        if self.be is None or self.runner is None: return {"error": "Connect to the AP first (Wi-Fi monitor, Connection card)."}
        if not pingmon.have_ping(): return {"error": "This PC has no 'ping' command, which the reboot test needs to prove traffic flows."}
        if self.reboot and self.reboot.status["state"] == "running": return {"error": "A reboot test is already running."}
        if self.active(): return {"error": "A client test is running - wait for it to finish."}
        spec = req.get("power") or {}
        try: ctrl = reboot.make_controller(spec)
        except reboot.PowerError as e: return {"error": str(e)}
        rt = reboot.RebootTest(self, ctrl, req.get("opts") or {}, pingmon.ping_once, save_dir=os.path.join(self.log_dir or "reboot_logs", "reboot") if self.log_dir else "reboot_logs")
        self.reboot = rt
        fp = self._reboot_form_path()
        if fp:
            try:
                os.makedirs(os.path.dirname(fp), exist_ok=True)
                with open(fp, "w") as f: json.dump({"power": reboot.public_spec(spec), "opts": rt.o}, f, indent=1)
            except OSError: pass
        rt.start(); return {"ok": True}

    def cancel_reboot(self):
        if self.reboot and self.reboot.status["state"] == "running": self.reboot.cancel()
        return {"ok": True}

    # ---- test cases ----------------------------------------------------------------------------------
    def _saved_path(self): return os.path.join(os.path.dirname(os.path.abspath(self.settings_path)), "cases_saved.json") if self.settings_path else None

    def _saved(self):
        try:
            with open(self._saved_path()) as f: d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError, TypeError): return {}

    def cases_state(self):
        st = self.state or {}
        tpl = []
        for t in cases.templates():
            d = {x["key"]: x["default"] for x in t["params"]}
            tpl.append({**t, "steps": cases.build(t["id"], d)})
        return {"status": self.case.snapshot() if self.case else {"state": "idle"}, "connected": self.runner is not None, "templates": tpl, "fields": cases.FIELDS, "whats": cases.WHATS,
                "saved": self._saved(),
                "clients": [{"mac": c["mac"], "host": c.get("host"), "ip": reboot.first_ip(c), "band": c.get("band")} for c in st.get("clients", [])]}

    def save_scenario(self, req):
        name = str(req.get("name") or "").strip()[:60]
        if not name: return {"error": "Give the scenario a name."}
        try: steps = cases.sanitize(req.get("steps"))
        except ValueError as e: return {"error": str(e)}
        fp = self._saved_path()
        if not fp: return {"error": "No settings folder to save into."}
        d = self._saved(); d[name] = {"steps": steps, "about": str(req.get("about") or "")[:300]}
        try:
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            with open(fp, "w") as f: json.dump(d, f, indent=1)
        except OSError as e: return {"error": f"could not save: {e}"}
        return {"ok": True}

    def delete_scenario(self, req):
        d = self._saved(); d.pop(str(req.get("name") or ""), None); fp = self._saved_path()
        try:
            with open(fp, "w") as f: json.dump(d, f, indent=1)
        except (OSError, TypeError): return {"error": "could not save"}
        return {"ok": True}

    def start_case(self, req):
        if self.be is None: return {"error": "Connect to the AP first (Wi-Fi monitor, Connection card)."}
        if not pingmon.have_ping(): return {"error": "This PC has no 'ping' command, which the test cases need."}
        if self.case and self.case.status["state"] in ("running", "waiting"): return {"error": "A test case is already running."}
        if self.active(): return {"error": "A client test is running - wait for it to finish."}
        try: cr = cases.CaseRun(self, req.get("steps"), str(req.get("title") or "Scenario")[:80], pingmon.ping_once, about=str(req.get("about") or "")[:300], version=app_version(),
                                 save_dir=os.path.join(self.log_dir or "reboot_logs", "cases") if self.log_dir else "reboot_logs")
        except ValueError as e: return {"error": str(e)}
        self.case = cr; cr.start(); return {"ok": True}

    def cancel_case(self):
        if self.case and self.case.status["state"] in ("running", "waiting"): self.case.cancel()
        return {"ok": True}

    def confirm_case(self):
        if self.case and self.case.status["state"] == "waiting": self.case.confirm()
        return {"ok": True}

    def test_power(self, spec):
        try: reboot.make_controller(spec).on()
        except reboot.PowerError as e: return {"error": str(e)}
        return {"ok": True}

    def enable_memory(self, interval=None):
        """Start memory collection on the device the dashboard is connected to - works with no clients, or clients with no traffic."""
        if self.runner is None: return {"error": "Connect to the device first (Connection card), then start memory collection."}
        try: iv = int(interval) if str(interval or "").strip() else 60
        except ValueError: iv = 60
        form = self.saved_form()
        try: self.set_memory({"mem_mode": "same", "mem_interval": iv, "transport": self.conn.get("info", {}).get("transport"), "host": form.get("host"), "mem_label": form.get("mem_label") or ""}, self.runner)
        except Exception as e: return {"error": f"memory collection not started: {e}"}
        if self.settings_path and form: self._save_form({**form, "mem_mode": "same", "mem_interval": iv})
        return {"ok": True, "interval": max(5, iv)}

    def connect(self, cfg, test=False, save=True):
        """Open the connection described by cfg and (unless test) make it the active one. Returns {ok, error, ...}."""
        try:
            be, runner, info = build_backend(cfg)
            radios = be.radios()
        except ConnectionError as e: return {"ok": False, "error": str(e)}
        except Exception as e:
            try: close_runner(runner)
            except Exception: pass
            return {"ok": False, "error": f"could not read the Wi-Fi radios: {e}"}
        warn = "" if radios else "connected, but no Wi-Fi radios were reported - check the backend and interface names"
        res = {"ok": True, "backend": info["backend"], "ifaces": info["ifaces"] or [r["iface"] for r in radios], "radios": len(radios), "warning": warn}
        if test:
            close_runner(runner); return res
        with self.conn_lock:
            old = self.runner
            self.be, self.runner = be, runner
            self.last_cfg = dict(cfg)                                   # kept in memory only (includes the password) so a reboot test can reconnect
            self.rssi_hist, self.mix_hist, self.prev_surv, self.prev_flow, self.prev_sta, self.last_t, self.lan_seen, self.prev_bytes = {}, {}, {}, None, {}, None, {}, {}
            self.state = {"ts": 0, "radios": [], "clients": [], "summary": {}}; self.roster = {}
            t = cfg.get("transport") or "ssh"
            where = {"serial": cfg.get("serial_port"), "ubus": cfg.get("http_url"), "local": "this computer", "sim": "demo data"}.get(t) or (cfg.get("host") or "on this machine")
            self.conn = {"state": "connected", "error": "", "info": {"transport": t, "backend": info["backend"], "ifaces": res["ifaces"]}, "label": f"{t} · {where}", "host": cfg.get("host") if t in ("ssh", "telnet") else None}
            if old and old is not runner: close_runner(old)
            self.iperf_server = (cfg.get("iperf_server") or "").strip() or None
            self.iperf_token = (cfg.get("iperf_token") or "").strip() or self.iperf_token
            try: self.set_memory(cfg, runner)
            except ConnectionError as e: res["warning"] = (res["warning"] + " " if res["warning"] else "") + f"memory collection not started: {e}"
            except Exception as e: res["warning"] = (res["warning"] + " " if res["warning"] else "") + f"memory collection not started: {e}"
        if save: self._save_form(cfg)
        try: self.safe_poll()
        except Exception as e: res["warning"] = (res["warning"] + " " if res["warning"] else "") + f"first poll failed: {e}"
        return res

    def disconnect(self):
        with self.conn_lock:
            old, self.be, self.runner = self.runner, None, None
            if self.mem: self.mem.stopped = True; self.mem = None
            if old: close_runner(old)
            self.state = {"ts": 0, "radios": [], "clients": [], "summary": {}}
            self.conn = {"state": "setup", "error": "", "info": {}, "label": ""}
        return {"ok": True}

def _r1(x): return None if x is None else round(x, 1)

def _summarise(samples, util_before=None):
    def stat(k):
        v = [x[k] for x in samples if x.get(k) is not None]
        return (round(sum(v) / len(v), 1), round(max(v), 1)) if v else (None, None)
    rssi, _ = stat("rssi"); aptx, _ = stat("ap_tx"); statx, _ = stat("sta_tx"); retry, rmax = stat("retry"); util, umax = stat("util")
    return {"n": len(samples), "rssi_avg": rssi, "ap_tx_avg": aptx, "sta_tx_avg": statx, "retry_avg": retry, "retry_max": rmax,
            "util_avg": util, "util_max": umax, "util_before": util_before}

ORDER = ["GOOD", "MARGINAL", "BAD"]

def _verdict(res, t):
    """Is the measured bandwidth enough for what this client is doing? Needs t['required'] (Mbps of its traffic profile)."""
    req = t.get("required")
    if not req or res.get("tool") != "iperf3": return None
    mbps = res.get("mbps") or 0; ratio = mbps / req; why = []; L = res.get("link") or {}
    if t.get("demand") == "target":                                   # the client was asked for exactly what it needs: did it get it?
        grade = "GOOD" if ratio >= 0.95 else "MARGINAL" if ratio >= 0.8 else "BAD"
        why.append(f"Delivered {mbps:g} of the {req:g} Mbps this needs ({ratio * 100:.0f}%).")
    else:                                                             # flat out: how many times over the requirement is the link?
        grade = "GOOD" if ratio >= 1.5 else "MARGINAL" if ratio >= 1.0 else "BAD"
        why.append(f"Reached {mbps:g} Mbps against {req:g} Mbps needed ({ratio:.1f}x headroom).")
    def cap(worst):
        nonlocal grade; grade = ORDER[max(ORDER.index(grade), ORDER.index(worst))]
    loss, jit = res.get("loss_pct"), res.get("jitter_ms")
    if loss is not None:
        lim = t.get("loss_limit") or 1
        if loss > 5: cap("BAD"); why.append(f"UDP loss {loss}% - real-time media would break up.")
        elif loss > lim: cap("MARGINAL"); why.append(f"UDP loss {loss}% is above the ~{lim:g}% this traffic tolerates.")
    if jit is not None and jit > (t.get("jitter_limit") or 30): cap("MARGINAL"); why.append(f"Jitter {jit} ms is above the ~{t.get('jitter_limit') or 30:g} ms guideline.")
    if (L.get("retry_avg") or 0) >= 25: cap("MARGINAL"); why.append(f"Wi-Fi retries averaged {L['retry_avg']}% - the link is marginal (interference or distance).")
    if (L.get("util_max") or 0) >= 85: why.append(f"The radio reached {L['util_max']}% busy: no airtime left for more.")
    if t.get("required_dir") and loss is None and res["mode"].startswith("tcp") and (res.get("retransmits") or 0) > 200: why.append(f"{res['retransmits']} TCP retransmits (loss on the path).")
    return {"grade": grade, "required": req, "measured": mbps, "ratio": round(ratio, 2), "reasons": why}

def _multi_summary(tests):
    ok = [t for t in tests if t["state"] == "done"]
    graded = [t for t in ok if ((t.get("result") or {}).get("verdict") or {}).get("grade") in ORDER]
    g = [t["result"]["verdict"]["grade"] for t in graded]
    wins = [t["win"] for t in ok if t.get("win")]
    overlap = round(min(w[1] for w in wins) - max(w[0] for w in wins), 1) if len(wins) > 1 else None
    silent = sum(1 for t in ok if ((t.get("result") or {}).get("verdict") or {}).get("grade") == "NO TRAFFIC")
    out = {"good": g.count("GOOD"), "marginal": g.count("MARGINAL"), "bad": g.count("BAD"), "no_result": len(tests) - len(ok) + silent, "no_traffic": silent, "load_only": len(ok) - len(graded) - silent,
           "measured_total": round(sum((t["result"].get("mbps") or 0) for t in ok), 1), "required_total": round(sum(t["required"] or 0 for t in tests), 1),
           "overlap_s": overlap, "util_max": max([(t["result"].get("link") or {}).get("util_max") or 0 for t in ok] or [0]) or None, "clients": len(tests)}
    out["grade"] = "BAD" if (out["bad"] or out["no_result"]) else "MARGINAL" if out["marginal"] else "GOOD"
    return out

def _ins(sev, title, detail, action=""): return {"sev": sev, "title": title, "detail": detail, "action": action}

def _test_insights(res, t):
    out, L = [], res.get("link") or {}
    if res["tool"] == "iperf3":
        mbps, mode = res["mbps"], t["mode"]
        if mode.startswith("udp"):
            tgt = t["rate"]
            if res.get("loss_pct") is None: out.append(_ins("info", "UDP download: loss and jitter are measured by the client", "With -R the client is the receiver, so read loss/jitter from its own iperf3 output.", "Run without -R (upload) to have the server PC record them."))
            elif res["loss_pct"] > 5: out.append(_ins("crit", f"UDP loss {res['loss_pct']}%", f"At {tgt:g} Mbps the link drops {res['loss_pct']}% of packets.", "Real-time media at this rate would glitch; lower the rate or fix signal/airtime."))
            elif res["loss_pct"] > 1: out.append(_ins("warn", f"UDP loss {res['loss_pct']}%", "Above the ~1% that voice/video calls tolerate.", "Check retries and channel busy % below."))
            if (res.get("jitter_ms") or 0) > 30: out.append(_ins("warn", f"UDP jitter {res['jitter_ms']} ms", "Above the ~30 ms real-time media guideline.", "Look for airtime contention or retries."))
            if mbps < 0.95 * tgt: out.append(_ins("warn", f"Only {mbps:g} of {tgt:g} Mbps delivered", "The link could not sustain the requested rate.", "Lower the rate to find the ceiling, or improve the link."))
            elif res.get("loss_pct") is not None and res["loss_pct"] <= 1 and (res.get("jitter_ms") or 0) <= 30: out.append(_ins("ok", f"Sustained {tgt:g} Mbps", f"Loss {res['loss_pct']}%, jitter {res['jitter_ms']} ms: within real-time targets."))
        else:
            rng = f" (per-second {res['min_mbps']:g}–{res['max_mbps']:g})" if res.get("min_mbps") is not None else ""
            out.append(_ins("info", f"TCP {'download' if mode.endswith('down') else 'upload'}: {mbps:g} Mbps{rng}", "Measured end to end between the client and the iperf3 server; the link tiles show the Wi-Fi conditions during the run."))
            if (res.get("retransmits") or 0) > 100: out.append(_ins("info", f"{res['retransmits']} TCP retransmits", "Packet loss or reordering on the path limited throughput."))
        if (L.get("retry_avg") or 0) >= 15: out.append(_ins("warn", f"High Wi-Fi retries during test ({L['retry_avg']}%)", "Interference or a marginal link.", "Change channel/width or move closer."))
        if (L.get("util_max") or 0) >= 70: out.append(_ins("warn", f"Radio {L['util_max']}% busy at peak", "Little airtime was left; other devices compete.", "Run the test when the network is quiet, or move the client to a quieter band."))
        if not L.get("n"): out.append(_ins("info", "No link samples captured", "The test finished before a poll completed; use a longer duration or a smaller --interval."))
    else:
        d = res["down_mbps"]
        out.append(_ins("info", f"Internet {d:g} ↓ / {res['up_mbps']:g} ↑ Mbps, ping {res.get('ping_ms')} ms", "Measured by the machine running this dashboard, not by the selected client."))
    return out

ICON = {"crit": "[!!]", "warn": "[! ]", "info": "[i ]", "ok": "[ok]"}
def print_insights(st):
    print("\nINSIGHTS")
    for r in st["radios"]:
        for i in r.get("insights", []): print(f"  {ICON[i['sev']]} RADIO {i['title']} - {i['detail']} -> {i['action']}")
    for c in st["clients"]:
        if not c.get("type"): continue
        ba = c.get("band_advice") or {}
        print(f"  {c['host'] or c['mac']} ({c['type']}, {c['band']}, {c['rssi']} dBm"
              f"{', est other band ' + str(ba.get('est_rssi_other')) + ' dBm' if ba else ''}):")
        for i in c["insights"]:
            print(f"    {ICON[i['sev']]} {i['title']}: {i['detail']}" + (f"\n         -> {i['action']}" if i["action"] else ""))
    for k in st.get("not_associated", []): print(f"  [i ] '{k}' is not associated to this AP right now")

def print_table(st):
    print("\nRADIOS")
    for r in st["radios"]:
        print(f"  {r['iface']:<8}{str(r.get('band')):<6}ch{str(r.get('channel')):<5}"
              f"util={r.get('util_pct', 'n/a')}%  (tx {r.get('tx_pct', '-')} rx {r.get('rx_pct', '-')} other {r.get('other_pct', '-')})")
    print("\nCLIENTS (PHY = Mbps; AP>STA is AP Tx, STA>AP is client Tx; Up/Down = measured throughput)")
    print(f"  {'host/mac':<22}{'band':<6}{'rssi':<6}{'AP>STA':<8}{'STA>AP':<8}{'Up':<8}{'Down':<8}{'retry%':<8}top app (WMM)")
    for c in st["clients"]:
        a = c["apps"][0] if c["apps"] else None
        print(f"  {(c['host'] or c['mac']):<22}{str(c['band']):<6}{str(c['rssi']):<6}{str(c['ap_tx_phy_mbps']):<8}"
              f"{str(c['sta_tx_phy_mbps']):<8}{c['up_mbps']:<8}{c['down_mbps']:<8}{str(c['retry_pct']):<8}"
              f"{(a['app'] + ' / ' + a['class'] + ' (' + a['wmm'] + ')') if a else '-'}{'' if c['active'] else '   [idle]'}")

# ----------------------------------------------------------------------------- web dashboard
HTML = r"""<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Homerx - Wi-Fi Monitor</title><link rel="icon" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2NCA2NCI+PGRlZnM+PGxpbmVhckdyYWRpZW50IGlkPSJoZyIgeDE9IjAiIHkxPSIwIiB4Mj0iMSIgeTI9IjEiPjxzdG9wIG9mZnNldD0iMCIgc3RvcC1jb2xvcj0iIzJhNmZkYiIvPjxzdG9wIG9mZnNldD0iMSIgc3RvcC1jb2xvcj0iIzFhMmY1ZSIvPjwvbGluZWFyR3JhZGllbnQ+PC9kZWZzPjxyZWN0IHdpZHRoPSI2NCIgaGVpZ2h0PSI2NCIgcng9IjE1IiBmaWxsPSJ1cmwoI2hnKSIvPjxwYXRoIGQ9Ik0xMCAzMSAzMiAxMiA1NCAzMSIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjZmZmIiBzdHJva2Utd2lkdGg9IjQuMiIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIiBzdHJva2UtbGluZWpvaW49InJvdW5kIi8+PHBhdGggZD0iTTE2IDI4LjVWNTBhMyAzIDAgMCAwIDMgM2gyNmEzIDMgMCAwIDAgMy0zVjI4LjUiIGZpbGw9Im5vbmUiIHN0cm9rZT0iI2ZmZiIgc3Ryb2tlLXdpZHRoPSI0LjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCIgb3BhY2l0eT0iLjkiLz48Y2lyY2xlIGN4PSIzMiIgY3k9IjQ3LjIiIHI9IjIuNiIgZmlsbD0iIzdmZTNjNCIvPjxwYXRoIGQ9Ik0yNy4xNyA0Mi42NUE2LjUgNi41IDAgMCAxIDM2LjgzIDQyLjY1IiBmaWxsPSJub25lIiBzdHJva2U9IiM3ZmUzYzQiIHN0cm9rZS13aWR0aD0iMy4yIiBzdHJva2UtbGluZWNhcD0icm91bmQiIG9wYWNpdHk9IjEiLz48cGF0aCBkPSJNMjMuMDggMzguOTdBMTIgMTIgMCAwIDEgNDAuOTIgMzguOTciIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzdmZTNjNCIgc3Ryb2tlLXdpZHRoPSIzLjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgb3BhY2l0eT0iMC44NSIvPjxwYXRoIGQ9Ik0xOC45OSAzNS4yOUExNy41IDE3LjUgMCAwIDEgNDUuMDEgMzUuMjkiIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzdmZTNjNCIgc3Ryb2tlLXdpZHRoPSIzLjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgb3BhY2l0eT0iMC42NSIvPjwvc3ZnPg=="><style>
:root{--bg:#f6f7f9;--fg:#1c2330;--card:#fff;--mut:#667085;--line:#e4e7ec;--a:#2563eb}
@media(prefers-color-scheme:dark){:root{--bg:#10141b;--fg:#e6e9ef;--card:#181e28;--mut:#98a2b3;--line:#2a3342;--a:#6ea0ff}}
body{margin:0;padding:16px;background:var(--bg);color:var(--fg);font:14px system-ui,sans-serif}
h1{font-size:18px;margin:0 0 12px}h2{font-size:14px;margin:0 0 8px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;margin-bottom:14px;overflow-x:auto}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}
.bar{height:10px;background:var(--line);border-radius:5px;overflow:hidden;margin:6px 0}.bar>i{display:block;height:100%;background:var(--a)}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--mut);font-weight:500}.mut{color:var(--mut)}.tag{display:inline-block;padding:1px 7px;border-radius:9px;background:var(--line);margin-right:4px;font-size:12px}
.hot{color:#d92d20;font-weight:600}
.note{color:#b54708;font-weight:600}
.ctl{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:12px}.ctl label{display:flex;flex-direction:column;font-size:12px;color:var(--mut);gap:4px}
.ctl select,.ctl input{font:inherit;padding:6px 8px;border-radius:6px;border:1px solid var(--line);background:var(--card);color:var(--fg);min-width:150px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:10px 0}.tile{border:1px solid var(--line);border-radius:8px;padding:10px}
.tile b{display:block;font-size:20px}.tile span{color:var(--mut);font-size:12px}
.v{display:inline-block;padding:3px 10px;border-radius:12px;font-weight:600;color:#fff}.v.good{background:#12b76a}.v.marginal{background:#f79009}.v.poor{background:#d92d20}.v.unknown{background:#667085}</style></head><body>
<h1><svg style="vertical-align:-8px;margin-right:8px" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="30" height="30"><defs><linearGradient id="hgl" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2a6fdb"/><stop offset="1" stop-color="#1a2f5e"/></linearGradient></defs><rect width="64" height="64" rx="15" fill="url(#hgl)"/><path d="M10 31 32 12 54 31" fill="none" stroke="#fff" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/><path d="M16 28.5V50a3 3 0 0 0 3 3h26a3 3 0 0 0 3-3V28.5" fill="none" stroke="#fff" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round" opacity=".9"/><circle cx="32" cy="47.2" r="2.6" fill="#7fe3c4"/><path d="M27.17 42.65A6.5 6.5 0 0 1 36.83 42.65" fill="none" stroke="#7fe3c4" stroke-width="3.2" stroke-linecap="round" opacity="1"/><path d="M23.08 38.97A12 12 0 0 1 40.92 38.97" fill="none" stroke="#7fe3c4" stroke-width="3.2" stroke-linecap="round" opacity="0.85"/><path d="M18.99 35.29A17.5 17.5 0 0 1 45.01 35.29" fill="none" stroke="#7fe3c4" stroke-width="3.2" stroke-linecap="round" opacity="0.65"/></svg>Homerx <span class=mut style="font-size:14px;font-weight:400">Wi-Fi Monitor</span> <span class=mut id=ts></span> <a href="/mem" style="font-size:13px;font-weight:400;margin-left:12px">Device memory &rarr;</a> <a href="/reboot" style="font-size:13px;font-weight:400;margin-left:12px">Reboot tests &rarr;</a> <a href="/cases" style="font-size:13px;font-weight:400;margin-left:12px">Test cases &rarr;</a> <a href="#cap" id=capl style="font-size:13px;font-weight:400;margin-left:12px">Capture analysis</a> <span id=cs class=tag style="cursor:pointer;font-weight:400;margin-left:12px" onclick=toggleConn()>connection</span> <span id=ver class=mut style="font-size:11px;font-weight:400" title="version of this copy of Homerx"></span></h1>
<div class=card id=conn style="display:none"><h2>Connection - how to collect logs from the device</h2>
<div class=ctl>
<label>Collect via<select id=f_transport><option value=serial>Serial console</option><option value=telnet>Telnet</option><option value=ssh>SSH</option><option value=ubus>Web API (ubus)</option><option value=local>This computer (no AP access)</option><option value=sim>Demo data</option></select></label>
<label data-t="serial telnet ssh ubus">Wi-Fi tools on device<select id=f_backend><option value=auto>Auto-detect</option><option value=wl>wl (Broadcom)</option><option value=iw>iw (nl80211)</option><option value=qca>wlanconfig (Qualcomm)</option></select></label>
<label data-t="serial telnet ssh ubus sim">Interfaces (blank = auto)<input id=f_ifaces placeholder="wl0,wl1"></label>
<label data-t="serial">Serial port<input id=f_serial_port list=portlist placeholder="COM6" autocomplete=off></label><datalist id=portlist></datalist>
<label data-t="serial">Baud<input id=f_baud value=115200 style="min-width:90px"></label>
<label data-t="telnet ssh">Device IP<input id=f_host placeholder="192.168.1.254"></label>
<label data-t="telnet ssh">Port<input id=f_port style="min-width:80px"></label>
<label data-t="ubus">Web address<input id=f_http_url placeholder="http://192.168.1.1"></label>
<label data-t="serial telnet ssh ubus">User (if asked)<input id=f_user autocomplete=off></label>
<label data-t="serial telnet ssh ubus">Password<input id=f_password type=password autocomplete=new-password></label>
<label data-t="serial telnet ssh">Shell command (blank = auto)<input id=f_shell_cmd placeholder="sh  (none = skip)" style="min-width:150px"></label>
<label data-t="local">LAN to scan<input id=f_subnet placeholder="192.168.1.0/24"></label>
<label data-t="serial telnet ubus">Max flows/poll<input id=f_max_flows placeholder="default" style="min-width:90px"></label>
</div>
<div class=mut data-t="serial" style="margin:-4px 0 10px"><button type=button onclick="ports()">Refresh ports</button> <span id=portmsg></span> &nbsp;Close PuTTY / Tera Term first: only one program can hold a serial port.</div>
<div class=mut data-t="ssh" style="margin:-4px 0 10px">SSH: leave Password blank to use your SSH key, or enter the password (needs <code>pip install paramiko</code> on this PC).</div>
<h2 style="margin-top:6px">Memory collection (optional)</h2>
<div class=ctl>
<label>Collect memory via<select id=f_mem_mode><option value=same>Same connection as above (on)</option><option value=off>Off</option><option value=telnet>Separate telnet login</option><option value=ssh>Separate SSH login</option></select></label>
<label data-m="telnet ssh">Device IP (blank = same)<input id=f_mem_host></label>
<label data-m="telnet ssh">Port<input id=f_mem_port style="min-width:80px"></label>
<label data-m="telnet ssh">User (if asked)<input id=f_mem_user autocomplete=off></label>
<label data-m="telnet ssh">Password<input id=f_mem_password type=password autocomplete=new-password></label>
<label data-m="same telnet ssh">Every (s)<input id=f_mem_interval value=60 style="min-width:80px"></label>
<label data-m="same telnet ssh">Name on graphs<input id=f_mem_label></label></div>
<h2 style="margin-top:6px">Throughput tests (optional)</h2>
<div class=ctl><label>iperf agent URL<input id=f_iperf_server placeholder="http://192.168.1.3:8099"></label><label>Agent token<input id=f_iperf_token autocomplete=off></label></div>
<div><button type=button onclick="connAct('test')">Test</button> <button type=button onclick="connAct('go')"><b>Connect</b></button> <button type=button onclick="disc()">Disconnect</button>
<span id=cmsg class=mut style="margin-left:10px"></span></div>
<p class=mut style="margin-bottom:0">Passwords are used for this session only and never saved. Other settings are remembered for next time.</p></div>
<div class=card id=cap style="display:none"><h2>Capture analysis (Wi-Fi sniffer pcap) <button id=capx style="float:right;padding:2px 10px">Close</button></h2>
<div class=mut style="margin-bottom:8px">Load a monitor-mode capture (<code>.pcap</code> / <code>.pcapng</code>, radiotap or raw 802.11) from your sniffer or from the AP (<code>wl monitor 1</code> + tcpdump). It shows, per client, which WMM queue (VO / VI / BE / BK) the frames really used, retries, PHY rates and estimated airtime; the AP's WMM / EDCA settings; and Wi-Fi 7 Multi-Link (MLO) details. The file is analysed on this machine and not kept. Encrypted payloads are not decrypted, so DSCP and the app are not visible.</div>
<div class=ctl><label>Capture file<input id=capf type=file accept=".pcap,.pcapng,.cap,.gz" style="min-width:260px"></label><label>&nbsp;<button id=capgo>Analyse</button></label><span id=capmsg class=mut></span></div>
<div id=capres></div></div>
<div class=card id=mc><h2>Test clients</h2>
<div class=mut style="margin-bottom:8px">One row per client: pick the client (or type its IP) and what it is doing, start that app on the device, then press <b>Run all</b>. For the chosen time the AP's own counters record what each client really did, and its link (signal, PHY rate, retries, airtime) is graded GOOD / MARGINAL / BAD against what that activity needs. Nothing is installed on the clients. <b>Plan</b> shows what a row needs and whether the client's link can carry it. Rows set to <b>iperf3 throughput</b> (or <b>Generate with iperf3</b>) need the iperf agent (<code>--iperf-server</code>) and generate load instead of watching.</div>
<div class=ctl><label>Quick fill (applies to the rows below)<select id=mpat></select></label>
<label>&nbsp;<span><button id=mpapply>Apply to all rows</button> <button id=mall>Add all connected clients</button> <button id=madd>+ Add row</button> <button id=mclear>Clear</button></span></label>
<label>Saved scenarios<select id=msl></select></label><label>Name<input id=msn placeholder="Evening mix" style="min-width:120px"></label>
<label>&nbsp;<span><button id=msave>Save</button> <button id=mload>Load</button> <button id=mdel>Delete</button></span></label></div>
<div style="max-height:460px;overflow:auto"><table id=mt><tr><th>Client</th><th>Doing</th><th>Quality / test</th><th>&times;</th><th class=iph>How</th><th class=iph>UDP Mbps</th><th class=iph title="Marks this row's iperf3 traffic so you can test WMM priority (Voice / Video / Best effort / Background)">Priority (DSCP)</th><th></th></tr></table></div>
<div class=ctl style="margin-top:10px"><label>Duration (s)<input id=md type=number value=15 min=5 max=86400 style="min-width:80px"></label>
<label title="Ping the gateway, the internet and every client in this run for the whole test, and graph it"><span>Ping during test</span><input id=mping type=checkbox checked style="min-width:0;width:auto"></label><label>Gateway / LAN to ping<input id=mlan placeholder="auto (default gateway + AP)" style="min-width:170px"></label><label>Internet hosts<input id=mwan value="8.8.8.8, 1.1.1.1" style="min-width:150px"></label><label class=iph>Demand (iperf rows)<select id=mdem><option value=target>Exactly what each needs</option><option value=max>Flat out (shows headroom)</option></select></label>
<label>&nbsp;<span><button id=mrun style="font:inherit;padding:7px 16px;border-radius:6px;border:0;background:var(--a);color:#fff;cursor:pointer">Run all</button> <a href="client" target=_blank style="margin-left:8px;font-size:13px" title="Download a one-click launcher for laptops/phones that starts the iperf client">Client setup</a> <span id=mcount class=mut></span></span></label></div>
<div id=mres></div><div id=pr style="margin-top:12px"></div></div>
<div class=grid id=radios></div><div class=card style="margin-top:14px"><h2>Traffic by class (Mbps)</h2><div id=cls></div></div>
<div class=card><h2>Insights &amp; recommendations</h2><div id=ins></div></div>
<div class=card id=rost><h2>Clients online</h2><span class=mut>waiting for the first poll…</span></div>
<div class=card><h2>Clients</h2><table id=t></table></div>
<script>
const FIELDS=['transport','backend','ifaces','serial_port','baud','host','port','user','password','shell_cmd','http_url','subnet','max_flows','mem_mode','mem_host','mem_port','mem_user','mem_password','mem_interval','mem_label','iperf_server','iperf_token'];
const $f=i=>document.getElementById('f_'+i);let connOpened=false;
function vis(){const t=$f('transport').value,m=$f('mem_mode').value,d={serial:'115200',telnet:'23',ssh:'22'};
document.querySelectorAll('[data-t]').forEach(e=>e.style.display=e.dataset.t.split(' ').includes(t)?'':'none');
document.querySelectorAll('[data-m]').forEach(e=>e.style.display=e.dataset.m.split(' ').includes(m)?'':'none');
$f('port').placeholder=d[t]||'';if(t=='serial')ports()}
function collect(){const o={};FIELDS.forEach(k=>{const e=$f(k);if(e)o[k]=e.value});return o}
async function post(u,o){const r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(o)});
if(!r.ok)throw new Error(r.status==403?'only the PC that runs the dashboard can change the connection':r.statusText);return r.json()}
async function ports(){try{const p=await (await fetch('api/ports')).json();document.getElementById('portlist').innerHTML=p.ports.map(x=>`<option value="${esc(x.device)}">${esc(x.desc)}</option>`).join('');
document.getElementById('portmsg').textContent=p.ok?(p.ports.length?p.ports.map(x=>x.device).join(', ')+' found.':'No serial ports found.'):p.error}catch(e){}}
async function connAct(k){const m=document.getElementById('cmsg');m.className='mut';m.textContent=k=='test'?'Testing...':'Connecting... (can take 10-20 s)';let r;
try{r=await post(k=='test'?'api/connect/test':'api/connect',collect())}catch(e){m.className='hot';m.textContent='Request failed: '+e.message;return}
if(!r.ok){m.className='hot';m.textContent=r.error;return}
m.className='mut';m.textContent=(k=='test'?'Works: ':'Connected: ')+r.backend+', '+r.radios+' radio(s)'+(r.ifaces.length?' ('+r.ifaces.join(', ')+')':'')+(r.warning?' - '+r.warning:'');
if(k!='test'){$f('password').value='';$f('mem_password').value='';tick();if(!r.warning)setTimeout(()=>{document.getElementById('conn').style.display='none'},1500)}}
async function disc(){try{await post('api/disconnect',{})}catch(e){}document.getElementById('cmsg').textContent='Disconnected.';tick()}
function toggleConn(){const c=document.getElementById('conn');c.style.display=c.style.display=='none'?'':'none'}
function showConn(c){const s=document.getElementById('cs'),ok=c.state=='connected';
s.textContent=(ok?'● ':'○ ')+(ok?c.label:'not connected - click to set up')+(c.error?' (!)':'');s.title=c.error||'';s.style.color=c.error?'#d92d20':(ok?'#12b76a':'')
if(!ok&&!connOpened){connOpened=true;document.getElementById('conn').style.display=''}}
async function connInit(){FIELDS.forEach(k=>{const e=$f(k);if(e)e.addEventListener('change',vis)});
try{const c=await (await fetch('api/connection')).json();for(const k in (c.form||{})){const e=$f(k);if(e&&!/password/.test(k))e.value=c.form[k]}}catch(e){}vis()}
connInit();
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
async function tick(){let s;try{s=await (await fetch('api/state')).json()}catch(e){return}
if(s.connection)showConn(s.connection);
if(!s.ts)return;document.getElementById('ts').textContent='· '+new Date(s.ts*1000).toLocaleTimeString();
document.getElementById('radios').innerHTML=s.radios.map(r=>{const u=r.util_pct;return `<div class=card><h2>${esc(r.iface)} · ${esc(r.band)} · ch ${esc(r.channel)}</h2>
<div style="font-size:26px" class="${u>70?'hot':''}">${u==null?'n/a':u+'%'} <span class=mut style="font-size:13px">channel busy</span></div>
<div class=bar><i style="width:${u||0}%"></i></div><div class=mut>AP tx ${r.tx_pct??'-'}% · rx ${r.rx_pct??'-'}% · other/interference ${r.other_pct??'-'}%</div></div>`}).join('');
if(s.roster){const r=s.roster,ago=x=>x==null?'never seen':x<90?x+' s ago':x<5400?Math.round(x/60)+' min ago':Math.round(x/3600)+' h ago';
document.getElementById('rost').innerHTML=`<h2>Clients online</h2><div style="font-size:24px"><b style="color:#12b76a">${r.online}</b> online <span class=mut style="font-size:16px">&middot;</span> <b style="color:${r.offline?'#d92d20':'inherit'}">${r.offline}</b> offline <span class=mut style="font-size:14px">(${r.total} total seen)</span></div>
<div class=tiles>${T(r.online,'Online')}${T(r.active,'Online, passing traffic')}${T(r.idle,'Online, idle')}${T(r.offline,'Offline')}</div>`+
(r.offline_list.length?`<div class=mut style="font-size:13px">Offline: ${r.offline_list.map(o=>esc(o.name)+' ('+ago(o.ago_s)+')').join(' &middot; ')} <button id=rclr style="font:inherit;font-size:12px;margin-left:6px">Forget offline</button></div>`:'');
const b=document.getElementById('rclr');if(b)b.onclick=async()=>{await fetch('api/roster/clear',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});tick()}}
document.getElementById('cls').innerHTML=Object.entries(s.summary.mbps_by_class||{}).map(([k,v])=>`<span class=tag>${esc(k)}: ${v}</span>`).join('')||'<span class=mut>waiting for traffic deltas…</span>';
document.getElementById('t').innerHTML='<tr><th>Client<th>Type<th>Band<th>RSSI<th>AP→STA PHY<th>STA→AP PHY<th>Up<th>Down<th>Retry%<th>Apps (WMM AC)</tr>'+
s.clients.map(c=>`<tr class="${c.active?'':'mut'}"><td>${esc(c.host||c.mac)}<div class=mut style="font-size:12px">${esc((c.ips||[]).join(', ')||c.mac)}</div><td>${esc(c.type||'—')}<td>${esc(c.band)}<td>${esc(c.rssi)}<td>${esc(c.ap_tx_phy_mbps)}<td>${esc(c.sta_tx_phy_mbps)}<td>${c.up_mbps}<td>${c.down_mbps}<td>${esc(c.retry_pct??'-')}
<td>${c.apps.map(a=>`<span class=tag>${esc(a.app)} ${a.mbps} · ${esc(a.wmm)}</span>`).join('')||'<span class=mut>idle</span>'}</tr>`).join('');}
const ic={crit:'🔴',warn:'🟠',info:'🔵',ok:'🟢'};
function insights(s){let h='';s.radios.forEach(r=>(r.insights||[]).forEach(i=>h+=row('RADIO '+r.iface,i)));
s.clients.filter(c=>c.type).forEach(c=>{const b=c.band_advice,t=esc(c.host||c.mac)+' <span class=mut>('+esc(c.type)+', '+esc(c.band)+', '+esc(c.rssi)+' dBm'+(b?'; est. other band '+esc(b.est_rssi_other)+' dBm':'')+')</span>';
h+='<div style="margin:10px 0 4px"><b>'+t+'</b></div>';c.insights.forEach(i=>h+=row('',i))});
(s.not_associated||[]).forEach(k=>h+='<div class=mut>'+esc(k)+' is not associated to this AP right now</div>');
document.getElementById('ins').innerHTML=h||'<span class=mut>Declare clients with --client IP=type to get recommendations.</span>'}
function row(w,i){return '<div style="padding:3px 0 3px 8px;border-left:3px solid var(--line)">'+ic[i.sev]+' '+(w?'<b>'+esc(w)+'</b> ':'')+esc(i.title)+' <span class=mut>— '+esc(i.detail)+'</span>'+(i.action?'<div class=mut style="margin-left:22px">→ '+esc(i.action)+'</div>':'')+'</div>'}
let CAT=null,SIG='';const $=id=>document.getElementById(id);
function fillClients(s){const all=[...s.clients.map(c=>({mac:c.mac,t:(c.host||c.mac)+' · '+(c.ips||[]).join(',')+' · Wi-Fi '+c.band+' '+c.rssi+' dBm'})),
...(s.lan||[]).map(l=>({mac:l.mac,t:(l.host||l.mac)+' · '+l.ips.join(',')+' · wired/other'}))];
window.CL=all;const sig=JSON.stringify(all.map(a=>a.mac));if(sig===SIG)return;SIG=sig;mfill()}
const T=(v,l)=>`<div class=tile><b>${v}</b><span>${l}</span></div>`;
let PROW=null;
async function plan(){const tr=PROW;if(!tr||!tr.isConnected){$('pr').innerHTML='';return}const mac=tr.querySelector('.mc').value,t=tr.querySelector('.mt').value;if(!mac||!CAT[t]||CAT[t].test){$('pr').innerHTML='<span class=mut>Pick a client and an activity, then press Plan on its row to see what it needs and whether its link can carry it.</span>';return}
let r;try{r=await (await fetch(`api/plan?mac=${encodeURIComponent(mac)}&traffic=${t}&quality=${encodeURIComponent(tr.querySelector('.mq').value)}&n=${tr.querySelector('.mn').value||1}`)).json()}catch(e){return}
if(r.error){$('pr').textContent=r.error;return}const q=r.required,l=r.link,c=r.capacity,g=r.targets;
let h=`<div><span class="v ${r.verdict.level}">${r.test?'THROUGHPUT TEST':esc(r.verdict.level.toUpperCase())}</span> <b>${esc(r.traffic)}</b> — ${esc(r.quality)} ×${r.streams}<div class=mut style="margin-top:4px">${esc(r.verdict.text)}</div></div><div class=tiles>`+
(r.test?'':T(q.down_mbps+' / '+q.up_mbps,'Required Mbps ↓ / ↑ (avg)')+T(q.peak_down_mbps+' / '+q.peak_up_mbps,'Peak Mbps ↓ / ↑')+T(q.gb_per_hour_down+' / '+q.gb_per_hour_up,'Data GB/hour ↓ / ↑')+T(q.pps,'Packets per second'));
if(c&&r.test)h+=T((c.radio_util_now_pct??'n/a')+'%','Radio busy now');else if(c)h+=T(c.usable_down_mbps+' / '+c.usable_up_mbps,'Usable Mbps ↓ / ↑ (model)')+T((c.headroom_down_x??'–')+'× / '+(c.headroom_up_x??'–')+'×','Headroom ↓ / ↑')+T(c.airtime_needed_pct+'%','Airtime this needs')+
T((c.radio_util_now_pct??'n/a')+'% → '+c.projected_radio_util_pct+'%','Radio busy now → projected')+T(c.max_streams,'Max simultaneous streams');
if(l&&l.rssi!=null)h+=T(l.rssi+' dBm'+(g.rssi_margin_db!=null?` (${g.rssi_margin_db>=0?'+':''}${g.rssi_margin_db} dB)`:''),'RSSI (margin vs '+g.min_rssi+' dBm needed)')+T((l.ap_tx_phy_mbps??'–')+' / '+(l.sta_tx_phy_mbps??'–'),'PHY Mbps AP→STA / STA→AP')+T((l.retry_pct??'–')+'%','Tx retries')+T(esc(l.band)+' ch '+esc(l.channel??'?'),'Band / channel');
h+='</div><div class=mut style="line-height:1.6"><b>QoS:</b> WMM '+esc(r.qos.wmm_ac)+' · DSCP '+esc(r.qos.dscp)+' · '+esc(r.qos.ports)+'<br><b>Targets:</b> '+esc(g.summary)+'</div>';
(r.insights||[]).forEach(i=>h+=row('',i));(r.notes||[]).forEach(n=>h+='<div class=mut style="margin-top:6px">ℹ '+esc(n)+'</div>');$('pr').innerHTML=h}

const QC={VO:'#d92d20',VI:'#f79009',BE:'#2a6fdb',BK:'#98a2b3'};
function qbar(ac){const w=150;return '<span style="display:inline-flex;width:'+w+'px;height:10px;border-radius:3px;overflow:hidden;background:var(--line);vertical-align:middle">'+['VO','VI','BE','BK'].map(k=>`<span title="${k} ${ac[k].share_pct}%" style="width:${ac[k].share_pct}%;background:${QC[k]}"></span>`).join('')+'</span> <span class=mut style="font-size:11px">'+['VO','VI','BE','BK'].filter(k=>ac[k].share_pct>=0.5).map(k=>k+' '+ac[k].share_pct+'%').join(' · ')+'</span>'}
function capRender(r){let h='<div class=tiles>'+T(r.frames.toLocaleString(),'Frames')+T(r.duration_s+' s','Duration')+T(r.clients.length,'Clients seen')+T(r.aps.length,'APs seen')+T(r.totals.data_retry_pct+'%','Data frames retried')+T(Object.keys(r.freqs).map(f=>f).slice(0,3).join(', ')||'–','Channel freq (MHz)')+'</div>';
h+='<h3 style="margin:14px 0 6px">Findings</h3>'+r.insights.map(i=>row('',i)).join('');
if(r.aps.length){h+='<h3 style="margin:14px 0 6px">Access points (from beacons)</h3><table><tr><th>SSID<th>BSSID<th>Band / ch<th>Generation<th>WMM / EDCA (AIFSN, CWmin-CWmax)<th>MLO</tr>'+r.aps.map(a=>`<tr><td>${esc(a.ssid||'(hidden)')}<td>${esc(a.bssid)}<td>${esc(a.band||'?')} ${esc(a.channel??'')}<td>${esc(a.generation)}<td>${a.wmm?(a.edca?['VO','VI','BE','BK'].filter(k=>a.edca[k]).map(k=>k+' '+a.edca[k].aifsn+', '+a.edca[k].cwmin+'-'+a.edca[k].cwmax).join(' · '):'on'):'<span class=hot>off</span>'}<td>${a.mlo?'MLD '+esc(a.mlo.mld_mac||'')+(a.mlo.links>1?' · '+a.mlo.links+' links':'')+(a.mlo.emlsr?' · EMLSR':'')+(a.mlo.ttlm?' · TTLM '+esc(a.mlo.ttlm):''):'–'}</tr>`).join('')+'</table>'}
if(r.clients.length){h+='<h3 style="margin:14px 0 6px">Clients</h3><div style="overflow:auto"><table><tr><th>Client<th>Frames ↓/↑<th>Mbps ↓/↑<th>Retries<th>RSSI<th>Airtime (est.)<th>WMM queues used<th>Main PHY rate<th>Wi-Fi 7</tr>'+r.clients.map(c=>`<tr><td>${esc(c.mac)}${c.generation?'<div class=mut>'+esc(c.generation)+'</div>':''}<td>${c.frames_dn} / ${c.frames_up}<td>${c.mbps_dn} / ${c.mbps_up}<td>${c.retry_pct}%<td>${c.rssi_avg??'–'}<td>${c.airtime_est_pct}%<td>${qbar(c.ac)}<td>${c.phy.length?esc(c.phy[0].rate):'–'}<td>${c.mlo&&c.mlo.mld_mac?'MLO'+(c.mlo.emlsr?' EMLSR':'')+(c.mlo.max_links?' ≤'+c.mlo.max_links+' links':''):'–'}</tr>`).join('')+'</table></div>'}
$('capres').innerHTML=h}
fetch('api/version').then(r=>r.json()).then(j=>{if(j.version)$('ver').textContent='v '+j.version}).catch(()=>{});
function capToggle(show){const c=$('cap');const on=show===undefined?c.style.display==='none':show;c.style.display=on?'':'none';if(on)c.scrollIntoView({behavior:'smooth',block:'start'})}
$('capl').onclick=e=>{e.preventDefault();capToggle()};$('capx').onclick=()=>capToggle(false);
async function capPoll(){let s;try{s=await (await fetch('api/capture/status')).json()}catch(e){return}
if(s.state==='analysing'){$('capmsg').textContent='Analysing '+s.name+' ... '+(s.frames||0).toLocaleString()+' frames';setTimeout(capPoll,700);return}
$('capgo').disabled=false;if(s.state==='error'){$('capmsg').textContent='';$('capres').innerHTML='<div class=hot>\u2716 '+esc(s.error)+'</div>';return}
if(s.state==='done'){$('capmsg').textContent=s.name+' analysed.';capRender(s.result)}}
async function capGo(){const f=$('capf').files[0];if(!f){$('capmsg').textContent='Choose a capture file first.';return}
$('capgo').disabled=true;$('capres').innerHTML='';$('capmsg').textContent='Uploading '+f.name+' ('+Math.round(f.size/1048576)+' MB)...';
try{const r=await (await fetch('api/capture',{method:'POST',headers:{'Content-Type':'application/octet-stream','X-Filename':encodeURIComponent(f.name)},body:f})).json();
if(r.error){$('capgo').disabled=false;$('capmsg').textContent='';$('capres').innerHTML='<div class=hot>\u2716 '+esc(r.error)+'</div>';return}}catch(e){$('capgo').disabled=false;$('capmsg').textContent='Upload failed.';return}
capPoll()}

const PC={lan:['#2a6fdb','#5b8def','#8fb2f7'],wan:['#f79009','#d92d20','#b54708'],client:['#12b76a','#7a5af8','#0e9384','#c4320a','#667085','#dd2590','#4e5ba6','#6ce9a6']};
function lchart(box,ts,title){ts=ts.filter(t=>t.samples.length);if(!ts.length)return'';const W=1000,H=260,L=48,R=12,T=10,B=24,pw=W-L-R,ph=H-T-B;
let tmax=Math.max(...ts.map(t=>t.samples[t.samples.length-1][0]),1),vals=ts.flatMap(t=>t.samples.map(s=>s[1]).filter(v=>v!=null)),top=Math.max(10,Math.ceil(Math.max(...vals,1)*1.15/10)*10);
const X=t=>L+pw*t/tmax,Y=v=>T+ph*(1-Math.min(v,top)/top);let s=`<svg viewBox="0 0 ${W} ${H}" style="width:100%;height:auto"><rect x=0 y=0 width=${W} height=${H} fill=none />`;
for(let i=0;i<=4;i++){const v=top*i/4,y=Y(v);s+=`<line x1=${L} x2=${W-R} y1=${y} y2=${y} stroke="currentColor" opacity=.12 /><text x=${L-6} y=${y+4} text-anchor=end font-size=11 fill="currentColor" opacity=.6>${Math.round(v)}</text>`}
for(let i=0;i<=5;i++){const t=tmax*i/5;s+=`<text x=${X(t)} y=${H-6} text-anchor=middle font-size=11 fill="currentColor" opacity=.6>${Math.round(t)}s</text>`}
const cnt={};ts.forEach(t=>{const k=t.group,i=cnt[k]=(cnt[k]||0)+1,c=(PC[k]||PC.client)[(i-1)%(PC[k]||PC.client).length];t._c=c;let d='',pen=false;
t.samples.forEach(p=>{if(p[1]==null){pen=false;s+=`<line x1=${X(p[0])} x2=${X(p[0])} y1=${H-B-8} y2=${H-B} stroke="#d92d20" stroke-width=2 />`}else{d+=(pen?'L':'M')+X(p[0]).toFixed(1)+' '+Y(p[1]).toFixed(1);pen=true}});
s+=`<path d="${d}" fill=none stroke="${c}" stroke-width=1.6 />`});
s+='</svg><div class=lg style="display:flex;flex-wrap:wrap;gap:4px 14px;font-size:12px">'+ts.map(t=>`<span><i style="display:inline-block;width:10px;height:10px;border-radius:2px;background:${t._c};margin-right:4px"></i>${esc(t.name)}</span>`).join('')+'<span><i style="display:inline-block;width:3px;height:10px;background:#d92d20;margin-right:4px"></i>lost packet</span></div>';
return `<h3 style="margin:14px 0 4px">${title} <span class=mut style="font-weight:normal">(round-trip ms)</span></h3>`+s}
function pingRender(p){if(!p||!p.targets.length)return'';let h='<h2 style="margin-top:22px">Ping during the test'+(p.running?' <span class=mut>(running ... '+Math.round(p.elapsed)+' s)</span>':'')+'</h2>';
h+=lchart('',p.targets.filter(t=>t.group!=='client'),'Gateway / AP and internet')+lchart('',p.targets.filter(t=>t.group==='client'),'Clients');
h+='<div style="overflow:auto"><table style="margin-top:10px"><tr><th>Target<th>Sent<th>Lost<th>Min<th>Avg<th>p95<th>Max<th>Jitter</tr>'+p.targets.map(t=>{const s=t.stats,bad=s.loss_pct>=2;return `<tr><td>${esc(t.name)}<td>${s.sent}<td${bad?' class=note':''}>${s.lost} (${s.loss_pct}%)<td>${s.min??'–'}<td>${s.avg??'–'}<td>${s.p95??'–'}<td>${s.max??'–'}<td>${s.jitter??'–'}</tr>`}).join('')+'</table></div>';
if(p.findings.length)h+='<div style="margin-top:8px">'+p.findings.map(i=>row('',i)).join('')+'</div>';return h}
let SRV=false;
async function boot(){try{CAT=await (await fetch('api/catalog')).json();SRV=(await (await fetch('api/config')).json()).iperf_server}catch(e){return}
$('capgo').onclick=capGo;$('madd').onclick=()=>maddRow();$('mrun').onclick=mrun;$('mpapply').onclick=mapply;$('mall').onclick=mall;$('mclear').onclick=()=>msetRows([]);mpatInit();scenList();
$('msave').onclick=()=>{const n=$('msn').value.trim();if(!n)return;const o=scen();o[n]=mrows();scenSave(o);scenList();$('msl').value=n};
$('mload').onclick=()=>{const r=scen()[$('msl').value];if(r){msetRows(r);$('msn').value=$('msl').value}};$('mdel').onclick=()=>{const o=scen();delete o[$('msl').value];scenSave(o);scenList()};maddRow();setInterval(tstat,1000)}

function mtraffic(){return '<option value=idle>Idle \u2013 not in this test</option>'+Object.entries(CAT||{}).filter(([k,v])=>v.test!=='speedtest').map(([k,v])=>`<option value="${k}">${esc(v.label)}</option>`).join('')}
function mclients(){return '<option value="">— client —</option>'+(window.CL||[]).map(a=>`<option value="${esc(a.mac)}">${esc(a.t)}</option>`).join('')}
function pickQ(k,re){const c=CAT[k];if(!c)return '';const q=c.qualities.find(x=>re&&new RegExp(re,'i').test(x));return q||c.default}
function mcount(){const rs=[...document.querySelectorAll('#mt .mt')],n=rs.filter(s=>s.value!=='idle').length,i=rs.length-n;$('mcount').textContent=n+' client'+(n==1?'':'s')+' in this run'+(i?', '+i+' idle (skipped)':'')}
function maddRow(p){if(!CAT)return;p=p||{};const tr=document.createElement('tr');
tr.innerHTML=`<td><select class=mc>${mclients()}</select> <input class=mip placeholder="or IP" style="min-width:100px;width:110px"></td><td><select class=mt>${mtraffic()}</select></td><td><select class=mq></select></td><td><input class=mn type=number value=1 min=1 max=20 style="min-width:56px;width:56px"></td><td class=iph><select class=mm><option value=observe>Watch real traffic</option><option value=iperf>Generate with iperf3</option></select></td><td class=iph><input class=mr type=number value=50 min=0.1 step=any style="min-width:70px;width:70px"></td><td class=iph><select class=md><option value="">normal</option><option value=EF>Voice (EF 46)</option><option value=AF41>Video (AF41 34)</option><option value=BE>Best effort (0)</option><option value=CS1>Background (CS1 8)</option></select></td><td style="white-space:nowrap"><button class=mp title="What this needs, and can this client's link carry it?">Plan</button> <button class=mx title="Remove">&#10005;</button></td>`;
const q=tr.querySelector('.mq'),t=tr.querySelector('.mt'),r=tr.querySelector('.mr'),fq=(sel)=>{const c=CAT[t.value];q.innerHTML=(c?c.qualities:[]).map(x=>`<option value="${esc(x)}">${esc(x)}</option>`).join('');q.value=sel&&c&&c.qualities.includes(sel)?sel:(c?c.default:'');ur()},
ur=()=>{const c=CAT[t.value],mm=tr.querySelector('.mm'),idle=t.value==='idle';tr.style.opacity=idle?.5:1;[q,mm,r,tr.querySelector('.mn')].forEach(e=>{if(idle)e.disabled=true;else if(e!==mm)e.disabled=false});if(idle){r.style.visibility='hidden';return}if(c&&c.test==='iperf3'){mm.value='iperf';mm.disabled=true}else mm.disabled=false;r.style.visibility=(c&&c.test==='iperf3'&&/udp/i.test((c.modes||{})[q.value]||''))?'visible':'hidden';const md=tr.querySelector('.md');md.style.visibility=(c&&c.test==='iperf3')||mm.value==='iperf'?'visible':'hidden'};
t.onchange=()=>{fq();mcount()};q.onchange=ur;tr.querySelector('.mx').onclick=()=>{tr.remove();mcount()};tr.querySelector('.mp').onclick=()=>{PROW=tr;plan()};tr.addEventListener('change',()=>{if(PROW===tr)plan()});
document.getElementById('mt').appendChild(tr);if(p.mac)tr.querySelector('.mc').value=p.mac;if(p.ip)tr.querySelector('.mip').value=p.ip;t.value=(p.traffic&&(CAT[p.traffic]||p.traffic==='idle'))?p.traffic:(CAT.video?'video':t.options[1].value);fq(p.quality);if(p.streams)tr.querySelector('.mn').value=p.streams;if(p.method&&!tr.querySelector('.mm').disabled)tr.querySelector('.mm').value=p.method;if(p.rate)r.value=p.rate;if(p.dscp!=null)tr.querySelector('.md').value=p.dscp;mcount();return tr}
function mfill(){document.querySelectorAll('#mt .mc').forEach(s=>{const v=s.value;s.innerHTML=mclients();s.value=v})}
function mrows(){return [...document.querySelectorAll('#mt tr')].slice(1).map(tr=>({mac:tr.querySelector('.mc').value,ip:tr.querySelector('.mip').value.trim(),traffic:tr.querySelector('.mt').value,quality:tr.querySelector('.mq').value,streams:+tr.querySelector('.mn').value,rate:+tr.querySelector('.mr').value,method:tr.querySelector('.mm').value,dscp:tr.querySelector('.md').value}))}
function msetRows(rows){document.querySelectorAll('#mt tr').forEach((tr,i)=>{if(i)tr.remove()});rows.forEach(maddRow);mcount()}
const PAT={'Home mix: audio, video, 4K video, Teams call':[['spotify','Very High'],['video','720p'],['video','^4K UHD'],['teams','recommended']],
'Mix 2: audio, iperf, video, game':[['spotify','Very High'],['iperf3','TCP download'],['video','1080p'],['game','typical']],
'Everyone streams 4K HDR video':[['video','Dolby']],'Everyone on a Teams video call':[['teams','recommended']],'Everyone runs iperf3 (TCP download)':[['iperf3','TCP download']]};
function mpatInit(){$('mpat').innerHTML=Object.keys(PAT).map(k=>`<option>${esc(k)}</option>`).join('')}
function mapply(){const p=PAT[$('mpat').value];if(!p)return;document.querySelectorAll('#mt tr').forEach((tr,i)=>{if(!i)return;const [k,re]=p[(i-1)%p.length],t=tr.querySelector('.mt');if(t.value==='idle')return;t.value=k;t.onchange();const q=tr.querySelector('.mq');q.value=pickQ(k,re);q.onchange()})}
function mall(){const have=new Set(mrows().map(r=>r.mac));const rows=document.querySelectorAll('#mt tr');(window.CL||[]).filter(a=>!have.has(a.mac)).forEach(a=>maddRow({mac:a.mac,traffic:'video',quality:pickQ('video','720p')}));
if(document.querySelectorAll('#mt tr').length>1)mapply()}
function scen(){try{return JSON.parse(localStorage.getItem('wm_scen')||'{}')}catch(e){return {}}}
function scenSave(o){try{localStorage.setItem('wm_scen',JSON.stringify(o))}catch(e){}}
function scenList(){$('msl').innerHTML=Object.keys(scen()).map(k=>`<option>${esc(k)}</option>`).join('')||'<option value="">(none saved)</option>'}
async function mrun(){const b=$('mrun');if(b.dataset.cancel){await fetch('api/test/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});return}
const ping={on:$('mping').checked,lan:$('mlan').value,wan:$('mwan').value};
const items=mrows().filter(r=>r.traffic!=='idle'&&(r.mac||r.ip)).map(r=>({...r,mac:r.ip?'':r.mac}));
if(!items.length){$('mres').innerHTML='<div class=hot>Add at least one client that is not set to Idle.</div>';return}
let r;try{r=await (await fetch('api/test/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({items,secs:+$('md').value,demand:$('mdem').value,ping})})).json()}catch(e){$('mres').textContent='Could not start the tests.';return}
if(r.error){$('mres').innerHTML='<div class=hot>\u2716 '+esc(r.error)+'</div>';return}$('mres').textContent='Starting\u2026';tstat()}
const GC={GOOD:'#12b76a',MARGINAL:'#f79009',BAD:'#d92d20','NO TRAFFIC':'#667085'};
function badge(g){return `<span style="display:inline-block;padding:2px 10px;border-radius:12px;color:#fff;font-weight:600;background:${GC[g]||'#667085'}">${esc(g)}</span>`}
function mrender(s){const b=$('mrun'),wait=s.state==='waiting',run=s.state==='running';const busy=wait||run;b.textContent=busy?'Cancel':'Run all';if(busy)b.dataset.cancel=1;else delete b.dataset.cancel;
let h='<table style="margin-top:12px"><tr><th>Client</th><th>Doing</th><th>Needs</th><th>Got</th><th>Verdict</th><th>Details</th></tr>';
s.tests.forEach(t=>{const r=t.result,v=r&&r.verdict,who=esc(t.host||t.ip)+(t.host?' <span class=mut>'+esc(t.ip)+'</span>':'');let got='',ver='',det='';
if(t.observe&&t.gated){ver='<span class=mut>waiting</span>';det='<span class=mut>Starts when the iperf clients have started.</span>'}
else if(t.observe&&t.state==='running'){ver='<span class=mut>watching '+t.remaining+'s</span>';got=((t.live_down??0)+' \u2193 / '+(t.live_up??0)+' \u2191');det='<span class=mut>Recording what this client does on the AP\u2026</span>'}
else if(t.state==='waiting'){ver='<span class=mut>'+(t.claimed?'running\u2026':'armed')+'</span>';det='<span class=mut>'+(t.claimed?'The client helper started it.':'Waiting for the client ('+t.remaining+'s). Run on it: ')+'</span>'+(t.claimed?'':'<code style="user-select:all">'+esc(t.cmd)+'</code>')}
else if(t.state==='cancelled'){ver='<span class=mut>cancelled</span>'}
else if(r&&!r.ok){ver=badge('BAD');det='<span class=hot>'+esc(r.error||'failed')+'</span>'}
else if(r&&r.tool==='observe'){got=r.avg_down_mbps+' \u2193 / '+r.avg_up_mbps+' \u2191 Mbps';ver=badge(v.grade);det=v.reasons.map(esc).join('<br>')}
else if(r){got=r.mbps+' Mbps';ver=v?badge(v.grade):'<span class=mut>load</span>';det=v?v.reasons.map(esc).join('<br>'):'<span class=mut>iperf3 run: no requirement to judge, it is load for the others.</span>'}
h+=`<tr><td>${who}</td><td>${esc(t.label)}</td><td>${t.required==null?'<span class=mut>max</span>':t.required+' Mbps '+(t.required_dir==='down'?'\u2193':'\u2191')}</td><td>${got}</td><td>${ver}</td><td>${det}</td></tr>`});
h+='</table>';const m=s.summary;
if(m)h+='<div style="margin-top:10px"><a href="api/test/report.pdf" download style="padding:6px 14px;border-radius:6px;background:var(--a);color:#fff;text-decoration:none">Download PDF report</a></div>';
if(m){h+=`<div style="margin-top:10px">${badge(m.grade)} <b>${m.good}</b> good, <b>${m.marginal}</b> marginal, <b>${m.bad}</b> bad`+(m.no_traffic?`, <b>${m.no_traffic}</b> with no traffic (app not started?)`:'')+((m.no_result-m.no_traffic)>0?`, <b>${m.no_result-m.no_traffic}</b> no result`:'')+(m.load_only?`, ${m.load_only} iperf load`:'')+` &middot; total ${m.measured_total} Mbps delivered, ${m.required_total} Mbps needed`+(m.overlap_s!=null?` &middot; ran together for ${m.overlap_s}s`:'')+(m.util_max?` &middot; radio up to ${m.util_max}% busy`:'')+'</div>'
+(m.overlap_s!=null&&m.overlap_s<3?'<div class=hot>The tests barely overlapped - start the helpers on every client first, then press Run all.</div>':'')}
if(s.scorecard)h=scoreRender(s.scorecard)+h;
h+=pingRender(s.ping);$('mres').innerHTML=h}
function scoreRender(c){const col={PASS:'#12b76a',FAIL:'#d92d20','N/A':'#98a2b3','NOT RUN':'#98a2b3'};const chip=(x)=>`<span style="display:inline-block;min-width:44px;text-align:center;padding:1px 8px;border-radius:10px;color:#fff;font-size:12px;font-weight:600;background:${col[x]||'#667085'}">${esc(x)}</span>`;
let h=`<div style="margin-top:12px;padding:10px 12px;border:2px solid ${col[c.overall]||'#667085'};border-radius:8px"><div style="font-size:16px"><b>Test result: </b>${chip(c.overall)} <span class=mut>${esc(c.text)}</span></div><table style="margin-top:8px">`;
c.steps.forEach(st=>{h+=`<tr><td>${chip(st.status)}</td><td><b>${esc(st.title)}</b><br><span class=mut>${esc(st.summary)}</span></td></tr>`});return h+'</table></div>'}
async function tstat(){let s;try{s=await (await fetch('api/test/status')).json()}catch(e){return}if(s.state==='idle'||!s.multi)return;mrender(s)}
const _t=tick;tick=async function(){await _t();try{const s=await (await fetch('api/state')).json();if(!s.ts)return;insights(s);fillClients(s);plan()}catch(e){}};
boot();tick();setInterval(tick,3000);</script></body></html>"""

def roster_update(roster, clients, missing, now):
    """Remember every client seen on the AP; those not in the current station list are offline. Returns the counts for the dashboard card.
    `missing` = clients declared with --client that are not associated (they count as offline too, unless already in the roster)."""
    for c in clients:
        roster[c["mac"]] = {"host": c.get("host") or "", "ips": list(c.get("ips") or []), "band": c.get("band"), "last": now}
    live = {c["mac"] for c in clients}
    off = [{"name": v["host"] or (v["ips"][0] if v["ips"] else k), "mac": k, "ips": v["ips"], "ago_s": int(now - v["last"]), "never": False} for k, v in roster.items() if k not in live]
    known = {x for k, v in roster.items() for x in [k.lower(), v["host"].lower()] + [i.lower() for i in v["ips"]] if x}
    off += [{"name": m, "mac": "", "ips": [], "ago_s": None, "never": True} for m in missing if str(m).lower() not in known]
    off.sort(key=lambda x: (x["never"], x["ago_s"] or 0))
    active = sum(1 for c in clients if c.get("active"))
    return {"online": len(clients), "active": active, "idle": len(clients) - active, "offline": len(off), "total": len(clients) + len(off), "offline_list": off[:60]}

def client_file(name, host):
    """iperf_client.py as is; the launchers with this dashboard's address filled in (the address the client used to reach us)."""
    d = os.path.dirname(os.path.abspath(__file__))
    data = open(os.path.join(d, name), "rb").read()
    if name == "iperf_client.py": return data
    txt = data.decode().replace("@DASHBOARD@", "http://" + host if host else "@DASHBOARD@")
    txt = txt.replace("\r\n", "\n")
    return (txt.replace("\n", "\r\n") if name.endswith(".bat") else txt).encode()

def client_page(host, mon=None):
    dash = "http://" + (host or "PC-IP:8080"); h = html_escape(dash); srv = html_escape((getattr(mon, "iperf_server_ip", None) or "").strip()) if mon else ""
    return f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Homerx client setup</title>
<style>body{{font:16px system-ui;margin:16px;max-width:760px;background:#111;color:#eee}}a.b{{display:inline-block;padding:10px 16px;border-radius:8px;background:#2a6fdb;color:#fff;text-decoration:none;margin:4px 0}}code,pre{{background:#000;padding:6px 8px;border-radius:6px;display:block;overflow:auto}}h3{{margin-top:22px}}.m{{opacity:.7}}</style>
<h2>Homerx - set up this device as a test client</h2>
<p>Dashboard: <b>{h}</b>{(' &middot; iperf server: <b>' + srv + '</b> (the dashboard hands this to the client for you)') if srv else ''}</p>
<h3>Windows laptop</h3><a class=b href="/client/start-client.bat">Download start-client.bat</a>
<p class=m>Double-click it. It fetches the helper from the dashboard and keeps running; needs Python (<code style="display:inline">py</code>) and iperf3 (unzip to C:\\iperf3). Leave the window open during tests.</p>
<h3>Mac / Linux laptop</h3><a class=b href="/client/start-client.command">Download start-client.command</a>
<p class=m>Run: <code>sh start-client.command</code> (needs python3 and iperf3).</p>
<h3>Android phone (Termux)</h3>
<pre>pkg install python iperf3 curl
curl -s {h}/client/iperf_client.py -o iperf_client.py
python iperf_client.py --dashboard {h}</pre>
<h3>iPhone / iPad</h3><p class=m>No helper can run on iOS. Use <b>Observe</b> for these devices in Test clients (nothing to install).</p>
<p class=m>Then in the dashboard, set this device's row to <b>iperf3</b> and press Run all.</p>"""

def serve(mon, bind, port):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            u = urlparse(self.path); qs = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path == "/api/catalog": body, ct = json.dumps(planner.catalog_public()).encode(), "application/json"
            elif u.path == "/api/plan":
                try: body = json.dumps(mon.plan(qs.get("mac", ""), qs.get("traffic", "video"), qs.get("quality"), qs.get("n", 1))).encode()
                except Exception as e: body = json.dumps({"error": str(e)}).encode()
                ct = "application/json"
            elif u.path.startswith(("/mem", "/api/mem")) and memwatch.handle_get(mon.mem, u.path, qs):
                code, ct, body, hdr = memwatch.handle_get(mon.mem, u.path, qs)
                self.send_response(code); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(body)))
                for k, v in hdr.items(): self.send_header(k, v)
                self.end_headers(); self.wfile.write(body); return
            elif u.path in ("/client", "/client/"): body, ct = client_page(self.headers.get("Host") or "", mon).encode(), "text/html; charset=utf-8"
            elif u.path.startswith("/client/") and u.path[8:] in ("iperf_client.py", "start-client.bat", "start-client.command"):
                try: body, ct = client_file(u.path[8:], self.headers.get("Host") or ""), "text/plain; charset=utf-8"
                except OSError: self.send_error(404); return
                if u.path[8:] != "iperf_client.py":                                          # a launcher: offer it as a download
                    self.send_response(200); self.send_header("Content-Type", "application/octet-stream"); self.send_header("Content-Disposition", f'attachment; filename="{u.path[8:]}"')
                    self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
            elif u.path in ("/reboot", "/reboot/"): body, ct = reboot.page().encode(), "text/html; charset=utf-8"
            elif u.path in ("/cases", "/cases/"): body, ct = cases.page().encode(), "text/html; charset=utf-8"
            elif u.path == "/api/version": body, ct = json.dumps({"version": app_version(), "file": os.path.abspath(__file__)}).encode(), "application/json"
            elif u.path == "/api/cases": body, ct = json.dumps(mon.cases_state()).encode(), "application/json"
            elif u.path in ("/api/cases/export.json", "/api/cases/export.csv", "/api/cases/report.pdf"):
                run = mon.case.snapshot() if mon.case else None
                if not run or run.get("state") not in ("done", "cancelled"): self.send_error(404, "no test case has finished yet"); return
                kind = u.path.rsplit(".", 1)[1]; ct = {"json": "application/json", "csv": "text/csv", "pdf": "application/pdf"}[kind]; stamp = time.strftime("%Y%m%d_%H%M%S")
                body = {"json": lambda: json.dumps(run, indent=1).encode(), "csv": lambda: cases.to_csv(run), "pdf": lambda: cases.build_pdf(run)}[kind]()
                self.send_response(200); self.send_header("Content-Type", ct); self.send_header("Content-Disposition", f'attachment; filename="case_{run["case"]}_{stamp}.{kind}"')
                self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
            elif u.path == "/api/reboot": body, ct = json.dumps(mon.reboot_state()).encode(), "application/json"
            elif u.path in ("/api/reboot/export.json", "/api/reboot/export.csv", "/api/reboot/report.pdf"):
                run = mon.reboot.snapshot() if mon.reboot else None
                if not run or not run.get("results"): self.send_error(404, "no reboot test has finished yet"); return
                kind = u.path.rsplit(".", 1)[1]; stamp = time.strftime("%Y%m%d_%H%M")
                body = {"json": lambda: json.dumps(run, indent=1).encode(), "csv": lambda: reboot.to_csv(run), "pdf": lambda: reboot.build_pdf(run)}[kind]()
                ct = {"json": "application/json", "csv": "text/csv", "pdf": "application/pdf"}[kind]
                self.send_response(200); self.send_header("Content-Type", ct); self.send_header("Content-Disposition", f'attachment; filename="reboot_{stamp}.{kind}"')
                self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
            elif u.path == "/yt":
                p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "youtube_test.html")
                try: body, ct = open(p, "rb").read(), "text/html; charset=utf-8"
                except OSError: body, ct = b"youtube_test.html is missing", "text/plain"
            elif u.path == "/api/connection": body, ct = json.dumps({**mon.conn_public(), "form": mon.saved_form(), "transports": list(TRANSPORTS)}).encode(), "application/json"
            elif u.path == "/api/ports": body, ct = json.dumps(list_serial_ports()).encode(), "application/json"
            elif u.path == "/api/config": body, ct = json.dumps(mon.config()).encode(), "application/json"
            elif u.path == "/api/test/pending": body, ct = json.dumps(mon.pending_for(self.client_address[0], qs.get("ip"))).encode(), "application/json"
            elif u.path == "/api/test/report.pdf":
                st = mon.test_status()
                if not st.get("multi") and st.get("state") != "done": body, ct = json.dumps({"error": "No finished test to report yet."}).encode(), "application/json"
                else:
                    st = st if st.get("multi") else {"tests": [st], "summary": None}
                    body, ct = report.build_report(st, mon.state), "application/pdf"
                    self.send_response(200); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(body)))
                    self.send_header("Content-Disposition", 'attachment; filename="wifi-assessment-%s.pdf"' % time.strftime("%Y%m%d-%H%M")); self.end_headers(); self.wfile.write(body); return
            elif u.path == "/api/capture/status": body, ct = json.dumps(mon.capture_status()).encode(), "application/json"
            elif u.path == "/api/test/status": body, ct = json.dumps(mon.test_status()).encode(), "application/json"
            elif u.path.startswith("/api/state"): body, ct = mon.snapshot().encode(), "application/json"
            elif self.path in ("/", "/index.html"): body, ct = HTML.encode(), "text/html; charset=utf-8"
            else: self.send_error(404); return
            self.send_response(200); self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def do_POST(self):
            u = urlparse(self.path)
            if u.path == "/api/yt-log":                                       # lines from the /yt test page, printed on this PC's console
                try:
                    n = min(int(self.headers.get("Content-Length") or 0), 2000); line = self.rfile.read(n).decode("utf-8", "replace"); mon.note_yt(self.client_address[0], line)
                    if "STATUS" not in line: print(f"[yt {self.client_address[0]}] " + line, flush=True)
                except Exception: pass
                self.send_response(204); self.end_headers(); return
            if u.path == "/api/capture":                                      # raw pcap upload (this machine only)
                if self.client_address[0] not in ("127.0.0.1", "::1"): self.send_error(403, "captures can only be loaded from this machine"); return
                try: n = int(self.headers.get("Content-Length") or 0)
                except ValueError: n = 0
                if not 0 < n <= 2 << 30: self.send_error(413, "empty or too large (max 2 GB)"); return
                import tempfile
                fd, tmp = tempfile.mkstemp(suffix=".cap", dir=mon.log_dir if mon.log_dir and os.path.isdir(mon.log_dir) else None)
                with os.fdopen(fd, "wb") as fh:
                    left = n
                    while left > 0:
                        b = self.rfile.read(min(1 << 20, left))
                        if not b: break
                        fh.write(b); left -= len(b)
                name = os.path.basename(urllib.parse.unquote(self.headers.get("X-Filename") or "capture"))[:120]
                body = json.dumps(mon.start_capture(tmp, name) if left == 0 else {"error": "Upload was interrupted."}).encode()
                if left: os.remove(tmp)
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
            if u.path.startswith(("/api/connect", "/api/reboot")) or u.path in ("/api/disconnect", "/api/cases/start", "/api/cases/cancel", "/api/cases/save", "/api/cases/delete"):   # device / switch passwords, power control, commands: this machine only, never remote
                if self.client_address[0] not in ("127.0.0.1", "::1"): self.send_error(403, "the connection can only be changed from this machine"); return
            elif self.client_address[0] not in ("127.0.0.1", "::1") and not mon.allow_remote_tests: self.send_error(403, "tests can only be started from this machine (see --allow-remote-tests)"); return
            if "application/json" not in (self.headers.get("Content-Type") or ""): self.send_error(415); return   # forces a CORS preflight for cross-site pages
            try: req = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 20000)) or b"{}")
            except Exception: req = {}
            if u.path == "/api/connect": body = json.dumps(mon.connect(req)).encode()
            elif u.path == "/api/connect/test": body = json.dumps(mon.connect(req, test=True)).encode()
            elif u.path == "/api/disconnect": body = json.dumps(mon.disconnect()).encode()
            elif u.path == "/api/cases/start": body = json.dumps(mon.start_case(req)).encode()
            elif u.path == "/api/cases/save": body = json.dumps(mon.save_scenario(req)).encode()
            elif u.path == "/api/cases/delete": body = json.dumps(mon.delete_scenario(req)).encode()
            elif u.path == "/api/cases/cancel": body = json.dumps(mon.cancel_case()).encode()
            elif u.path == "/api/cases/confirm": body = json.dumps(mon.confirm_case()).encode()
            elif u.path == "/api/reboot/start": body = json.dumps(mon.start_reboot(req)).encode()
            elif u.path == "/api/reboot/cancel": body = json.dumps(mon.cancel_reboot()).encode()
            elif u.path == "/api/reboot/test-power": body = json.dumps(mon.test_power(req.get("power") or {})).encode()
            elif u.path == "/api/roster/clear": mon.roster.clear(); body = b'{"ok": true}'
            elif u.path == "/api/mem/start": body = json.dumps(mon.enable_memory(req.get("interval"))).encode()
            elif u.path == "/api/mem/event": body = json.dumps(memwatch.handle_post(mon.mem, u.path, req)).encode()
            elif u.path == "/api/test/start": body = json.dumps(mon.start_multi(req) if "items" in req else mon.start_test(req)).encode()
            elif u.path == "/api/test/cancel": body = json.dumps(mon.cancel_test()).encode()
            else: self.send_error(404); return
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    ThreadingHTTPServer((bind, port), H).serve_forever()

def app_version():
    """Short git commit of this copy of Homerx (read from .git, no git command needed), so you can tell which version is running."""
    try:
        d = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".git")
        head = open(os.path.join(d, "HEAD")).read().strip()
        if head.startswith("ref:"):
            ref = head.split(None, 1)[1]; p = os.path.join(d, *ref.split("/"))
            if os.path.exists(p): return open(p).read().strip()[:7]
            for ln in open(os.path.join(d, "packed-refs")):
                if ln.strip().endswith(ref): return ln.split()[0][:7]
            return ""
        return head[:7]
    except OSError: return ""

# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backend", choices=BACKENDS, help="wifi tool set on the device (default: auto-detect)")
    ap.add_argument("--open", action="store_true", help="open the dashboard in your web browser when it starts")
    ap.add_argument("--setup", action="store_true", help="start with no connection and choose serial / telnet / SSH in the dashboard (this is also the default when no device is given)")
    ap.add_argument("--transport", choices=["ssh", "telnet", "serial", "ubus"], default="ssh",
                    help="how to reach the AP: ssh (default), telnet, serial console, or ubus-over-HTTP web API (OpenWrt/prplOS)")
    ap.add_argument("--host", help="AP address for ssh / telnet (omit with ssh to run locally on the AP)")
    ap.add_argument("--telnet-user", help="login name for --transport telnet, if the device asks for one")
    ap.add_argument("--telnet-port", type=int, default=23)
    ap.add_argument("--serial-port", help="e.g. /dev/cu.usbserial-0001 (macOS) - for --transport serial")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--serial-user", help="console login name, if the console shows a login prompt")
    ap.add_argument("--http-url", help="e.g. http://192.168.1.1 - for --transport ubus")
    ap.add_argument("--http-user", default="root")
    ap.add_argument("--password", help="serial/web password (or set env WIFI_PASS; prompted if omitted)")
    ap.add_argument("--max-flows", type=int, help="max conntrack lines per poll (default 2000 ssh / 400 ubus / 300 serial; 0 = no app classification)")
    ap.add_argument("--user", default="root"); ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--ifaces", help="comma list of AP interfaces (required for wl/qca; optional filter for iw)")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--bind", default="127.0.0.1"); ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--log-dir", help="append clients.csv / radios.csv here")
    ap.add_argument("--client", action="append", default=[], metavar="IP=TYPE",
                    help=f"declare a client's type, e.g. 192.168.1.20=tv (repeatable). Also accepts MAC or hostname. Types: {', '.join(PROFILES)}")
    ap.add_argument("--clients-file", help='JSON file {"192.168.1.20": "tv", ...}')
    ap.add_argument("--band-offset", type=float, default=8.0, help="dB RSSI drop assumed going 2.4G->5G (default 8)")
    ap.add_argument("--subnet", help="LAN to scan for --backend local (default: your /24, e.g. 192.168.1.0/24)")
    ap.add_argument("--iperf-from", choices=["host", "ap"], default="host",
                    help="where iperf3 runs for the dashboard's throughput test: this machine (default) or on the AP (AP needs iperf3 installed)")
    ap.add_argument("--iperf-src", metavar="IP", help="source address (iperf3 -B) for tests the dashboard runs itself; use it when this PC has several networks")
    ap.add_argument("--iperf-bin", metavar="PATH", help="iperf3 executable (or its folder) when it is not on PATH, for tests the dashboard runs itself")
    ap.add_argument("--no-client-bind", action="store_true", help="server-PC mode: do not add -B <client IP> to the client command")
    ap.add_argument("--iperf-port", type=int, default=5201, help="iperf3 server port on the client (default 5201)")
    ap.add_argument("--iperf-server", metavar="URL", help="server-PC mode: URL of iperf_agent.py on a LAN PC (e.g. http://192.168.1.50:8099). "
                    "Run test then waits for the selected client to run `iperf3 -c <that PC>`")
    ap.add_argument("--iperf-token", help="shared secret, if iperf_agent.py was started with --token")
    ap.add_argument("--iperf-server-ip", help="IP the clients should connect to, if different from what the agent reports")
    ap.add_argument("--allow-remote-tests", action="store_true", help="let other machines on the LAN start tests (default: only this machine)")
    memwatch.add_cli_args(ap, "mem-")
    ap.add_argument("--once", action="store_true", help="two polls, print table, exit (no web server)")
    ap.add_argument("--console", action="store_true", help="print table every interval as well")
    a = ap.parse_args()
    if a.transport != "ssh" and a.backend == "local": ap.error("--backend local doesn't use --transport")
    types = json.load(open(a.clients_file)) if a.clients_file else {}
    for kv in a.client:
        k, _, v = kv.partition("=")
        if not norm_type(v): ap.error(f"unknown client type '{v}' in --client {kv}; use one of {', '.join(PROFILES)}")
        types[k] = v
    setup = a.setup or (a.backend is None and not (a.host or a.serial_port or a.http_url or a.mem_transport == "local"))
    mon = Monitor(None, a.interval, a.log_dir, types, a.band_offset)
    mon.mem_dir, mon.settings_path = a.mem_dir, os.path.join(a.log_dir or ".", "connection.json")
    mon.iperf_from, mon.allow_remote_tests, mon.iperf_port = a.iperf_from, a.allow_remote_tests, a.iperf_port
    mon.iperf_src, mon.bind_client, mon.iperf_bin = a.iperf_src, not a.no_client_bind, a.iperf_bin
    mon.iperf_server, mon.iperf_token, mon.iperf_server_ip = a.iperf_server, a.iperf_token, a.iperf_server_ip
    if not setup:
        pw = a.password if a.password is not None else os.environ.get("WIFI_PASS")
        user = {"serial": a.serial_user, "telnet": a.telnet_user, "ubus": a.http_user}.get(a.transport) or (a.user if a.transport == "ssh" else None)
        need = a.transport == "ubus" or (a.transport in ("serial", "telnet") and (a.serial_user if a.transport == "serial" else a.telnet_user))
        if pw is None and need and a.backend not in ("local", "sim"):
            import getpass; pw = getpass.getpass(f"Password for {user or 'the device'}: ")
        cfg = {"transport": a.backend if a.backend in ("local", "sim") else a.transport, "backend": a.backend or "auto", "host": a.host, "port": a.telnet_port if a.transport == "telnet" else a.ssh_port,
               "user": user, "password": pw, "serial_port": a.serial_port, "baud": a.baud, "http_url": a.http_url, "ifaces": a.ifaces, "subnet": a.subnet, "max_flows": a.max_flows,
               "iperf_server": a.iperf_server, "ssh_local": True}
        if a.mem_host or a.mem_transport == "local":
            mpw = a.mem_password if a.mem_password is not None else os.environ.get("MEM_PASS")
            if mpw is None and a.mem_user and a.mem_transport == "telnet":
                import getpass; mpw = getpass.getpass(f"Password for {a.mem_user}@{a.mem_host}: ")
            cfg.update(mem_mode=a.mem_transport, mem_host=a.mem_host, mem_port=a.mem_port, mem_user=a.mem_user, mem_password=mpw, mem_interval=a.mem_interval, mem_label=a.mem_label)
        res = mon.connect(cfg, save=False)
        if not res["ok"]: sys.exit(f"could not connect: {res['error']}\n(start with --setup to fix the settings in the dashboard instead)")
        if res.get("warning"): print("note:", res["warning"])
        if mon.mem: print(f"Memory collector: {a.mem_host or 'this machine'} via {a.mem_transport} every {a.mem_interval}s -> {a.mem_dir}/   page: http://{a.bind}:{a.port}/mem")
    else:
        print("No device given: open the dashboard and choose Serial / Telnet / SSH under Connection.")
    if a.once:
        mon.poll(); time.sleep(a.interval); mon.poll(); print_table(mon.state); print_insights(mon.state); return
    def bg():
        while True:
            time.sleep(mon.sleep_for())
            try:
                mon.safe_poll()
                if a.console and mon.state.get("ts"): print_table(mon.state); print_insights(mon.state)
            except Exception as e: sys.stderr.write(f"[error] {e}\n")
    threading.Thread(target=bg, daemon=True).start()
    print(f"Homerx version {app_version() or 'unknown'}  ({os.path.dirname(os.path.abspath(__file__))})")
    print(f"Dashboard: http://{'127.0.0.1' if a.bind in ('0.0.0.0', '::') else a.bind}:{a.port}/   (Ctrl-C to stop)")
    if a.bind in ("0.0.0.0", "::"):
        try:
            import iperf_agent; ips = [i for i in iperf_agent.local_ips() if not i.startswith("127.")]
        except Exception: ips = []
        for i in ips: print(f"  Other devices on this network can open  http://{i}:{a.port}/yt  (YouTube test page). Changing connections and starting tests stays on this PC only.")
    if a.open:
        import webbrowser
        threading.Timer(1.5, lambda: webbrowser.open(f"http://{'127.0.0.1' if a.bind in ('0.0.0.0', '::') else a.bind}:{a.port}/")).start()
    try: serve(mon, a.bind, a.port)
    except KeyboardInterrupt: pass

if __name__ == "__main__":
    main()

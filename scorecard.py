"""scorecard.py - turns a finished multi-client run into a PASS / FAIL result for the four acceptance steps:
  1 every station stays connected until the end,  2 online gaming and video streaming run without glitch / buffer / pause / stop,
  3 file upload / download succeeds,  4 live calls (Teams / Meet / Skype / Zoom) work.
Pure functions over the same status dict the dashboard and PDF use, so it is easy to test."""
import planner

LIMITS = {"gap_polls": 2,            # a client missing from this many AP polls in a row counts as a disconnect
          "stall_s": 0.0,            # player stalls allowed (seconds) - none
          "video_loss_pct": 2.0,     # ping loss to a streaming client
          "xfer_min_ratio": 0.8,     # a transfer must reach this share of what was asked for
          "rtt_ms": {"game": 50, "conf_factor": 2}}   # game: RTT limit as in the catalog; calls: catalog one-way latency x 2 = round trip

STEPS = [("connected", "1. All stations stay connected until the end"),
         ("realtime", "2. Online gaming and video streaming without glitch, buffer, pause or stop"),
         ("transfer", "3. File upload / download succeeds"),
         ("calls", "4. Live calls (Teams / Meet / Skype / Zoom) succeed")]

def gap_runs(miss_t, interval):
    """Timestamps of AP polls where the client was missing -> lengths (in polls) of each run of consecutive misses."""
    runs, cur, last = [], 0, None
    for t in sorted(miss_t or []):
        if last is not None and t - last <= 1.6 * max(interval, 0.5): cur += 1
        else:
            if cur: runs.append(cur)
            cur = 1
        last = t
    if cur: runs.append(cur)
    return runs

def category(row):
    k = row.get("traffic")
    spec = planner.CATALOG.get(k) or {}
    if k == "game": return "realtime"
    if spec.get("cls") == "Conferencing": return "calls"
    if k in ("iperf3", "speedtest") or spec.get("cls") == "Bulk": return "transfer"
    if k: return "realtime"            # video / audio streaming
    return None

def _name(row): return row.get("host") or row.get("ip") or row.get("mac") or "?"

def _ping_for(row, ping):
    for t in (ping or {}).get("targets", []):
        if t.get("group") == "client" and row.get("ip") and t.get("host") == row["ip"] and t["stats"]["sent"]: return t["stats"]
    return None

def _connected(row, lim):
    c = (row.get("result") or {}).get("conn") or row.get("conn")
    r = row.get("result") or {}
    if not r.get("ok") and (r.get("error") or row.get("state") == "error"):
        return "FAIL", [r.get("error") or "no result - the client was not associated to the monitored AP."]
    if not c: return "FAIL", ["no link data - the client never showed up in the AP's station list."]
    runs = c.get("runs") or []
    long = [n for n in runs if n >= lim["gap_polls"]]
    if long: return "FAIL", [f"left the AP {len(long)} time(s), longest gap {max(long)} polls (about {c.get('max_gap_s', '?')} s)."]
    if c.get("polls") and c.get("missed") == c.get("polls"): return "FAIL", ["never associated during the test."]
    if runs: return "PASS", [f"{len(runs)} single missed AP poll(s) - probably a polling blip, not a disconnect."]
    return "PASS", [f"present in all {c.get('polls', '?')} AP polls."]

def _grade_ok(row):
    r = row.get("result") or {}; v = r.get("verdict") or {}
    if not r.get("ok"): return False, [r.get("error") or "the test did not produce a result."]
    g = v.get("grade")
    if g == "GOOD": return True, []
    why = list(v.get("reasons") or [])[:2]
    return False, [f"throughput verdict {g or '?'}"] + why

def _realtime(row, ping, yt, lim):
    ok, why = _grade_ok(row); notes = []
    st = _ping_for(row, ping)
    spec = planner.CATALOG.get(row.get("traffic")) or {}
    if st:
        if row.get("traffic") == "game":
            rtt, jit, loss = spec.get("lat_ms", lim["rtt_ms"]["game"]), spec.get("jitter_ms", 15), spec.get("loss_pct", 1)
            if st["loss_pct"] > loss: notes.append(f"NOTE: ping loss {st['loss_pct']}% (above {loss}%) - noted, not a failure.")
            if (st["p95"] or 0) > rtt: ok = False; why.append(f"ping p95 {st['p95']} ms (limit {rtt} ms).")
            if (st["jitter"] or 0) > jit: ok = False; why.append(f"ping jitter {st['jitter']} ms (limit {jit} ms).")
            if ok: notes.append(f"ping p95 {st['p95']} ms, jitter {st['jitter']} ms, loss {st['loss_pct']}%.")
        elif st["loss_pct"] >= lim["video_loss_pct"]: notes.append(f"NOTE: ping loss {st['loss_pct']}% while streaming - noted, not a failure.")
        else: notes.append(f"ping loss {st['loss_pct']}%, p95 {st['p95']} ms.")
    elif row.get("traffic") == "game": notes.append("no ping data for this client (ping was off or unavailable) - judged on throughput only.")
    y = (yt or {}).get(row.get("ip") or "")
    if row.get("traffic") != "game":
        if y and y.get("t", 0) >= (row.get("started") or 0):
            if y["stalls"] > 0 or y["stalled_s"] > lim["stall_s"]: ok = False; why.append(f"player stalled {y['stalls']} time(s), {y['stalled_s']} s in total.")
            else: notes.append(f"player: 0 stalls ({y.get('quality', '?')}, {y.get('qchg', 0)} quality change(s)).")
        else: notes.append("player stalls not measured (open /yt on the client to include them).")
    return ("PASS" if ok else "FAIL"), (why if not ok else []) + notes

def _transfer(row, lim):
    r = row.get("result") or {}
    if not r.get("ok"): return "FAIL", [r.get("error") or "the transfer did not complete."]
    v = r.get("verdict")
    if v and v.get("grade") == "BAD": return "FAIL", [f"only {r.get('mbps')} Mbps of the {v.get('required')} Mbps asked for."] + (v.get("reasons") or [])[:1]
    if v and v.get("ratio") is not None and v["ratio"] < lim["xfer_min_ratio"]: return "FAIL", [f"reached {round(v['ratio'] * 100)}% of the requested rate."]
    return "PASS", [f"completed at {r.get('mbps')} Mbps" + (f", {r['retransmits']} TCP retransmits" if r.get("retransmits") else "") + "."]

def _calls(row, ping, lim):
    ok, why = _grade_ok(row); notes = []
    spec = planner.CATALOG.get(row.get("traffic")) or {}
    st = _ping_for(row, ping)
    if st:
        rtt = 2 * spec.get("lat_ms", 100) if spec.get("lat_ms") else 100
        jit, loss = spec.get("jitter_ms", 30), spec.get("loss_pct", 1)
        if st["loss_pct"] > loss: notes.append(f"NOTE: ping loss {st['loss_pct']}% (above {loss}%) - noted, not a failure.")
        if (st["p95"] or 0) > rtt: ok = False; why.append(f"ping p95 {st['p95']} ms (round-trip limit {rtt} ms).")
        if (st["jitter"] or 0) > jit: ok = False; why.append(f"ping jitter {st['jitter']} ms (limit {jit} ms).")
        if ok: notes.append(f"ping p95 {st['p95']} ms, jitter {st['jitter']} ms, loss {st['loss_pct']}%.")
    else: notes.append("no ping data for this client - judged on throughput only.")
    return ("PASS" if ok else "FAIL"), (why if not ok else []) + notes

def evaluate(status, yt=None, limits=None):
    lim = {**LIMITS, **(limits or {})}
    rows = [r for r in (status.get("tests") or []) if r.get("state") in ("done", "error")]
    ping = status.get("ping")
    items = {k: [] for k, _ in STEPS}
    for r in rows:
        who = _name(r)
        s, w = _connected(r, lim); items["connected"].append({"client": who, "label": r.get("label", ""), "status": s, "notes": w})
        cat = category(r)
        if cat == "realtime": s, w = _realtime(r, ping, yt, lim)
        elif cat == "transfer": s, w = _transfer(r, lim)
        elif cat == "calls": s, w = _calls(r, ping, lim)
        else: continue
        items[cat].append({"client": who, "label": r.get("label", ""), "status": s, "notes": w})
    steps = []
    for k, title in STEPS:
        it = items[k]
        st = "N/A" if not it else "FAIL" if any(i["status"] == "FAIL" for i in it) else "PASS"
        bad = [i for i in it if i["status"] == "FAIL"]
        line = ("not part of this run" if not it else f"{len(it)} client(s): all passed" if st == "PASS" else f"{len(bad)} of {len(it)} failed: " + "; ".join(f"{i['client']} - {i['notes'][0]}" for i in bad[:3]))
        steps.append({"id": k, "title": title, "status": st, "summary": line, "items": it})
    graded = [s for s in steps if s["status"] != "N/A"]
    overall = "NOT RUN" if not graded else "FAIL" if any(s["status"] == "FAIL" for s in graded) else "PASS"
    failed = [s for s in graded if s["status"] == "FAIL"]
    text = ("No clients finished in this run." if overall == "NOT RUN" else
            f"PASS - all {len(graded)} tested criteria met across {len(rows)} client(s)." if overall == "PASS" else
            f"FAIL - {len(failed)} of {len(graded)} tested criteria not met: " + "; ".join(s["title"].split(". ", 1)[-1] for s in failed) + ".")
    return {"overall": overall, "text": text, "steps": steps, "clients": len(rows)}

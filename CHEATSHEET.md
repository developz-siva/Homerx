# Cheat sheet - Wi-Fi client monitor

Windows: use `py` (or `python`). macOS / Linux: `python3`. Run everything from the project folder. `Ctrl+C` stops a program.

## 0. Fastest way to start
- **Windows:** double-click **`start.bat`** (iperf server PC: edit and double-click **`start-iperf.bat`** too).
- **Mac:** double-click **`start.command`** (if macOS blocks it: right-click > Open once, or run `chmod +x start.command`), or `./start.sh`.
- Either way the dashboard opens in your browser at http://127.0.0.1:8080 - choose Serial / Telnet / SSH under **Connection**.
- Plain command, same thing: `py wifi_monitor.py --setup --open`

## 1. One-time setup
```
git clone https://github.com/developz-siva/Homerx.git        # first time
git pull                                                      # get the latest (every PC)
pip install pyserial paramiko                                 # serial console / SSH with password (only what you use)
```
iperf3 (only for throughput rows): Windows - unzip the Windows build (iperf3.exe + cygwin1.dll) to `C:\iperf3`; macOS `brew install iperf3`; Linux `apt install iperf3`.

## 2. Dashboard (the main program)
```
py wifi_monitor.py --setup                                   # easiest: opens with no connection, pick serial / telnet / SSH on the page
py wifi_monitor.py --transport ssh --host 192.168.1.1        # SSH key login
py wifi_monitor.py --transport telnet --host 192.168.1.1
py wifi_monitor.py --transport serial --serial-port COM5 --baud 115200        # macOS: /dev/cu.usbserial-0001
py wifi_monitor.py --backend sim                             # demo with simulated clients (no AP needed)
```
Open **http://127.0.0.1:8080**. Useful extras:

| Option | Meaning |
|---|---|
| `--backend wl` / `iw` / `qca` | Wi-Fi tool set on the AP (default: auto-detect). Broadcom: `wl` with `--ifaces wl0,wl1` |
| `--ifaces wl0,wl1` | radios to watch (required for wl / qca) |
| `--max-flows 0` | skip conntrack (no per-app info, lighter on the AP) |
| `--interval 5` | seconds between polls |
| `--bind 0.0.0.0 --port 8080` | let other PCs open the dashboard (default: this PC only) |
| `--log-dir logs` | keep clients.csv / radios.csv history |
| `--allow-remote-tests` | let other machines on the LAN start tests |

## 3. Test clients - watch real traffic (no iperf)
1. Connection card: choose transport, click **Connect**.
2. **Test clients** card: one row per client (or **Add all connected clients**); pick the activity and quality.
3. Start the real app on each device (Netflix, Spotify, Teams ...), then **Run all** (use 60 s; skip to a NEW song just after pressing Run).
4. **Download PDF report** when it finishes. Set a row to **Idle** to leave it out.

## 4. Test clients - iperf3 rows (server PC with two networks, e.g. 192.168.10.76)
On the PC (server + dashboard):
```
py iperf_agent.py --slots 8 --iperf-bin "C:\iperf3" --iperf-bind 192.168.10.76
py wifi_monitor.py --setup --iperf-server http://127.0.0.1:8099 --iperf-server-ip 192.168.10.76 --bind 0.0.0.0
```
On each Wi-Fi client PC / laptop:
```
py iperf_client.py --dashboard http://192.168.10.76:8080
```
Manual test from a client:  `iperf3 -c 192.168.10.76`   (`-R` download, `-u -b 50M` UDP)
Firewall: allow TCP+UDP 5201-5208 and TCP 8099 inbound on the server PC.
`--iperf-bind` must be an address that `ipconfig` shows on that PC ("Cannot assign requested address" = it is not).

## 5. Stop iperf (Windows)
The agent restarts iperf3 automatically, so stop the agent first: press **Ctrl+C** in its window, then
```
taskkill /F /IM iperf3.exe
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'iperf' } | Select ProcessId, CommandLine      # find leftovers
netstat -ano | findstr :5201                                                                                    # who holds a port
```

## 6. Device memory (separate page, usually port 8090)
```
py memwatch.py --host 192.168.1.1 --transport telnet --interval 60 --label "CR1000B"
py memwatch.py --host 192.168.1.1 --transport ssh --user root
py memwatch.py --once --host 192.168.1.1                      # one sample, print and exit
py memwatch.py --pdf mem.pdf --hours 72                       # PDF report from stored history
```
Or just set **Collect memory via** in the dashboard's Connection card and open **Device memory**.

## 7. Capture analysis (sniffer pcap)
Dashboard -> **Capture analysis** card -> choose `.pcap` / `.pcapng` -> **Analyse**. Command line: `py capture.py file.pcapng`.
On a Broadcom AP: `wl -i wl0 monitor 1`, capture with tcpdump on the monitor interface, copy the file to your PC.

## 8. AP-side commands (Broadcom `wl`, serial console: type `sh` at `>` to get `#`)
```
wl -i wl0 chanspec                    # channel / width
wl -i wl0 assoclist                   # connected MACs
wl -i wl0 sta_info <MAC>              # RSSI, rates, byte counters, retries for one client
wl -i wl0 chanim_stats                # airtime / channel busy
wl -i wl0 ver                         # confirms the wl tool works
```
A serial port can be used by only one program: click **Disconnect** in the dashboard before using PuTTY / Tera Term.

## 9. Tests, updates
```
py -m pytest -q                       # full test suite (about 4 min; stop iperf3 first)
py -m pytest test_capture.py -q       # one file
git pull                              # then restart the dashboard
```

## YouTube playback test page
Start the dashboard with `--bind 0.0.0.0` (so phones/TVs can reach it), then open `http://<PC-IP>:8080/yt` on the client under test.
It plays a YouTube video through the IFrame Player API and shows state, quality, buffer %, stall count/seconds and quality changes; each event is also printed on the PC console as `[yt <client-ip>] ...`.
Run it with the client's row set to Observe in Test clients, so the AP's throughput numbers and the app's own quality/stall numbers cover the same window.

## Test result (PASS / FAIL) in the dashboard and PDF
After a multi-client run, the top of the result and of the PDF shows **TEST RESULT: PASS/FAIL** plus one line per acceptance step:
1. All stations stay connected - every client must be in the AP's station list for the whole test (2 or more missed polls in a row = disconnect).
2. Gaming and video streaming without glitch - throughput verdict GOOD, ping loss/p95/jitter within limits (game: 50 ms / 15 ms / 1%), and 0 stalls reported by the `/yt` player page.
3. File upload/download - the iperf3 run completes and reaches at least 80% of what was asked for.
4. Calls (Teams / Zoom / voice) - throughput verdict GOOD, ping jitter <= 30 ms, loss <= 1%, round trip <= 2x the one-way limit.
A step that has no matching client in the run shows N/A and does not affect the overall result. Turn on "ping during the test" so steps 2 and 4 can use latency, jitter and loss.

## Memory collection (also when idle)
Memory collection is now **on by default** ("Collect memory via: Same connection") for serial / telnet / SSH, and it does not need any client or traffic: it samples /proc/meminfo and the top processes every 60 s (every 5 s while a test runs). If you see "Memory collection is not running yet" on the /mem page, press **Start memory collection** there (it uses the device the dashboard is connected to), or choose it in the Connection card.

## Running a mixed test with different clients (YouTube, Teams, game, download)
Example: phone A watches YouTube, laptop B is on a Teams call, console C plays a game, laptop D downloads a file.
1. Connect the dashboard to the AP (Connection card) and make sure each device is joined to the Wi-Fi under test. They appear in the client list.
2. Start the dashboard with `--bind 0.0.0.0` if any device must open the `/yt` page; turn on **ping during the test**.
3. In **Test clients** add one row per client and pick its Plan:
   - Phone A: Video streaming, quality (e.g. 1080p), method **Observe**.
   - Laptop B: Teams call (e.g. 1:1 video), method **Observe**.
   - Console C: Game, method **Observe**.
   - Laptop D: Throughput (iperf3), method **iperf3** - on D run the iperf agent/client command the card shows (or leave the file transfer to the iperf row).
   - Any device you want connected but quiet: **Idle**.
4. Press **Run all**. Observe rows count down; iperf rows start when their client runs the shown command.
5. While the window runs, use the real apps: on phone A open `http://<PC-IP>:8080/yt` and press Start (or any YouTube video); on B join/hold a Teams, Meet or Skype call with video and audio; on C stay in a live game match; D downloads.
6. When the countdown ends, read **Test result** (PASS/FAIL per step) and press **Download PDF report**.
Tips: start all apps within the first few seconds so the traffic overlaps for the whole window; use the same duration, clients and apps for each firmware/AP you compare; use the Teams profile for Meet and Skype.

Note: `start.bat` now starts with `--bind 0.0.0.0`, so other devices can open `http://<PC-IP>:8080/yt`. Other devices can only view; changing the connection and starting tests still works only from the PC itself. To keep it local: `start.bat --bind 127.0.0.1`. The "Ping during test" box in Test clients is ticked by default; untick it to skip pinging.

## One-click client setup (laptops / phones)
In the dashboard's Test clients card press **Client setup** (or open `http://<dashboard PC IP>:8080/client` on the client itself). It offers:
- Windows: download **start-client.bat**, double-click. Mac/Linux: **start-client.command**.
- Android: three Termux commands shown on the page (address already filled in).
- iPhone/iPad: use Observe (no helper can run on iOS).
The launcher already contains the dashboard address (the address the client used to open the page), so nothing is typed. If you run `iperf_client.py` by hand without `--dashboard`, it asks once for the dashboard PC's IP (port 8080 assumed) and remembers it. The iperf server IP is not needed on the client: the dashboard passes it along, whether it is the same PC or another one.

## Reboot tests (power-cycle the AP with a smart switch)
Open `http://127.0.0.1:8080/reboot` (link "Reboot tests" in the header). Connect the dashboard to the AP first, with clients online.
1. **Power control** - pick how the AP is switched: Tapo smart plug (`py -m pip install tapo` once; plug IP + Tapo e-mail/password), an IP power switch or web hook (an Off URL and an On URL), any command/script, or Manual (you switch it by voice, e.g. Alexa). Press **Test the switch** to check it (this turns the AP ON, so it is safe).
2. **Settings** - off time, "pass if all back within" (default 180 s), give-up timeout, cycles, internet check host, and which clients to track (default all online).
3. **Start**. Homerx records the clients and pings each one (minimum traffic), cuts power, confirms the AP really went down, powers on, reconnects to the AP, and times: AP answering, radios up, each client associated, each client passing ping (3 replies in a row), internet reachable. It then checks traffic again. Clients that do not answer ping are judged on association only.
4. Result per cycle: PASS if every tracked client is back within the limit with clean traffic. Download **PDF**, CSV or JSON. Files are also saved in `<log-dir>/reboot/` (or `reboot_logs/`).
Notes: a switch that does nothing is reported as an invalid test (and power is always switched back on, even on Cancel). In Manual mode times are measured from when the AP went down. Switch passwords are never saved. Only this PC can start the test.


## Capture analysis

Hidden by default - click **Capture analysis** in the dashboard header to open it, **Close** to hide it again.

## Test cases (scenario builder)

Open **Test cases** from the dashboard header (`/cases`). A scenario is a list of steps you assemble yourself - the built-in ones (idle 30 min, 12 h soak, 65500-byte ping, guest network, MAC filter, DHCP pool, fixed IP, CSA) are only starting templates. Edit anything, then **Save scenario** under your own name.

Step types:
- **Ask the user to do something** - the run pauses and shows the text; change the AP setting by hand, then click **Done** (also works from a phone on the same network).
- **Watch clients** - pings every selected client at your interval/size and watches the AP's station list; fails only on disconnects (more than you allow). Ping loss and ping gaps above your thresholds never fail the test - they are shown as notes (amber) in the result and the PDF. "Report every" keeps 5-minute chunks for long soaks. Optional command run on the AP at the start (for example `wl -i wl1 csa 1 5 149`) and an optional "check a channel change".
- **Check a condition** - client online / off the AP and silent / answers ping / does not answer ping (guest isolation) / all addresses inside a pool / exact address. Waits up to "Within s", must hold for "Hold for s".
- **Run a command on the AP** and **Wait**.

Every run ends in PASS or FAIL with the reason per step, and exports to PDF, CSV and JSON. The saved JSON also holds the full scenario (every step and limit), the start time and the Homerx version, so the same run can be repeated later. Start, Stop and Save only work on the dashboard PC.

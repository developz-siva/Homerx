#!/bin/sh
# Homerx - start the dashboard (macOS / Linux). Opens in your browser; choose Serial / Telnet / SSH under Connection.
cd "$(dirname "$0")" || exit 1
exec python3 wifi_monitor.py --setup --open "$@"

#!/bin/sh
# Homerx - run on a Wi-Fi laptop (macOS / Linux): double-click or `sh start-client.command`. Starts iperf3 when the dashboard asks.
# The dashboard's "Client setup" page gives you this file with its address already filled in.
cd "$(dirname "$0")" || exit 1
DASH="@DASHBOARD@"
case "$DASH" in @*) DASH="";; esac
if [ -n "$DASH" ]; then curl -s -f -o iperf_client.py "$DASH/client/iperf_client.py"; fi
[ -f iperf_client.py ] || { echo "iperf_client.py is missing and the dashboard could not be reached."; exit 1; }
if [ -n "$DASH" ]; then exec python3 iperf_client.py --dashboard "$DASH" "$@"; else exec python3 iperf_client.py "$@"; fi

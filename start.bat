@echo off
rem (--bind 0.0.0.0 lets phones/TVs open the /yt test page; use  start.bat --bind 127.0.0.1  to keep it on this PC only. Windows may ask to allow Python through the firewall: allow Private networks.)
rem Homerx - double-click to start the dashboard (Windows). It opens in your browser; choose Serial / Telnet / SSH under Connection.
cd /d "%~dp0"
where py >nul 2>nul && (set PY=py) || (set PY=python)
echo Starting Homerx ... (close this window or press Ctrl+C to stop)
%PY% wifi_monitor.py --setup --open --bind 0.0.0.0 %*
echo.
echo The dashboard stopped. If this was an error, read the message above.
pause

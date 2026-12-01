@echo off
rem Homerx - double-click to start the dashboard (Windows). It opens in your browser; choose Serial / Telnet / SSH under Connection.
cd /d "%~dp0"
where py >nul 2>nul && (set PY=py) || (set PY=python)
echo Starting Homerx ... (close this window or press Ctrl+C to stop)
%PY% wifi_monitor.py --setup --open %*
echo.
echo The dashboard stopped. If this was an error, read the message above.
pause

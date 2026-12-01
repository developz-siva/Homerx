@echo off
rem Homerx - iperf3 server agent for the dashboard PC. Edit the three lines below once, then double-click.
rem   BIND_IP  = the address of this PC's network that your Wi-Fi clients can reach (see ipconfig)
rem   IPERF    = folder that contains iperf3.exe
rem   SLOTS    = how many clients you test at once
set BIND_IP=192.168.10.76
set IPERF=C:\iperf3
set SLOTS=8
cd /d "%~dp0"
where py >nul 2>nul && (set PY=py) || (set PY=python)
echo Starting the iperf agent on %BIND_IP% ... (Ctrl+C stops it and closes every iperf3 server)
%PY% iperf_agent.py --slots %SLOTS% --iperf-bin "%IPERF%" --iperf-bind %BIND_IP% %*
echo.
pause

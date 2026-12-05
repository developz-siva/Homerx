@echo off
rem Homerx - run on a Wi-Fi laptop (Windows): double-click. Keeps this window open and starts iperf3 when the dashboard asks.
rem The dashboard's "Client setup" page gives you this file with its address already filled in.
cd /d "%~dp0"
set DASH=@DASHBOARD@
if "%DASH:~0,1%"=="@" set DASH=
where py >nul 2>nul && (set PY=py) || (set PY=python)
if not "%DASH%"=="" (
  echo Fetching the latest client helper from %DASH% ...
  curl -s -f -o iperf_client.py %DASH%/client/iperf_client.py
)
if not exist iperf_client.py (
  echo iperf_client.py is missing and the dashboard could not be reached.
  pause
  exit /b 1
)
if "%DASH%"=="" ( %PY% iperf_client.py %* ) else ( %PY% iperf_client.py --dashboard %DASH% %* )
echo.
pause

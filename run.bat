@echo off
setlocal
cd /d "%~dp0"
title Cyber AI - startup

set "PY="
where py >nul 2>nul
if not errorlevel 1 set "PY=py -3"
if not defined PY (
  where python >nul 2>nul
  if not errorlevel 1 set "PY=python"
)
if not defined PY (
  echo [ERROR] Python 3 is not installed or is not on PATH.
  echo Install Python 3.11 from https://www.python.org/downloads/windows/
  echo During setup, enable "Add python.exe to PATH".
  pause
  exit /b 1
)

echo Checking Python and Cyber AI dependencies...
%PY% -c "import sys; print(sys.version)"
%PY% -c "import webview, phonenumbers" >nul 2>nul
if errorlevel 1 (
  echo Required packages are missing. Installing requirements.txt...
  %PY% -m pip install --upgrade pip
  if errorlevel 1 goto pip_failed
  %PY% -m pip install -r requirements.txt
  if errorlevel 1 goto pip_failed
)

echo Starting Cyber AI. Keep this window open if an error appears.
%PY% main.py
if errorlevel 1 (
  echo.
  echo [ERROR] Cyber AI stopped with an error. Read the message above.
  echo If it mentions WebView2, install Microsoft Edge WebView2 Runtime.
  pause
  exit /b 1
)
exit /b 0

:pip_failed
echo.
echo [ERROR] Could not install dependencies. Check internet access and try again.
pause
exit /b 1

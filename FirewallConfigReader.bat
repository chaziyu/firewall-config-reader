@echo off
setlocal
where py >nul 2>&1
if errorlevel 1 (
  echo Python 3.12 is required. Install it from python.org and enable the Python launcher.
  pause
  exit /b 1
)
py -3.12 "%~dp0windows_launcher.py"
if errorlevel 1 pause

@echo off
setlocal
cd /d "%~dp0"
title Firewall Config Reader - Setup
if not exist "requirements.txt" goto fail
if not exist ".venv\Scripts\python.exe" (
    py -3.12 -m venv .venv
    if errorlevel 1 goto fail
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto fail
echo Setup completed.
if /i not "%~1"=="--quiet" pause
exit /b 0
:fail
echo Setup failed. Ensure Python 3.12 is installed and requirements.txt is present.
if /i not "%~1"=="--quiet" pause
exit /b 1

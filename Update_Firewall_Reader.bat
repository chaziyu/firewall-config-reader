@echo off
setlocal
cd /d "%~dp0"
title Firewall Config Reader - Update
where git >nul 2>&1
if errorlevel 1 goto fail
git rev-parse --is-inside-work-tree >nul 2>&1
if errorlevel 1 goto fail
echo Close the running application before updating.
choice /c YN /m "Pull updates from the configured Git remote"
if errorlevel 2 exit /b 0
git pull --ff-only
if errorlevel 1 goto fail
call Setup_Windows.bat --quiet
if errorlevel 1 goto fail
echo Update completed.
pause
exit /b 0
:fail
echo Update failed. Check Git, repository status and Python setup.
pause
exit /b 1

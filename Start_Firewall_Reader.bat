@echo off
setlocal
cd /d "%~dp0"
title Firewall Config Reader
if not exist "app.py" goto fail
if not exist ".venv\Scripts\python.exe" (
    call Setup_Windows.bat --quiet
    if errorlevel 1 goto fail
)
".venv\Scripts\python.exe" -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501 --server.headless false --browser.gatherUsageStats false
if errorlevel 1 goto fail
exit /b 0
:fail
echo Launch failed. Run Setup_Windows.bat and check the messages above.
pause
exit /b 1

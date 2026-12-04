@echo off
setlocal EnableExtensions
set "ROOT=%~dp0"

if /i "%~1"=="--debug" (
    "%ROOT%python\python.exe" "%ROOT%app\windows_desktop_launcher.py"
    if errorlevel 1 pause
    exit /b %errorlevel%
)

if exist "%ROOT%python\pythonw.exe" (
    start "" "%ROOT%python\pythonw.exe" "%ROOT%app\windows_desktop_launcher.py"
) else (
    "%ROOT%python\python.exe" "%ROOT%app\windows_desktop_launcher.py"
    if errorlevel 1 pause
)
endlocal

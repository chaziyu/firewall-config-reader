@echo off
setlocal
where py >nul 2>&1
if errorlevel 1 goto pathpython
for %%V in (3.14 3.13 3.12) do (
  py -%%V -c "import sys; assert sys.version_info[:2] == tuple(map(int, '%%V'.split('.')))" >nul 2>&1
  if not errorlevel 1 (
    py -%%V "%~dp0windows_launcher.py"
    if errorlevel 1 pause
    exit /b
  )
)
:pathpython
python -c "import sys; assert sys.version_info[:2] in ((3,12),(3,13),(3,14))" >nul 2>&1
if not errorlevel 1 (
  python "%~dp0windows_launcher.py"
  if errorlevel 1 pause
  exit /b
)
echo Python 3.12, 3.13 or 3.14 is required.
pause
exit /b 1

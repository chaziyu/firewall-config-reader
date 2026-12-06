@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "VENV_DIR=%~dp0venv"
set "VENV_PY=%VENV_DIR%\Scripts\python.exe"
set "REQ_FILE=%~dp0requirements.txt"
set "STAMP_FILE=%VENV_DIR%\.deps_installed"

if not exist "%~dp0app.py" (
    echo [ERROR] app.py not found in "%~dp0".
    pause
    exit /b 1
)

if not exist "%VENV_PY%" goto :create_venv
"%VENV_PY%" -c "import sys; assert sys.version_info[:2] in ((3,12),(3,13),(3,14))" >nul 2>&1
if not errorlevel 1 goto :check_deps
echo [1/3] Existing venv uses an unsupported Python version. Recreating with Python 3.12-3.14...
rmdir /s /q "%VENV_DIR%"

:create_venv

echo [1/3] Detecting uv or Python 3.12 - 3.14...
set "UV_EXE="
where uv >nul 2>&1
if not errorlevel 1 set "UV_EXE=uv"
if not defined UV_EXE if exist "%USERPROFILE%\.local\bin\uv.exe" set "UV_EXE=%USERPROFILE%\.local\bin\uv.exe"

if not defined UV_EXE (
    echo [1/3] uv not found; installing uv...
    where winget >nul 2>&1
    if not errorlevel 1 (
        winget install --id astral-sh.uv -e --silent --accept-package-agreements --accept-source-agreements >nul 2>&1
    )
    where uv >nul 2>&1
    if not errorlevel 1 set "UV_EXE=uv"
    if not defined UV_EXE if exist "%USERPROFILE%\.local\bin\uv.exe" set "UV_EXE=%USERPROFILE%\.local\bin\uv.exe"
)

if not defined UV_EXE (
    powershell -NoProfile -ExecutionPolicy ByPass -Command "irm https://astral.sh/uv/install.ps1 | iex" >nul 2>&1
    if exist "%USERPROFILE%\.local\bin\uv.exe" set "UV_EXE=%USERPROFILE%\.local\bin\uv.exe"
)

if defined UV_EXE (
    echo [2/3] Creating virtual environment using uv ^(Python 3.14^) in "%VENV_DIR%"...
    "%UV_EXE%" venv --python 3.14 "%VENV_DIR%"
    if not errorlevel 1 goto :check_deps
    echo [WARN] uv venv creation failed, falling back to system Python...
)

set "SYS_PY="
where py >nul 2>&1
if not errorlevel 1 (
    for %%V in (3.14 3.13 3.12) do (
        if not defined SYS_PY (
            py -%%V -c "import sys; assert sys.version_info[:2] == tuple(map(int, '%%V'.split('.')))" >nul 2>&1
            if not errorlevel 1 set "SYS_PY=py -%%V"
        )
    )
)
if not defined SYS_PY (
    where python >nul 2>&1
    if not errorlevel 1 (
        python -c "import sys; assert sys.version_info[:2] in ((3,12),(3,13),(3,14))" >nul 2>&1
        if not errorlevel 1 set "SYS_PY=python"
    )
)
if not defined SYS_PY (
    echo [ERROR] Python 3.12, 3.13, or 3.14 is required ^(Python 3.15+ is not yet supported by pillow/pyarrow/rpds-py^).
    echo Please install Python 3.12, 3.13, or 3.14 and try again.
    pause
    exit /b 1
)

echo [2/3] Creating virtual environment using %SYS_PY% in "%VENV_DIR%"...
%SYS_PY% -m venv "%VENV_DIR%"
if errorlevel 1 (
    echo [ERROR] Failed to create virtual environment.
    pause
    exit /b 1
)

:check_deps
if not exist "%REQ_FILE%" (
    echo [ERROR] requirements.txt not found at "%REQ_FILE%".
    pause
    exit /b 1
)

for %%A in ("%REQ_FILE%") do set "REQ_STAMP=%%~zA_%%~tA"
if not exist "%STAMP_FILE%" goto :install_deps
set /p SAVED_STAMP=<"%STAMP_FILE%"
if "%SAVED_STAMP%"=="%REQ_STAMP%" goto :launch

:install_deps
echo [2/3] Installing dependencies from requirements.txt...
if not defined UV_EXE (
    where uv >nul 2>&1
    if not errorlevel 1 set "UV_EXE=uv"
    if not defined UV_EXE if exist "%USERPROFILE%\.local\bin\uv.exe" set "UV_EXE=%USERPROFILE%\.local\bin\uv.exe"
)
if defined UV_EXE (
    "%UV_EXE%" pip install --python "%VENV_PY%" -r "%REQ_FILE%"
) else (
    "%VENV_PY%" -m pip install --disable-pip-version-check -r "%REQ_FILE%"
)
if errorlevel 1 (
    echo [ERROR] Failed to install dependencies from requirements.txt.
    pause
    exit /b 1
)
>"%STAMP_FILE%" echo %REQ_STAMP%

:launch
echo [3/3] Starting Firewall Config Reader on http://localhost:8501 ...
"%VENV_PY%" -m streamlit run "%~dp0app.py" --server.address localhost --server.port 8501 --server.headless false
if errorlevel 1 (
    echo [ERROR] Streamlit exited with an error.
    pause
    exit /b 1
)
endlocal

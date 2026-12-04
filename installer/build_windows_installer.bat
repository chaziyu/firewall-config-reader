@echo off
setlocal EnableExtensions

for %%I in ("%~dp0..") do set "REPO_ROOT=%%~fI"
if not defined PY_VER set "PY_VER=3.12.10"
for /f "tokens=1,2 delims=." %%A in ("%PY_VER%") do set "PY_MM=%%A%%B"

set "BUILD_DIR=%REPO_ROOT%\build\windows_embed"
set "PY_DIR=%BUILD_DIR%\python"
set "APP_DIR=%BUILD_DIR%\app"
set "CACHE_DIR=%REPO_ROOT%\build\cache"
set "DIST_DIR=%REPO_ROOT%\dist"

set "EMBED_ZIP=python-%PY_VER%-embed-amd64.zip"
set "EMBED_URL=https://www.python.org/ftp/python/%PY_VER%/%EMBED_ZIP%"
set "GET_PIP_URL=https://bootstrap.pypa.io/get-pip.py"

echo [1/6] Preparing build directories...
if exist "%BUILD_DIR%" rmdir /s /q "%BUILD_DIR%"
mkdir "%PY_DIR%" "%APP_DIR%" "%CACHE_DIR%" "%DIST_DIR%" 2>nul

echo [2/6] Downloading Windows Embeddable Python %PY_VER%...
if not exist "%CACHE_DIR%\%EMBED_ZIP%" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-WebRequest -UseBasicParsing -Uri '%EMBED_URL%' -OutFile '%CACHE_DIR%\%EMBED_ZIP%'"
    if errorlevel 1 (
        echo [ERROR] Failed to download %EMBED_URL%
        exit /b 1
    )
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "Expand-Archive -Force -Path '%CACHE_DIR%\%EMBED_ZIP%' -DestinationPath '%PY_DIR%'"
if errorlevel 1 (
    echo [ERROR] Failed to extract %EMBED_ZIP%
    exit /b 1
)

echo [3/6] Configuring python%PY_MM%._pth for site-packages and app directory...
set "PTH_FILE=%PY_DIR%\python%PY_MM%._pth"
if not exist "%PTH_FILE%" (
    echo [ERROR] Expected %PTH_FILE% not found.
    exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "$c = Get-Content '%PTH_FILE%'; $c = $c -replace '^#\s*import site','import site'; if ($c -notcontains '..\app') { $c = @('..\app') + $c }; Set-Content -Path '%PTH_FILE%' -Value $c -Encoding ASCII"
if errorlevel 1 exit /b 1

echo [4/6] Bootstrapping pip and installing requirements.txt...
if not exist "%CACHE_DIR%\get-pip.py" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-WebRequest -UseBasicParsing -Uri '%GET_PIP_URL%' -OutFile '%CACHE_DIR%\get-pip.py'"
    if errorlevel 1 (
        echo [ERROR] Failed to download get-pip.py
        exit /b 1
    )
)
"%PY_DIR%\python.exe" "%CACHE_DIR%\get-pip.py" --no-warn-script-location
if errorlevel 1 exit /b 1

"%PY_DIR%\python.exe" -m pip install --no-warn-script-location -r "%REPO_ROOT%\requirements.txt"
if errorlevel 1 (
    echo [ERROR] Failed to install requirements.txt into embedded Python.
    exit /b 1
)

echo [5/6] Copying application files into %APP_DIR%...
copy /y "%REPO_ROOT%\app.py" "%APP_DIR%\" >nul
copy /y "%REPO_ROOT%\windows_desktop_launcher.py" "%APP_DIR%\" >nul
if exist "%REPO_ROOT%\desktop_updates.py" copy /y "%REPO_ROOT%\desktop_updates.py" "%APP_DIR%\" >nul
if exist "%REPO_ROOT%\build_version.txt" copy /y "%REPO_ROOT%\build_version.txt" "%APP_DIR%\" >nul
copy /y "%REPO_ROOT%\installer\LaunchFirewallConfigReader.bat" "%BUILD_DIR%\" >nul

for %%D in (.streamlit assets parsers tsf utils views) do (
    if exist "%REPO_ROOT%\%%D" (
        robocopy "%REPO_ROOT%\%%D" "%APP_DIR%\%%D" /E /XD __pycache__ .pytest_cache /NFL /NDL /NJH /NJS >nul
        if errorlevel 8 (
            echo [ERROR] Failed to copy directory %%D
            exit /b 1
        )
    )
)

echo Verifying embedded imports...
"%PY_DIR%\python.exe" -c "import streamlit, pandas, pyarrow, openpyxl, docx, reportlab, utils.user_settings"
if errorlevel 1 (
    echo [ERROR] Embedded Python import verification failed.
    exit /b 1
)

echo [6/6] Building Inno Setup installer...
set "ISCC_EXE="
for %%P in (
    "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
    "%ProgramFiles%\Inno Setup 6\ISCC.exe"
    "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
) do (
    if not defined ISCC_EXE if exist %%P set "ISCC_EXE=%%~P"
)
if not defined ISCC_EXE (
    where ISCC.exe >nul 2>&1
    if not errorlevel 1 set "ISCC_EXE=ISCC.exe"
)

if defined ISCC_EXE (
    "%ISCC_EXE%" "%REPO_ROOT%\installer\FirewallConfigReader.iss"
    if errorlevel 1 (
        echo [ERROR] Inno Setup compilation failed.
        exit /b 1
    )
    echo [DONE] Installer created in "%DIST_DIR%\FirewallConfigReader-Setup.exe"
) else (
    echo [INFO] Portable embedded bundle built at "%BUILD_DIR%".
    echo [INFO] Inno Setup 6 ^(ISCC.exe^) was not found; install Inno Setup 6 and run:
    echo        ISCC.exe "%REPO_ROOT%\installer\FirewallConfigReader.iss"
)
endlocal

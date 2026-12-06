@echo off
setlocal EnableExtensions

for %%I in ("%~dp0..") do set "REPO_ROOT=%%~fI"
set "INSTALLER_DIR=%~dp0"
if "%INSTALLER_DIR:~-1%"=="\" set "INSTALLER_DIR=%INSTALLER_DIR:~0,-1%"
set "BUILD_DIR=%INSTALLER_DIR%\_build"
set "ONEDIR_DIST=%BUILD_DIR%\onedir"
set "ONEDIR_WORK=%BUILD_DIR%\work"

echo [1/3] Preparing build directories and Python environment...
if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"

set "PY_EXE=%REPO_ROOT%\venv\Scripts\python.exe"
if not exist "%PY_EXE%" set "PY_EXE=python"

"%PY_EXE%" -c "import PyInstaller, webview" >nul 2>&1
if errorlevel 1 (
    echo Build dependencies missing in %PY_EXE%; installing requirements-build.txt...
    where uv >nul 2>&1
    if not errorlevel 1 (
        uv pip install --python "%PY_EXE%" -r "%REPO_ROOT%\requirements-build.txt"
    ) else (
        "%PY_EXE%" -m pip install -r "%REPO_ROOT%\requirements-build.txt"
    )
    if errorlevel 1 (
        echo [ERROR] Failed to install build dependencies from requirements-build.txt.
        exit /b 1
    )
)

set "PYINSTALLER_ARGS=--noconfirm --windowed --name FirewallConfigReader --icon "%REPO_ROOT%\assets\app_icon.ico" --paths "%INSTALLER_DIR%" --hidden-import desktop_updates --collect-all streamlit --recursive-copy-metadata streamlit --collect-all uvicorn --collect-all starlette --collect-all anyio --collect-all websockets --collect-all httptools --collect-data altair --collect-all openpyxl --collect-all reportlab --collect-all docx --collect-all parsers --collect-all tsf --collect-all utils --collect-all views --collect-all webview --collect-all pythonnet --collect-all clr_loader --exclude-module pandas.tests --exclude-module pyarrow.tests --exclude-module pytest --exclude-module pydeck --exclude-module matplotlib --exclude-module scipy --exclude-module IPython --add-data "%REPO_ROOT%\app.py;." --add-data "%REPO_ROOT%\parsers;parsers" --add-data "%REPO_ROOT%\tsf;tsf" --add-data "%REPO_ROOT%\utils;utils" --add-data "%REPO_ROOT%\views;views" --add-data "%REPO_ROOT%\assets;assets" --add-data "%REPO_ROOT%\.streamlit;.streamlit""
if exist "%REPO_ROOT%\build_version.txt" set "PYINSTALLER_ARGS=%PYINSTALLER_ARGS% --add-data "%REPO_ROOT%\build_version.txt;.""

pushd "%REPO_ROOT%"

echo [2/3] Building PyInstaller --onedir bundle...
"%PY_EXE%" -m PyInstaller %PYINSTALLER_ARGS% --onedir --specpath "%BUILD_DIR%" --distpath "%ONEDIR_DIST%" --workpath "%ONEDIR_WORK%" installer\windows_desktop_launcher.py
if errorlevel 1 (
    popd
    echo [ERROR] PyInstaller --onedir build failed.
    exit /b 1
)

echo [3/3] Compiling Inno Setup installer directly...
call :find_iscc
if defined ISCC_EXE goto :run_iscc

where winget.exe >nul 2>&1
if errorlevel 1 goto :missing_iscc

echo Inno Setup 6 ^(ISCC.exe^) not found; installing silently via winget...
winget install --id JRSoftware.InnoSetup -e --silent --accept-package-agreements --accept-source-agreements
call :find_iscc
if defined ISCC_EXE goto :run_iscc

:missing_iscc
popd
echo [ERROR] Inno Setup 6 ^(ISCC.exe^) not found and could not be installed automatically.
echo         Install Inno Setup 6 ^(https://jrsoftware.org/isdl.php^) and re-run this script.
exit /b 1

:run_iscc
echo Using Inno Setup compiler: "%ISCC_EXE%"
"%ISCC_EXE%" "%REPO_ROOT%\installer\FirewallConfigReader.iss"
if errorlevel 1 (
    popd
    echo [ERROR] Inno Setup compilation failed.
    exit /b 1
)
echo [DONE] Installer created at "%INSTALLER_DIR%\FirewallConfigReader-Setup.exe"

popd
endlocal
exit /b 0

:find_iscc
set "ISCC_EXE="
for %%P in (
    "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
    "%ProgramFiles%\Inno Setup 6\ISCC.exe"
    "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
) do (
    if not defined ISCC_EXE if exist "%%~P" set "ISCC_EXE=%%~P"
)
if defined ISCC_EXE exit /b 0

for /f "delims=" %%W in ('where ISCC.exe 2^>nul') do (
    if not defined ISCC_EXE set "ISCC_EXE=%%~fW"
)
if defined ISCC_EXE exit /b 0

for %%R in (
    "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Inno Setup 6_is1"
    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Inno Setup 6_is1"
    "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Inno Setup 6_is1"
) do (
    if not defined ISCC_EXE (
        for /f "tokens=2,*" %%A in ('reg query "%%~R" /v InstallLocation 2^>nul ^| find /I "InstallLocation"') do (
            if exist "%%~B\ISCC.exe" set "ISCC_EXE=%%~B\ISCC.exe"
        )
    )
)
exit /b 0

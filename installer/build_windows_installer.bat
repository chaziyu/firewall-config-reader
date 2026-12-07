@echo off
setlocal EnableExtensions

for %%I in ("%~dp0..") do set "REPO_ROOT=%%~fI"
set "INSTALLER_DIR=%~dp0"
if "%INSTALLER_DIR:~-1%"=="\" set "INSTALLER_DIR=%INSTALLER_DIR:~0,-1%"
set "BUILD_DIR=%INSTALLER_DIR%\_build"
set "SERVER_DIST=%BUILD_DIR%\server_dist"
set "ONEDIR_DIST=%BUILD_DIR%\onedir"
set "APP_STAGE=%ONEDIR_DIST%\FirewallConfigReader"
set "ONEDIR_WORK=%BUILD_DIR%\work"

set "VENV_DIR=%REPO_ROOT%\venv"
set "PY_EXE=%VENV_DIR%\Scripts\python.exe"
set "REQ_FILE=%REPO_ROOT%\requirements.txt"
set "BUILD_REQ_FILE=%REPO_ROOT%\requirements-build.txt"
set "STAMP_FILE=%VENV_DIR%\.deps_installed"
set "BUILD_STAMP_FILE=%VENV_DIR%\.build_deps_installed"

echo [1/4] Preparing build directories and Python environment...
if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"

if not exist "%PY_EXE%" goto :create_venv
"%PY_EXE%" -c "import sys; assert sys.version_info[:2] in ((3,12),(3,13),(3,14))" >nul 2>&1
if not errorlevel 1 goto :check_deps
echo Existing venv uses an unsupported Python version. Recreating with Python 3.12-3.14...
rmdir /s /q "%VENV_DIR%"

:create_venv
echo Detecting uv or Python 3.12 - 3.14...
call :find_uv
if not defined UV_EXE (
    echo uv not found; installing uv...
    where winget >nul 2>&1
    if not errorlevel 1 (
        winget install --id astral-sh.uv -e --silent --accept-package-agreements --accept-source-agreements >nul 2>&1
    )
    call :find_uv
)
if not defined UV_EXE (
    powershell -NoProfile -ExecutionPolicy ByPass -Command "irm https://astral.sh/uv/install.ps1 | iex" >nul 2>&1
    call :find_uv
)

if defined UV_EXE (
    echo Creating virtual environment using uv ^(Python 3.14^) in "%VENV_DIR%"...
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
    echo [ERROR] Python 3.12, 3.13, or 3.14 is required.
    exit /b 1
)

echo Creating virtual environment using %SYS_PY% in "%VENV_DIR%"...
%SYS_PY% -m venv "%VENV_DIR%"
if errorlevel 1 (
    echo [ERROR] Failed to create virtual environment.
    exit /b 1
)

:check_deps
if not exist "%REQ_FILE%" (
    echo [ERROR] requirements.txt not found at "%REQ_FILE%".
    exit /b 1
)
for %%A in ("%REQ_FILE%") do set "REQ_STAMP=%%~zA_%%~tA"
set "SAVED_STAMP="
if exist "%STAMP_FILE%" set /p SAVED_STAMP=<"%STAMP_FILE%"
if "%SAVED_STAMP%"=="%REQ_STAMP%" goto :check_build_deps

echo Installing runtime dependencies from requirements.txt...
call :install_req "%REQ_FILE%"
if errorlevel 1 (
    echo [ERROR] Failed to install dependencies from requirements.txt.
    exit /b 1
)
>"%STAMP_FILE%" echo %REQ_STAMP%

:check_build_deps
if not exist "%BUILD_REQ_FILE%" (
    echo [ERROR] requirements-build.txt not found at "%BUILD_REQ_FILE%".
    exit /b 1
)
for %%A in ("%BUILD_REQ_FILE%") do set "BUILD_STAMP=%%~zA_%%~tA"
set "SAVED_BUILD_STAMP="
if exist "%BUILD_STAMP_FILE%" set /p SAVED_BUILD_STAMP=<"%BUILD_STAMP_FILE%"
if "%SAVED_BUILD_STAMP%"=="%BUILD_STAMP%" (
    "%PY_EXE%" -c "import PyInstaller, webview" >nul 2>&1
    if not errorlevel 1 goto :build_pyinstaller
)

echo Installing build dependencies from requirements-build.txt...
call :install_req "%BUILD_REQ_FILE%"
if errorlevel 1 (
    echo [ERROR] Failed to install build dependencies from requirements-build.txt.
    exit /b 1
)
>"%BUILD_STAMP_FILE%" echo %BUILD_STAMP%

:build_pyinstaller
set "PYINSTALLER_ARGS=--noconfirm --windowed --noupx --optimize 1 --name fcr_server --icon "%REPO_ROOT%\assets\app_icon.ico" --paths "%INSTALLER_DIR%" --hidden-import desktop_updates --collect-all streamlit --recursive-copy-metadata streamlit --collect-all uvicorn --collect-all starlette --collect-all anyio --collect-all websockets --collect-all httptools --collect-data altair --collect-all openpyxl --collect-all reportlab --collect-all docx --exclude-module setuptools --exclude-module pkg_resources --exclude-module _distutils_hack --exclude-module cryptography --exclude-module git --exclude-module gitdb --exclude-module smmap --exclude-module watchdog --exclude-module webview --exclude-module pythonnet --exclude-module clr_loader --exclude-module pandas.tests --exclude-module pyarrow.tests --exclude-module pyarrow.flight --exclude-module pyarrow.dataset --exclude-module pyarrow.parquet --exclude-module pyarrow.substrait --exclude-module pyarrow.acero --exclude-module pyarrow.orc --exclude-module pyarrow.gandiva --exclude-module pyarrow.cuda --exclude-module pytest --exclude-module test --exclude-module pydeck --exclude-module matplotlib --exclude-module scipy --exclude-module IPython --exclude-module tkinter --exclude-module unittest --add-data "%REPO_ROOT%\app.py;." --add-data "%REPO_ROOT%\parsers;parsers" --add-data "%REPO_ROOT%\tsf;tsf" --add-data "%REPO_ROOT%\utils;utils" --add-data "%REPO_ROOT%\views;views" --add-data "%REPO_ROOT%\assets;assets" --add-data "%REPO_ROOT%\.streamlit;.streamlit""
if exist "%REPO_ROOT%\build_version.txt" set "PYINSTALLER_ARGS=%PYINSTALLER_ARGS% --add-data "%REPO_ROOT%\build_version.txt;.""

pushd "%REPO_ROOT%"

echo [2/4] Building slim PyInstaller --onedir backend (fcr_server)...
"%PY_EXE%" -m PyInstaller %PYINSTALLER_ARGS% --onedir --specpath "%BUILD_DIR%" --distpath "%SERVER_DIST%" --workpath "%ONEDIR_WORK%" installer\server_entry.py
if errorlevel 1 (
    popd
    echo [ERROR] PyInstaller --onedir build failed.
    exit /b 1
)

if exist "%APP_STAGE%" rmdir /S /Q "%APP_STAGE%"
mkdir "%APP_STAGE%"
xcopy /E /I /Y /Q "%SERVER_DIST%\fcr_server\*" "%APP_STAGE%\" >nul
if errorlevel 1 (
    popd
    echo [ERROR] Failed to stage fcr_server into "%APP_STAGE%".
    exit /b 1
)

del /S /Q "%APP_STAGE%\_internal\*.h" "%APP_STAGE%\_internal\*.lib" "%APP_STAGE%\_internal\*.pyx" >nul 2>&1
for %%F in (arrow_flight.dll parquet.dll arrow_substrait.dll arrow_dataset.dll arrow_acero.dll arrow_gandiva.dll arrow_orc.dll _flight*.pyd _dataset*.pyd _parquet*.pyd _substrait*.pyd _acero*.pyd _orc*.pyd _gandiva*.pyd) do (
    if exist "%APP_STAGE%\_internal\pyarrow\%%F" del /F /Q "%APP_STAGE%\_internal\pyarrow\%%F" >nul 2>&1
)

"%PY_EXE%" -c "import pathlib, shutil, webview; src = pathlib.Path(webview.__file__).parent / 'lib' / 'runtimes' / 'win-x64' / 'native' / 'WebView2Loader.dll'; shutil.copy2(src, r'%APP_STAGE%\WebView2Loader.dll')"
if errorlevel 1 (
    popd
    echo [ERROR] Failed to copy WebView2Loader.dll into "%APP_STAGE%".
    exit /b 1
)

echo [3/4] Compiling native Win32/WebView2 launcher (FirewallConfigReader.exe)...
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
set "VS_PATH="
if exist "%VSWHERE%" (
    for /f "usebackq delims=" %%P in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        set "VS_PATH=%%P"
    )
)
if not defined VS_PATH (
    popd
    echo [ERROR] Visual Studio C++ Build Tools ^(x64^) not found via vswhere.exe.
    exit /b 1
)

call "%VS_PATH%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (
    popd
    echo [ERROR] Failed to initialize MSVC x64 build environment.
    exit /b 1
)

rc.exe /nologo /fo "%BUILD_DIR%\launcher.res" "%INSTALLER_DIR%\native\launcher.rc"
if errorlevel 1 (
    popd
    echo [ERROR] Resource compiler ^(rc.exe^) failed.
    exit /b 1
)

cl.exe /nologo /O2 /MT /std:c++17 /EHsc /W3 /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN "%INSTALLER_DIR%\native\launcher.cpp" "%BUILD_DIR%\launcher.res" /Fe:"%APP_STAGE%\FirewallConfigReader.exe" /Fo:"%BUILD_DIR%\launcher.obj" /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib ole32.lib shell32.lib ws2_32.lib shlwapi.lib comdlg32.lib
if errorlevel 1 (
    popd
    echo [ERROR] C++ compilation ^(cl.exe^) failed.
    exit /b 1
)

echo [4/4] Compiling Inno Setup installer directly...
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

:find_uv
set "UV_EXE="
where uv >nul 2>&1
if not errorlevel 1 set "UV_EXE=uv"
if not defined UV_EXE if exist "%USERPROFILE%\.local\bin\uv.exe" set "UV_EXE=%USERPROFILE%\.local\bin\uv.exe"
exit /b 0

:install_req
if not defined UV_EXE call :find_uv
if defined UV_EXE (
    "%UV_EXE%" pip install --python "%PY_EXE%" -r "%~1"
    exit /b %ERRORLEVEL%
)
"%PY_EXE%" -m pip install --disable-pip-version-check -r "%~1"
exit /b %ERRORLEVEL%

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

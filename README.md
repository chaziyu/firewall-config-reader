# Firewall Config Reader

Inspect firewall backups and Technical Support Files (TSF).

**Website:** https://firewall-config-reader-baddpudjaiwt78uvzos5ab.streamlit.app/

> Use authorized, sanitized configuration files and TSF archives only.

---

## Core Functions

- **FortiGate Config Reader (`.conf` / `.txt`)**
  Inspect Overview, Interfaces, Network, Policies, Objects & Security, VPN & Remote Access, Users & Auth, and System & Logging.
- **Palo Alto Networks Config Reader (`.xml`)**
  Inspect Overview, Interfaces, Network, Policies, Objects & Security, VPN & Remote Access, Users & Auth, and System & Logging.
- **Palo Alto Technical Support File (TSF) Analyzer (`.zip` / `.tar` / `.tgz` / `.tar.gz`)**
  Use File Explorer, Smart Search, Health Check, Log Analyzer, and Evidence & TAC Bundle to inspect full-size logs, search diagnostic evidence, and export Excel / Word / PDF reports.
- **Additional Tools**
  - Config comparison and readable log viewer.

---

## Windows `.bat` Files & Packaging

| File | Purpose | Requires System Python? |
| :--- | :--- | :--- |
| `run_local.bat` | Run directly from this repository in a local `venv` | Yes (Python 3.12–3.14) |
| `installer\build_windows_installer.bat` | Build PyInstaller `--onedir` desktop app and Inno Setup installer (`FirewallConfigReader-Setup.exe`) | Yes (during build only; end-user app is standalone) |

### 1. `run_local.bat` (Run from source)
Best for local development or running directly from a cloned repo.
1. Ensure **Python 3.12, 3.13, or 3.14** is installed.
2. Double-click `run_local.bat` (or run `run_local.bat` in Command Prompt).
3. On first run, it creates `venv\`, installs `requirements.txt`, and opens the app at `http://localhost:8501`.
4. Close the console window to stop the server.

### 2. `installer\build_windows_installer.bat` (Build Windows `--onedir` desktop app & installer)
Packages the app with **PyInstaller (`--onedir`)**, **pywebview (WebView2)**, and **Inno Setup 6** so end users get a native-pinning Windows desktop window (with custom `F/` icon and `Ctrl + Scroll` zoom) without needing Python installed:
1. Run `installer\build_windows_installer.bat` from the repository root (uses `venv\Scripts\python.exe` if present, installing `requirements-build.txt` automatically if PyInstaller or `pywebview` is missing).
2. **PyInstaller `--onedir` bundle:** Outputs `build\pyinstaller_onedir\FirewallConfigReader\FirewallConfigReader.exe` for fast startup with no temp extraction on launch.
3. **Inno Setup installer (`dist\FirewallConfigReader-Setup.exe`):** Compiles `installer\FirewallConfigReader.iss` into a standalone Windows installer (auto-installing Inno Setup 6 via `winget` if needed).

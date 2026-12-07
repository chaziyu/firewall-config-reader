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
| `run_local.bat` | Run locally in a dedicated `venv\` (auto-installs `uv` if missing) | No |
| `installer\build_windows_installer.bat` | Build the standalone Windows installer (`installer\FirewallConfigReader-Setup.exe`) | Uses `venv\` or system Python (during build only) |

### 1. `run_local.bat` (Run from source)
Best for local development or running directly from a cloned repo.
1. Double-click `run_local.bat` (or run it in Command Prompt).
2. On first run, it uses `uv` (auto-installing `uv` via `winget` or the official Astral installer if missing) to download a dedicated Python 3.14 environment into `venv\` and install `requirements.txt`, then opens `http://localhost:8501`.
3. Close the console window to stop the server.

### 2. `installer\build_windows_installer.bat` (Build Windows installer)
Packages the app with a **native C++ WebView2 launcher** (`installer\native\launcher.cpp`), **PyInstaller (`--onedir`)**, and **Inno Setup 6** into a standalone Windows installer (no Python required for end users):
- Run `installer\build_windows_installer.bat` from the repository root; it reuses `venv\Scripts\python.exe` (installing `requirements-build.txt` via `uv` or `pip` if needed), stages the PyInstaller bundle in `installer\_build\`, and outputs `installer\FirewallConfigReader-Setup.exe` (auto-installing Inno Setup 6 via `winget` if missing).

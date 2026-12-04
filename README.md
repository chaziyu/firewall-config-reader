# Firewall Config Reader

Read-only cybersecurity workbench for inspecting firewall backups and Technical Support Files (TSF) locally or in the browser.

**Live Streamlit App:** https://firewall-config-reader-baddpudjaiwt78uvzos5ab.streamlit.app/

> Use authorized, sanitized configuration files and TSF archives only.

---

## Core Functions

- **FortiGate Config Reader (`.conf` / `.txt`)**
  Inspect Summary, Interfaces, Network, Policy & Objects, Security, VPN, User & Auth, WiFi & Switch, System, and Log & Report sections.
- **Palo Alto Networks Config Reader (`.xml`)**
  Inspect Dashboard, Policies, Objects, Network, and Device settings.
- **Palo Alto Technical Support File (TSF) Analyzer (`.zip` / `.tar` / `.tgz` / `.tar.gz`)**
  Extract and explore TSF archives, search diagnostic files, run health checks, trace connection/log evidence, and export Excel / Word / PDF reports.
- **Additional Tools**
  - Config comparison and readable log viewer.
  - Light / Dark theme toggle (persisted across desktop launches).

---

## Windows `.bat` Files & Usage

| File | Purpose | Requires System Python? |
| :--- | :--- | :--- |
| `run_local.bat` | Run directly from this repository in a local `venv` | Yes (Python 3.12–3.14) |
| `installer\build_windows_installer.bat` | Build standalone embedded-Python bundle & Inno Setup `.exe` installer | No (downloads embeddable Python) |
| `installer\LaunchFirewallConfigReader.bat` | Launch the standalone embedded-Python desktop app (with splash, update check & saved preferences) | No (uses bundled Python) |

### 1. `run_local.bat` (Run from source)
Best for local development or running directly from a cloned repo.
1. Ensure **Python 3.12, 3.13, or 3.14** is installed.
2. Double-click `run_local.bat` (or run `run_local.bat` in Command Prompt).
3. On first run, it creates `venv\`, installs `requirements.txt`, and opens the app at `http://localhost:8501`.
4. Close the console window to stop the server.

### 2. `installer\build_windows_installer.bat` (Build standalone Windows `.exe` installer)
Packages the app with **Windows Embeddable Python** so end users do **not** need Python installed.
1. Run `installer\build_windows_installer.bat` from the repository root (internet required during build).
2. It downloads Windows Embeddable Python (`3.12.10` by default; override with `set PY_VER=3.12.10`), installs `requirements.txt`, and builds the portable app in `build\windows_embed\`.
3. If **Inno Setup 6** (`ISCC.exe`) is installed, it also compiles `dist\FirewallConfigReader-Setup.exe`.

### 3. `installer\LaunchFirewallConfigReader.bat` (Launch standalone desktop app)
Used inside `build\windows_embed\` (copied automatically by `build_windows_installer.bat`) to start `windows_desktop_launcher.py`.
- **Normal launch:** Double-click `LaunchFirewallConfigReader.bat` (or use the installed Start Menu / Desktop shortcut). Shows a centered native Windows splash window while starting Streamlit, checks for new releases in the background via `desktop_updates.py`, and opens a centered app window that remembers your last window size, Light/Dark theme, and last upload folder.
- **Debug console:** Run `LaunchFirewallConfigReader.bat --debug` to keep a console window open and view startup logs/errors.

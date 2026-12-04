"""User-approved updates from tested GitHub releases; local fallback."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
import hashlib
import uuid

ROOT = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "FirewallConfigReader"
API = "https://api.github.com/repos/udin321/firewall-config-reader/releases/latest"

def fetch(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "FirewallConfigReader"}), timeout=15)

def main():
    print('Python runtime:', sys.version.split()[0])
    ROOT.mkdir(parents=True, exist_ok=True)
    pointer = ROOT / "current.txt"
    current = pointer.read_text().strip() if pointer.exists() else ""
    try:
        with fetch(API) as response:
            release = json.load(response)
        tag = release["tag_name"]
        if not tag.startswith("windows-") or not tag[8:].isalnum():
            raise ValueError("Unexpected release tag")
        if tag != current.split("x", 1)[0]:
            print("Available release:", tag)
            if input("Download and install this release? [y/N] ").strip().lower() == "y":
                asset = next(a for a in release["assets"] if a["name"] == "FirewallConfigReader-app.zip")
                digest = asset.get("digest", "")
                if not digest.startswith("sha256:"):
                    raise ValueError("Release asset has no SHA-256 digest")
                with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
                    archive = Path(tmp) / "app.zip"
                    with fetch(asset["browser_download_url"]) as response:
                        data = response.read(100 * 1024 * 1024 + 1)
                    if len(data) > 100 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != digest[7:]:
                        raise ValueError("Release integrity check failed")
                    archive.write_bytes(data)
                    target = ROOT / (tag + "x" + uuid.uuid4().hex)
                    target.mkdir(exist_ok=False)
                    with zipfile.ZipFile(archive) as z:
                        for member in z.infolist():
                            if not (target / member.filename).resolve().is_relative_to(target.resolve()):
                                raise ValueError("Invalid archive path")
                        z.extractall(target)
                    subprocess.run([sys.executable, "-m", "venv", str(target / "venv")], check=True)
                    python = target / "venv" / "Scripts" / "python.exe"
                    subprocess.run([str(python), "-m", "pip", "install", "-r", str(target / "requirements.txt")], check=True)
                    subprocess.run([str(python), "-m", "pip", "check"], check=True)
                    subprocess.run([str(python), "-c", "import streamlit, pandas, pyarrow, openpyxl, docx, reportlab"], check=True)
                    subprocess.run([str(python), "-m", "compileall", "-q", str(target / "app.py"), str(target / "views"), str(target / "parsers"), str(target / "tsf")], check=True)
                    pending = ROOT / "current.tmp"
                    pending.write_text(target.name)
                    pending.replace(pointer)
                    current = target.name
    except Exception as exc:
        print("Update unavailable:", exc)
    if not current or not current.startswith("windows-") or not current[8:].isalnum():
        print("No installed version. Connect to the internet and approve the first installation.")
        return 1
    target = ROOT / current
    return subprocess.call([str(target / "venv" / "Scripts" / "python.exe"), "-m", "streamlit", "run", str(target / "app.py"), "--server.address=127.0.0.1", "--server.port=8501", "--browser.gatherUsageStats=false"], cwd=target)

if __name__ == "__main__":
    sys.exit(main())

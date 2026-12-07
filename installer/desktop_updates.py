"""Offer official releases without silently executing downloaded binaries."""
import json
import os
import shutil
import sys
import tempfile
import urllib.request
import webbrowser
from pathlib import Path

API = "https://api.github.com/repos/chaziyu/firewall-config-reader/releases/latest"
RELEASES = "https://github.com/chaziyu/firewall-config-reader/releases/latest"
_INSTALLER_ASSET = "FirewallConfigReader-Setup.exe"
_PORTABLE_ASSET = "FirewallConfigReader.exe"


def get_latest_release_info(root: Path) -> tuple[str, str] | None:
    """Return (tag, download_url) if a newer packaged GitHub release is available, else None."""
    try:
        version_file = root / "build_version.txt"
        if not version_file.is_file():
            return None
        installed = version_file.read_text(encoding="utf-8").strip()
        request = urllib.request.Request(API, headers={"User-Agent": "FirewallConfigReader"})
        with urllib.request.urlopen(request, timeout=5) as response:
            release = json.load(response)
        tag = release.get("tag_name", "")
        if not tag.startswith("exe-") or tag == "exe-" + installed:
            return None
        assets = {
            a.get("name"): a.get("browser_download_url", "")
            for a in release.get("assets", [])
            if a.get("name")
        }
        download_url = assets.get(_INSTALLER_ASSET) or assets.get(_PORTABLE_ASSET)
        if not download_url:
            return None
        return tag, download_url
    except Exception:
        return None


def check_update_available(root: Path) -> str | None:
    """Return a newer GitHub release tag if available for a packaged build, else None."""
    info = get_latest_release_info(root)
    return info[0] if info else None


def open_releases_page() -> None:
    """Open the GitHub releases page in the user's default browser."""
    if sys.platform == "win32":
        os.startfile(RELEASES)
    else:
        webbrowser.open(RELEASES)


def download_and_launch_update(download_url: str) -> bool:
    """Download the Windows installer to temp and launch it, falling back to the releases page."""
    try:
        if not download_url.lower().endswith(".exe"):
            open_releases_page()
            return False
        dest = Path(tempfile.gettempdir()) / _INSTALLER_ASSET
        request = urllib.request.Request(download_url, headers={"User-Agent": "FirewallConfigReader"})
        with urllib.request.urlopen(request, timeout=30) as response, dest.open("wb") as out:
            shutil.copyfileobj(response, out)
        if sys.platform == "win32":
            os.startfile(str(dest))
            return True
    except Exception:
        pass
    open_releases_page()
    return False


def show_update(root: Path):
    try:
        tag = check_update_available(root)
        if not tag:
            return
        print(f"A newer Firewall Config Reader release is available: {tag} ({RELEASES})")
    except Exception as exc:
        print("Update check unavailable; continuing locally:", exc)

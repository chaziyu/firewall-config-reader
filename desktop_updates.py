"""Offer official releases without silently executing downloaded binaries."""
import json
import urllib.request
import webbrowser
from pathlib import Path

API = "https://api.github.com/repos/udin321/firewall-config-reader/releases/latest"
RELEASES = "https://github.com/udin321/firewall-config-reader/releases/latest"

def check_update_available(root: Path) -> str | None:
    """Return a newer GitHub release tag if available for a packaged build, else None."""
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
        if not any(a.get("name") == "FirewallConfigReader.exe" for a in release.get("assets", [])):
            return None
        return tag
    except Exception:
        return None


def show_update(root: Path):
    try:
        tag = check_update_available(root)
        if not tag:
            return
        print("A newer Firewall Config Reader release is available:", tag)
        if input("Open official download page? [y/N] ").strip().lower() == "y":
            webbrowser.open(RELEASES)
    except Exception as exc:
        print("Update check unavailable; continuing locally:", exc)

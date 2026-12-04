"""Offer official releases without silently executing downloaded binaries."""
import json
import urllib.request
import webbrowser
from pathlib import Path

API = "https://api.github.com/repos/udin321/firewall-config-reader/releases/latest"
RELEASES = "https://github.com/udin321/firewall-config-reader/releases/latest"

def show_update(root: Path):
    try:
        installed = (root / "build_version.txt").read_text().strip()
        request = urllib.request.Request(API, headers={"User-Agent": "FirewallConfigReader"})
        with urllib.request.urlopen(request, timeout=5) as response:
            release = json.load(response)
        tag = release.get("tag_name", "")
        if not tag.startswith("exe-") or tag == "exe-" + installed:
            return
        if not any(a.get("name") == "FirewallConfigReader.exe" for a in release.get("assets", [])):
            return
        print("A newer Firewall Config Reader release is available:", tag)
        if input("Open official download page? [y/N] ").strip().lower() == "y":
            webbrowser.open(RELEASES)
    except Exception as exc:
        print("Update check unavailable; continuing locally:", exc)

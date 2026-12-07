"""Persistent per-user desktop preferences for Firewall Config Reader."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

_DEFAULT_SETTINGS: dict[str, Any] = {
    "theme": None,
    "window_width": None,
    "window_height": None,
    "window_maximized": False,
    "last_upload_dir": "",
    "online_lifecycle_checks": True,
}


def get_settings_path() -> Path:
    """Return the path to the per-user settings JSON file."""
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return base / "FirewallConfigReader" / "settings.json"
    return Path.home() / ".firewall_config_reader" / "settings.json"


def load_settings() -> dict[str, Any]:
    """Load persisted settings, returning safe defaults on missing or invalid files."""
    data = dict(_DEFAULT_SETTINGS)
    path = get_settings_path()
    try:
        if not path.is_file():
            return data
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return data
        theme = raw.get("theme")
        if theme in ("dark", "light"):
            data["theme"] = theme
        for key in ("window_width", "window_height"):
            val = raw.get(key)
            if isinstance(val, int) and not isinstance(val, bool) and val > 0:
                data[key] = val
        if isinstance(raw.get("window_maximized"), bool):
            data["window_maximized"] = raw["window_maximized"]
        if isinstance(raw.get("last_upload_dir"), str):
            data["last_upload_dir"] = raw["last_upload_dir"]
        if isinstance(raw.get("online_lifecycle_checks"), bool):
            data["online_lifecycle_checks"] = raw["online_lifecycle_checks"]
    except Exception:
        pass
    return data


def save_settings(updates: dict[str, Any]) -> None:
    """Merge ``updates`` into the persisted settings file atomically."""
    if not updates:
        return
    path = get_settings_path()
    try:
        current = load_settings()
        for key, value in updates.items():
            if key in _DEFAULT_SETTINGS:
                current[key] = value
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent),
            prefix=".settings-",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(current, handle, indent=2, sort_keys=True)
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    except Exception:
        pass

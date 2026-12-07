"""Unit tests for installer.desktop_updates."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from installer import desktop_updates


class _DummyResponse:
    def __init__(self, payload: bytes) -> None:
        self._buf = io.BytesIO(payload)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestDesktopUpdates(unittest.TestCase):
    def test_uses_chaziyu_repo_urls(self) -> None:
        self.assertIn("chaziyu/firewall-config-reader", desktop_updates.API)
        self.assertIn("chaziyu/firewall-config-reader", desktop_updates.RELEASES)

    def test_get_latest_release_info_returns_tag_and_setup_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "build_version.txt").write_text("oldsha123\n", encoding="utf-8")
            release = {
                "tag_name": "exe-newsha456",
                "assets": [
                    {
                        "name": "FirewallConfigReader-Setup.exe",
                        "browser_download_url": "https://example.com/FirewallConfigReader-Setup.exe",
                    }
                ],
            }
            with patch(
                "installer.desktop_updates.urllib.request.urlopen",
                return_value=_DummyResponse(json.dumps(release).encode("utf-8")),
            ):
                info = desktop_updates.get_latest_release_info(root)
                self.assertEqual(
                    info,
                    ("exe-newsha456", "https://example.com/FirewallConfigReader-Setup.exe"),
                )
                with patch(
                    "installer.desktop_updates.urllib.request.urlopen",
                    return_value=_DummyResponse(json.dumps(release).encode("utf-8")),
                ):
                    self.assertEqual(desktop_updates.check_update_available(root), "exe-newsha456")

    def test_returns_none_when_same_version_or_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertIsNone(desktop_updates.get_latest_release_info(root))
            (root / "build_version.txt").write_text("same123", encoding="utf-8")
            release = {
                "tag_name": "exe-same123",
                "assets": [
                    {
                        "name": "FirewallConfigReader-Setup.exe",
                        "browser_download_url": "https://example.com/FirewallConfigReader-Setup.exe",
                    }
                ],
            }
            with patch(
                "installer.desktop_updates.urllib.request.urlopen",
                return_value=_DummyResponse(json.dumps(release).encode("utf-8")),
            ):
                self.assertIsNone(desktop_updates.get_latest_release_info(root))

    def test_download_and_launch_update_saves_and_starts_exe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch("installer.desktop_updates.tempfile.gettempdir", return_value=tmp),
                patch(
                    "installer.desktop_updates.urllib.request.urlopen",
                    return_value=_DummyResponse(b"MZ-fake-installer"),
                ),
                patch("installer.desktop_updates.sys.platform", "win32"),
                patch("installer.desktop_updates.os.startfile", create=True) as mock_start,
            ):
                launched = desktop_updates.download_and_launch_update(
                    "https://example.com/FirewallConfigReader-Setup.exe"
                )
                self.assertTrue(launched)
                expected = Path(tmp) / "FirewallConfigReader-Setup.exe"
                self.assertTrue(expected.is_file())
                self.assertEqual(expected.read_bytes(), b"MZ-fake-installer")
                mock_start.assert_called_once_with(str(expected))


if __name__ == "__main__":
    unittest.main()

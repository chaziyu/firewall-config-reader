"""Slim headless Streamlit server entrypoint for Firewall Config Reader."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import sys
import threading

APP_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))


def _ensure_stdio() -> None:
    """Redirect None stdio streams to devnull under PyInstaller --windowed builds."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _parse_args(argv: list[str]) -> tuple[int, str | None]:
    """Parse --port and --ready-event directly without importing argparse."""
    port = 8501
    ready_event: str | None = None
    i = 0
    n = len(argv)
    while i < n:
        arg = argv[i]
        if arg == "--port" and i + 1 < n:
            try:
                port = int(argv[i + 1])
            except ValueError:
                pass
            i += 2
            continue
        if arg.startswith("--port="):
            try:
                port = int(arg.split("=", 1)[1])
            except ValueError:
                pass
        elif arg == "--ready-event" and i + 1 < n:
            ready_event = argv[i + 1] or None
            i += 2
            continue
        elif arg.startswith("--ready-event="):
            ready_event = arg.split("=", 1)[1] or None
        i += 1
    return port, ready_event


def _signal_ready_event(name: str | None) -> None:
    """Signal a named Win32 event once the HTTP server is accepting connections."""
    if not name or os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        EVENT_MODIFY_STATE = 0x0002
        handle = kernel32.OpenEventW(EVENT_MODIFY_STATE, False, name)
        if handle:
            try:
                kernel32.SetEvent(handle)
            finally:
                kernel32.CloseHandle(handle)
    except Exception:
        pass


def _check_updates_async(root: Path) -> None:
    """Check for newer GitHub releases in the background without blocking startup."""
    if os.environ.get("FW_DESKTOP_SMOKE") == "1":
        return

    def _worker() -> None:
        try:
            from desktop_updates import (
                download_and_launch_update,
                get_latest_release_info,
            )

            info = get_latest_release_info(root)
            if not info:
                return
            tag, download_url = info
            if os.name == "nt":
                import ctypes

                MB_YESNO = 0x00000004
                MB_ICONINFORMATION = 0x00000040
                IDYES = 6
                msg = (
                    f"A newer Firewall Config Reader release ({tag}) is available.\n\n"
                    "Download and run the installer now?"
                )
                res = ctypes.windll.user32.MessageBoxW(
                    None, msg, "Firewall Config Reader", MB_YESNO | MB_ICONINFORMATION
                )
                if res == IDYES:
                    download_and_launch_update(download_url)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def _prewarm_imports_async() -> None:
    """Pre-import heavy data modules in the background after signaling readiness."""
    if os.environ.get("FW_DESKTOP_SMOKE") == "1":
        return

    def _worker() -> None:
        try:
            import pandas  # noqa: F401
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def main() -> int:
    _ensure_stdio()
    if str(APP_DIR) not in sys.path:
        sys.path.insert(0, str(APP_DIR))
    os.chdir(str(APP_DIR))

    port, ready_event = _parse_args(sys.argv[1:])
    app_py = str(APP_DIR / "app.py")

    from streamlit import config
    from streamlit.web import bootstrap
    from streamlit.web.server import Server

    config._main_script_path = app_py
    config._server_mode = "starlette-managed"

    flag_options = {
        "global.developmentMode": False,
        "server.address": "127.0.0.1",
        "server.port": port,
        "server.headless": True,
        "browser.gatherUsageStats": False,
        "server.fileWatcherType": "none",
        "server.runOnSave": False,
    }
    bootstrap.load_config_options(flag_options=flag_options)

    async def _serve() -> None:
        server = Server(app_py, is_hello=False)
        await server.start()
        _signal_ready_event(ready_event)
        _prewarm_imports_async()
        _check_updates_async(APP_DIR)
        try:
            bootstrap._set_up_signal_handler(server)
        except ValueError:
            pass
        await server.stopped

    asyncio.run(_serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

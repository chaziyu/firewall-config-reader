"""Native Windows desktop launcher for Firewall Config Reader.

Displays a DPI-aware Win32 splash window centered relative to the user's
screen work area, starts the local Streamlit server in the background, and
opens the application in a centered Edge/Chrome app window that remembers
window dimensions, maximized state, theme preference, and last upload folder.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from multiprocessing import freeze_support
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser

APP_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from utils.user_settings import get_settings_path, load_settings, save_settings

APP_TITLE = "Firewall Config Reader"
CREATE_NO_WINDOW = 0x08000000

# Win32 constants
SPI_GETWORKAREA = 0x0030
WS_POPUP = 0x80000000
WS_VISIBLE = 0x10000000
WS_EX_TOPMOST = 0x00000008
WS_EX_TOOLWINDOW = 0x00000080

WM_DESTROY = 0x0002
WM_PAINT = 0x000F
WM_CLOSE = 0x0010
WM_TIMER = 0x0113

SW_MAXIMIZE = 3
SWP_NOZORDER = 0x0004
SWP_NOACTIVATE = 0x0010

DT_CENTER = 0x00000001
DT_VCENTER = 0x00000004
DT_SINGLELINE = 0x00000020
TRANSPARENT = 1
PS_SOLID = 0

MB_OK = 0x00000000
MB_YESNO = 0x00000004
MB_ICONERROR = 0x00000010
MB_ICONINFORMATION = 0x00000040
IDYES = 6


def _rgb(r: int, g: int, b: int) -> int:
    return r | (g << 8) | (b << 16)


def enable_dpi_awareness() -> None:
    """Enable Per-Monitor v2 DPI awareness on Windows."""
    if os.name != "nt":
        return
    try:
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
        ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
        return
    except Exception:
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def set_app_user_model_id(app_id: str = "FirewallConfigReader.DesktopApp") -> None:
    """Set explicit Windows AppUserModelID so taskbar pinning binds to this EXE."""
    if os.name != "nt":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
    except Exception:
        pass


def get_work_area() -> tuple[int, int, int, int]:
    """Return primary monitor work area as (left, top, right, bottom) excluding taskbar."""
    if os.name != "nt":
        return (0, 0, 1280, 800)
    rect = wintypes.RECT()
    ok = ctypes.windll.user32.SystemParametersInfoW(
        SPI_GETWORKAREA, 0, ctypes.byref(rect), 0
    )
    if ok and rect.right > rect.left and rect.bottom > rect.top:
        return (rect.left, rect.top, rect.right, rect.bottom)
    w = ctypes.windll.user32.GetSystemMetrics(0) or 1280
    h = ctypes.windll.user32.GetSystemMetrics(1) or 800
    return (0, 0, w, h)


def compute_centered_geometry(
    work_area: tuple[int, int, int, int],
    saved_width: int | None,
    saved_height: int | None,
) -> tuple[int, int, int, int]:
    """Compute (x, y, width, height) centered inside ``work_area``."""
    left, top, right, bottom = work_area
    wa_w = max(320, right - left)
    wa_h = max(240, bottom - top)

    default_w = max(min(800, wa_w), int(wa_w * 0.85))
    default_h = max(min(600, wa_h), int(wa_h * 0.85))

    w = saved_width if isinstance(saved_width, int) and saved_width > 0 else default_w
    h = saved_height if isinstance(saved_height, int) and saved_height > 0 else default_h

    min_w = min(800, wa_w)
    min_h = min(600, wa_h)
    w = max(min_w, min(w, wa_w))
    h = max(min_h, min(h, wa_h))

    x = left + (wa_w - w) // 2
    y = top + (wa_h - h) // 2
    return (x, y, w, h)


def compute_splash_geometry(
    work_area: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    """Compute (x, y, width, height) for the splash window relative to ``work_area``."""
    left, top, right, bottom = work_area
    wa_w = max(320, right - left)
    wa_h = max(240, bottom - top)

    w = max(380, min(520, int(wa_w * 0.28)))
    h = max(190, min(250, int(wa_h * 0.22)))
    w = min(w, wa_w)
    h = min(h, wa_h)

    x = left + (wa_w - w) // 2
    y = top + (wa_h - h) // 2
    return (x, y, w, h)


class NativeSplash:
    """Borderless topmost Win32 splash window on a dedicated UI thread."""

    def __init__(self, work_area: tuple[int, int, int, int], theme: str) -> None:
        self.work_area = work_area
        self.theme = "light" if theme == "light" else "dark"
        self._hwnd: int | None = None
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._progress_step = 0

    def start(self) -> None:
        if os.name != "nt":
            return
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        self._ready.wait(timeout=2.0)

    def close(self) -> None:
        hwnd = self._hwnd
        if hwnd and os.name == "nt":
            try:
                ctypes.windll.user32.PostMessageW(wintypes.HWND(hwnd), WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _run_loop(self) -> None:
        user32 = ctypes.windll.user32
        gdi32 = ctypes.windll.gdi32
        kernel32 = ctypes.windll.kernel32

        LRESULT = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(
            LRESULT,
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
        )

        class WNDCLASSEXW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.UINT),
                ("style", wintypes.UINT),
                ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE),
                ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
                ("hIconSm", wintypes.HICON),
            ]

        class PAINTSTRUCT(ctypes.Structure):
            _fields_ = [
                ("hdc", wintypes.HDC),
                ("fErase", wintypes.BOOL),
                ("rcPaint", wintypes.RECT),
                ("fRestore", wintypes.BOOL),
                ("fIncUpdate", wintypes.BOOL),
                ("rgbReserved", ctypes.c_byte * 32),
            ]

        user32.DefWindowProcW.argtypes = [
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
        ]
        user32.DefWindowProcW.restype = LRESULT

        is_light = self.theme == "light"
        bg_color = _rgb(246, 245, 250) if is_light else _rgb(24, 24, 34)
        border_color = _rgb(200, 195, 220) if is_light else _rgb(117, 81, 214)
        title_color = _rgb(28, 24, 41) if is_light else _rgb(243, 241, 255)
        sub_color = _rgb(95, 89, 115) if is_light else _rgb(168, 163, 189)
        track_color = _rgb(225, 221, 240) if is_light else _rgb(43, 35, 71)
        bar_color = _rgb(101, 64, 189) if is_light else _rgb(117, 81, 214)

        bg_brush = gdi32.CreateSolidBrush(bg_color)
        border_brush = gdi32.CreateSolidBrush(border_color)
        track_brush = gdi32.CreateSolidBrush(track_color)
        bar_brush = gdi32.CreateSolidBrush(bar_color)

        title_font = gdi32.CreateFontW(
            -24, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI"
        )
        sub_font = gdi32.CreateFontW(
            -14, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI"
        )

        x, y, w, h = compute_splash_geometry(self.work_area)
        splash_ref = self

        def wnd_proc(hwnd, msg, wparam, lparam):
            if msg == WM_TIMER:
                splash_ref._progress_step = (splash_ref._progress_step + 4) % 100
                user32.InvalidateRect(hwnd, None, False)
                return 0
            if msg == WM_PAINT:
                ps = PAINTSTRUCT()
                hdc = user32.BeginPaint(hwnd, ctypes.byref(ps))
                try:
                    full_rc = wintypes.RECT(0, 0, w, h)
                    user32.FillRect(hdc, ctypes.byref(full_rc), bg_brush)
                    user32.FrameRect(hdc, ctypes.byref(full_rc), border_brush)

                    gdi32.SetBkMode(hdc, TRANSPARENT)

                    old_font = gdi32.SelectObject(hdc, title_font)
                    gdi32.SetTextColor(hdc, title_color)
                    title_rc = wintypes.RECT(24, int(h * 0.22), w - 24, int(h * 0.48))
                    user32.DrawTextW(
                        hdc,
                        APP_TITLE,
                        -1,
                        ctypes.byref(title_rc),
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    )

                    gdi32.SelectObject(hdc, sub_font)
                    gdi32.SetTextColor(hdc, sub_color)
                    sub_rc = wintypes.RECT(24, int(h * 0.48), w - 24, int(h * 0.66))
                    user32.DrawTextW(
                        hdc,
                        "Starting local workspace...",
                        -1,
                        ctypes.byref(sub_rc),
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    )
                    gdi32.SelectObject(hdc, old_font)

                    bar_margin = 40
                    bar_y = int(h * 0.74)
                    bar_h = 8
                    track_w = max(80, w - bar_margin * 2)
                    track_rc = wintypes.RECT(
                        bar_margin, bar_y, bar_margin + track_w, bar_y + bar_h
                    )
                    user32.FillRect(hdc, ctypes.byref(track_rc), track_brush)

                    seg_w = max(48, track_w // 3)
                    pos = int((track_w - seg_w) * (splash_ref._progress_step / 99.0))
                    seg_rc = wintypes.RECT(
                        bar_margin + pos,
                        bar_y,
                        bar_margin + pos + seg_w,
                        bar_y + bar_h,
                    )
                    user32.FillRect(hdc, ctypes.byref(seg_rc), bar_brush)
                finally:
                    user32.EndPaint(hwnd, ctypes.byref(ps))
                return 0
            if msg == WM_CLOSE:
                user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                user32.KillTimer(hwnd, 1)
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        proc = WNDPROC(wnd_proc)
        hinst = kernel32.GetModuleHandleW(None)
        class_name = f"FWConfigReaderSplash_{os.getpid()}"

        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.style = 0x0003  # CS_HREDRAW | CS_VREDRAW
        wc.lpfnWndProc = proc
        wc.hInstance = hinst
        wc.hCursor = user32.LoadCursorW(None, 32512)  # IDC_ARROW
        wc.hbrBackground = bg_brush
        wc.lpszClassName = class_name

        atom = user32.RegisterClassExW(ctypes.byref(wc))
        if not atom:
            self._ready.set()
            return

        hwnd = user32.CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            class_name,
            APP_TITLE,
            WS_POPUP | WS_VISIBLE,
            x,
            y,
            w,
            h,
            None,
            None,
            hinst,
            None,
        )
        self._hwnd = hwnd
        self._ready.set()

        if hwnd:
            user32.SetTimer(hwnd, 1, 35, None)
            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))

        for obj in (bg_brush, border_brush, track_brush, bar_brush, title_font, sub_font):
            if obj:
                gdi32.DeleteObject(obj)
        user32.UnregisterClassW(class_name, hinst)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_server(port: int, proc: subprocess.Popen, timeout: float = 45.0) -> bool:
    url = f"http://127.0.0.1:{port}/_stcore/health"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.25)
    return False


def _find_app_browser() -> str | None:
    """Locate Microsoft Edge or Google Chrome for native ``--app`` window mode."""
    candidates: list[str] = []
    for env_key in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        root = os.environ.get(env_key)
        if root:
            candidates.append(str(Path(root) / "Microsoft" / "Edge" / "Application" / "msedge.exe"))
            candidates.append(str(Path(root) / "Google" / "Chrome" / "Application" / "chrome.exe"))
    for name in ("msedge.exe", "chrome.exe", "msedge", "chrome"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    for path in candidates:
        if path and Path(path).is_file():
            return path
    return None


def _find_window_by_title(substrs: tuple[str, ...] | str) -> int | None:
    """Find a visible top-level Win32 browser window whose title matches ``substrs``."""
    if os.name != "nt":
        return None
    targets = (substrs,) if isinstance(substrs, str) else substrs
    user32 = ctypes.windll.user32
    found: list[int] = []
    EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def callback(hwnd, _lparam):
        if not user32.IsWindowVisible(hwnd):
            return True
        cls_buf = ctypes.create_unicode_buffer(128)
        user32.GetClassNameW(hwnd, cls_buf, 128)
        if cls_buf.value.startswith("FWConfigReaderSplash_"):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value
        if any(t in title for t in targets):
            found.append(int(hwnd))
            return False
        return True

    user32.EnumWindows(EnumProc(callback), 0)
    return found[0] if found else None


def _find_app_window() -> int | None:
    """Locate the launched Edge/Chrome app window (either final title or initial localhost title)."""
    return _find_window_by_title((APP_TITLE, "127.0.0.1"))


def _show_error(message: str) -> None:
    if os.name == "nt":
        ctypes.windll.user32.MessageBoxW(None, message, APP_TITLE, MB_OK | MB_ICONERROR)
    else:
        print(f"ERROR: {message}", file=sys.stderr)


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
            msg = (
                f"A newer Firewall Config Reader release ({tag}) is available.\n\n"
                "Download and run the installer now?"
            )
            if os.name == "nt":
                res = ctypes.windll.user32.MessageBoxW(
                    None, msg, APP_TITLE, MB_YESNO | MB_ICONINFORMATION
                )
                if res == IDYES:
                    download_and_launch_update(download_url)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def _ensure_stdio() -> None:
    """Redirect None stdio streams to devnull under PyInstaller --windowed builds."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _run_streamlit_server(port: int) -> int:
    """Run the Streamlit backend in-process (used by frozen --windowed subprocesses)."""
    _ensure_stdio()
    if str(APP_DIR) not in sys.path:
        sys.path.insert(0, str(APP_DIR))
    os.chdir(str(APP_DIR))
    from streamlit.web import cli

    sys.argv = [
        "streamlit",
        "run",
        str(APP_DIR / "app.py"),
        "--global.developmentMode=false",
        "--server.address=127.0.0.1",
        f"--server.port={port}",
        "--server.headless=true",
        "--browser.gatherUsageStats=false",
        "--server.fileWatcherType=none",
        "--server.runOnSave=false",
    ]
    return int(cli.main() or 0)


def _apply_window_icon(hwnd: int | None, icon_path: Path) -> None:
    """Apply small and large Win32 window icons from an .ico file."""
    if os.name != "nt" or not hwnd or not icon_path.is_file():
        return
    try:
        user32 = ctypes.windll.user32
        IMAGE_ICON = 1
        LR_LOADFROMFILE = 0x0010
        WM_SETICON = 0x0080
        ICON_SMALL = 0
        ICON_BIG = 1
        h_small = user32.LoadImageW(None, str(icon_path), IMAGE_ICON, 16, 16, LR_LOADFROMFILE)
        h_big = user32.LoadImageW(None, str(icon_path), IMAGE_ICON, 32, 32, LR_LOADFROMFILE)
        if h_small:
            user32.SendMessageW(wintypes.HWND(hwnd), WM_SETICON, ICON_SMALL, h_small)
        if h_big:
            user32.SendMessageW(wintypes.HWND(hwnd), WM_SETICON, ICON_BIG, h_big)
    except Exception:
        pass


def _run_pywebview_window(
    url: str,
    work_area: tuple[int, int, int, int],
    settings: dict,
    splash: NativeSplash,
    app_dir: Path,
) -> bool:
    """Launch the UI inside a native pywebview (WebView2) window owned by this process.

    Returns False if pywebview is unavailable or WebView2 fails to initialize so the
    caller can fall back to Edge/Chrome app mode.
    """
    try:
        import inspect
        import webview
    except ImportError:
        return False

    x, y, w, h = compute_centered_geometry(
        work_area,
        settings.get("window_width"),
        settings.get("window_height"),
    )
    was_maximized = bool(settings.get("window_maximized", False))
    webview.settings["ALLOW_DOWNLOADS"] = True

    storage_dir = get_settings_path().parent / "webview_data"
    storage_dir.mkdir(parents=True, exist_ok=True)

    icon_path = app_dir / "assets" / "app_icon.ico"
    state = {"w": int(w), "h": int(h), "maximized": was_maximized}

    window = webview.create_window(
        APP_TITLE,
        url,
        x=x,
        y=y,
        width=w,
        height=h,
        min_size=(800, 600),
        maximized=was_maximized,
        text_select=True,
        zoomable=True,
    )

    def _on_resized(new_w: int, new_h: int) -> None:
        if not state["maximized"] and new_w >= 400 and new_h >= 300:
            state["w"] = int(new_w)
            state["h"] = int(new_h)

    def _on_maximized() -> None:
        state["maximized"] = True

    def _on_restored() -> None:
        state["maximized"] = False

    def _on_shown() -> None:
        hwnd: int | None = None
        try:
            native = getattr(window, "native", None)
            handle = getattr(native, "Handle", None)
            if handle is not None:
                hwnd = int(handle.ToInt64())
        except Exception:
            hwnd = None
        if not hwnd:
            hwnd = _find_app_window()
        _apply_window_icon(hwnd, icon_path)
        splash.close()
        _check_updates_async(app_dir)

    def _save_window_state() -> None:
        save_settings(
            {
                "window_width": int(state["w"]),
                "window_height": int(state["h"]),
                "window_maximized": bool(state["maximized"]),
            }
        )

    window.events.resized += _on_resized
    window.events.maximized += _on_maximized
    window.events.restored += _on_restored
    window.events.shown += _on_shown
    window.events.closing += _save_window_state

    start_kwargs: dict[str, object] = {
        "gui": "edgechromium",
        "private_mode": False,
        "storage_path": str(storage_dir),
    }
    try:
        if icon_path.is_file() and "icon" in inspect.signature(webview.start).parameters:
            start_kwargs["icon"] = str(icon_path)
    except Exception:
        pass

    try:
        webview.start(**start_kwargs)
    except Exception:
        splash.close()
        return False
    finally:
        splash.close()

    _save_window_state()
    return True


def main() -> int:
    freeze_support()
    _ensure_stdio()

    if len(sys.argv) >= 3 and sys.argv[1] == "--run-server":
        return _run_streamlit_server(int(sys.argv[2]))
    if os.environ.get("FW_DESKTOP_SMOKE") == "1":
        return _run_streamlit_server(8501)

    enable_dpi_awareness()
    set_app_user_model_id()
    settings = load_settings()
    work_area = get_work_area()

    theme = settings.get("theme") or "dark"
    splash = NativeSplash(work_area, theme)
    splash.start()

    app_py = APP_DIR / "app.py"
    if not app_py.is_file():
        splash.close()
        _show_error(f"Could not find app.py at:\n{app_py}")
        return 1

    port = _find_free_port()
    if getattr(sys, "frozen", False):
        cmd = [sys.executable, "--run-server", str(port)]
    else:
        cmd = [
            sys.executable,
            "-m",
            "streamlit",
            "run",
            str(app_py),
            "--server.address",
            "127.0.0.1",
            "--server.port",
            str(port),
            "--server.headless",
            "true",
            "--browser.gatherUsageStats",
            "false",
        ]

    creation_flags = CREATE_NO_WINDOW if os.name == "nt" else 0
    server_proc = subprocess.Popen(
        cmd,
        cwd=str(APP_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creation_flags,
    )

    try:
        if not _wait_for_server(port, server_proc, timeout=45.0):
            splash.close()
            _show_error("The local analysis server failed to start within 45 seconds.")
            return 1

        url = f"http://127.0.0.1:{port}"
        if _run_pywebview_window(url, work_area, settings, splash, APP_DIR):
            return 0

        browser_exe = _find_app_browser()
        if not browser_exe:
            splash.close()
            _check_updates_async(APP_DIR)
            webbrowser.open(url)
            server_proc.wait()
            return 0

        x, y, w, h = compute_centered_geometry(
            work_area,
            settings.get("window_width"),
            settings.get("window_height"),
        )
        was_maximized = bool(settings.get("window_maximized", False))

        profile_dir = get_settings_path().parent / "browser_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)

        browser_cmd = [
            browser_exe,
            f"--app={url}",
            f"--user-data-dir={profile_dir}",
            f"--window-size={w},{h}",
            f"--window-position={x},{y}",
            "--no-first-run",
            "--no-default-browser-check",
        ]
        if was_maximized:
            browser_cmd.append("--start-maximized")

        browser_proc = subprocess.Popen(browser_cmd)

        hwnd: int | None = None
        find_deadline = time.monotonic() + 15.0
        while time.monotonic() < find_deadline:
            hwnd = _find_app_window()
            if hwnd:
                break
            time.sleep(0.15)

        if hwnd and os.name == "nt":
            user32 = ctypes.windll.user32
            if was_maximized:
                user32.ShowWindow(wintypes.HWND(hwnd), SW_MAXIMIZE)
            else:
                user32.SetWindowPos(
                    wintypes.HWND(hwnd),
                    None,
                    x,
                    y,
                    w,
                    h,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                )

        splash.close()
        _check_updates_async(APP_DIR)

        last_w, last_h = w, h
        last_max = was_maximized
        while True:
            if hwnd and os.name == "nt":
                user32 = ctypes.windll.user32
                if not user32.IsWindow(wintypes.HWND(hwnd)):
                    break
                is_zoomed = bool(user32.IsZoomed(wintypes.HWND(hwnd)))
                last_max = is_zoomed
                if not is_zoomed:
                    rect = wintypes.RECT()
                    if user32.GetWindowRect(wintypes.HWND(hwnd), ctypes.byref(rect)):
                        cur_w = rect.right - rect.left
                        cur_h = rect.bottom - rect.top
                        if cur_w >= 400 and cur_h >= 300:
                            last_w, last_h = cur_w, cur_h
            else:
                if browser_proc.poll() is not None:
                    hwnd = _find_app_window()
                    if not hwnd:
                        break
                else:
                    hwnd = _find_app_window()
            time.sleep(0.5)

        save_settings(
            {
                "window_width": int(last_w),
                "window_height": int(last_h),
                "window_maximized": bool(last_max),
            }
        )
        return 0
    finally:
        splash.close()
        if server_proc.poll() is None:
            server_proc.terminate()
            try:
                server_proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                server_proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())

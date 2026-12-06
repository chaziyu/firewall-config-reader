"""Portable local Streamlit launcher."""
import os
import sys
import threading
from pathlib import Path
from multiprocessing import freeze_support

def main():
    freeze_support()
    from streamlit.web import cli
    if getattr(sys, "frozen", False) and os.environ.get("FW_DESKTOP_SMOKE") != "1":
        from desktop_updates import show_update
        threading.Thread(
            target=show_update,
            args=(Path(sys._MEIPASS),),
            daemon=True,
        ).start()
    root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    sys.path.insert(0, str(root))
    sys.argv = ["streamlit", "run", str(root / "app.py"),
                "--global.developmentMode=false", "--server.address=127.0.0.1", "--server.port=8501",
                "--server.headless=" + ("true" if os.environ.get("FW_DESKTOP_SMOKE") == "1" else "false"), "--browser.gatherUsageStats=false",
                "--server.fileWatcherType=none", "--server.runOnSave=false"]
    return cli.main()

if __name__ == "__main__":
    main()

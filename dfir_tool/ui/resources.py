"""Resolves bundled UI assets (currently just the app icon), handling both
running from source and running frozen inside a PyInstaller --onefile .exe
(where data files added via --add-data land under sys._MEIPASS at runtime,
not next to the .exe - unlike dfir_tool.sysinternals, which intentionally
resolves relative to the .exe itself for an analyst-provided folder)."""

import os
import sys


def asset_path(name: str) -> str:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        base = os.path.join(sys._MEIPASS, "dfir_tool", "ui", "assets")
    else:
        base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
    return os.path.join(base, name)

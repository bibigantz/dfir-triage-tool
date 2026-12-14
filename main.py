#!/usr/bin/env python3
"""
Entry point for the DFIR Dead-Box / Attached-Disk Triage Tool.

Run with:  python main.py
Requires:  Windows, Python 3.9+ (standard library only - tkinter + ctypes).
"""

import sys


def main():
    if sys.platform != "win32":
        print("This tool targets Windows analyst workstations (uses the Win32 API for")
        print("disk enumeration and the Windows registry layout for artifact paths).")
        print(f"Detected platform: {sys.platform}. Exiting.")
        sys.exit(1)

    from dfir_tool.gui import main as run_gui

    run_gui()


if __name__ == "__main__":
    main()

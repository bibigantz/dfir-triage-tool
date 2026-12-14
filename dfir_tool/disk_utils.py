"""
Disk/volume discovery and Windows-structure validation.

Uses only ctypes calls into the Win32 API (no third-party dependency) so the
tool runs on a bare analyst workstation with nothing but the standard
library. Read-only: nothing here writes to or mounts anything.
"""

import ctypes
import os
import string
from dataclasses import dataclass
from typing import List, Optional

kernel32 = ctypes.windll.kernel32

DRIVE_TYPE_NAMES = {
    0: "Unknown",
    1: "No Root Directory",
    2: "Removable",
    3: "Fixed (Local Disk)",
    4: "Network",
    5: "CD-ROM",
    6: "RAM Disk",
}

# Windows directory markers used to sanity-check that a path is really the
# root of a Windows OS volume (dead-box disk, mounted image, VHD, etc.).
WINDOWS_MARKERS = ["Windows", "Users", "ProgramData", "Program Files"]


@dataclass
class VolumeInfo:
    path: str  # e.g. "D:\\" or a custom mount folder
    drive_type: str
    label: str
    filesystem: str
    total_bytes: Optional[int]
    free_bytes: Optional[int]
    is_host_os_drive: bool


def _get_volume_label_fs(path: str):
    """Returns (label, filesystem) for a drive root, or ("", "") on failure."""
    vol_name_buf = ctypes.create_unicode_buffer(261)
    fs_name_buf = ctypes.create_unicode_buffer(261)
    ok = kernel32.GetVolumeInformationW(
        ctypes.c_wchar_p(path),
        vol_name_buf,
        ctypes.sizeof(vol_name_buf),
        None,
        None,
        None,
        fs_name_buf,
        ctypes.sizeof(fs_name_buf),
    )
    if not ok:
        return "", ""
    return vol_name_buf.value, fs_name_buf.value


def _get_free_total(path: str):
    free_bytes = ctypes.c_ulonglong(0)
    total_bytes = ctypes.c_ulonglong(0)
    ok = kernel32.GetDiskFreeSpaceExW(
        ctypes.c_wchar_p(path), None, ctypes.byref(total_bytes), ctypes.byref(free_bytes)
    )
    if not ok:
        return None, None
    return total_bytes.value, free_bytes.value


def list_volumes() -> List[VolumeInfo]:
    """Enumerate all logical drive letters currently visible to Windows."""
    host_drive = os.environ.get("SystemDrive", "C:").upper()
    bitmask = kernel32.GetLogicalDrives()
    volumes = []
    for i, letter in enumerate(string.ascii_uppercase):
        if not (bitmask >> i) & 1:
            continue
        root = f"{letter}:\\"
        drive_type_code = kernel32.GetDriveTypeW(ctypes.c_wchar_p(root))
        drive_type = DRIVE_TYPE_NAMES.get(drive_type_code, "Unknown")
        if drive_type_code in (1,):  # no root directory, skip
            continue
        label, fs = "", ""
        total = free = None
        if drive_type_code not in (5,):  # skip probing empty CD-ROM trays
            label, fs = _get_volume_label_fs(root)
            total, free = _get_free_total(root)
        volumes.append(
            VolumeInfo(
                path=root,
                drive_type=drive_type,
                label=label or "(no label)",
                filesystem=fs or "(unknown)",
                total_bytes=total,
                free_bytes=free,
                is_host_os_drive=(f"{letter}:" == host_drive),
            )
        )
    return volumes


def looks_like_windows_root(path: str) -> (bool, list):
    """
    Checks whether `path` is plausibly the root of a Windows OS volume by
    looking for the standard top-level directories. Returns (is_valid,
    found_markers). is_valid requires at least 3 of the 4 markers so the
    tool still works against slightly unusual/legacy layouts.
    """
    found = []
    for marker in WINDOWS_MARKERS:
        if os.path.isdir(os.path.join(path, marker)):
            found.append(marker)
    return (len(found) >= 3, found)


def format_bytes(num_bytes: Optional[int]) -> str:
    if num_bytes is None:
        return "n/a"
    step = 1024.0
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if num_bytes < step:
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= step
    return f"{num_bytes:.1f} PB"

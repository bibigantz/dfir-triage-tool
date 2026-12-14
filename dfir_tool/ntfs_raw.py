"""
Best-effort raw collection of NTFS metadata files that are not reachable
through ordinary file APIs: the Master File Table ($MFT) and the USN
Change Journal ($Extend\\$UsnJrnl:$J, an alternate data stream).

Both are opened directly via the Win32 CreateFileW API with
FILE_FLAG_BACKUP_SEMANTICS - the same mechanism backup software and
dedicated forensic tools (e.g. RawCopy) use to read NTFS's own metadata
files, which are not visible through a normal directory listing or
openable through Python's built-in open(). No volume is ever written to;
this only opens a read handle.

This is deliberately conservative: any failure (access denied - typically
requires Administrator privileges; unsupported on this Windows version;
not an NTFS volume) is caught and reported as a clear caveat rather than
raised, since it is explicitly a "best effort" capability - unlike every
other artifact in this tool, there is no plain os.path/open() fallback
for these two files.
"""

import ctypes
import os
from ctypes import wintypes
from typing import Optional, Tuple

GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

READ_CHUNK = 4 * 1024 * 1024

# $MFT can legitimately be large but is bounded by disk size; $UsnJrnl:$J is
# a circular journal that can be many GB - cap it to a reasonable sample
# size and say so, rather than silently taking an unbounded amount of time
# and disk space.
MAX_MFT_BYTES = 4 * 1024 * 1024 * 1024
MAX_USNJRNL_BYTES = 256 * 1024 * 1024

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
_kernel32.CreateFileW.restype = wintypes.HANDLE
_kernel32.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
_kernel32.ReadFile.restype = wintypes.BOOL
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL


def _drive_letter(target_root: str) -> Optional[str]:
    drive = os.path.splitdrive(os.path.abspath(target_root))[0]
    return drive or None


def _raw_copy(raw_path: str, dest_path: str, max_bytes: int) -> Tuple[int, Optional[str]]:
    handle = _kernel32.CreateFileW(
        raw_path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        None,
    )
    if handle in (INVALID_HANDLE_VALUE, 0, None):
        err = ctypes.get_last_error()
        return 0, f"CreateFileW failed for {raw_path} (WinError {err}) - typically requires Administrator privileges."

    total = 0
    try:
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        buf = ctypes.create_string_buffer(READ_CHUNK)
        bytes_read = wintypes.DWORD(0)
        with open(dest_path, "wb") as out:
            while total < max_bytes:
                to_read = min(READ_CHUNK, max_bytes - total)
                ok = _kernel32.ReadFile(handle, buf, to_read, ctypes.byref(bytes_read), None)
                if bytes_read.value:
                    out.write(buf.raw[: bytes_read.value])
                    total += bytes_read.value
                if not ok or bytes_read.value == 0:
                    break
    except OSError as exc:
        return total, f"Read/write error after {total} byte(s): {exc}"
    finally:
        _kernel32.CloseHandle(handle)

    if total == 0:
        return 0, "Read 0 bytes - the raw path likely isn't accessible on this Windows version/account."
    return total, None


def copy_mft(target_root: str, dest_path: str) -> Tuple[bool, Optional[str], int]:
    """Copies <drive>\\$MFT to dest_path. Returns (ok, caveat, bytes_copied)."""
    drive = _drive_letter(target_root)
    if not drive:
        return False, f"Could not determine a drive letter for '{target_root}' - $MFT raw read needs one.", 0
    raw_path = f"\\\\.\\{drive}\\$MFT"
    size, err = _raw_copy(raw_path, dest_path, MAX_MFT_BYTES)
    if err:
        return False, err, size
    return True, None, size


FSCTL_QUERY_USN_JOURNAL = 0x000900F4
FSCTL_READ_USN_JOURNAL = 0x000900BB
_USN_READ_BUFFER_SIZE = 1 * 1024 * 1024


class _USN_JOURNAL_DATA_V0(ctypes.Structure):
    _fields_ = [
        ("UsnJournalID", ctypes.c_uint64),
        ("FirstUsn", ctypes.c_int64),
        ("NextUsn", ctypes.c_int64),
        ("LowestValidUsn", ctypes.c_int64),
        ("MaxUsn", ctypes.c_int64),
        ("MaximumSize", ctypes.c_uint64),
        ("AllocationDelta", ctypes.c_uint64),
    ]


class _READ_USN_JOURNAL_DATA_V0(ctypes.Structure):
    _fields_ = [
        ("StartUsn", ctypes.c_int64),
        ("ReasonMask", ctypes.c_uint32),
        ("ReturnOnlyOnClose", ctypes.c_uint32),
        ("Timeout", ctypes.c_uint64),
        ("BytesToWaitFor", ctypes.c_uint64),
        ("UsnJournalID", ctypes.c_uint64),
    ]


_kernel32.DeviceIoControl.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPVOID,
    wintypes.DWORD,
    wintypes.LPVOID,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.LPVOID,
]
_kernel32.DeviceIoControl.restype = wintypes.BOOL


def copy_usnjrnl(target_root: str, dest_path: str) -> Tuple[bool, Optional[str], int]:
    """
    Reads the USN Change Journal via the documented
    FSCTL_QUERY_USN_JOURNAL / FSCTL_READ_USN_JOURNAL control codes (the
    correct Win32 mechanism for this - unlike $MFT, there is no reliable
    direct-path trick for the $J alternate data stream; a bare CreateFileW
    on "\\\\.\\<drive>\\$Extend\\$UsnJrnl:$J" was tried and tested during
    development and did not work reliably across configurations).

    Dumps raw USN_RECORD bytes (undecoded - a dedicated USN journal parser
    should be used downstream, same philosophy as every other raw hive/
    file this tool collects) to dest_path, capped at MAX_USNJRNL_BYTES
    since this is a circular journal that can be many GB; this is a
    best-effort recent sample, not a guaranteed-complete extraction.
    Opening the volume handle itself requires Administrator privileges.
    """
    drive = _drive_letter(target_root)
    if not drive:
        return False, f"Could not determine a drive letter for '{target_root}' - $UsnJrnl read needs one.", 0

    vol_path = f"\\\\.\\{drive}"
    handle = _kernel32.CreateFileW(vol_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None)
    if handle in (INVALID_HANDLE_VALUE, 0, None):
        err = ctypes.get_last_error()
        return False, f"Could not open volume handle {vol_path} (WinError {err}) - requires Administrator privileges.", 0

    try:
        journal = _USN_JOURNAL_DATA_V0()
        bytes_returned = wintypes.DWORD(0)
        ok = _kernel32.DeviceIoControl(
            handle, FSCTL_QUERY_USN_JOURNAL, None, 0, ctypes.byref(journal), ctypes.sizeof(journal), ctypes.byref(bytes_returned), None
        )
        if not ok:
            err = ctypes.get_last_error()
            return False, f"FSCTL_QUERY_USN_JOURNAL failed (WinError {err}) - the journal may not be enabled on this volume.", 0

        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        start_usn = journal.FirstUsn
        out_buf = ctypes.create_string_buffer(_USN_READ_BUFFER_SIZE)
        total = 0

        with open(dest_path, "wb") as out:
            while total < MAX_USNJRNL_BYTES and start_usn < journal.NextUsn:
                read_req = _READ_USN_JOURNAL_DATA_V0(
                    StartUsn=start_usn, ReasonMask=0xFFFFFFFF, ReturnOnlyOnClose=0, Timeout=0, BytesToWaitFor=0, UsnJournalID=journal.UsnJournalID
                )
                ok = _kernel32.DeviceIoControl(
                    handle, FSCTL_READ_USN_JOURNAL, ctypes.byref(read_req), ctypes.sizeof(read_req), out_buf, _USN_READ_BUFFER_SIZE, ctypes.byref(bytes_returned), None
                )
                if not ok or bytes_returned.value <= 8:
                    break
                next_usn = ctypes.cast(out_buf, ctypes.POINTER(ctypes.c_int64))[0]
                record_bytes = out_buf.raw[8 : bytes_returned.value]
                out.write(record_bytes)
                total += len(record_bytes)
                if next_usn <= start_usn:
                    break
                start_usn = next_usn
    except OSError as exc:
        return False, f"Read/write error: {exc}", 0
    finally:
        _kernel32.CloseHandle(handle)

    if total == 0:
        return False, "Journal query succeeded but no records were read (empty/just-created journal).", 0
    capped = total >= MAX_USNJRNL_BYTES
    caveat = "Capped at 256 MB - this is a best-effort recent sample of the journal, not a guaranteed-complete extraction." if capped else None
    return True, caveat, total

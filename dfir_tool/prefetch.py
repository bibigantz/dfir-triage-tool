"""
Best-effort, offline, dependency-free Windows Prefetch (.pf) parser.

Windows 10/11 Prefetch files are wrapped in a "MAM" container compressed
with the XPRESS_HUFF algorithm. There is no pure-Python stdlib way to
decompress that, but Windows itself ships the decompressor in ntdll.dll
(RtlDecompressBufferEx) - this module calls it directly via ctypes, so no
third-party package is required. This was verified against a live
roundtrip (compress via RtlCompressBuffer, decompress via
RtlDecompressBufferEx) before being relied upon here.

Field extraction is intentionally conservative:
  * The executable filename at offset 0x10 (60 bytes, UTF-16LE) is stable
    across all known Prefetch versions (17/23/26/30/31) and is extracted
    with high confidence.
  * Run count / last-run-time(s) use well-documented but version-specific
    offsets; they are extracted on a best-effort basis and always labeled
    as such in every place they are surfaced (GUI, report) - verify with
    a dedicated tool (PECmd, Prefetch Explorer) before relying on them for
    a timeline.
  * Embedded volume/file/DLL path strings are recovered with a generic
    "strings"-style scan (ASCII + NUL-stripped UTF-16LE) of the
    (decompressed) file body, which works regardless of version/offset
    assumptions.

Any parsing failure degrades to "unknown"/empty fields rather than
raising - a single malformed/truncated .pf file must never abort a scan.
"""

import ctypes
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import List, Optional

COMPRESSION_FORMAT_XPRESS_HUFF = 4
MAM_MAGIC = b"MAM\x04"

VERSION_LABELS = {
    17: "Windows XP / Server 2003",
    23: "Windows Vista / 7 / Server 2008",
    26: "Windows 8 / 8.1",
    30: "Windows 10",
    31: "Windows 11",
}

_FNAME_OFFSET = 0x10
_FNAME_LEN = 60  # 30 UTF-16LE chars

# (last_run_time_offset, last_run_time_count, run_count_offset) - best effort,
# documented in the Joachim Metz "Windows Prefetch File Format" reference.
_VERSION_LAYOUT = {
    17: (0x78, 1, 0x90),
    23: (0x80, 1, 0x98),
    26: (0x80, 8, 0xD0),
    30: (0x80, 8, 0xD0),
    31: (0x80, 8, 0xD0),
}

_FILENAME_RE = re.compile(r"^(?P<exe>[^\\/:*?\"<>|]+)-(?P<hash>[0-9A-Fa-f]{8})\.pf$", re.IGNORECASE)

# Printable-path-looking embedded strings worth surfacing (volume paths,
# DLLs, exe references) - filters out short/noise strings from the raw scan.
_PATH_LIKE_RE = re.compile(r"[A-Za-z]:\\|\\VOLUME|\.(DLL|EXE|SYS|PF)$", re.IGNORECASE)


@dataclass
class PrefetchInfo:
    path: str
    filename: str
    exe_name_from_filename: Optional[str] = None
    hash_from_filename: Optional[str] = None
    version: Optional[int] = None
    version_label: str = "Unknown"
    exe_name_from_header: Optional[str] = None
    run_count: Optional[int] = None  # best-effort
    last_run_times_utc: List[datetime] = field(default_factory=list)  # best-effort
    embedded_paths: List[str] = field(default_factory=list)
    decompressed: bool = False
    parse_warnings: List[str] = field(default_factory=list)


def _decompress_xpress_huff(compressed: bytes, decompressed_size: int) -> bytes:
    ntdll = ctypes.WinDLL("ntdll.dll")
    ntdll.RtlGetCompressionWorkSpaceSize.argtypes = [ctypes.c_ushort, ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong)]
    ntdll.RtlGetCompressionWorkSpaceSize.restype = ctypes.c_long
    ntdll.RtlDecompressBufferEx.argtypes = [ctypes.c_ushort, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p]
    ntdll.RtlDecompressBufferEx.restype = ctypes.c_long

    workspace_size = ctypes.c_ulong(0)
    frag_size = ctypes.c_ulong(0)
    status = ntdll.RtlGetCompressionWorkSpaceSize(COMPRESSION_FORMAT_XPRESS_HUFF, ctypes.byref(workspace_size), ctypes.byref(frag_size))
    if status != 0:
        raise OSError(f"RtlGetCompressionWorkSpaceSize failed: status=0x{status & 0xFFFFFFFF:08X}")

    workspace = ctypes.create_string_buffer(max(workspace_size.value, 1))
    uncompressed_buf = ctypes.create_string_buffer(decompressed_size)
    final_size = ctypes.c_ulong(0)
    status = ntdll.RtlDecompressBufferEx(
        COMPRESSION_FORMAT_XPRESS_HUFF,
        uncompressed_buf,
        decompressed_size,
        compressed,
        len(compressed),
        ctypes.byref(final_size),
        workspace,
    )
    if status != 0:
        raise OSError(f"RtlDecompressBufferEx failed: status=0x{status & 0xFFFFFFFF:08X}")
    return uncompressed_buf.raw[: final_size.value]


def _filetime_to_datetime(filetime: int) -> Optional[datetime]:
    if not filetime:
        return None
    try:
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=filetime / 10)
    except (OverflowError, OSError, ValueError):
        return None


def _extract_strings(data: bytes, min_len: int = 5) -> List[str]:
    """Generic ASCII + NUL-stripped-UTF16LE string scan, path-filtered."""
    found = set()
    for text in (data.decode("latin-1", errors="ignore"), data.replace(b"\x00", b"").decode("latin-1", errors="ignore")):
        for match in re.finditer(r"[\x20-\x7e]{%d,}" % min_len, text):
            candidate = match.group(0)
            if _PATH_LIKE_RE.search(candidate):
                found.add(candidate)
    return sorted(found)


def parse_prefetch(path: str) -> PrefetchInfo:
    filename = os.path.basename(path)
    info = PrefetchInfo(path=path, filename=filename)

    m = _FILENAME_RE.match(filename)
    if m:
        info.exe_name_from_filename = m.group("exe")
        info.hash_from_filename = m.group("hash").upper()
    else:
        info.parse_warnings.append("Filename does not match the standard EXENAME-HASH.pf pattern.")

    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as exc:
        info.parse_warnings.append(f"Could not read file: {exc}")
        return info

    body = raw
    if raw[:4] == MAM_MAGIC:
        try:
            decompressed_size = int.from_bytes(raw[4:8], "little")
            body = _decompress_xpress_huff(raw[8:], decompressed_size)
            info.decompressed = True
        except OSError as exc:
            info.parse_warnings.append(f"MAM/XPRESS_HUFF decompression failed ({exc}); only filename-derived data is available.")
            info.embedded_paths = _extract_strings(raw)
            return info

    if len(body) < 0x54 or body[4:8] != b"SCCA":
        info.parse_warnings.append("Prefetch header signature (SCCA) not found after decompression; content parsing skipped.")
        info.embedded_paths = _extract_strings(body)
        return info

    info.version = int.from_bytes(body[0:4], "little")
    info.version_label = VERSION_LABELS.get(info.version, f"Unknown (version {info.version})")

    try:
        name_bytes = body[_FNAME_OFFSET : _FNAME_OFFSET + _FNAME_LEN]
        info.exe_name_from_header = name_bytes.decode("utf-16-le", errors="ignore").split("\x00")[0].strip() or None
    except (UnicodeDecodeError, IndexError):
        info.parse_warnings.append("Could not decode executable name field in header.")

    layout = _VERSION_LAYOUT.get(info.version)
    if layout:
        last_run_offset, last_run_count, run_count_offset = layout
        info.parse_warnings.append(
            "Run count / last-run-time(s) are a best-effort structural parse for this Prefetch version - "
            "verify with a dedicated tool (PECmd, Prefetch Explorer) before relying on them for a timeline."
        )
        try:
            for i in range(last_run_count):
                off = last_run_offset + i * 8
                if off + 8 <= len(body):
                    filetime = int.from_bytes(body[off : off + 8], "little")
                    dt = _filetime_to_datetime(filetime)
                    if dt:
                        info.last_run_times_utc.append(dt)
        except (ValueError, OverflowError):
            info.parse_warnings.append("Last-run-time parse failed (unexpected structure for this file).")
        try:
            if run_count_offset + 4 <= len(body):
                info.run_count = int.from_bytes(body[run_count_offset : run_count_offset + 4], "little")
        except ValueError:
            info.parse_warnings.append("Run-count parse failed (unexpected structure for this file).")
    else:
        info.parse_warnings.append(f"No known field layout for Prefetch version {info.version}; run count/last-run-time not parsed.")

    info.embedded_paths = _extract_strings(body)
    return info

import ctypes
import os
from datetime import datetime, timezone

import pytest

from dfir_tool import prefetch

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Prefetch decompression uses ntdll.dll (Windows only)")


def _compress_xpress_huff(data: bytes) -> bytes:
    ntdll = ctypes.WinDLL("ntdll.dll")
    ntdll.RtlGetCompressionWorkSpaceSize.argtypes = [ctypes.c_ushort, ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong)]
    ntdll.RtlGetCompressionWorkSpaceSize.restype = ctypes.c_long
    ntdll.RtlCompressBuffer.argtypes = [ctypes.c_ushort, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p]
    ntdll.RtlCompressBuffer.restype = ctypes.c_long
    ws, fs = ctypes.c_ulong(0), ctypes.c_ulong(0)
    ntdll.RtlGetCompressionWorkSpaceSize(4, ctypes.byref(ws), ctypes.byref(fs))
    workspace = ctypes.create_string_buffer(ws.value)
    comp_buf = ctypes.create_string_buffer(len(data) + 1024)
    final = ctypes.c_ulong(0)
    ntdll.RtlCompressBuffer(4, data, len(data), comp_buf, len(comp_buf), 0, ctypes.byref(final), workspace)
    return bytes(comp_buf.raw[: final.value])


def _build_fake_prefetch_body(exe_name="NOTEPAD.EXE", version=30, run_count=7):
    body = bytearray(512)
    body[0:4] = version.to_bytes(4, "little")
    body[4:8] = b"SCCA"
    name_bytes = exe_name.encode("utf-16-le")
    body[0x10 : 0x10 + len(name_bytes)] = name_bytes
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    target = datetime(2024, 1, 15, 10, 0, 0, tzinfo=timezone.utc)
    filetime = int((target - epoch).total_seconds() * 10_000_000)
    body[0x80:0x88] = filetime.to_bytes(8, "little")
    body[0xD0:0xD4] = run_count.to_bytes(4, "little")
    path_str = rf"\VOLUME{{abc}}\WINDOWS\SYSTEM32\{exe_name}".encode("utf-16-le")
    body[0x200 : 0x200 + len(path_str)] = path_str
    return bytes(body)


def test_parse_compressed_win10_prefetch(tmp_path):
    body = _build_fake_prefetch_body()
    compressed = _compress_xpress_huff(body)
    mam = b"MAM\x04" + len(body).to_bytes(4, "little") + compressed
    pf_path = tmp_path / "NOTEPAD.EXE-1A2B3C4D.pf"
    pf_path.write_bytes(mam)

    info = prefetch.parse_prefetch(str(pf_path))
    assert info.decompressed is True
    assert info.exe_name_from_filename == "NOTEPAD.EXE"
    assert info.hash_from_filename == "1A2B3C4D"
    assert info.exe_name_from_header == "NOTEPAD.EXE"
    assert info.version == 30
    assert info.run_count == 7
    assert info.last_run_times_utc[0].year == 2024
    assert any("NOTEPAD.EXE" in p for p in info.embedded_paths)


def test_parse_uncompressed_legacy_prefetch(tmp_path):
    body = bytearray(256)
    body[0:4] = (17).to_bytes(4, "little")
    body[4:8] = b"SCCA"
    body[0x10 : 0x10 + len("CALC.EXE".encode("utf-16-le"))] = "CALC.EXE".encode("utf-16-le")
    body[0x90:0x94] = (3).to_bytes(4, "little")
    pf_path = tmp_path / "CALC.EXE-DEADBEEF.pf"
    pf_path.write_bytes(bytes(body))

    info = prefetch.parse_prefetch(str(pf_path))
    assert info.decompressed is False
    assert info.exe_name_from_header == "CALC.EXE"
    assert info.run_count == 3


def test_parse_garbage_file_degrades_gracefully(tmp_path):
    pf_path = tmp_path / "GARBAGE.EXE-00000000.pf"
    pf_path.write_bytes(os.urandom(100))
    info = prefetch.parse_prefetch(str(pf_path))
    assert info.exe_name_from_filename == "GARBAGE.EXE"
    assert info.parse_warnings  # should warn, never raise


def test_parse_missing_file_does_not_raise(tmp_path):
    info = prefetch.parse_prefetch(str(tmp_path / "DOESNOTEXIST.EXE-11111111.pf"))
    assert info.parse_warnings
    assert info.decompressed is False

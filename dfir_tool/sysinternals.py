"""
Optional, 100%-offline integration with a locally bundled Sysinternals
Suite (expected at <project_root>\\Sysinternals\\...). Nothing here ever
downloads anything or phones home - every call is a local subprocess
invocation of a binary already sitting on disk, with an enforced timeout.

If the Sysinternals folder or a given tool is missing, every function
degrades gracefully (returns an availability/error status) rather than
raising - the rest of the triage run must continue regardless. This is
intentionally the ONLY module that shells out to an external executable.
"""

import os
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

ProgressCB = Optional[Callable[[str], None]]


def _resolve_project_root() -> str:
    """
    <project_root>/dfir_tool/sysinternals.py -> <project_root>/Sysinternals
    when run from source. When frozen into a PyInstaller --onefile exe,
    __file__ instead points inside the one-shot temp extraction directory
    (sys._MEIPASS), which is wiped after each run - the Sysinternals
    folder an analyst places next to the .exe would never be found there.
    In that case, resolve relative to the actual .exe's own directory.
    """
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


PROJECT_ROOT = _resolve_project_root()
SYSINTERNALS_DIR = os.path.join(PROJECT_ROOT, "Sysinternals")

# Preference order: 64-bit binary first, 32-bit fallback second. Both are
# checked for existence; if a 64-bit binary exists but fails to launch on a
# 32-bit host (bad image format), callers fall back to the next candidate.
TOOL_CANDIDATES = {
    "autoruns": ["autorunsc64.exe", "autorunsc.exe"],
    "sigcheck": ["sigcheck64.exe", "sigcheck.exe"],
    "strings": ["strings64.exe", "strings.exe"],
}

DEFAULT_TIMEOUT_SECONDS = 180
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclass
class ToolStatus:
    name: str
    paths: List[str] = field(default_factory=list)

    @property
    def available(self) -> bool:
        return bool(self.paths)

    @property
    def primary(self) -> Optional[str]:
        return self.paths[0] if self.paths else None


def discover_tools(sysinternals_dir: str = SYSINTERNALS_DIR) -> Dict[str, ToolStatus]:
    statuses = {}
    for name, candidates in TOOL_CANDIDATES.items():
        found = [os.path.join(sysinternals_dir, fname) for fname in candidates if os.path.isfile(os.path.join(sysinternals_dir, fname))]
        statuses[name] = ToolStatus(name=name, paths=found)
    return statuses


def _decode_console_output(data: bytes) -> str:
    """
    Several Sysinternals tools (sigcheck, autorunsc on some builds) detect
    that stdout is redirected (not a real console) and switch to UTF-16LE
    output, with or without a BOM; others keep emitting UTF-8/ASCII. Decode
    bytes ourselves instead of relying on subprocess's locale-based
    text=True, which garbles UTF-16LE output on a non-UTF-16 locale.
    """
    if not data:
        return ""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    # Heuristic: dense interleaved NUL bytes indicate UTF-16LE without a BOM.
    if data.count(b"\x00") > len(data) // 4:
        return data.decode("utf-16-le", errors="replace")
    return data.decode("utf-8", errors="replace")


def _run(args: List[str], timeout: int) -> Tuple[Optional[int], str, str, Optional[str]]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            creationflags=_NO_WINDOW,
        )
        return proc.returncode, _decode_console_output(proc.stdout), _decode_console_output(proc.stderr), None
    except FileNotFoundError:
        return None, "", "", "executable not found"
    except subprocess.TimeoutExpired:
        return None, "", "", f"timed out after {timeout}s"
    except OSError as exc:
        return None, "", "", f"failed to launch ({exc})"


def _run_with_fallback(candidate_paths: List[str], build_args, timeout: int) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Tries each candidate path in order; returns (used_path, stdout, error)."""
    last_error = "no candidate executable available"
    for path in candidate_paths:
        rc, stdout, stderr, err = _run(build_args(path), timeout)
        if err is None:
            return path, stdout, (stderr.strip() or None)
        last_error = f"{os.path.basename(path)}: {err}"
    return None, None, last_error


def run_autorunsc(
    tool_status: ToolStatus,
    target_windows_dir: str,
    target_user_dir: str,
    output_csv_path: str,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    progress_cb: ProgressCB = None,
) -> Tuple[bool, Optional[str]]:
    """
    Runs autorunsc against an offline Windows directory + one user profile
    directory on the target disk, writing raw CSV output to disk.

    Caveat (always logged by the caller into the report): Autoruns' own
    "-z" offline-analysis mode works by briefly loading the target's
    registry hives through the standard Win32 registry API and unloading
    them when finished - that is Autoruns' long-established mechanism for
    analyzing an offline/dead-box Windows installation, not something this
    tool implements itself. It is a brief, tool-managed registry
    interaction on the HOST (not a modification of the target disk's
    files), and is the documented way to run Autoruns against a disk that
    is not currently booted.
    """
    if not tool_status.available:
        return False, "autorunsc not found in Sysinternals folder"

    def build_args(path):
        return [path, "-accepteula", "-nobanner", "-a", "*", "-c", "-z", target_windows_dir, target_user_dir]

    if progress_cb:
        progress_cb(f"  Running autorunsc (offline mode) against {target_windows_dir} / {target_user_dir}")
    used_path, stdout, err = _run_with_fallback(tool_status.paths, build_args, timeout)
    if used_path is None:
        return False, err
    try:
        with open(output_csv_path, "w", encoding="utf-8", newline="") as f:
            f.write(stdout or "")
    except OSError as exc:
        return False, f"could not write autorunsc output: {exc}"
    if err and progress_cb:
        progress_cb(f"  [autorunsc caveat] {err[:300]}")
    return True, None


def run_sigcheck(
    tool_status: ToolStatus,
    file_path: str,
    timeout: int = 30,
    progress_cb: ProgressCB = None,
) -> Tuple[Optional[str], Optional[str]]:
    """Returns (output_text, error). Never executes the suspicious binary itself."""
    if not tool_status.available:
        return None, "sigcheck not found in Sysinternals folder"

    def build_args(path):
        return [path, "-accepteula", "-nobanner", "-h", file_path]

    used_path, stdout, err = _run_with_fallback(tool_status.paths, build_args, timeout)
    if used_path is None:
        return None, err
    return stdout, None


def run_strings(
    tool_status: ToolStatus,
    file_path: str,
    timeout: int = 30,
    progress_cb: ProgressCB = None,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Extracts ASCII and Unicode strings (>=4 chars) without executing the
    file. Returns (combined_output_text, error).
    """
    if not tool_status.available:
        return None, "strings not found in Sysinternals folder"

    sections = []
    for label, extra_args in (("ASCII strings", []), ("Unicode strings", ["-u"])):
        def build_args(path, _extra=extra_args):
            return [path, "-accepteula", "-nobanner"] + _extra + ["-n", "4", file_path]

        used_path, stdout, err = _run_with_fallback(tool_status.paths, build_args, timeout)
        if used_path is None:
            return None, err
        sections.append(f"--- {label} ---\n{stdout or ''}")
    return "\n\n".join(sections), None

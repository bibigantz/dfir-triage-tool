"""
Post-collection "Deep Offline Search & Filter" orchestration.

Ties together Prefetch parsing (prefetch.py), .evtx parsing (evtx_search.py),
and plain-text artifact scanning into one pass over whatever has already
been collected into a case folder (falling back to scanning the target
disk directly for Prefetch/.evtx if nothing was collected into the case
yet). Every step is 100% offline and deterministic - no AI/ML/LLM, no
network calls.

Cancellation is cooperative: callers pass a zero-arg `cancel_check()` that
returns True once the analyst has requested cancellation; every loop here
checks it between files/records and stops early, returning whatever was
found so far.
"""

import csv
import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

from . import evtx_search
from .collector import ManifestRow
from .evtx_search import EvtxHit, EvtxSearchCriteria, search_evtx_file
from .filters import compile_term
from .hashing import hash_file_multi
from .prefetch import PrefetchInfo, parse_prefetch

ProgressCB = Optional[Callable[[str], None]]
CancelCheck = Optional[Callable[[], bool]]

OTHER_ARTIFACT_GLOBS = [
    "**/setupapi*.log",
    "08_Sysinternals/**/*.csv",
    "08_Sysinternals/**/*.txt",
    "06_Network_Domain/**/hosts",
    "06_Network_Domain/**/hosts.*",
    "06_Network_Domain/**/lmhosts.sam",
    "07_Reports/Collection_Manifest.csv",
]


@dataclass
class PrefetchSearchCriteria:
    pattern_mode: str = "substring"
    case_sensitive: bool = False
    process_terms: List[str] = field(default_factory=list)
    path_terms: List[str] = field(default_factory=list)
    time_window: Optional[object] = None  # filters.TimeWindow

    def is_empty(self) -> bool:
        return not self.process_terms and not self.path_terms and self.time_window is None


@dataclass
class PrefetchHit:
    info: PrefetchInfo
    matched_terms: List[str]
    effective_timestamp_utc: Optional[datetime]


@dataclass
class TextHit:
    file_path: str
    line_number: int
    line_text: str
    matched_terms: List[str]


# ---------------------------------------------------------------------------
# Locating files to search
# ---------------------------------------------------------------------------
def find_prefetch_files(case_root: Optional[str], target_root: Optional[str]) -> List[str]:
    found = []
    if case_root and os.path.isdir(case_root):
        found = [str(p) for p in Path(case_root).rglob("*.pf")]
    if not found and target_root:
        pf_dir = os.path.join(target_root, "Windows", "Prefetch")
        if os.path.isdir(pf_dir):
            try:
                found = [os.path.join(pf_dir, f) for f in os.listdir(pf_dir) if f.lower().endswith(".pf")]
            except OSError:
                found = []
    return found


def find_evtx_files(case_root: Optional[str], target_root: Optional[str], include_target_disk: bool = False) -> List[str]:
    found = []
    if case_root and os.path.isdir(case_root):
        found = [str(p) for p in Path(case_root).rglob("*.evtx")]
    if include_target_disk and target_root:
        logs_dir = os.path.join(target_root, "Windows", "System32", "winevt", "Logs")
        if os.path.isdir(logs_dir):
            try:
                for f in os.listdir(logs_dir):
                    if f.lower().endswith(".evtx"):
                        p = os.path.join(logs_dir, f)
                        if p not in found:
                            found.append(p)
            except OSError:
                pass
    return found


# ---------------------------------------------------------------------------
# Prefetch deep search
# ---------------------------------------------------------------------------
def run_prefetch_search(
    pf_files: List[str],
    criteria: PrefetchSearchCriteria,
    progress_cb: ProgressCB = None,
    cancel_check: CancelCheck = None,
    hit_count_cb: Optional[Callable[[int], None]] = None,
) -> List[PrefetchHit]:
    if criteria.is_empty():
        return []

    process_regexes = [compile_term(t, criteria.pattern_mode, criteria.case_sensitive) for t in criteria.process_terms if t.strip()]
    path_regexes = [compile_term(t, criteria.pattern_mode, criteria.case_sensitive) for t in criteria.path_terms if t.strip()]

    hits: List[PrefetchHit] = []
    for pf_path in pf_files:
        if cancel_check and cancel_check():
            break
        info = parse_prefetch(pf_path)
        matched_terms = []

        if process_regexes:
            names = [n for n in (info.exe_name_from_filename, info.exe_name_from_header) if n]
            if not any(rx.search(n) for rx in process_regexes for n in names):
                continue
            matched_terms.append("process_name")

        if path_regexes:
            if not any(rx.search(p) for rx in path_regexes for p in info.embedded_paths):
                continue
            matched_terms.append("path/dll")

        try:
            effective_ts = info.last_run_times_utc[0] if info.last_run_times_utc else datetime.fromtimestamp(os.path.getmtime(pf_path), tz=timezone.utc)
        except OSError:
            effective_ts = None

        if criteria.time_window:
            if effective_ts is None or not (criteria.time_window.start_epoch <= effective_ts.timestamp() <= criteria.time_window.end_epoch):
                continue
            matched_terms.append("time_window")

        if not matched_terms:
            continue

        hits.append(PrefetchHit(info=info, matched_terms=matched_terms, effective_timestamp_utc=effective_ts))
        if progress_cb:
            progress_cb(f"  [PF MATCH] {info.filename} ({', '.join(matched_terms)})")
        if hit_count_cb:
            hit_count_cb(len(hits))

    return hits


# ---------------------------------------------------------------------------
# EVTX deep search (thin loop over evtx_search.search_evtx_file per file)
# ---------------------------------------------------------------------------
def run_evtx_search(
    evtx_files: List[str],
    criteria: EvtxSearchCriteria,
    progress_cb: ProgressCB = None,
    cancel_check: CancelCheck = None,
    hit_count_cb: Optional[Callable[[int], None]] = None,
) -> (List[EvtxHit], Dict[str, str], int):
    all_hits: List[EvtxHit] = []
    errors: Dict[str, str] = {}
    total_scanned = 0

    if evtx_files and not evtx_search.EVTX_AVAILABLE:
        if progress_cb:
            progress_cb(f"  [CAVEAT] python-evtx is not installed; skipping .evtx deep search for all {len(evtx_files)} file(s). Run: pip install python-evtx")
        errors["(all files)"] = f"python-evtx not installed ({evtx_search._IMPORT_ERROR})"
        return all_hits, errors, total_scanned

    for path in evtx_files:
        if cancel_check and cancel_check():
            break
        if progress_cb:
            progress_cb(f"  Scanning {os.path.basename(path)}...")
        hits, err, scanned = search_evtx_file(path, criteria, progress_cb=progress_cb, cancel_check=cancel_check)
        total_scanned += scanned
        if err:
            errors[path] = err
            if progress_cb:
                progress_cb(f"    [CAVEAT] {err}")
        if hits:
            all_hits.extend(hits)
            if progress_cb:
                progress_cb(f"    {len(hits)} hit(s) in {os.path.basename(path)}")
        if hit_count_cb:
            hit_count_cb(len(all_hits))
    return all_hits, errors, total_scanned


# ---------------------------------------------------------------------------
# Other exported text artifacts (setupapi logs, autorunsc/sigcheck output,
# hosts file, the manifest itself)
# ---------------------------------------------------------------------------
def search_other_artifacts(
    case_root: str,
    terms: List[str],
    pattern_mode: str,
    case_sensitive: bool,
    progress_cb: ProgressCB = None,
    cancel_check: CancelCheck = None,
    hit_count_cb: Optional[Callable[[int], None]] = None,
) -> List[TextHit]:
    terms = [t for t in terms if t.strip()]
    if not terms or not case_root or not os.path.isdir(case_root):
        return []
    regexes = [(compile_term(t, pattern_mode, case_sensitive), t) for t in terms]

    files = []
    for pattern in OTHER_ARTIFACT_GLOBS:
        files.extend(str(p) for p in Path(case_root).glob(pattern) if p.is_file())
    files = sorted(set(files))

    hits: List[TextHit] = []
    for fpath in files:
        if cancel_check and cancel_check():
            break
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except OSError:
            continue
        for i, line in enumerate(lines, start=1):
            matched = [label for rx, label in regexes if rx.search(line)]
            if matched:
                hits.append(TextHit(file_path=fpath, line_number=i, line_text=line.strip()[:300], matched_terms=matched))
        if progress_cb and hits:
            progress_cb(f"  [TEXT] {os.path.basename(fpath)}: {sum(1 for h in hits if h.file_path == fpath)} line hit(s)")
        if hit_count_cb:
            hit_count_cb(len(hits))
    return hits


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------
def _new_row(category: str, label: str, src: str, dest: str) -> ManifestRow:
    ts = datetime.now(timezone.utc).isoformat()
    try:
        size = os.path.getsize(dest)
        hashes = hash_file_multi(dest)
        mtime = os.path.getmtime(dest)
        return ManifestRow(category, label, src, dest, size, hashes["sha256"], "OK", "", ts, mtime, hashes["md5"], hashes["sha1"])
    except OSError as exc:
        return ManifestRow(category, label, src, dest, None, None, "ERROR", str(exc), ts)


def export_prefetch_results(hits: List[PrefetchHit], run_dir: str, progress_cb: ProgressCB = None) -> List[ManifestRow]:
    import shutil

    rows: List[ManifestRow] = []
    if not hits:
        return rows
    out_dir = os.path.join(run_dir, "prefetch_matches")
    os.makedirs(out_dir, exist_ok=True)

    summary_csv = os.path.join(out_dir, "prefetch_summary.csv")
    with open(summary_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["filename", "exe_name", "version_label", "run_count_best_effort", "last_run_times_utc_best_effort", "matched_terms", "warnings"])
        for h in hits:
            info = h.info
            writer.writerow(
                [
                    info.filename,
                    info.exe_name_from_header or info.exe_name_from_filename or "",
                    info.version_label,
                    info.run_count if info.run_count is not None else "",
                    "; ".join(t.isoformat() for t in info.last_run_times_utc),
                    ", ".join(h.matched_terms),
                    " | ".join(info.parse_warnings),
                ]
            )

    summary_txt = os.path.join(out_dir, "prefetch_summary.txt")
    with open(summary_txt, "w", encoding="ascii", errors="replace", newline="\r\n") as f:
        for h in hits:
            info = h.info
            f.write(f"{info.filename}\n")
            f.write(f"  Executable : {info.exe_name_from_header or info.exe_name_from_filename or '(unknown)'}\n")
            f.write(f"  Version    : {info.version_label}\n")
            f.write(f"  Run Count  : {info.run_count if info.run_count is not None else 'N/A'} (best-effort)\n")
            f.write(f"  Last Run   : {', '.join(t.isoformat() for t in info.last_run_times_utc) or 'N/A'} (best-effort)\n")
            f.write(f"  Matched On : {', '.join(h.matched_terms)}\n")
            if info.embedded_paths:
                f.write("  Referenced paths/DLLs (sample):\n")
                for p in info.embedded_paths[:10]:
                    f.write(f"    - {p}\n")
            if info.parse_warnings:
                f.write("  Warnings:\n")
                for w in info.parse_warnings:
                    f.write(f"    - {w}\n")
            f.write("\n")

    for h in hits:
        dest = os.path.join(out_dir, h.info.filename)
        try:
            shutil.copy2(h.info.path, dest)
            rows.append(_new_row("Deep_Search_Prefetch", h.info.filename, h.info.path, dest))
            if progress_cb:
                progress_cb(f"  [EXPORTED] {dest}")
        except OSError as exc:
            rows.append(ManifestRow("Deep_Search_Prefetch", h.info.filename, h.info.path, dest, None, None, "ERROR", str(exc), datetime.now(timezone.utc).isoformat()))

    return rows


def export_evtx_results(hits: List[EvtxHit], run_dir: str, progress_cb: ProgressCB = None) -> None:
    if not hits:
        return
    out_dir = os.path.join(run_dir, "evtx_matches")
    os.makedirs(out_dir, exist_ok=True)

    jsonl_path = os.path.join(out_dir, "evtx_hits.jsonl")
    with open(jsonl_path, "w", encoding="utf-8") as f:
        for h in hits:
            record = {
                "evtx_path": h.evtx_path,
                "record_number": h.record_number,
                "event_id": h.event_id,
                "provider": h.provider,
                "channel": h.channel,
                "computer": h.computer,
                "time_created_utc": h.time_created_utc.isoformat() if h.time_created_utc else None,
                "matched_terms": h.matched_terms,
                "fields": h.fields,
            }
            f.write(json.dumps(record) + "\n")

    csv_path = os.path.join(out_dir, "evtx_hits.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["evtx_file", "record_number", "event_id", "provider", "channel", "computer", "time_created_utc", "matched_terms", "key_fields"])
        for h in hits:
            key_fields = "; ".join(f"{k}={v}" for k, v in list(h.fields.items())[:6])
            writer.writerow(
                [
                    os.path.basename(h.evtx_path),
                    h.record_number,
                    h.event_id,
                    h.provider,
                    h.channel,
                    h.computer,
                    h.time_created_utc.isoformat() if h.time_created_utc else "",
                    ", ".join(h.matched_terms),
                    key_fields,
                ]
            )

    txt_path = os.path.join(out_dir, "evtx_hits.txt")
    with open(txt_path, "w", encoding="ascii", errors="replace", newline="\r\n") as f:
        for h in hits:
            f.write(f"[{os.path.basename(h.evtx_path)} #{h.record_number}] EventID={h.event_id} Provider={h.provider} Channel={h.channel}\n")
            f.write(f"  Time: {h.time_created_utc.isoformat() if h.time_created_utc else 'N/A'}  Computer: {h.computer}\n")
            f.write(f"  Matched On: {', '.join(h.matched_terms)}\n")
            for k, v in h.fields.items():
                f.write(f"    {k}: {v}\n")
            f.write("\n")
    if progress_cb:
        progress_cb(f"  [EXPORTED] {len(hits)} evtx hit(s) -> {out_dir}")


def export_other_results(hits: List[TextHit], run_dir: str, progress_cb: ProgressCB = None) -> None:
    if not hits:
        return
    out_dir = os.path.join(run_dir, "other_artifact_matches")
    os.makedirs(out_dir, exist_ok=True)

    csv_path = os.path.join(out_dir, "other_matches.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["file", "line_number", "line_text", "matched_terms"])
        for h in hits:
            writer.writerow([h.file_path, h.line_number, h.line_text, ", ".join(h.matched_terms)])

    txt_path = os.path.join(out_dir, "other_matches.txt")
    with open(txt_path, "w", encoding="ascii", errors="replace", newline="\r\n") as f:
        for h in hits:
            f.write(f"{h.file_path}:{h.line_number}\n")
            f.write(f"  {h.line_text}\n")
            f.write(f"  Matched: {', '.join(h.matched_terms)}\n\n")
    if progress_cb:
        progress_cb(f"  [EXPORTED] {len(hits)} text artifact hit(s) -> {out_dir}")


def write_criteria_snapshot(run_dir: str, lines: List[str]) -> str:
    os.makedirs(run_dir, exist_ok=True)
    path = os.path.join(run_dir, "deep_search_criteria.txt")
    with open(path, "w", encoding="ascii", errors="replace", newline="\r\n") as f:
        f.write("\n".join(lines) + "\n")
    return path


def export_timeline(pf_hits: List[PrefetchHit], evtx_hits: List[EvtxHit], run_dir: str, progress_cb: ProgressCB = None) -> Optional[str]:
    """
    Merges every Prefetch and .evtx hit with a known timestamp into one
    chronologically sorted CSV - triage is usually about building a
    timeline, and without this the two hit sets would otherwise sit in
    separate, unrelated files with no combined view.
    """
    entries = []
    for h in pf_hits:
        if h.effective_timestamp_utc:
            entries.append(
                (
                    h.effective_timestamp_utc,
                    "Prefetch",
                    h.info.filename,
                    h.info.exe_name_from_header or h.info.exe_name_from_filename or "",
                    ", ".join(h.matched_terms),
                    h.info.path,
                )
            )
    for h in evtx_hits:
        if h.time_created_utc:
            entries.append(
                (
                    h.time_created_utc,
                    "EVTX",
                    f"EventID {h.event_id} ({h.provider})",
                    next(iter(h.fields.values()), ""),
                    ", ".join(h.matched_terms),
                    f"{h.evtx_path} #record{h.record_number}",
                )
            )

    if not entries:
        return None

    entries.sort(key=lambda e: e[0])
    os.makedirs(run_dir, exist_ok=True)
    path = os.path.join(run_dir, "Timeline.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp_utc", "source_type", "event", "detail", "matched_terms", "reference"])
        for ts, source_type, event, detail, matched_terms, reference in entries:
            writer.writerow([ts.isoformat(), source_type, event, detail, matched_terms, reference])

    if progress_cb:
        progress_cb(f"  [EXPORTED] {len(entries)}-entry chronological Timeline.csv -> {path}")
    return path

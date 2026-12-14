"""
Manifest (CSV + JSON) and plain-text Investigation_Summary.txt generation.

The summary report is deliberately built from plain ASCII characters only
(no smart quotes, no box-drawing glyphs, no markdown) so it always renders
correctly in Windows Notepad, regardless of code page.
"""

import csv
import json
import os
from dataclasses import asdict
from datetime import datetime
from typing import Dict, List, Optional

from .av_detection import DetectedProduct
from .collector import CollectionResult
from .disk_utils import format_bytes
from .filters import FilterCriteria
from .search_engine import MatchResult
from .sysinternals import ToolStatus

LINE = "=" * 78
THIN = "-" * 78

NEXT_STEPS = {
    "Malware / Virus": [
        "Review Prefetch (.pf) and Amcache entries for the earliest execution of the",
        "suspected binary; correlate the timestamp against Sysmon/Security event logs.",
        "Parse collected registry hives (Run/RunOnce, Services, Scheduled Tasks, WMI",
        "Repository) for persistence mechanisms using tools such as Registry Explorer,",
        "RECmd, or the bundled Autoruns offline output (08_Sysinternals), if collected.",
        "Submit any files recovered from AV/EDR quarantine to a sandbox or hash",
        "reputation service (VirusTotal, internal sandbox) before further analysis.",
        "Review Temp/Downloads staging directories and browser download history for",
        "the initial delivery vector (email attachment, drive-by download, USB, etc.).",
        "If PowerShell or Task Scheduler operational logs were collected, review for",
        "encoded commands, suspicious script blocks, or newly created scheduled tasks.",
    ],
    "Unauthorized Device Connection": [
        "Parse setupapi.dev.log for first-seen timestamps, Device Instance IDs, and",
        "friendly names of newly connected hardware (search for 'Device Install').",
        "Correlate USBSTOR/USB registry keys (collected in the SYSTEM hive) with",
        "setupapi.dev.log timestamps to build a device connection timeline.",
        "Review Security.evtx and Kernel-PnP event logs for the exact time window",
        "around the suspected unauthorized connection.",
        "Check newly added/modified files under user Desktop/Documents/Downloads for",
        "evidence of data staged for exfiltration to the device.",
        "If the device is a storage device, consider forensic imaging of the device",
        "itself (separate from this host triage) to recover file-level artifacts.",
    ],
    "Network & Domain Cross-Check": [
        "Review every entry under 'Match & Hit Summary' tagged 'expected' or 'rogue'",
        "below - these are the specific artifacts where those domains were found.",
        "Cross-reference Netlogon/Directory Service/Security event logs for domain",
        "join, logon, or Kerberos/NTLM authentication activity tied to the rogue",
        "domain or network.",
        "Check the hosts file and DNS Client operational log for manual overrides or",
        "resolutions pointing at the rogue domain/IP range.",
        "If a cross-correlation hit was found (same file references both the expected",
        "and rogue domain), prioritize that artifact for manual timeline analysis.",
    ],
    "Persistence / Autoruns": [
        "Review the Autoruns offline CSV output (08_Sysinternals) for entries with no",
        "valid digital signature, an unusual publisher, or a launch path outside",
        "Program Files/Windows - these are the highest-value persistence leads.",
        "Cross-reference Run/RunOnce/Services/Scheduled Task entries against the",
        "collected Prefetch and Amcache data for first-execution timestamps.",
        "Inspect the WMI Repository export for event filter/consumer bindings, a",
        "common fileless-persistence technique not visible in Run keys.",
    ],
    "Credential & Lateral Movement": [
        "Review Security.evtx for Logon Type 3/10 events, explicit-credential logons",
        "(4648), and new service creation (7045) around the suspected activity window.",
        "Check TerminalServices/RDP and WinRM operational logs for inbound/outbound",
        "remote sessions and correlate source/destination hosts with the filter inputs.",
        "Review SMBClient/SMBServer logs for anomalous share access patterns",
        "consistent with lateral movement (admin shares, PsExec-style service binaries).",
        "Treat any SAM/SECURITY hive findings as highly sensitive; handle and store",
        "per your organization's credential-evidence policy.",
    ],
    "Data Staging & Exfiltration": [
        "Review files flagged by the archive/sensitive extension filter for creation",
        "bursts (many files created within a short window) - a strong staging signal.",
        "Correlate staged-file timestamps against USB connection, cloud-sync, or",
        "browser upload/download artifacts collected under 06_Network_Domain.",
        "Check for unusually large or newly created archives in Temp/Downloads/Desktop",
        "that do not match normal user activity for the account.",
    ],
    "Software / Config Change": [
        "Review Uninstall registry key exports for newly installed remote-access,",
        "tunneling, or administrative tools inconsistent with approved software lists.",
        "Check Defender/Firewall/Audit-Policy related registry values and event logs",
        "for exclusions, disabled protections, or policy downgrades.",
        "Correlate install/config-change timestamps against setupapi logs and the",
        "time window supplied in the filter criteria.",
    ],
    "Custom Hunt": [
        "This was a freeform/custom collection - review the categories and filter",
        "criteria actually selected for this run (see sections below) before drawing",
        "conclusions; no profile-specific assumptions were applied.",
    ],
}

GENERIC_NEXT_STEPS = [
    "Review the Collection_Manifest.csv/.json for any ERROR entries - these mark",
    "files that were locked, permission-denied, or otherwise inaccessible, and may",
    "need to be revisited with elevated privileges or a dedicated imaging tool.",
    "Preserve this entire case output folder (read-only) as the record of collection;",
    "do not edit collected artifacts in place.",
]


MANIFEST_FIELDNAMES = ["category", "label", "source_path", "destination_path", "size_bytes", "sha256", "status", "error_message", "timestamp_utc", "source_mtime_utc", "md5", "sha1"]


def write_manifest(result: CollectionResult, case_root: str) -> (str, str):
    reports_dir = os.path.join(case_root, "07_Reports")
    os.makedirs(reports_dir, exist_ok=True)
    csv_path = os.path.join(reports_dir, "Collection_Manifest.csv")
    json_path = os.path.join(reports_dir, "Collection_Manifest.json")

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=MANIFEST_FIELDNAMES)
        writer.writeheader()
        for row in result.rows:
            writer.writerow(asdict(row))

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump([asdict(row) for row in result.rows], f, indent=2)

    return csv_path, json_path


def append_manifest(new_rows: List, case_root: str) -> (str, str):
    """
    Appends post-collection export rows (ManifestRow instances) onto an
    existing case's Collection_Manifest.csv/.json without disturbing what
    was already recorded there - used by the post-collection "Export More
    Logs / Artifacts" and Deep Search export steps, which may run long
    after (or in a different session from) the original collection.
    """
    reports_dir = os.path.join(case_root, "07_Reports")
    os.makedirs(reports_dir, exist_ok=True)
    csv_path = os.path.join(reports_dir, "Collection_Manifest.csv")
    json_path = os.path.join(reports_dir, "Collection_Manifest.json")

    existing: List[dict] = []
    if os.path.isfile(csv_path):
        with open(csv_path, newline="", encoding="utf-8") as f:
            existing = list(csv.DictReader(f))

    combined = existing + [asdict(r) for r in new_rows]

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=MANIFEST_FIELDNAMES)
        writer.writeheader()
        for row in combined:
            writer.writerow({k: row.get(k, "") for k in MANIFEST_FIELDNAMES})

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(combined, f, indent=2)

    return csv_path, json_path


def append_section(case_root: str, title: str, body_lines: List[str]) -> str:
    """
    Inserts a new section into the existing Investigation_Summary.txt,
    just before the closing "END OF REPORT" footer, so repeated
    post-collection exports/deep-search runs accumulate in one report
    instead of overwriting prior findings. If no report exists yet (e.g.
    deep search run before any initial collection finished), a minimal one
    is created.
    """
    reports_dir = os.path.join(case_root, "07_Reports")
    os.makedirs(reports_dir, exist_ok=True)
    path = os.path.join(reports_dir, "Investigation_Summary.txt")

    if os.path.isfile(path):
        with open(path, "r", encoding="ascii", errors="replace") as f:
            existing_text = f.read()
    else:
        existing_text = LINE + "\n" + "DFIR DEAD-BOX / ATTACHED-DISK TRIAGE - INVESTIGATION SUMMARY".center(78) + "\n" + LINE + "\n\n"

    footer_marker = LINE + "\n" + "END OF REPORT".center(78) + "\n" + LINE
    if footer_marker in existing_text:
        existing_text = existing_text.split(footer_marker)[0]

    section = [THIN, title, THIN]
    section.extend(body_lines)
    section.append("")

    full_text = existing_text.rstrip("\n") + "\n\n" + "\n".join(section) + "\n" + footer_marker + "\n"

    with open(path, "w", encoding="ascii", errors="replace", newline="\r\n") as f:
        f.write(full_text)

    return path


def _kv(key: str, value: str, width: int = 28) -> str:
    return f"{key.ljust(width)}: {value}"


def build_summary_report(
    case_id: str,
    notes: str,
    target_root: str,
    case_root: str,
    profile_name: str,
    started_at: datetime,
    finished_at: datetime,
    detected_av: List[DetectedProduct],
    result: CollectionResult,
    criteria: Optional[FilterCriteria] = None,
    match_result: Optional[MatchResult] = None,
    sysinternals_status: Optional[Dict[str, ToolStatus]] = None,
    sysinternals_log: Optional[List[str]] = None,
    examiner: str = "",
) -> str:
    out = []
    out.append(LINE)
    out.append("DFIR DEAD-BOX / ATTACHED-DISK TRIAGE - INVESTIGATION SUMMARY".center(78))
    out.append(LINE)
    out.append("")
    out.append(_kv("Case ID", case_id or "(not specified)"))
    out.append(_kv("Examiner / Analyst", examiner or "(not specified)"))
    out.append(_kv("Incident Profile", profile_name))
    out.append(_kv("Target Disk / Volume", target_root))
    out.append(_kv("Case Output Folder", case_root))
    out.append(_kv("Collection Started (UTC)", started_at.strftime("%Y-%m-%d %H:%M:%S")))
    out.append(_kv("Collection Finished (UTC)", finished_at.strftime("%Y-%m-%d %H:%M:%S")))
    out.append(_kv("Duration", str(finished_at - started_at).split(".")[0]))
    out.append("")
    out.append("Investigation Notes:")
    if notes:
        for line in notes.splitlines() or [""]:
            out.append(f"  {line}")
    else:
        out.append("  (none provided)")
    out.append("")

    out.append(THIN)
    out.append("COLLECTION SUMMARY")
    out.append(THIN)
    out.append(_kv("Files Collected OK", str(result.ok_count)))
    out.append(_kv("Files With Errors", str(result.error_count)))
    if result.duplicate_count:
        out.append(_kv("Duplicate References", f"{result.duplicate_count} (same file wanted by more than one category; collected/hashed once)"))
    out.append(_kv("Total Data Collected", format_bytes(result.total_bytes)))
    out.append("")
    out.append("By Category:")
    by_cat = result.by_category()
    width = max((len(c) for c in by_cat), default=20) + 2
    for cat, rows in sorted(by_cat.items()):
        ok = sum(1 for r in rows if r.status == "OK")
        err = sum(1 for r in rows if r.status == "ERROR")
        dup = sum(1 for r in rows if r.status == "DUPLICATE")
        line = f"  {cat.ljust(width)} OK: {ok:<6} ERROR: {err:<6}"
        if dup:
            line += f" DUP: {dup:<6}"
        out.append(line)
    out.append("")

    out.append(THIN)
    out.append("DETECTED AV / EDR PRODUCTS")
    out.append(THIN)
    if detected_av:
        for prod in detected_av:
            out.append(f"  - {prod.vendor}")
            if prod.matched_markers:
                out.append(f"      Install marker(s) found: {', '.join(prod.matched_markers)}")
            if prod.existing_quarantine_paths:
                out.append(f"      Quarantine/log path(s) collected: {', '.join(prod.existing_quarantine_paths)}")
    else:
        out.append("  No known AV/EDR install markers were found on this disk.")
    out.append("")

    # ---- Offline Filter Criteria -----------------------------------
    if criteria and not criteria.is_empty():
        out.append(THIN)
        out.append("OFFLINE FILTER CRITERIA (100% local, deterministic - no AI/network)")
        out.append(THIN)
        out.append(_kv("Pattern Matching Mode", criteria.pattern_mode))
        if criteria.time_window:
            out.append(_kv("Time Window", criteria.time_window.display))
        if criteria.extensions:
            out.append(_kv("File Extension Filter", ", ".join(criteria.extensions)))
        if criteria.terms:
            out.append("Search Terms:")
            by_label: Dict[str, List[str]] = {}
            for t in criteria.terms:
                by_label.setdefault(t.source_label, []).append(t.value)
            for label, values in by_label.items():
                out.append(f"  {label}: {', '.join(values)}")
        out.append("")

    # ---- Match & Hit Summary ----------------------------------------
    if match_result is not None and criteria and not criteria.is_empty():
        out.append(THIN)
        out.append("MATCH & HIT SUMMARY")
        out.append(THIN)
        out.append(_kv("Files Scanned", str(match_result.scanned_count)))
        out.append(_kv("Files Matched", str(len(match_result.matched))))
        out.append("")
        if match_result.term_hit_counts:
            out.append("Hit counts per term:")
            for term, count in sorted(match_result.term_hit_counts.items(), key=lambda kv: -kv[1]):
                out.append(f"  {str(count).rjust(4)}  {term}")
            out.append("")
        if match_result.matched:
            out.append("Top matching paths (up to 25 shown; full list in Matched_Findings/):")
            for mr in match_result.matched[:25]:
                out.append(f"  - {mr.row.source_path}")
                out.append(f"      Reasons: {', '.join(mr.reasons)}")
            if len(match_result.matched) > 25:
                out.append(f"  ... and {len(match_result.matched) - 25} more. See Matched_Findings/ and Collection_Manifest.")
            out.append("")
        else:
            out.append("  No matches found for the supplied filter criteria.")
            out.append("")
        if match_result.correlated_files:
            out.append("  *** CROSS-CORRELATION ALERT ***")
            out.append("  The following files reference BOTH an 'expected' and a 'rogue'-role term")
            out.append("  (e.g. Expected Domain and Rogue Domain both present in the same file):")
            for p in match_result.correlated_files:
                out.append(f"    - {p}")
            out.append("")
        if match_result.skipped_too_large:
            out.append(f"  NOTE: {len(match_result.skipped_too_large)} collected file(s) exceeded the scan size")
            out.append("  limit and were not content-scanned (review manually):")
            for p in match_result.skipped_too_large[:15]:
                out.append(f"    - {p}")
            out.append("")

    # ---- Sysinternals Tool Status -------------------------------------
    if sysinternals_status is not None:
        out.append(THIN)
        out.append("SYSINTERNALS TOOL STATUS (local, offline use only)")
        out.append(THIN)
        for name, status in sysinternals_status.items():
            state = f"FOUND ({os.path.basename(status.primary)})" if status.available else "NOT FOUND"
            out.append(_kv(f"  {name}", state))
        out.append("")
        if sysinternals_log:
            out.append("Notes / caveats:")
            for line in sysinternals_log:
                out.append(f"  - {line}")
            out.append("")

    out.append(THIN)
    out.append("RECOMMENDED NEXT INVESTIGATIVE STEPS")
    out.append(THIN)
    for line in NEXT_STEPS.get(profile_name, []):
        out.append(f"  {line}")
    out.append("")
    for line in GENERIC_NEXT_STEPS:
        out.append(f"  {line}")
    out.append("")

    if result.error_count:
        out.append(THIN)
        out.append("ERRORS / INACCESSIBLE FILES (see Collection_Manifest.csv for full list)")
        out.append(THIN)
        shown = 0
        for row in result.rows:
            if row.status == "ERROR":
                out.append(f"  - {row.source_path}")
                out.append(f"      {row.error_message}")
                shown += 1
                if shown >= 25:
                    remaining = result.error_count - shown
                    if remaining > 0:
                        out.append(f"  ... and {remaining} more. See Collection_Manifest.csv.")
                    break
        out.append("")

    out.append(LINE)
    out.append("END OF REPORT".center(78))
    out.append(LINE)

    return "\n".join(out) + "\n"


def write_summary_report(text: str, case_root: str) -> str:
    reports_dir = os.path.join(case_root, "07_Reports")
    os.makedirs(reports_dir, exist_ok=True)
    path = os.path.join(reports_dir, "Investigation_Summary.txt")
    # Force CRLF + ASCII so Notepad on any Windows build renders it cleanly.
    with open(path, "w", encoding="ascii", errors="replace", newline="\r\n") as f:
        f.write(text)
    return path

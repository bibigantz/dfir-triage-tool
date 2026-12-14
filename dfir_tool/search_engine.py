"""
Offline matching engine: applies a FilterCriteria (from filters.py) against
already-collected artifacts.

100% deterministic, rule-based string/byte matching - exact/substring,
shell-style wildcard (`*`, `?`), or regex, each compiled once and reused.
No network access, no AI/ML/LLM involvement anywhere in this module.

Content matching reads each collected file's raw bytes and checks two
decoded views:
  * "ascii" view  - raw bytes decoded 1:1 as latin-1 (byte-preserving), so
    any ASCII/Latin-1 text embedded in a binary file (hive, .evtx, etc.)
    is directly searchable.
  * "utf-16-le" view - the same bytes with every NUL byte stripped, which
    reconstructs ASCII-range UTF-16LE text (the encoding Windows uses for
    most strings in registry hives and .evtx records) into a plain string.
This is a lightweight "strings"-style scan, not a structured per-record
parse of each artifact format - fast and dependency-free, intended to flag
which collected files deserve closer manual review.
"""

import os
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from .collector import ManifestRow
from .filters import FilterCriteria, SearchTerm, compile_term

# Files larger than this are skipped (flagged, not scanned) to keep triage
# runs fast; large files should be examined with dedicated forensic tools.
MAX_SCAN_BYTES = 200 * 1024 * 1024


@dataclass
class CompiledTerm:
    term: SearchTerm
    regex: re.Pattern


@dataclass
class MatchHit:
    term: SearchTerm
    where: str  # "content" or "path"
    encoding: Optional[str] = None  # "ascii" or "utf-16-le" for content hits


@dataclass
class MatchedRow:
    row: ManifestRow
    hits: List[MatchHit] = field(default_factory=list)
    extension_hit: Optional[str] = None
    in_time_window: bool = False

    @property
    def reasons(self) -> List[str]:
        out = [f"{h.where}:{h.term.source_label}='{h.term.value}'" + (f" ({h.encoding})" if h.encoding else "") for h in self.hits]
        if self.extension_hit:
            out.append(f"extension:{self.extension_hit}")
        if self.in_time_window:
            out.append("time_window")
        return out


@dataclass
class MatchResult:
    matched: List[MatchedRow] = field(default_factory=list)
    term_hit_counts: Dict[str, int] = field(default_factory=dict)
    correlated_files: List[str] = field(default_factory=list)
    skipped_too_large: List[str] = field(default_factory=list)
    scanned_count: int = 0


def _compile_terms(criteria: FilterCriteria) -> List[CompiledTerm]:
    return [CompiledTerm(term=t, regex=compile_term(t.value, criteria.pattern_mode)) for t in criteria.terms if t.value.strip()]


def _record_hit(counts: Dict[str, int], term: SearchTerm):
    key = f"{term.source_label}: {term.value}"
    counts[key] = counts.get(key, 0) + 1


def evaluate(rows: List[ManifestRow], criteria: FilterCriteria, progress_cb=None) -> MatchResult:
    result = MatchResult()
    if criteria.is_empty():
        return result

    compiled_terms = _compile_terms(criteria)

    for row in rows:
        if row.status != "OK" or not row.destination_path:
            continue
        result.scanned_count += 1
        mr = MatchedRow(row=row)

        # Path-based matching (cheap, always attempted regardless of size).
        for ct in compiled_terms:
            if ct.regex.search(row.source_path):
                mr.hits.append(MatchHit(term=ct.term, where="path"))
                _record_hit(result.term_hit_counts, ct.term)

        # Extension filter.
        if criteria.extensions:
            lower_src = row.source_path.lower()
            for ext in criteria.extensions:
                if lower_src.endswith(ext):
                    mr.extension_hit = ext
                    break

        # Time-window filter (uses the preserved source mtime).
        if criteria.time_window and row.source_mtime_utc is not None:
            if criteria.time_window.start_epoch <= row.source_mtime_utc <= criteria.time_window.end_epoch:
                mr.in_time_window = True

        # Content matching - size-guarded.
        if compiled_terms and os.path.isfile(row.destination_path):
            try:
                size = os.path.getsize(row.destination_path)
            except OSError:
                size = None
            if size is not None and size > MAX_SCAN_BYTES:
                result.skipped_too_large.append(row.destination_path)
            elif size is not None:
                try:
                    with open(row.destination_path, "rb") as f:
                        buf = f.read()
                except OSError:
                    buf = b""
                if buf:
                    text_ascii = buf.decode("latin-1", errors="ignore")
                    text_nonull = buf.replace(b"\x00", b"").decode("latin-1", errors="ignore")
                    for ct in compiled_terms:
                        if ct.regex.search(text_ascii):
                            mr.hits.append(MatchHit(term=ct.term, where="content", encoding="ascii"))
                            _record_hit(result.term_hit_counts, ct.term)
                        elif ct.regex.search(text_nonull):
                            mr.hits.append(MatchHit(term=ct.term, where="content", encoding="utf-16-le"))
                            _record_hit(result.term_hit_counts, ct.term)

        if mr.hits or mr.extension_hit or mr.in_time_window:
            result.matched.append(mr)
            if progress_cb:
                progress_cb(f"  [MATCH] {row.source_path}  ({', '.join(mr.reasons)})")

    result.correlated_files = _correlate_roles(result.matched)
    return result


def _correlate_roles(matched: List[MatchedRow]) -> List[str]:
    """Files where terms tagged both 'expected' and 'rogue' role were found."""
    correlated = []
    for mr in matched:
        roles = {h.term.role for h in mr.hits if h.term.role}
        if "expected" in roles and "rogue" in roles:
            correlated.append(mr.row.destination_path)
    return correlated


def scan_text_lines(lines: List[str], criteria: FilterCriteria) -> List[Tuple[int, str, List[str]]]:
    """Generic line-based scan (used for Sysinternals autorunsc CSV output)."""
    if criteria.is_empty():
        return []
    compiled_terms = _compile_terms(criteria)
    hits = []
    for i, line in enumerate(lines, start=1):
        matched_labels = []
        for ct in compiled_terms:
            if ct.regex.search(line):
                matched_labels.append(f"{ct.term.source_label}='{ct.term.value}'")
        if matched_labels:
            hits.append((i, line, matched_labels))
    return hits


def export_matched_findings(matched: List[MatchedRow], case_root: str, progress_cb=None) -> List[ManifestRow]:
    """
    Copies every matched artifact (already collected read-only from the
    target disk) into case_root/Matched_Findings, mirroring its path under
    the normal case subfolders. This never re-touches the target disk -
    it only copies our own already-collected copy.
    """
    new_rows: List[ManifestRow] = []
    matched_dir = os.path.join(case_root, "Matched_Findings")
    for mr in matched:
        src = mr.row.destination_path
        if not os.path.isfile(src):
            continue
        rel = os.path.relpath(src, case_root)
        dest = os.path.join(matched_dir, rel)
        ts = datetime.now(timezone.utc).isoformat()
        try:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy2(src, dest)
            size = os.path.getsize(dest)
            mtime = os.path.getmtime(dest)
            # src is itself an already-collected, already-hashed copy - copy2
            # produces a byte-identical file, so reuse those hashes instead
            # of re-reading and re-hashing the same bytes a second time.
            new_rows.append(ManifestRow("Matched_Findings", mr.row.label, src, dest, size, mr.row.sha256, "OK", "", ts, mtime, mr.row.md5, mr.row.sha1))
            if progress_cb:
                progress_cb(f"  [EXPORTED] {dest}")
        except OSError as exc:
            new_rows.append(ManifestRow("Matched_Findings", mr.row.label, src, dest, None, None, "ERROR", str(exc), ts))
    return new_rows

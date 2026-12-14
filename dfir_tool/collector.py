"""
Collection engine: walks ArtifactSpec entries, copies matching files from
the target disk into the structured case output folder, and builds a
manifest (source, destination, size, SHA-256, status) of every file
touched.

Design goals (DFIR-safety):
  * Target disk is only ever opened for reading. shutil.copy2 reads the
    source and writes only to the destination (case output folder); the
    source file's own mtime/atime are never modified by this tool.
  * A single locked/inaccessible/corrupt file must never abort the whole
    collection - every copy is individually try/except'd and recorded in
    the manifest with an ERROR status plus the exception message, and the
    run continues.
"""

import fnmatch
import os
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

from .constants import ArtifactSpec, EXCLUDED_USER_DIRS
from .hashing import hash_file_multi

ProgressCB = Optional[Callable[[str], None]]


@dataclass
class ManifestRow:
    category: str
    label: str
    source_path: str
    destination_path: str
    size_bytes: Optional[int]
    sha256: Optional[str]
    status: str  # "OK" or "ERROR" or "SKIPPED"
    error_message: str
    timestamp_utc: str
    # UTC epoch seconds of the source file's last-modified time, preserved on
    # the destination copy by shutil.copy2. Populated only for OK rows; used
    # by the offline time-window filter. None for ERROR/SKIPPED rows.
    source_mtime_utc: Optional[float] = None
    # MD5/SHA-1 alongside SHA-256 (computed together, single read pass) so
    # this manifest can be cross-referenced against whichever hash a given
    # threat-intel feed, blocklist, or NSRL-style known-file set uses.
    md5: Optional[str] = None
    sha1: Optional[str] = None


@dataclass
class CollectionResult:
    rows: List[ManifestRow] = field(default_factory=list)

    @property
    def ok_count(self):
        return sum(1 for r in self.rows if r.status == "OK")

    @property
    def error_count(self):
        return sum(1 for r in self.rows if r.status == "ERROR")

    @property
    def duplicate_count(self):
        return sum(1 for r in self.rows if r.status == "DUPLICATE")

    @property
    def total_bytes(self):
        return sum(r.size_bytes or 0 for r in self.rows if r.status == "OK")

    def by_category(self):
        out: Dict[str, List[ManifestRow]] = {}
        for r in self.rows:
            out.setdefault(r.category, []).append(r)
        return out


def _log(progress_cb: ProgressCB, msg: str):
    if progress_cb:
        progress_cb(msg)


def discover_user_profiles(target_root: str) -> List[str]:
    """Returns full paths to each real user profile under <target_root>\\Users."""
    users_dir = os.path.join(target_root, "Users")
    if not os.path.isdir(users_dir):
        return []
    profiles = []
    try:
        for entry in os.scandir(users_dir):
            if entry.is_dir() and entry.name not in EXCLUDED_USER_DIRS:
                profiles.append(entry.path)
    except OSError:
        pass
    return profiles


def _copy_one_file(src: str, dest: str, category: str, label: str, progress_cb: ProgressCB, seen: Optional[Dict[str, ManifestRow]] = None) -> ManifestRow:
    ts = datetime.now(timezone.utc).isoformat()

    # Several categories/profiles can reference the same underlying file
    # (e.g. the SYSTEM hive is relevant to many incident profiles, and
    # "Custom Hunt" merges every category together). Detect that and skip
    # re-reading/re-hashing it - just record that this category also
    # wanted it, pointing at the one real copy already made.
    norm_src = os.path.normcase(os.path.abspath(src))
    if seen is not None and norm_src in seen:
        prior = seen[norm_src]
        _log(progress_cb, f"  [DUPLICATE] {src} (already collected under '{prior.category}')")
        return ManifestRow(category, label, src, prior.destination_path, prior.size_bytes, prior.sha256, "DUPLICATE", f"Same file already collected under category '{prior.category}'", ts, prior.source_mtime_utc, prior.md5, prior.sha1)

    try:
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copy2(src, dest)
        size = os.path.getsize(dest)
        hashes = hash_file_multi(dest)
        mtime = os.path.getmtime(dest)
        _log(progress_cb, f"  [OK] {src}")
        row = ManifestRow(category, label, src, dest, size, hashes["sha256"], "OK", "", ts, mtime, hashes["md5"], hashes["sha1"])
        if seen is not None:
            seen[norm_src] = row
        return row
    except OSError as exc:
        _log(progress_cb, f"  [ERROR] {src} -> {exc}")
        return ManifestRow(category, label, src, dest, None, None, "ERROR", str(exc), ts)


def _collect_dir(src_dir: str, dest_dir: str, category: str, label: str, progress_cb: ProgressCB, seen: Optional[Dict[str, ManifestRow]] = None) -> List[ManifestRow]:
    rows = []
    if not os.path.isdir(src_dir):
        return rows
    for root, _dirs, files in os.walk(src_dir):
        rel = os.path.relpath(root, src_dir)
        for fname in files:
            src = os.path.join(root, fname)
            dest = os.path.join(dest_dir, rel, fname) if rel != "." else os.path.join(dest_dir, fname)
            rows.append(_copy_one_file(src, dest, category, label, progress_cb, seen))
    return rows


def _collect_glob(src_dir: str, dest_dir: str, pattern: str, recursive: bool, category: str, label: str, progress_cb: ProgressCB, seen: Optional[Dict[str, ManifestRow]] = None) -> List[ManifestRow]:
    rows = []
    if not os.path.isdir(src_dir):
        return rows
    if recursive:
        for root, _dirs, files in os.walk(src_dir):
            rel = os.path.relpath(root, src_dir)
            for fname in files:
                if fnmatch.fnmatch(fname, pattern):
                    src = os.path.join(root, fname)
                    dest = os.path.join(dest_dir, rel, fname) if rel != "." else os.path.join(dest_dir, fname)
                    rows.append(_copy_one_file(src, dest, category, label, progress_cb, seen))
    else:
        try:
            entries = os.listdir(src_dir)
        except OSError as exc:
            _log(progress_cb, f"  [ERROR] listing {src_dir} -> {exc}")
            return rows
        for fname in entries:
            if fnmatch.fnmatch(fname, pattern):
                src = os.path.join(src_dir, fname)
                if os.path.isfile(src):
                    rows.append(_copy_one_file(src, os.path.join(dest_dir, fname), category, label, progress_cb, seen))
    return rows


def _has_wildcard_dir_component(rel_path: str) -> bool:
    """True if any DIRECTORY component (not the final one) of rel_path has
    a glob char - e.g. Firefox's randomized profile folder name in
    'AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\*\\places.sqlite'."""
    dirname = os.path.dirname(rel_path)
    return any(ch in dirname for ch in "*?[]")


def _resolve_wildcard_dirs(base_dir: str, rel_path: str) -> List[str]:
    """
    Expands a rel_path whose directory portion contains a wildcard
    component into every concrete matching path under base_dir, leaving
    the final path component (filename or glob pattern) untouched - that
    part is still handled by the normal file/dir/glob `kind` logic.
    Returns [] if nothing matches (same as any other "not found" case).
    """
    *dir_parts, last_part = rel_path.replace("/", "\\").split("\\")
    current = [base_dir]
    for part in dir_parts:
        if any(ch in part for ch in "*?[]"):
            next_current = []
            for cur in current:
                try:
                    entries = os.listdir(cur)
                except OSError:
                    continue
                for entry in entries:
                    full = os.path.join(cur, entry)
                    if os.path.isdir(full) and fnmatch.fnmatch(entry, part):
                        next_current.append(full)
            current = next_current
        else:
            current = [os.path.join(cur, part) for cur in current]
    return [os.path.join(cur, last_part) for cur in current]


def collect_spec(spec: ArtifactSpec, target_root: str, case_root: str, user_profiles: List[str], category: str, progress_cb: ProgressCB, seen: Optional[Dict[str, ManifestRow]] = None) -> List[ManifestRow]:
    rows = []
    bases = []
    if spec.per_user:
        for user_path in user_profiles:
            username = os.path.basename(user_path.rstrip("\\/"))
            bases.append((user_path, spec.rel_path, os.path.join(case_root, spec.subfolder, username)))
    else:
        bases.append((target_root, spec.rel_path, os.path.join(case_root, spec.subfolder)))

    for base_dir, rel_path, dest_dir in bases:
        if _has_wildcard_dir_component(rel_path):
            srcs = _resolve_wildcard_dirs(base_dir, rel_path)
        else:
            srcs = [os.path.join(base_dir, rel_path)]

        for src in srcs:
            # A wildcard dir component can match more than one concrete
            # folder (e.g. two Firefox profiles) - disambiguate the
            # destination with the resolved match's own folder name so
            # multiple matches never overwrite each other.
            resolved_dest_dir = dest_dir
            if _has_wildcard_dir_component(rel_path):
                resolved_dest_dir = os.path.join(dest_dir, os.path.basename(os.path.dirname(src)))

            if spec.kind == "file":
                if os.path.isfile(src):
                    dest = os.path.join(resolved_dest_dir, os.path.basename(src))
                    rows.append(_copy_one_file(src, dest, category, spec.label, progress_cb, seen))
                elif not spec.optional:
                    rows.append(ManifestRow(category, spec.label, src, "", None, None, "SKIPPED", "File not found", datetime.now(timezone.utc).isoformat()))
            elif spec.kind == "dir":
                leaf = os.path.basename(src.rstrip("\\/")) or "root"
                rows.extend(_collect_dir(src, os.path.join(resolved_dest_dir, leaf), category, spec.label, progress_cb, seen))
            elif spec.kind == "glob":
                rows.extend(_collect_glob(src, resolved_dest_dir, spec.pattern or "*", spec.recursive, category, spec.label, progress_cb, seen))
    return rows


def run_collection(
    target_root: str,
    case_root: str,
    categories: Dict[str, List[ArtifactSpec]],
    progress_cb: ProgressCB = None,
) -> CollectionResult:
    """
    categories: mapping of category label -> list of ArtifactSpec to collect
    (already filtered down to whatever the analyst toggled on in the GUI).
    """
    result = CollectionResult()
    user_profiles = discover_user_profiles(target_root)
    _log(progress_cb, f"Discovered {len(user_profiles)} user profile(s) under {target_root}\\Users")

    # Shared across every category in this run so the same underlying file
    # referenced by two different categories (common once multiple
    # profiles' categories are combined, e.g. "Custom Hunt") is only
    # actually read/hashed once.
    seen: Dict[str, ManifestRow] = {}

    for category, specs in categories.items():
        _log(progress_cb, f"\n=== Collecting: {category} ===")
        for spec in specs:
            _log(progress_cb, f"-> {spec.label}")
            try:
                rows = collect_spec(spec, target_root, case_root, user_profiles, category, progress_cb, seen)
                result.rows.extend(rows)
            except Exception as exc:  # last-resort guard: one bad spec must not kill the run
                _log(progress_cb, f"  [ERROR] unexpected failure collecting {spec.label}: {exc}")
                result.rows.append(
                    ManifestRow(category, spec.label, spec.rel_path, "", None, None, "ERROR", str(exc), datetime.now(timezone.utc).isoformat())
                )
    return result


def copy_quarantine_paths(target_root: str, case_root: str, vendor: str, rel_paths: List[str], progress_cb: ProgressCB) -> List[ManifestRow]:
    rows = []
    category = "AV/EDR Quarantine"
    for rel in rel_paths:
        src = os.path.join(target_root, rel)
        if os.path.isdir(src):
            leaf = os.path.basename(rel.rstrip("\\/"))
            dest_dir = os.path.join(case_root, "01_AV_Quarantine", vendor.replace("/", "-"), leaf)
            rows.extend(_collect_dir(src, dest_dir, category, f"{vendor}: {leaf}", progress_cb))
        elif os.path.isfile(src):
            dest = os.path.join(case_root, "01_AV_Quarantine", vendor.replace("/", "-"), os.path.basename(rel))
            rows.append(_copy_one_file(src, dest, category, f"{vendor}: {rel}", progress_cb))
    return rows

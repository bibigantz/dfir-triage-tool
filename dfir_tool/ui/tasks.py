"""
Background-thread task functions. Each one is plain Python - no Qt, no
widgets - and only talks to the backend modules in `dfir_tool`. They
accept a `signals` object (see workers.py) with `.log.emit(str)` and
`.hitcount.emit(int)` for progress reporting, and return a plain dict
the UI layer uses to populate the Dashboard / enable follow-up buttons.
"""

import os
from datetime import datetime, timezone

from .. import av_detection, collector, deep_search, evtx_search, filters, ntfs_raw, report, search_engine, sysinternals
from ..constants import ArtifactSpec
from ..hashing import hash_file_multi

MAX_SIGCHECK_FILES = 10
MAX_STRINGS_FILES = 10
MAX_STRINGS_FILE_SIZE = 5 * 1024 * 1024
SIGCHECK_EXTENSIONS = (".exe", ".dll", ".sys", ".scr", ".ocx")


def run_collection_task(
    signals,
    target_root,
    case_root,
    selected_categories,
    profile_name,
    case_id,
    notes,
    criteria,
    use_autoruns,
    use_sigcheck,
    use_strings,
    sysinternals_status,
    examiner="",
):
    def log(msg):
        signals.log.emit(msg)

    os.makedirs(case_root, exist_ok=True)
    started_at = datetime.now(timezone.utc)

    log(f"Target: {target_root}")
    log(f"Case folder: {case_root}")
    log("Detecting installed AV/EDR products...")
    detected_av = av_detection.detect_av_products(target_root)
    for prod in detected_av:
        log(f"  Detected: {prod.vendor}")

    result = collector.run_collection(target_root, case_root, selected_categories, log)

    for prod in detected_av:
        if prod.existing_quarantine_paths:
            rows = collector.copy_quarantine_paths(target_root, case_root, prod.vendor, prod.existing_quarantine_paths, log)
            result.rows.extend(rows)

    sysinternals_log = []
    if use_autoruns and sysinternals_status["autoruns"].available:
        _run_autoruns_step(target_root, case_root, log, sysinternals_log, sysinternals_status, result)
    elif use_autoruns:
        sysinternals_log.append("autorunsc requested but not found in Sysinternals folder - skipped.")
    else:
        sysinternals_log.append("autorunsc not requested - raw registry hives (if selected) are still collected under 03_Registry_Hives for offline parsing.")

    log("\nApplying offline search & filter criteria...")
    match_result = search_engine.evaluate(result.rows, criteria, log)
    log(f"  Scanned {match_result.scanned_count} file(s); {len(match_result.matched)} matched.")

    if match_result.matched:
        log("  Exporting matched findings...")
        matched_rows = search_engine.export_matched_findings(match_result.matched, case_root, log)
        result.rows.extend(matched_rows)

        if use_sigcheck and sysinternals_status["sigcheck"].available:
            _run_sigcheck_step(match_result, case_root, log, sysinternals_log, sysinternals_status)
        elif use_sigcheck:
            sysinternals_log.append("sigcheck requested but not found in Sysinternals folder - skipped.")

        if use_strings and sysinternals_status["strings"].available:
            _run_strings_step(match_result, case_root, log, sysinternals_log, sysinternals_status)
        elif use_strings:
            sysinternals_log.append("strings requested but not found in Sysinternals folder - skipped.")

    finished_at = datetime.now(timezone.utc)

    log("\nWriting manifest and summary report...")
    report.write_manifest(result, case_root)
    summary_text = report.build_summary_report(
        case_id=case_id,
        notes=notes,
        target_root=target_root,
        case_root=case_root,
        profile_name=profile_name,
        started_at=started_at,
        finished_at=finished_at,
        detected_av=detected_av,
        result=result,
        criteria=criteria,
        match_result=match_result,
        sysinternals_status=sysinternals_status,
        sysinternals_log=sysinternals_log,
        examiner=examiner,
    )
    summary_path = report.write_summary_report(summary_text, case_root)

    log(f"\nDone. {result.ok_count} file(s) collected, {result.error_count} error(s), {len(match_result.matched)} matched.")

    return {
        "case_root": case_root,
        "summary_path": summary_path,
        "summary_text": summary_text,
        "profile_name": profile_name,
        "case_id": case_id,
        "examiner": examiner,
        "target_root": target_root,
        "started_at": started_at,
        "finished_at": finished_at,
        "detected_av": detected_av,
        "result": result,
        "criteria": criteria,
        "match_result": match_result,
        "sysinternals_log": sysinternals_log,
    }


def _run_autoruns_step(target_root, case_root, log, sysinternals_log, sysinternals_status, result):
    user_profiles = collector.discover_user_profiles(target_root)
    windows_dir = os.path.join(target_root, "Windows")
    sysi_dir = os.path.join(case_root, "08_Sysinternals")
    os.makedirs(sysi_dir, exist_ok=True)

    if not user_profiles:
        sysinternals_log.append("autorunsc: no user profile directory found on target disk - offline -z mode needs one; skipped. Raw hives already collected.")
        return

    max_users = 5
    if len(user_profiles) > max_users:
        sysinternals_log.append(f"autorunsc: {len(user_profiles)} user profiles found, only running against the first {max_users} to bound runtime.")

    for user_dir in user_profiles[:max_users]:
        username = os.path.basename(user_dir.rstrip("\\/"))
        out_csv = os.path.join(sysi_dir, f"autorunsc_{username}.csv")
        log(f"  autorunsc: analyzing offline hives for user '{username}'...")
        ok, err = sysinternals.run_autorunsc(sysinternals_status["autoruns"], windows_dir, user_dir, out_csv, progress_cb=log)
        ts = datetime.now(timezone.utc).isoformat()
        if ok and os.path.isfile(out_csv):
            try:
                size = os.path.getsize(out_csv)
                hashes = hash_file_multi(out_csv)
                result.rows.append(collector.ManifestRow("Sysinternals", f"autorunsc ({username})", f"<offline -z against {windows_dir}>", out_csv, size, hashes["sha256"], "OK", "", ts, None, hashes["md5"], hashes["sha1"]))
                sysinternals_log.append(f"autorunsc: completed for user '{username}' -> {os.path.relpath(out_csv, case_root)}")
            except OSError as exc:
                sysinternals_log.append(f"autorunsc: ran for '{username}' but could not hash output - {exc}")
        else:
            sysinternals_log.append(f"autorunsc: FAILED for user '{username}' caveat: {err}. Falling back to raw hive collection only.")


def _run_sigcheck_step(match_result, case_root, log, sysinternals_log, sysinternals_status):
    candidates = [mr for mr in match_result.matched if mr.row.destination_path.lower().endswith(SIGCHECK_EXTENSIONS)][:MAX_SIGCHECK_FILES]
    if not candidates:
        sysinternals_log.append("sigcheck: no matched executable/DLL/driver files to check.")
        return
    out_dir = os.path.join(case_root, "08_Sysinternals", "Sigcheck")
    os.makedirs(out_dir, exist_ok=True)
    processed = 0
    for mr in candidates:
        fpath = mr.row.destination_path
        log(f"  sigcheck: {fpath}")
        output, err = sysinternals.run_sigcheck(sysinternals_status["sigcheck"], fpath, progress_cb=log)
        if output is None:
            sysinternals_log.append(f"sigcheck: failed on {fpath} ({err}).")
            continue
        out_path = os.path.join(out_dir, os.path.basename(fpath) + ".sigcheck.txt")
        try:
            with open(out_path, "w", encoding="utf-8", errors="replace") as f:
                f.write(output)
            processed += 1
        except OSError as exc:
            sysinternals_log.append(f"sigcheck: ran on {fpath} but could not save output ({exc}).")
    sysinternals_log.append(f"sigcheck: processed {processed} of {len(candidates)} matched binary file(s); results in 08_Sysinternals/Sigcheck/.")


def _run_strings_step(match_result, case_root, log, sysinternals_log, sysinternals_status):
    candidates = []
    for mr in match_result.matched:
        fpath = mr.row.destination_path
        try:
            if os.path.getsize(fpath) <= MAX_STRINGS_FILE_SIZE:
                candidates.append(mr)
        except OSError:
            continue
        if len(candidates) >= MAX_STRINGS_FILES:
            break
    if not candidates:
        sysinternals_log.append("strings: no matched files under the size limit to extract strings from.")
        return
    out_dir = os.path.join(case_root, "08_Sysinternals", "Strings")
    os.makedirs(out_dir, exist_ok=True)
    processed = 0
    for mr in candidates:
        fpath = mr.row.destination_path
        log(f"  strings: {fpath}")
        output, err = sysinternals.run_strings(sysinternals_status["strings"], fpath, progress_cb=log)
        if output is None:
            sysinternals_log.append(f"strings: failed on {fpath} ({err}).")
            continue
        out_path = os.path.join(out_dir, os.path.basename(fpath) + ".strings.txt")
        try:
            with open(out_path, "w", encoding="utf-8", errors="replace") as f:
                f.write(output)
            processed += 1
        except OSError as exc:
            sysinternals_log.append(f"strings: ran on {fpath} but could not save output ({exc}).")
    sysinternals_log.append(f"strings: processed {processed} of {len(candidates)} matched file(s); results in 08_Sysinternals/Strings/.")


def _collect_ntfs_raw_artifact(target_root, case_root, label, filename, copy_fn, log):
    """
    Shared wrapper for the two NTFS raw-metadata artifacts ($MFT,
    $UsnJrnl:$J) - both need Administrator privileges and a ctypes-level
    Win32 call rather than a normal file copy, so they can't go through
    collector.collect_spec()/ArtifactSpec like everything else.
    """
    dest_dir = os.path.join(case_root, "04_Execution_Persistence", "NTFS_Raw")
    dest_path = os.path.join(dest_dir, filename)
    ts = datetime.now(timezone.utc).isoformat()
    log(f"  {label}: attempting raw NTFS read (requires Administrator)...")
    ok, caveat, size = copy_fn(target_root, dest_path)
    if not ok:
        log(f"  [ERROR] {label}: {caveat}")
        return collector.ManifestRow("Post-Collection Export", label, f"<raw NTFS: {target_root}>", dest_path, None, None, "ERROR", caveat or "unknown failure", ts)
    hashes = hash_file_multi(dest_path)
    if caveat:
        log(f"  [OK] {label}: {size} byte(s) ({caveat})")
    else:
        log(f"  [OK] {label}: {size} byte(s)")
    return collector.ManifestRow("Post-Collection Export", label, f"<raw NTFS: {target_root}>", dest_path, size, hashes["sha256"], "OK", caveat or "", ts, None, hashes["md5"], hashes["sha1"])


def run_export_more_task(signals, target_root, case_root, selected_evtx, extra_evtx, selected_quickadds, custom_entry, custom_kind, collect_mft=False, collect_usnjrnl=False):
    def log(msg):
        signals.log.emit(msg)

    rows = []
    seen = {}
    for evtx_name in selected_evtx:
        spec = ArtifactSpec(label=f"Event Log: {evtx_name}", subfolder="02_Event_Logs", rel_path=os.path.join("Windows", "System32", "winevt", "Logs", evtx_name), kind="file")
        rows.extend(collector.collect_spec(spec, target_root, case_root, [], "Post-Collection Export", log, seen))

    for path in extra_evtx:
        spec = ArtifactSpec(label=f"Additional Event Log: {os.path.basename(path)}", subfolder="02_Event_Logs", rel_path=path, kind="file")
        rows.extend(collector.collect_spec(spec, target_root, case_root, [], "Post-Collection Export", log, seen))

    for label, rel_path, kind, pattern, subfolder, category in selected_quickadds:
        spec = ArtifactSpec(label=label, subfolder=subfolder, rel_path=rel_path, kind=kind, pattern=pattern)
        rows.extend(collector.collect_spec(spec, target_root, case_root, [], category, log, seen))

    if custom_entry:
        spec = ArtifactSpec(label=f"Custom: {custom_entry}", subfolder="Post_Collection_Extras", rel_path=custom_entry, kind=custom_kind)
        rows.extend(collector.collect_spec(spec, target_root, case_root, [], "Post-Collection Export", log, seen))

    if collect_mft:
        rows.append(_collect_ntfs_raw_artifact(target_root, case_root, "$MFT", "$MFT.bin", ntfs_raw.copy_mft, log))

    if collect_usnjrnl:
        rows.append(_collect_ntfs_raw_artifact(target_root, case_root, "$UsnJrnl:$J (sample)", "UsnJrnl_J.bin", ntfs_raw.copy_usnjrnl, log))

    if rows:
        report.append_manifest(rows, case_root)
        ok = sum(1 for r in rows if r.status == "OK")
        err = sum(1 for r in rows if r.status == "ERROR")
        section_lines = [f"Exported {ok} file(s) OK, {err} error(s)."]
        for r in rows:
            section_lines.append(f"  [{r.status}] {r.label} -> {r.destination_path or r.source_path}")
        report.append_section(case_root, "ADDITIONAL LOGS & ARTIFACTS EXPORTED", section_lines)
        log(f"Appended {len(rows)} row(s) to the manifest and report.")
    else:
        log("Nothing was exported (no matching files found on target disk).")

    return {"case_root": case_root, "row_count": len(rows)}


def run_deep_search_task(
    signals,
    target_root,
    case_root,
    pf_criteria,
    evtx_criteria,
    other_terms,
    pattern_mode_key,
    case_sensitive,
    search_target_disk_too,
    cancel_event,
):
    def log(msg):
        signals.log.emit(msg)

    def cancel_check():
        return cancel_event.is_set()

    def hit_count_cb(count):
        signals.hitcount.emit(count)

    pf_files = deep_search.find_prefetch_files(case_root, target_root)
    evtx_files = deep_search.find_evtx_files(case_root, target_root, include_target_disk=search_target_disk_too)
    log(f"Deep search scope: {len(pf_files)} Prefetch file(s), {len(evtx_files)} .evtx file(s).")

    pf_hits = []
    if not pf_criteria.is_empty():
        log("\n=== Prefetch Search ===")
        pf_hits = deep_search.run_prefetch_search(pf_files, pf_criteria, log, cancel_check, hit_count_cb)

    evtx_hits, evtx_errors, evtx_scanned = [], {}, 0
    if not cancel_check() and not evtx_criteria.is_empty():
        log("\n=== Event Viewer (.evtx) Search ===")
        evtx_hits, evtx_errors, evtx_scanned = deep_search.run_evtx_search(evtx_files, evtx_criteria, log, cancel_check, lambda c: hit_count_cb(len(pf_hits) + c))

    other_hits = []
    if not cancel_check() and other_terms:
        log("\n=== Other Exported Artifacts Search ===")
        other_hits = deep_search.search_other_artifacts(case_root, other_terms, pattern_mode_key, case_sensitive, log, cancel_check, lambda c: hit_count_cb(len(pf_hits) + len(evtx_hits) + c))

    cancelled = cancel_check()
    total_hits = len(pf_hits) + len(evtx_hits) + len(other_hits)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = os.path.join(case_root, "09_Deep_Search_Results", f"Run_{timestamp}")

    manifest_rows = []
    if pf_hits:
        manifest_rows.extend(deep_search.export_prefetch_results(pf_hits, run_dir, log))
    deep_search.export_evtx_results(evtx_hits, run_dir, log)
    deep_search.export_other_results(other_hits, run_dir, log)
    timeline_path = deep_search.export_timeline(pf_hits, evtx_hits, run_dir, log)

    criteria_lines = [
        f"Pattern Mode key: {pattern_mode_key} (case-sensitive: {case_sensitive})",
        f"Prefetch process terms: {', '.join(pf_criteria.process_terms) or '(none)'}",
        f"Prefetch path terms: {', '.join(pf_criteria.path_terms) or '(none)'}",
        f"EVTX process terms: {', '.join(evtx_criteria.process_terms) or '(none)'}",
        f"EVTX keyword terms: {', '.join(evtx_criteria.keyword_terms) or '(none)'}",
        f"EVTX Event IDs: {', '.join(str(i) for i in evtx_criteria.event_ids) or '(none)'}",
        f"Other artifact terms: {', '.join(other_terms) or '(none)'}",
        f"Time window: {pf_criteria.time_window.display if pf_criteria.time_window else '(none)'}",
        f"Searched target disk .evtx directly: {search_target_disk_too}",
        f"Cancelled early by analyst: {cancelled}",
    ]
    if evtx_errors:
        criteria_lines.append("EVTX file caveats:")
        for path, err in evtx_errors.items():
            criteria_lines.append(f"  - {os.path.basename(path)}: {err}")
    deep_search.write_criteria_snapshot(run_dir, criteria_lines)

    if manifest_rows:
        report.append_manifest(manifest_rows, case_root)

    section_lines = [
        f"Prefetch matches: {len(pf_hits)} (of {len(pf_files)} file(s) scanned)",
        f"EVTX matches: {len(evtx_hits)} (of {evtx_scanned} record(s) scanned across {len(evtx_files)} file(s))",
        f"Other artifact matches: {len(other_hits)}",
        f"Cancelled early: {cancelled}",
        f"Results folder: {run_dir}",
        f"Combined chronological timeline: {timeline_path or '(no timestamped hits to plot)'}",
    ]
    section_lines.extend(criteria_lines)
    report.append_section(case_root, f"POST-COLLECTION LOGS & DEEP SEARCH FINDINGS (Run {timestamp})", section_lines)

    log(f"\nDone. {total_hits} total hit(s). Results in {run_dir}")

    return {
        "case_root": case_root,
        "run_dir": run_dir,
        "total_hits": total_hits,
        "pf_hits": pf_hits,
        "evtx_hits": evtx_hits,
        "other_hits": other_hits,
    }

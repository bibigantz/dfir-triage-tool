import csv
import os
from datetime import datetime, timezone

from dfir_tool import deep_search, evtx_search, prefetch


def test_export_timeline_sorts_chronologically_across_sources(tmp_path):
    pf_info = prefetch.PrefetchInfo(path="a.pf", filename="A.EXE-1.pf")
    pf_info.last_run_times_utc = [datetime(2024, 1, 15, 9, 0, tzinfo=timezone.utc)]
    pf_hit = deep_search.PrefetchHit(info=pf_info, matched_terms=["process_name"], effective_timestamp_utc=pf_info.last_run_times_utc[0])

    evtx_hit_later = evtx_search.EvtxHit(
        evtx_path="sec.evtx", record_number=5, event_id=4688, provider="X", channel="Security",
        computer="WS01", time_created_utc=datetime(2024, 1, 15, 9, 5, tzinfo=timezone.utc),
        matched_terms=["process:a.exe"], fields={"NewProcessName": "a.exe"},
    )
    evtx_hit_earlier = evtx_search.EvtxHit(
        evtx_path="sec.evtx", record_number=3, event_id=4624, provider="X", channel="Security",
        computer="WS01", time_created_utc=datetime(2024, 1, 15, 8, 55, tzinfo=timezone.utc),
        matched_terms=["filter:event_id_or_time_window"], fields={"TargetUserName": "jdoe"},
    )

    path = deep_search.export_timeline([pf_hit], [evtx_hit_later, evtx_hit_earlier], str(tmp_path))
    assert path and os.path.isfile(path)

    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 3
    timestamps = [r["timestamp_utc"] for r in rows]
    assert timestamps == sorted(timestamps)
    assert rows[0]["event"].startswith("EventID 4624")
    assert rows[-1]["event"].startswith("EventID 4688")


def test_export_timeline_returns_none_without_timestamped_hits(tmp_path):
    path = deep_search.export_timeline([], [], str(tmp_path))
    assert path is None


def test_find_prefetch_files_prefers_case_root_over_target(tmp_path):
    case_root = tmp_path / "case"
    target_root = tmp_path / "target"
    os.makedirs(case_root / "04_Execution_Persistence")
    (case_root / "04_Execution_Persistence" / "A.EXE-1.pf").write_bytes(b"x")
    os.makedirs(target_root / "Windows" / "Prefetch")
    (target_root / "Windows" / "Prefetch" / "B.EXE-2.pf").write_bytes(b"x")

    found = deep_search.find_prefetch_files(str(case_root), str(target_root))
    assert len(found) == 1
    assert "A.EXE-1.pf" in found[0]


def test_find_prefetch_files_falls_back_to_target_when_case_empty(tmp_path):
    case_root = tmp_path / "empty_case"
    os.makedirs(case_root)
    target_root = tmp_path / "target"
    os.makedirs(target_root / "Windows" / "Prefetch")
    (target_root / "Windows" / "Prefetch" / "B.EXE-2.pf").write_bytes(b"x")

    found = deep_search.find_prefetch_files(str(case_root), str(target_root))
    assert len(found) == 1
    assert "B.EXE-2.pf" in found[0]

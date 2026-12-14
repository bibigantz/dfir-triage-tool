import os

from dfir_tool import collector, filters, search_engine
from dfir_tool.constants import ArtifactSpec


def _collect_one(tmp_path, rel_path, content):
    target = tmp_path / "target"
    out = tmp_path / "out"
    full = target / rel_path
    os.makedirs(full.parent, exist_ok=True)
    with open(full, "wb") as f:
        f.write(content)
    spec = ArtifactSpec("f", "04_Execution_Persistence", rel_path, "file")
    rows = collector.collect_spec(spec, str(target), str(out), [], "Test", lambda m: None)
    return rows, str(out)


def test_substring_match_and_cross_correlation(tmp_path):
    rows, case_root = _collect_one(tmp_path, "Windows\\System32\\config\\SYSTEM", "contoso.example.com evilcorp.local".encode("utf-16-le"))
    criteria, errors = filters.build_criteria({"domain_expected": "contoso.example.com", "domain_rogue": "evilcorp.local"})
    assert not errors

    result = search_engine.evaluate(rows, criteria)
    assert len(result.matched) == 1
    assert result.correlated_files == [rows[0].destination_path]
    assert result.term_hit_counts["Expected Domain: contoso.example.com"] == 1
    assert result.term_hit_counts["Rogue/Suspected Domain: evilcorp.local"] == 1


def test_wildcard_mode_matches_process_name(tmp_path):
    rows, case_root = _collect_one(tmp_path, "Windows\\Prefetch\\MIMIKATZ.EXE-ABCD.pf", b"mimikatz.exe trace data")
    criteria, errors = filters.build_criteria({"pattern_mode": "Wildcard (*, ?)", "suspect_name": "mimikat?.exe"})
    assert not errors
    result = search_engine.evaluate(rows, criteria)
    assert len(result.matched) == 1


def test_no_matches_for_unrelated_term(tmp_path):
    rows, case_root = _collect_one(tmp_path, "Windows\\a.txt", b"nothing interesting here")
    criteria, errors = filters.build_criteria({"suspect_name": "totally-absent-string"})
    result = search_engine.evaluate(rows, criteria)
    assert result.matched == []


def test_export_matched_findings_reuses_hash_without_rehashing(tmp_path):
    rows, case_root = _collect_one(tmp_path, "Windows\\a.txt", b"findme")
    criteria, _ = filters.build_criteria({"suspect_name": "findme"})
    result = search_engine.evaluate(rows, criteria)
    assert len(result.matched) == 1

    exported = search_engine.export_matched_findings(result.matched, case_root)
    assert len(exported) == 1
    assert exported[0].status == "OK"
    assert exported[0].sha256 == rows[0].sha256
    assert exported[0].md5 == rows[0].md5
    assert os.path.isfile(exported[0].destination_path)


def test_empty_criteria_matches_nothing(tmp_path):
    rows, case_root = _collect_one(tmp_path, "Windows\\a.txt", b"data")
    criteria, _ = filters.build_criteria({})
    assert criteria.is_empty()
    result = search_engine.evaluate(rows, criteria)
    assert result.matched == []

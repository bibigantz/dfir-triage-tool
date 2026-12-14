import os

from dfir_tool import collector
from dfir_tool.constants import ArtifactSpec


def _touch(path, content=b"data"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(content)


def test_collect_spec_file_ok_and_hashes(tmp_path):
    target = tmp_path / "target"
    out = tmp_path / "out"
    _touch(str(target / "Windows" / "test.txt"), b"hello")
    spec = ArtifactSpec("test file", "04_Execution_Persistence", r"Windows\test.txt", "file")
    rows = collector.collect_spec(spec, str(target), str(out), [], "Test", lambda m: None)
    assert len(rows) == 1
    row = rows[0]
    assert row.status == "OK"
    assert row.md5 and row.sha1 and row.sha256
    assert os.path.isfile(row.destination_path)


def test_collect_spec_missing_required_file_is_skipped_not_error(tmp_path):
    target = tmp_path / "target"
    os.makedirs(target)
    out = tmp_path / "out"
    spec = ArtifactSpec("missing", "04_Execution_Persistence", r"Windows\nope.txt", "file", optional=False)
    rows = collector.collect_spec(spec, str(target), str(out), [], "Test", lambda m: None)
    assert len(rows) == 1
    assert rows[0].status == "SKIPPED"


def test_same_file_wanted_by_two_categories_is_deduped(tmp_path):
    target = tmp_path / "target"
    out = tmp_path / "out"
    _touch(str(target / "Windows" / "System32" / "config" / "SYSTEM"), b"hivebytes")
    spec = ArtifactSpec("SYSTEM hive", "03_Registry_Hives", r"Windows\System32\config\SYSTEM", "file")

    seen = {}
    rows_a = collector.collect_spec(spec, str(target), str(out), [], "CategoryA", lambda m: None, seen)
    rows_b = collector.collect_spec(spec, str(target), str(out), [], "CategoryB", lambda m: None, seen)

    assert rows_a[0].status == "OK"
    assert rows_b[0].status == "DUPLICATE"
    assert rows_b[0].destination_path == rows_a[0].destination_path
    assert rows_b[0].sha256 == rows_a[0].sha256  # hash carried over, not recomputed


def test_wildcard_directory_component_resolves_multiple_matches(tmp_path):
    target = tmp_path / "target"
    for profile in ["abc.default-release", "xyz.default"]:
        _touch(str(target / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles" / profile / "places.sqlite"), f"data-{profile}".encode())
    out = tmp_path / "out"

    spec = ArtifactSpec("Firefox places.sqlite", "06_Network_Domain", r"AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite", "file")
    rows = collector.collect_spec(spec, str(target), str(out), [], "Test", lambda m: None)

    assert len(rows) == 2
    assert all(r.status == "OK" for r in rows)
    dests = {r.destination_path for r in rows}
    assert len(dests) == 2  # no destination collision between the two profiles


def test_duplicate_count_and_by_category(tmp_path):
    target = tmp_path / "target"
    out = tmp_path / "out"
    _touch(str(target / "Windows" / "a.txt"), b"a")
    spec = ArtifactSpec("a", "04_Execution_Persistence", r"Windows\a.txt", "file")
    result = collector.run_collection(str(target), str(out), {"Cat1": [spec], "Cat2": [spec]}, lambda m: None)
    assert result.ok_count == 1
    assert result.duplicate_count == 1
    by_cat = result.by_category()
    assert set(by_cat.keys()) == {"Cat1", "Cat2"}

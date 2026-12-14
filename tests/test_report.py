import os
from datetime import datetime, timezone

from dfir_tool import collector, report


def _base_report(case_root):
    text = report.build_summary_report(
        case_id="T1",
        notes="",
        target_root=r"D:\fake",
        case_root=case_root,
        profile_name="Malware / Virus",
        started_at=datetime.now(timezone.utc),
        finished_at=datetime.now(timezone.utc),
        detected_av=[],
        result=collector.CollectionResult(),
        examiner="J. Analyst",
    )
    return report.write_summary_report(text, case_root)


def test_build_summary_report_is_ascii_crlf_and_single_footer(tmp_path):
    case_root = str(tmp_path / "case")
    path = _base_report(case_root)
    with open(path, "rb") as f:
        raw = f.read()
    assert b"\r\n" in raw
    assert all(b <= 0x7E for b in raw), "report must be pure ASCII for Notepad"
    text = raw.decode("ascii")
    assert text.count("END OF REPORT") == 1
    assert "J. Analyst" in text


def test_append_section_preserves_prior_content_single_footer(tmp_path):
    case_root = str(tmp_path / "case")
    _base_report(case_root)

    p1 = report.append_section(case_root, "RUN 1", ["line one"])
    p2 = report.append_section(case_root, "RUN 2", ["line two"])
    assert p1 == p2
    with open(p2, encoding="ascii") as f:
        text = f.read()
    assert "RUN 1" in text and "RUN 2" in text
    assert "line one" in text and "line two" in text
    assert text.count("END OF REPORT") == 1


def test_append_manifest_combines_with_existing_rows(tmp_path):
    case_root = str(tmp_path / "case")
    result = collector.CollectionResult()
    result.rows.append(collector.ManifestRow("Cat", "label1", "src1", "dst1", 1, "aa", "OK", "", "ts1"))
    report.write_manifest(result, case_root)

    extra_row = collector.ManifestRow("Cat", "label2", "src2", "dst2", 2, "bb", "OK", "", "ts2", None, "md5val", "sha1val")
    csv_path, json_path = report.append_manifest([extra_row], case_root)

    with open(csv_path, encoding="utf-8") as f:
        content = f.read()
    assert "label1" in content and "label2" in content
    assert "md5val" in content and "sha1val" in content
    assert content.count("\n") >= 3  # header + 2 rows (+ trailing newline)

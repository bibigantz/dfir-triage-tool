from dfir_tool import filters


def test_build_criteria_happy_path():
    raw = {
        "pattern_mode": "Exact / Substring",
        "start_date": "2026-01-01",
        "end_date": "2026-01-02",
        "start_time": "08:00",
        "end_time": "18:00",
        "tz_offset": "+00:00",
        "buffer_value": "30",
        "buffer_unit": "Minutes",
        "suspect_name": "mimikatz.exe, evil.dll",
        "iocs_text": "44d88612fea8a8f36de82e1278abb02f\nhttp://bad.example.com",
        "target_paths_text": r"\Users\jdoe\Downloads",
        "domain_expected": "corp.example.com",
        "domain_rogue": "evilcorp.local",
        "domain_additional": "",
        "extra_fields": {},
    }
    criteria, errors = filters.build_criteria(raw)
    assert errors == []
    assert criteria.pattern_mode == "substring"
    assert criteria.time_window is not None
    terms_by_role = {t.role for t in criteria.terms}
    assert "expected" in terms_by_role and "rogue" in terms_by_role
    assert any(t.value == "mimikatz.exe" for t in criteria.terms)


def test_build_criteria_invalid_inputs_degrade_gracefully():
    raw = {
        "pattern_mode": "Regex",
        "start_date": "01/01/2026",  # wrong format
        "tz_offset": "bogus",
        "suspect_name": "mimi[katz",  # unterminated character class
    }
    criteria, errors = filters.build_criteria(raw)
    assert errors, "expected validation errors to be reported, not raised"
    assert criteria.terms == []  # invalid regex term was dropped, not crashed on
    assert criteria.is_empty()


def test_extension_extra_field_normalizes_and_separates_from_terms():
    raw = {
        "extra_fields": {"staging_extensions": "7z, .ZIP ,.Pdf"},
    }
    criteria, errors = filters.build_criteria(raw)
    assert errors == []
    assert criteria.extensions == [".7z", ".zip", ".pdf"]
    assert criteria.terms == []


def test_wildcard_and_pattern_mode_key_roundtrip():
    assert filters.pattern_mode_key("Wildcard (*, ?)") == "wildcard"
    assert filters.pattern_mode_key("Regex") == "regex"
    assert filters.pattern_mode_key("unknown label") == "substring"


def test_split_tokens_handles_commas_and_newlines_and_blanks():
    assert filters.split_tokens("a, b\nc,, \n d ") == ["a", "b", "c", "d"]
    assert filters.split_tokens("") == []
    assert filters.split_tokens(None) == []

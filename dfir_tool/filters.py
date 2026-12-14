"""
Offline, deterministic "Incident Search & Filter Parameters" engine.

Everything here is rule-based (exact/substring, wildcard, or regex string
matching, plus arithmetic time-window comparisons) - there is no AI/ML/LLM
involvement and no network access anywhere in this module.

GUI input strings are parsed and validated here into a single
FilterCriteria object that `search_engine.py` then applies against the
collected artifacts.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

PATTERN_MODES = ["Exact / Substring", "Wildcard (*, ?)", "Regex"]
_MODE_MAP = {"Exact / Substring": "substring", "Wildcard (*, ?)": "wildcard", "Regex": "regex"}


def pattern_mode_key(display_value: str) -> str:
    """Maps a GUI-facing pattern mode label (from PATTERN_MODES) to its internal key."""
    return _MODE_MAP.get(display_value, "substring")

TZ_OFFSET_CHOICES = ["+00:00 (UTC)"] + [
    f"{'+' if h >= 0 else '-'}{abs(h):02d}:00" for h in list(range(-12, 0)) + list(range(1, 15))
]


@dataclass(frozen=True)
class SearchTerm:
    value: str
    source_label: str
    role: Optional[str] = None  # "expected" / "rogue" / "additional" / None


@dataclass(frozen=True)
class TimeWindow:
    start_epoch: float
    end_epoch: float
    display: str


@dataclass
class FilterCriteria:
    pattern_mode: str = "substring"
    terms: List[SearchTerm] = field(default_factory=list)
    extensions: List[str] = field(default_factory=list)
    time_window: Optional[TimeWindow] = None

    def is_empty(self) -> bool:
        return not self.terms and not self.extensions and self.time_window is None


def wildcard_to_regex(pattern: str) -> str:
    """Translates a shell-style wildcard (`*`, `?`) into an unanchored regex fragment."""
    out = []
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return "".join(out)


def compile_term(value: str, mode: str, case_sensitive: bool = False) -> re.Pattern:
    """Compiles a single search term into a regex per the active pattern mode."""
    if mode == "regex":
        pattern = value
    elif mode == "wildcard":
        pattern = wildcard_to_regex(value)
    else:
        pattern = re.escape(value)
    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        return re.compile(pattern, flags)
    except re.error:
        return re.compile(re.escape(value), flags)


def split_tokens(text: str) -> List[str]:
    if not text:
        return []
    tokens = re.split(r"[,\n\r]+", text)
    return [t.strip() for t in tokens if t.strip()]


def _normalize_extension(ext: str) -> str:
    ext = ext.strip().lower()
    if not ext:
        return ""
    if not ext.startswith("."):
        ext = "." + ext
    return ext


def _parse_tz_offset(raw: str, errors: List[str]) -> timezone:
    raw = (raw or "").strip()
    m = re.match(r"^([+-])(\d{2}):(\d{2})", raw)
    if not m:
        errors.append(f"Timezone offset '{raw}' is not in +HH:MM / -HH:MM format; defaulting to UTC (+00:00).")
        return timezone.utc
    sign, hh, mm = m.group(1), int(m.group(2)), int(m.group(3))
    delta = timedelta(hours=hh, minutes=mm)
    if sign == "-":
        delta = -delta
    return timezone(delta)


def _parse_date(raw: str, field_name: str, errors: List[str]) -> Optional[datetime]:
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        return datetime.strptime(raw, "%Y-%m-%d")
    except ValueError:
        errors.append(f"{field_name} '{raw}' is not a valid date (expected YYYY-MM-DD).")
        return None


def _parse_time(raw: str, field_name: str, default: str, errors: List[str]) -> Tuple[int, int]:
    raw = (raw or "").strip() or default
    try:
        parsed = datetime.strptime(raw, "%H:%M")
        return parsed.hour, parsed.minute
    except ValueError:
        errors.append(f"{field_name} '{raw}' is not a valid time (expected HH:MM, 24-hour).")
        parsed = datetime.strptime(default, "%H:%M")
        return parsed.hour, parsed.minute


def _build_time_window(raw: dict, errors: List[str]) -> Optional[TimeWindow]:
    start_date_raw = raw.get("start_date", "")
    end_date_raw = raw.get("end_date", "")
    if not start_date_raw.strip() and not end_date_raw.strip():
        return None

    tz = _parse_tz_offset(raw.get("tz_offset", ""), errors)
    start_date = _parse_date(start_date_raw, "Start Date", errors)
    end_date = _parse_date(end_date_raw, "End Date", errors)

    if start_date is None and end_date is not None:
        start_date = end_date
    if end_date is None and start_date is not None:
        end_date = start_date
    if start_date is None and end_date is None:
        return None  # both unparsable; already logged as errors

    start_h, start_m = _parse_time(raw.get("start_time", ""), "Start Time", "00:00", errors)
    end_h, end_m = _parse_time(raw.get("end_time", ""), "End Time", "23:59", errors)

    start_dt = start_date.replace(hour=start_h, minute=start_m, second=0, tzinfo=tz)
    end_dt = end_date.replace(hour=end_h, minute=end_m, second=59, tzinfo=tz)

    try:
        buffer_value = float(raw.get("buffer_value", "") or 0)
    except ValueError:
        errors.append(f"Time buffer '{raw.get('buffer_value')}' is not a number; using 0.")
        buffer_value = 0.0
    buffer_minutes = buffer_value * 60 if raw.get("buffer_unit") == "Hours" else buffer_value
    buffer_seconds = max(buffer_minutes, 0) * 60

    start_epoch = start_dt.timestamp() - buffer_seconds
    end_epoch = end_dt.timestamp() + buffer_seconds

    if start_epoch > end_epoch:
        errors.append("Start Date/Time is after End Date/Time - swapping them for the time-window filter.")
        start_epoch, end_epoch = end_epoch, start_epoch

    display = (
        f"{start_dt.strftime('%Y-%m-%d %H:%M')} to {end_dt.strftime('%Y-%m-%d %H:%M')} "
        f"(UTC offset {raw.get('tz_offset', '+00:00')}, buffer +/-{buffer_minutes:.0f} min)"
    )
    return TimeWindow(start_epoch=start_epoch, end_epoch=end_epoch, display=display)


def build_criteria(raw: dict) -> Tuple[FilterCriteria, List[str]]:
    """
    raw keys (all optional, missing/empty is fine):
      pattern_mode, start_date, end_date, start_time, end_time, tz_offset,
      buffer_value, buffer_unit, suspect_name, iocs_text, target_paths_text,
      domain_expected, domain_rogue, domain_additional,
      extra_fields: dict[str, str] (profile-specific fields, keyed by name;
                    keys containing "extension" are treated as extension
                    lists rather than search terms)
    """
    errors: List[str] = []
    pattern_mode = _MODE_MAP.get(raw.get("pattern_mode", PATTERN_MODES[0]), "substring")

    terms: List[SearchTerm] = []

    def add_terms(text, label, role=None):
        for tok in split_tokens(text):
            terms.append(SearchTerm(value=tok, source_label=label, role=role))

    add_terms(raw.get("suspect_name", ""), "Suspect/Threat Name")
    add_terms(raw.get("iocs_text", ""), "Related IOC")
    add_terms(raw.get("target_paths_text", ""), "Target Path")
    add_terms(raw.get("domain_expected", ""), "Expected Domain", role="expected")
    add_terms(raw.get("domain_rogue", ""), "Rogue/Suspected Domain", role="rogue")
    add_terms(raw.get("domain_additional", ""), "Additional Domain/IP/Subnet/UNC", role="additional")

    extensions: List[str] = []
    for key, value in (raw.get("extra_fields") or {}).items():
        label = key.replace("_", " ").title()
        if "extension" in key:
            for tok in split_tokens(value):
                norm = _normalize_extension(tok)
                if norm:
                    extensions.append(norm)
        else:
            add_terms(value, label)

    if pattern_mode == "regex":
        valid_terms = []
        for term in terms:
            try:
                re.compile(term.value)
                valid_terms.append(term)
            except re.error as exc:
                errors.append(f"Invalid regex for {term.source_label} ('{term.value}'): {exc}. Term skipped.")
        terms = valid_terms

    time_window = _build_time_window(raw, errors)

    criteria = FilterCriteria(pattern_mode=pattern_mode, terms=terms, extensions=extensions, time_window=time_window)
    return criteria, errors

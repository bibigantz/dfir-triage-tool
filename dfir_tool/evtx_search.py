"""
Offline, deterministic Windows Event Log (.evtx) deep search.

Uses the `python-evtx` library (pure Python, no network/AI involvement) to
parse each record's binary XML into plain XML text, then extracts common
fields (Event ID, Provider, Channel, Computer, TimeCreated, and every
EventData/UserData field by name) with the standard library's
xml.etree.ElementTree. A single corrupt/truncated record or an
unparseable file never aborts a scan - it is skipped/reported and the
scan continues.
"""

import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

from .filters import TimeWindow, compile_term

try:
    import Evtx.Evtx as PyEvtx

    EVTX_AVAILABLE = True
    _IMPORT_ERROR = None
except ImportError as exc:  # pragma: no cover - environment dependent
    PyEvtx = None
    EVTX_AVAILABLE = False
    _IMPORT_ERROR = str(exc)

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

# Field names (case-insensitive) checked first for "process/exe/command
# line/image path" style filtering, for nicer hit summaries - matching is
# still always backed by a full-record XML scan so nothing is missed if a
# provider uses a field name not listed here.
_PROCESS_FIELD_NAMES = {
    "image", "newprocessname", "parentprocessname", "processname", "application",
    "servicefilename", "commandline", "parentcommandline", "targetfilename",
    "scriptblocktext", "hostapplication", "path", "file",
}


@dataclass
class EvtxSearchCriteria:
    pattern_mode: str = "substring"
    case_sensitive: bool = False
    process_terms: List[str] = field(default_factory=list)
    keyword_terms: List[str] = field(default_factory=list)
    event_ids: List[int] = field(default_factory=list)
    time_window: Optional[TimeWindow] = None

    def is_empty(self) -> bool:
        return not self.process_terms and not self.keyword_terms and not self.event_ids and self.time_window is None


@dataclass
class EvtxHit:
    evtx_path: str
    record_number: int
    event_id: Optional[int]
    provider: str
    channel: str
    computer: str
    time_created_utc: Optional[datetime]
    matched_terms: List[str]
    fields: Dict[str, str]


def _parse_iso8601(value: str) -> Optional[datetime]:
    if not value:
        return None
    try:
        v = value.strip()
        if v.endswith("Z"):
            v = v[:-1] + "+00:00"
        # Truncate fractional seconds to a safe 6 digits for fromisoformat.
        v = re.sub(r"(\.\d{6})\d+", r"\1", v)
        dt = datetime.fromisoformat(v)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _flatten(elem, out: Dict[str, str]):
    for child in list(elem):
        tag = child.tag.split("}")[-1] if child.tag.startswith("{") else child.tag
        if len(list(child)) == 0:
            if child.text and child.text.strip():
                key = child.get("Name") or tag
                out[key] = child.text.strip()
        else:
            _flatten(child, out)


def extract_fields(xml_string: str) -> dict:
    """Returns a dict with System fields + a flattened 'data' dict of EventData/UserData."""
    root = ET.fromstring(xml_string)
    system = root.find(f"{_NS}System")
    result = {"event_id": None, "provider": "", "channel": "", "computer": "", "time_created_utc": None, "data": {}}
    if system is not None:
        eid_el = system.find(f"{_NS}EventID")
        if eid_el is not None and eid_el.text:
            try:
                result["event_id"] = int(eid_el.text.strip())
            except ValueError:
                pass
        provider_el = system.find(f"{_NS}Provider")
        if provider_el is not None:
            result["provider"] = provider_el.get("Name", "")
        channel_el = system.find(f"{_NS}Channel")
        if channel_el is not None and channel_el.text:
            result["channel"] = channel_el.text.strip()
        computer_el = system.find(f"{_NS}Computer")
        if computer_el is not None and computer_el.text:
            result["computer"] = computer_el.text.strip()
        time_el = system.find(f"{_NS}TimeCreated")
        if time_el is not None:
            result["time_created_utc"] = _parse_iso8601(time_el.get("SystemTime", ""))

    data: Dict[str, str] = {}
    for section_tag in ("EventData", "UserData"):
        section = root.find(f"{_NS}{section_tag}")
        if section is not None:
            _flatten(section, data)
    result["data"] = data
    return result


def _matches_any(regexes, haystacks) -> Optional[str]:
    for rx, label in regexes:
        for h in haystacks:
            if h and rx.search(h):
                return label
    return None


def search_evtx_file(
    path: str,
    criteria: EvtxSearchCriteria,
    progress_cb: Optional[Callable[[str], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> (List[EvtxHit], Optional[str], int):
    """Returns (hits, file_level_error, records_scanned)."""
    if not EVTX_AVAILABLE:
        return [], f"python-evtx is not installed ({_IMPORT_ERROR}); .evtx deep search is unavailable.", 0

    process_regexes = [(compile_term(t, criteria.pattern_mode, criteria.case_sensitive), f"process:{t}") for t in criteria.process_terms if t.strip()]
    keyword_regexes = [(compile_term(t, criteria.pattern_mode, criteria.case_sensitive), f"keyword:{t}") for t in criteria.keyword_terms if t.strip()]

    hits: List[EvtxHit] = []
    scanned = 0
    try:
        with PyEvtx.Evtx(path) as log:
            for record in log.records():
                if cancel_check and cancel_check():
                    break
                scanned += 1
                try:
                    xml_string = record.xml_string()
                except Exception:  # noqa: BLE001 - a single corrupt record must not abort the file
                    continue

                try:
                    parsed = extract_fields(xml_string)
                except ET.ParseError:
                    continue

                if criteria.event_ids and parsed["event_id"] not in criteria.event_ids:
                    continue
                if criteria.time_window and parsed["time_created_utc"]:
                    if not (criteria.time_window.start_epoch <= parsed["time_created_utc"].timestamp() <= criteria.time_window.end_epoch):
                        continue
                elif criteria.time_window and not parsed["time_created_utc"]:
                    continue

                matched_terms = []
                haystack = [xml_string if criteria.case_sensitive else xml_string.lower()]
                if process_regexes:
                    label = _matches_any(process_regexes, haystack)
                    if label is None:
                        continue
                    matched_terms.append(label)
                if keyword_regexes:
                    label = _matches_any(keyword_regexes, haystack)
                    if label is None:
                        continue
                    matched_terms.append(label)

                if not matched_terms and criteria.is_empty():
                    continue
                if not matched_terms:
                    matched_terms = ["filter:event_id_or_time_window"]

                hits.append(
                    EvtxHit(
                        evtx_path=path,
                        record_number=record.record_num(),
                        event_id=parsed["event_id"],
                        provider=parsed["provider"],
                        channel=parsed["channel"],
                        computer=parsed["computer"],
                        time_created_utc=parsed["time_created_utc"],
                        matched_terms=matched_terms,
                        fields=parsed["data"],
                    )
                )
                if progress_cb and scanned % 2000 == 0:
                    progress_cb(f"    ...{scanned} records scanned in {os.path.basename(path)}, {len(hits)} hit(s) so far")
    except PermissionError as exc:
        return hits, f"Permission denied opening {path}: {exc}", scanned
    except Exception as exc:  # noqa: BLE001 - malformed/locked file must not abort the whole deep search
        return hits, f"Could not parse {path}: {exc}", scanned

    return hits, None, scanned

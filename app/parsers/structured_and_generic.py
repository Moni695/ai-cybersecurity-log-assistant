"""Structured CSV/JSON parsers and configurable generic fallback log parser."""

import csv
import io
import json
import re
from typing import Any

from app.parsers.base import (
    BaseLogParser,
    NormalizedLog,
    extract_first_ip,
    generate_event_id,
    normalize_severity,
    parse_timestamp_flexible,
    templatize_message,
)


def _pick_alias(row: dict[str, Any], aliases: tuple[str, ...]) -> str | None:
    """Lookup first non-empty field among case-insensitive key aliases."""
    lower_map = {str(k).strip().lower(): v for k, v in row.items()}
    for alias in aliases:
        val = lower_map.get(alias)
        if val is not None and str(val).strip() != "":
            return str(val).strip()
    return None


def normalize_dict_record(
    row: dict[str, Any],
    line_number: int,
    source_dataset: str,
    source_file: str,
) -> NormalizedLog | None:
    """Convert a JSON object or CSV row dictionary into NormalizedLog."""
    msg = _pick_alias(
        row, ("message", "msg", "log", "content", "description", "raw_log", "event")
    )
    if not msg:
        non_empty = [f"{k}={v}" for k, v in row.items() if v is not None and str(v).strip()]
        if not non_empty:
            return None
        msg = " | ".join(non_empty)

    ts_raw = _pick_alias(row, ("timestamp", "time", "datetime", "date", "@timestamp", "ts"))
    host = _pick_alias(row, ("hostname", "host", "node", "server"))
    ip = _pick_alias(row, ("ip_address", "ip", "client_ip", "src_ip", "source_ip", "remote_addr"))
    if not ip:
        ip = extract_first_ip(msg)
    user = _pick_alias(row, ("username", "user", "account", "actor", "uid"))
    event_type = _pick_alias(row, ("event_type", "eventid", "action", "category", "component"))
    sev_raw = _pick_alias(row, ("severity", "level", "log_level", "priority"))
    status = _pick_alias(row, ("status", "status_code", "code", "outcome"))
    label = _pick_alias(row, ("label", "ground_truth", "anomaly_label"))

    return NormalizedLog(
        event_id=generate_event_id(),
        timestamp=parse_timestamp_flexible(ts_raw),
        source_dataset=source_dataset,
        source_file=source_file,
        raw_line_number=line_number,
        hostname=host,
        ip_address=ip,
        username=user,
        event_type=event_type or "structured_event",
        event_template=_pick_alias(row, ("event_template", "template")) or templatize_message(msg),
        severity=normalize_severity(sev_raw, msg),
        message=msg,
        status=status,
        ground_truth_label=label,
    )


class StructuredJSONParser(BaseLogParser):
    """Parser for JSON Lines / JSON array log records."""

    name = "structured_json"

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        if filename.lower().endswith((".json", ".jsonl")):
            return True
        non_empty = [l.strip() for l in sample_lines if l.strip()]
        return bool(non_empty) and all(l.startswith("{") for l in non_empty[:3])

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        raw = line.strip()
        if not raw:
            return None
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None
        return normalize_dict_record(obj, line_number, source_dataset, source_file)


class StructuredCSVParser(BaseLogParser):
    """Parser for CSV log files preserving header mapping across streamed lines."""

    name = "structured_csv"

    def __init__(self, headers: list[str] | None = None) -> None:
        self.headers = headers or []
        self.just_parsed_header = False

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        return filename.lower().endswith(".csv")

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        self.just_parsed_header = False
        raw = line.strip()
        if not raw:
            return None
        try:
            row_values = next(csv.reader(io.StringIO(raw)))
        except Exception:
            return None
        if not self.headers:
            self.headers = [h.strip() for h in row_values]
            self.just_parsed_header = True
            return None
        row_dict = {
            self.headers[i]: (row_values[i] if i < len(row_values) else "")
            for i in range(len(self.headers))
        }
        return normalize_dict_record(row_dict, line_number, source_dataset, source_file)


class GenericParser(BaseLogParser):
    """Configurable fallback parser extracting ISO/syslog timestamps, IPs, and severity."""

    name = "generic"
    _TS_PREFIX_RE = re.compile(
        r"^(?P<ts>"
        r"\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
        r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
        r"|\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+"
        r")\s+(?P<rest>.+)$"
    )
    _SEV_WORD_RE = re.compile(
        r"\b(CRITICAL|FATAL|ERROR|ERR|WARNING|WARN|INFO|DEBUG|ALERT)\b",
        re.IGNORECASE,
    )
    _USER_RE = re.compile(r"\b(?:user|username|usr)[=:\s]+([A-Za-z0-9._-]+)", re.IGNORECASE)

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        return True

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        raw = line.strip()
        if not raw:
            return None
        ts = None
        msg = raw
        if m := self._TS_PREFIX_RE.match(raw):
            ts = parse_timestamp_flexible(m.group("ts"))
            msg = m.group("rest").strip()

        sev_match = self._SEV_WORD_RE.search(msg)
        sev = normalize_severity(sev_match.group(1) if sev_match else None, msg)
        user_match = self._USER_RE.search(msg)
        username = user_match.group(1) if user_match else None

        event_type = "generic_event"
        lower_msg = msg.lower()
        if any(tok in lower_msg for tok in ("failed password", "authentication failure", "invalid user")):
            event_type = "auth_failure"
        elif any(tok in lower_msg for tok in ("denied", "forbidden", "unauthorized")):
            event_type = "access_denied"
        elif sev in {"ERROR", "CRITICAL"}:
            event_type = "error_event"

        return NormalizedLog(
            event_id=generate_event_id(),
            timestamp=ts,
            source_dataset=source_dataset,
            source_file=source_file,
            raw_line_number=line_number,
            hostname=None,
            ip_address=extract_first_ip(msg),
            username=username,
            event_type=event_type,
            event_template=templatize_message(msg),
            severity=sev,
            message=msg,
            status=None,
        )

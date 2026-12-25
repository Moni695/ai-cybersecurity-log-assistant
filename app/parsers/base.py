"""Base log parser contracts, normalized event dataclass, and shared extraction utilities."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
import re
import uuid


_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_BLK_RE = re.compile(r"\bblk_-?\d+\b")
_NUM_RE = re.compile(r"\b\d+\b")
_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._\-]+){2,}")


@dataclass
class NormalizedLog:
    """Common 14-field normalized log representation across heterogeneous formats."""

    event_id: str
    timestamp: datetime | None
    source_dataset: str
    source_file: str
    raw_line_number: int
    hostname: str | None
    ip_address: str | None
    username: str | None
    event_type: str | None
    event_template: str | None
    severity: str | None
    message: str
    status: str | None
    anomaly_score: float | None = None
    is_anomaly: bool = False
    ground_truth_label: str | None = None


def generate_event_id() -> str:
    """Return unique UUID string for each normalized log event."""
    return str(uuid.uuid4())


def extract_first_ip(text: str) -> str | None:
    """Extract first IPv4 address from a log line if present."""
    if not text:
        return None
    match = _IP_RE.search(text)
    return match.group(0) if match else None


def templatize_message(message: str) -> str:
    """Replace dynamic tokens (IPs, block IDs, paths, hex, numbers) with `<*>`."""
    if not message:
        return ""
    tmpl = _BLK_RE.sub("<BLK>", message)
    tmpl = _IP_RE.sub("<IP>", tmpl)
    tmpl = _PATH_RE.sub("<PATH>", tmpl)
    tmpl = _HEX_RE.sub("<HEX>", tmpl)
    tmpl = _NUM_RE.sub("<*>", tmpl)
    return tmpl.strip()


def normalize_severity(raw_severity: str | None, message: str = "") -> str | None:
    """Normalize log severity level without inventing absent levels."""
    if raw_severity:
        val = raw_severity.strip().upper()
        mapping = {
            "WARN": "WARNING",
            "WARNING": "WARNING",
            "ERR": "ERROR",
            "ERROR": "ERROR",
            "CRIT": "CRITICAL",
            "CRITICAL": "CRITICAL",
            "FATAL": "CRITICAL",
            "ALERT": "CRITICAL",
            "EMERG": "CRITICAL",
            "INFO": "INFO",
            "NOTICE": "INFO",
            "DEBUG": "DEBUG",
            "TRACE": "DEBUG",
        }
        if val in mapping:
            return mapping[val]
        return val

    lower_msg = message.lower()
    if any(tok in lower_msg for tok in ("fatal", "critical", "panic", "segfault")):
        return "CRITICAL"
    if any(tok in lower_msg for tok in ("error", "failed", "failure", "exception", "denied")):
        return "ERROR"
    if "warn" in lower_msg:
        return "WARNING"
    return None


def parse_timestamp_flexible(
    raw: str | None,
    default_year: int | None = None,
) -> datetime | None:
    """Parse common LogHub timestamp formats into naive UTC datetime."""
    if not raw:
        return None
    text = raw.strip()
    if not text:
        return None

    # ISO-8601 attempt first
    iso_candidate = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        pass

    year = default_year or datetime.now(timezone.utc).year
    formats = (
        "%Y-%m-%d %H:%M:%S,%f",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%y/%m/%d %H:%M:%S",
        "%Y-%m-%d-%H.%M.%S.%f",
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S",
        "%a %b %d %H:%M:%S %Y",
        "%m-%d %H:%M:%S.%f",
        "%b %d %H:%M:%S",
        "%y%m%d %H%M%S",
    )
    for fmt in formats:
        try:
            dt = datetime.strptime(text, fmt)
            if fmt in {"%b %d %H:%M:%S", "%m-%d %H:%M:%S.%f"}:
                dt = dt.replace(year=year)
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except ValueError:
            continue
    return None


class BaseLogParser(ABC):
    """Abstract base class for dataset-specific and generic log parsers."""

    name: str = "base"

    @classmethod
    @abstractmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        """Return True when this parser matches the log sample or filename."""

    @abstractmethod
    def parse_line(
        self,
        line: str,
        line_number: int,
        source_dataset: str,
        source_file: str,
    ) -> NormalizedLog | None:
        """Parse one raw log line into NormalizedLog or return None if unparseable."""

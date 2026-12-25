"""Operating system and server application log parsers (OpenSSH, Apache, Linux, Windows)."""

import re

from app.parsers.base import (
    BaseLogParser,
    NormalizedLog,
    extract_first_ip,
    generate_event_id,
    normalize_severity,
    parse_timestamp_flexible,
    templatize_message,
)


class OpenSSHParser(BaseLogParser):
    """Parser for OpenSSH / sshd authentication and session logs."""

    name = "openssh"
    _LINE_RE = re.compile(
        r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.+)$"
    )
    _FAILED_RE = re.compile(
        r"Failed\s+\S+\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)",
        re.IGNORECASE,
    )
    _ACCEPTED_RE = re.compile(
        r"Accepted\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)",
        re.IGNORECASE,
    )
    _INVALID_USER_RE = re.compile(
        r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)",
        re.IGNORECASE,
    )
    _PAM_USER_RE = re.compile(r"\buser=(?P<user>\S+)")
    _PAM_RHOST_RE = re.compile(r"\brhost=(?P<ip>\S+)")

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        if "openssh" in filename.lower() or "ssh" in filename.lower():
            return any(cls._LINE_RE.match(line.strip()) for line in sample_lines[:10])
        hits = sum(1 for line in sample_lines[:10] if cls._LINE_RE.match(line.strip()))
        return hits >= max(1, min(3, len(sample_lines)))

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        raw = line.strip()
        if not raw:
            return None
        match = self._LINE_RE.match(raw)
        if not match:
            return None

        msg = match.group("msg")
        ip_address = extract_first_ip(msg)
        username: str | None = None
        event_type = "ssh_event"
        status: str | None = None
        severity = normalize_severity(None, msg) or "INFO"

        if m := self._FAILED_RE.search(msg):
            username = m.group("user")
            ip_address = m.group("ip")
            event_type = "auth_failure"
            status = "failed"
            severity = "WARNING"
        elif m := self._ACCEPTED_RE.search(msg):
            username = m.group("user")
            ip_address = m.group("ip")
            event_type = "auth_success"
            status = "accepted"
            severity = "INFO"
        elif m := self._INVALID_USER_RE.search(msg):
            username = m.group("user")
            ip_address = m.group("ip")
            event_type = "invalid_user"
            status = "rejected"
            severity = "WARNING"
        else:
            if mu := self._PAM_USER_RE.search(msg):
                username = mu.group("user")
            if mr := self._PAM_RHOST_RE.search(msg):
                ip_address = mr.group("ip")
            if "authentication failure" in msg.lower():
                event_type = "auth_failure"
                status = "failed"
                severity = "WARNING"
            elif "disconnect" in msg.lower() or "connection closed" in msg.lower():
                event_type = "connection_closed"
                status = "closed"

        return NormalizedLog(
            event_id=generate_event_id(),
            timestamp=parse_timestamp_flexible(match.group("ts")),
            source_dataset=source_dataset,
            source_file=source_file,
            raw_line_number=line_number,
            hostname=match.group("host"),
            ip_address=ip_address,
            username=username,
            event_type=event_type,
            event_template=templatize_message(msg),
            severity=severity,
            message=msg,
            status=status,
        )


class ApacheParser(BaseLogParser):
    """Parser for Apache HTTP Server error logs and combined access logs."""

    name = "apache"
    _ERROR_RE = re.compile(
        r"^\[(?P<ts>[^\]]+)\]\s+\[(?P<sev>[^\]]+)\]\s+"
        r"(?:\[client\s+(?P<ip>[^\]:\s]+)(?::\d+)?\]\s+)?(?P<msg>.+)$"
    )
    _ACCESS_RE = re.compile(
        r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
        r'"(?P<req>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\S+)(?P<rest>.*)$'
    )

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        hits = sum(
            1
            for line in sample_lines[:10]
            if cls._ERROR_RE.match(line.strip()) or cls._ACCESS_RE.match(line.strip())
        )
        if "apache" in filename.lower() and hits >= 1:
            return True
        return hits >= max(2, min(3, len(sample_lines)))

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        raw = line.strip()
        if not raw:
            return None

        if match := self._ERROR_RE.match(raw):
            msg = match.group("msg")
            sev = normalize_severity(match.group("sev"), msg)
            ip_address = match.group("ip") or extract_first_ip(msg)
            event_type = "http_error"
            status: str | None = None
            lower_msg = msg.lower()
            if "forbidden" in lower_msg or "denied" in lower_msg:
                event_type = "access_denied"
                status = "403"
            elif "does not exist" in lower_msg or "not found" in lower_msg:
                event_type = "not_found"
                status = "404"
            return NormalizedLog(
                event_id=generate_event_id(),
                timestamp=parse_timestamp_flexible(match.group("ts")),
                source_dataset=source_dataset,
                source_file=source_file,
                raw_line_number=line_number,
                hostname=None,
                ip_address=ip_address,
                username=None,
                event_type=event_type,
                event_template=templatize_message(msg),
                severity=sev,
                message=msg,
                status=status,
            )

        if match := self._ACCESS_RE.match(raw):
            status_code = match.group("status")
            user = None if match.group("user") == "-" else match.group("user")
            code_int = int(status_code)
            sev = "ERROR" if code_int >= 500 else ("WARNING" if code_int >= 400 else "INFO")
            event_type = "access_denied" if code_int in (401, 403) else "http_request"
            msg = f"{match.group('req')} status={status_code}"
            return NormalizedLog(
                event_id=generate_event_id(),
                timestamp=parse_timestamp_flexible(match.group("ts")),
                source_dataset=source_dataset,
                source_file=source_file,
                raw_line_number=line_number,
                hostname=None,
                ip_address=match.group("ip"),
                username=user,
                event_type=event_type,
                event_template=templatize_message(msg),
                severity=sev,
                message=msg,
                status=status_code,
            )
        return None


class LinuxParser(BaseLogParser):
    """Parser for standard Linux syslog messages."""

    name = "linux"
    _SYSLOG_RE = re.compile(
        r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host>\S+)\s+(?P<proc>[^:\s]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
    )
    _USER_RE = re.compile(r"\b(?:user|for)\s*=?\s*([A-Za-z0-9._-]+)")
    _RHOST_RE = re.compile(r"\brhost=([^\s;]+)")

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        if "linux" in filename.lower():
            return any(cls._SYSLOG_RE.match(line.strip()) for line in sample_lines[:10])
        hits = sum(1 for line in sample_lines[:10] if cls._SYSLOG_RE.match(line.strip()))
        return hits >= max(2, min(3, len(sample_lines)))

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        raw = line.strip()
        if not raw:
            return None
        match = self._SYSLOG_RE.match(raw)
        if not match:
            return None
        proc = match.group("proc")
        msg = match.group("msg")
        ip_address = extract_first_ip(msg)
        if not ip_address and (mr := self._RHOST_RE.search(msg)):
            candidate = mr.group(1)
            if candidate and candidate != "localhost":
                ip_address = extract_first_ip(candidate) or candidate
        username = None
        if mu := self._USER_RE.search(msg):
            username = mu.group(1)

        lower_msg = msg.lower()
        event_type = f"syslog_{proc.split('(')[0].lower()}"
        status = None
        if "authentication failure" in lower_msg or "failed" in lower_msg:
            event_type = "auth_failure"
            status = "failed"
        elif "session opened" in lower_msg or "accepted" in lower_msg:
            event_type = "session_opened"
            status = "accepted"

        return NormalizedLog(
            event_id=generate_event_id(),
            timestamp=parse_timestamp_flexible(match.group("ts")),
            source_dataset=source_dataset,
            source_file=source_file,
            raw_line_number=line_number,
            hostname=match.group("host"),
            ip_address=ip_address,
            username=username,
            event_type=event_type,
            event_template=templatize_message(msg),
            severity=normalize_severity(None, msg) or "INFO",
            message=msg,
            status=status,
        )


class WindowsParser(BaseLogParser):
    """Parser for Windows CBS / system event log format in LogHub."""

    name = "windows"
    _WIN_RE = re.compile(
        r"^(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}),\s+"
        r"(?P<sev>[A-Za-z]+)\s+(?P<comp>\S+)\s+(?P<msg>.+)$"
    )

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        hits = sum(1 for line in sample_lines[:10] if cls._WIN_RE.match(line.strip()))
        return ("windows" in filename.lower() and hits >= 1) or hits >= max(
            2, min(3, len(sample_lines))
        )

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        raw = line.strip()
        if not raw:
            return None
        match = self._WIN_RE.match(raw)
        if not match:
            return None
        msg = match.group("msg").strip()
        comp = match.group("comp")
        sev = normalize_severity(match.group("sev"), msg)
        return NormalizedLog(
            event_id=generate_event_id(),
            timestamp=parse_timestamp_flexible(match.group("ts")),
            source_dataset=source_dataset,
            source_file=source_file,
            raw_line_number=line_number,
            hostname=None,
            ip_address=extract_first_ip(msg),
            username=None,
            event_type=f"windows_{comp.lower()}",
            event_template=templatize_message(msg),
            severity=sev,
            message=msg,
            status=None,
        )

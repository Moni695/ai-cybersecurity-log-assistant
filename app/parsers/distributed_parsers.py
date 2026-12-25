"""Distributed systems and supercomputer LogHub parsers (HDFS, BGL, Hadoop, Spark, ZooKeeper, OpenStack)."""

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


class HDFSParser(BaseLogParser):
    """Parser for HDFS_v1/v2/v3 logs with block ID and anomaly label support."""

    name = "hdfs"
    _HDFS_RE = re.compile(
        r"^(?P<date>\d{6})\s+(?P<time>\d{6})\s+(?P<pid>\d+)\s+"
        r"(?P<sev>[A-Z]+)\s+(?P<comp>[^:]+):\s+(?P<msg>.+)$"
    )

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        hits = sum(1 for line in sample_lines[:10] if cls._HDFS_RE.match(line.strip()))
        return ("hdfs" in filename.lower() and hits >= 1) or hits >= max(
            2, min(3, len(sample_lines))
        )

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        raw = line.strip()
        if not raw:
            return None
        match = self._HDFS_RE.match(raw)
        if not match:
            return None
        ts_str = f"{match.group('date')} {match.group('time')}"
        msg = match.group("msg")
        comp = match.group("comp").split(".")[-1]
        return NormalizedLog(
            event_id=generate_event_id(),
            timestamp=parse_timestamp_flexible(ts_str),
            source_dataset=source_dataset,
            source_file=source_file,
            raw_line_number=line_number,
            hostname=None,
            ip_address=extract_first_ip(msg),
            username=None,
            event_type=f"hdfs_{comp.lower()}",
            event_template=templatize_message(msg),
            severity=normalize_severity(match.group("sev"), msg),
            message=msg,
            status=None,
        )


class BGLParser(BaseLogParser):
    """Parser for Blue Gene/L (BGL) supercomputer logs with native ground-truth alert labels."""

    name = "bgl"
    _BGL_RE = re.compile(
        r"^(?P<label>\S+)\s+(?P<epoch>\d+)\s+\d{4}\.\d{2}\.\d{2}\s+(?P<node>\S+)\s+"
        r"(?P<ts>\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}\.\d+)\s+\S+\s+"
        r"(?P<facility>\S+)\s+(?P<comp>\S+)\s+(?P<sev>[A-Z]+)\s+(?P<msg>.+)$"
    )

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        hits = sum(1 for line in sample_lines[:10] if cls._BGL_RE.match(line.strip()))
        return ("bgl" in filename.lower() and hits >= 1) or hits >= max(
            2, min(3, len(sample_lines))
        )

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        raw = line.strip()
        if not raw:
            return None
        match = self._BGL_RE.match(raw)
        if not match:
            return None
        label_token = match.group("label")
        ground_truth = "normal" if label_token == "-" else f"anomaly:{label_token}"
        msg = match.group("msg")
        return NormalizedLog(
            event_id=generate_event_id(),
            timestamp=parse_timestamp_flexible(match.group("ts")),
            source_dataset=source_dataset,
            source_file=source_file,
            raw_line_number=line_number,
            hostname=match.group("node"),
            ip_address=extract_first_ip(msg),
            username=None,
            event_type=f"bgl_{match.group('comp').lower()}",
            event_template=templatize_message(msg),
            severity=normalize_severity(match.group("sev"), msg),
            message=msg,
            status=None,
            ground_truth_label=ground_truth,
        )


class HadoopParser(BaseLogParser):
    """Parser for Hadoop MapReduce logs."""

    name = "hadoop"
    _HADOOP_RE = re.compile(
        r"^(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+"
        r"(?P<sev>[A-Z]+)\s+\[(?P<thread>[^\]]+)\]\s+(?P<comp>[^:]+):\s+(?P<msg>.+)$"
    )

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        hits = sum(1 for line in sample_lines[:10] if cls._HADOOP_RE.match(line.strip()))
        return ("hadoop" in filename.lower() and hits >= 1) or hits >= max(
            2, min(3, len(sample_lines))
        )

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        raw = line.strip()
        if not raw:
            return None
        match = self._HADOOP_RE.match(raw)
        if not match:
            return None
        msg = match.group("msg")
        comp = match.group("comp").split(".")[-1]
        return NormalizedLog(
            event_id=generate_event_id(),
            timestamp=parse_timestamp_flexible(match.group("ts")),
            source_dataset=source_dataset,
            source_file=source_file,
            raw_line_number=line_number,
            hostname=None,
            ip_address=extract_first_ip(msg),
            username=None,
            event_type=f"hadoop_{comp.lower()}",
            event_template=templatize_message(msg),
            severity=normalize_severity(match.group("sev"), msg),
            message=msg,
            status=None,
        )


class SparkParser(BaseLogParser):
    """Parser for Apache Spark executor/driver logs."""

    name = "spark"
    _SPARK_RE = re.compile(
        r"^(?P<ts>\d{2}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<sev>[A-Z]+)\s+(?P<comp>[^:]+):\s+(?P<msg>.+)$"
    )

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        hits = sum(1 for line in sample_lines[:10] if cls._SPARK_RE.match(line.strip()))
        return ("spark" in filename.lower() and hits >= 1) or hits >= max(
            2, min(3, len(sample_lines))
        )

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        raw = line.strip()
        if not raw:
            return None
        match = self._SPARK_RE.match(raw)
        if not match:
            return None
        msg = match.group("msg")
        comp = match.group("comp").split(".")[-1]
        return NormalizedLog(
            event_id=generate_event_id(),
            timestamp=parse_timestamp_flexible(match.group("ts")),
            source_dataset=source_dataset,
            source_file=source_file,
            raw_line_number=line_number,
            hostname=None,
            ip_address=extract_first_ip(msg),
            username=None,
            event_type=f"spark_{comp.lower()}",
            event_template=templatize_message(msg),
            severity=normalize_severity(match.group("sev"), msg),
            message=msg,
            status=None,
        )


class ZookeeperParser(BaseLogParser):
    """Parser for Apache ZooKeeper service logs."""

    name = "zookeeper"
    _ZK_RE = re.compile(
        r"^(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+-\s+"
        r"(?P<sev>[A-Z]+)\s+\[(?P<comp>[^\]]+)\]\s+-\s+(?P<msg>.+)$"
    )

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        hits = sum(1 for line in sample_lines[:10] if cls._ZK_RE.match(line.strip()))
        return ("zookeeper" in filename.lower() and hits >= 1) or hits >= max(
            2, min(3, len(sample_lines))
        )

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        raw = line.strip()
        if not raw:
            return None
        match = self._ZK_RE.match(raw)
        if not match:
            return None
        msg = match.group("msg")
        return NormalizedLog(
            event_id=generate_event_id(),
            timestamp=parse_timestamp_flexible(match.group("ts")),
            source_dataset=source_dataset,
            source_file=source_file,
            raw_line_number=line_number,
            hostname=None,
            ip_address=extract_first_ip(msg),
            username=None,
            event_type="zookeeper_event",
            event_template=templatize_message(msg),
            severity=normalize_severity(match.group("sev"), msg),
            message=msg,
            status=None,
        )


class OpenStackParser(BaseLogParser):
    """Parser for OpenStack Nova infrastructure logs."""

    name = "openstack"
    _OS_RE = re.compile(
        r"^(?P<logfile>\S+)\s+(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+"
        r"(?P<pid>\d+)\s+(?P<sev>[A-Z]+)\s+(?P<comp>\S+)\s+(?:\[[^\]]*\]\s+)?(?P<msg>.+)$"
    )
    _STATUS_RE = re.compile(r"\bstatus:\s*(\d{3})\b")

    @classmethod
    def can_parse(cls, sample_lines: list[str], filename: str = "") -> bool:
        hits = sum(1 for line in sample_lines[:10] if cls._OS_RE.match(line.strip()))
        return ("openstack" in filename.lower() and hits >= 1) or hits >= max(
            2, min(3, len(sample_lines))
        )

    def parse_line(
        self, line: str, line_number: int, source_dataset: str, source_file: str
    ) -> NormalizedLog | None:
        raw = line.strip()
        if not raw:
            return None
        match = self._OS_RE.match(raw)
        if not match:
            return None
        msg = match.group("msg")
        status_match = self._STATUS_RE.search(msg)
        status = status_match.group(1) if status_match else None
        comp = match.group("comp").split(".")[-1]
        return NormalizedLog(
            event_id=generate_event_id(),
            timestamp=parse_timestamp_flexible(match.group("ts")),
            source_dataset=source_dataset,
            source_file=source_file,
            raw_line_number=line_number,
            hostname=None,
            ip_address=extract_first_ip(msg),
            username=None,
            event_type=f"openstack_{comp.lower()}",
            event_template=templatize_message(msg),
            severity=normalize_severity(match.group("sev"), msg),
            message=msg,
            status=status,
        )

"""Streaming log ingestion, duplicate detection, and data-quality reporting service."""

import csv
import json
import logging
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.parsers.base import BaseLogParser, NormalizedLog
from app.parsers.registry import default_registry
from app.parsers.structured_and_generic import normalize_dict_record
from app.db.models import Dataset, LogEvent, UploadedFile
from app.utils.hash_utils import compute_record_hash

logger = logging.getLogger(__name__)


def _iter_json_array_or_lines(file_path: Path):
    """Yield `(line_number, item)` from JSON array files or line-delimited JSON/text."""
    with file_path.open("r", encoding="utf-8", errors="replace") as fh:
        first_non_ws = ""
        while True:
            ch = fh.read(1)
            if not ch:
                break
            if not ch.isspace():
                first_non_ws = ch
                break
        fh.seek(0)
        if first_non_ws == "[":
            data = json.load(fh)
            if isinstance(data, list):
                for idx, item in enumerate(data, start=1):
                    yield idx, item
            return
        for idx, line in enumerate(fh, start=1):
            yield idx, line


def _iter_text_lines(file_path: Path):
    """Yield `(line_number, line)` with deterministic file handle closing."""
    with file_path.open("r", encoding="utf-8", errors="replace") as fh:
        for idx, line in enumerate(fh, start=1):
            yield idx, line


def ingest_log_file(
    db: Session,
    file_path: Path,
    source_dataset: str,
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
    parser_name: str | None = None,
    max_lines: int | None = None,
    clear_existing: bool = False,
) -> dict[str, Any]:
    """Stream-parse a log file into normalized `log_events` rows and compute quality report."""
    settings = get_settings()
    if not file_path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    if clear_existing:
        if dataset_id is not None:
            db.query(LogEvent).filter(LogEvent.dataset_id == dataset_id).delete()
        elif uploaded_file_id is not None:
            db.query(LogEvent).filter(LogEvent.uploaded_file_id == uploaded_file_id).delete()
        db.commit()

    parser: BaseLogParser = (
        default_registry.get_by_name(parser_name)
        if parser_name
        else default_registry.detect_parser(file_path, hint_dataset=source_dataset)
    )

    total_records = 0
    parsed_records = 0
    failed_records = 0
    duplicate_records = 0
    seen_hashes: set[str] = set()
    missing_counts = {
        "timestamp": 0,
        "hostname": 0,
        "ip_address": 0,
        "username": 0,
        "event_type": 0,
        "severity": 0,
        "status": 0,
    }
    extracted_fields_present: set[str] = set()
    timestamps: list[Any] = []

    batch: list[LogEvent] = []
    chunk_size = settings.INGEST_CHUNK_SIZE
    is_json_file = file_path.suffix.lower() in {".json", ".jsonl"}
    iterator = (
        _iter_json_array_or_lines(file_path)
        if is_json_file
        else _iter_text_lines(file_path)
    )

    processed_dir_file = settings.PROCESSED_DIR / f"{source_dataset}_{file_path.stem}_parsed.csv"
    csv_fh = processed_dir_file.open("w", newline="", encoding="utf-8")
    csv_writer = csv.writer(csv_fh)
    csv_writer.writerow(
        [
            "event_id",
            "timestamp",
            "source_dataset",
            "source_file",
            "hostname",
            "ip_address",
            "username",
            "event_type",
            "event_template",
            "severity",
            "message",
            "status",
        ]
    )

    try:
        for line_num, raw_item in iterator:
            if max_lines is not None and total_records >= max_lines:
                break

            if isinstance(raw_item, str):
                if not raw_item.strip():
                    continue
                total_records += 1
                parsed: NormalizedLog | None = parser.parse_line(
                    raw_item, line_num, source_dataset, file_path.name
                )
                # CSV header row consumes first non-empty row cleanly
                if getattr(parser, "just_parsed_header", False):
                    total_records -= 1
                    continue
            elif isinstance(raw_item, dict):
                total_records += 1
                parsed = normalize_dict_record(
                    raw_item, line_num, source_dataset, file_path.name
                )
            else:
                total_records += 1
                parsed = None

            if parsed is None:
                failed_records += 1
                continue

            parsed_records += 1
            rec_hash = compute_record_hash(
                parsed.source_file,
                parsed.timestamp.isoformat() if parsed.timestamp else "",
                parsed.message,
            )
            if rec_hash in seen_hashes:
                duplicate_records += 1
            else:
                seen_hashes.add(rec_hash)

            for field_name in missing_counts:
                val = getattr(parsed, field_name)
                if val is None or val == "":
                    missing_counts[field_name] += 1
                else:
                    extracted_fields_present.add(field_name)

            if parsed.timestamp is not None:
                timestamps.append(parsed.timestamp)

            csv_writer.writerow(
                [
                    parsed.event_id,
                    parsed.timestamp.isoformat() if parsed.timestamp else "",
                    parsed.source_dataset,
                    parsed.source_file,
                    parsed.hostname or "",
                    parsed.ip_address or "",
                    parsed.username or "",
                    parsed.event_type or "",
                    parsed.event_template or "",
                    parsed.severity or "",
                    parsed.message,
                    parsed.status or "",
                ]
            )

            batch.append(
                LogEvent(
                    event_id=parsed.event_id,
                    dataset_id=dataset_id,
                    uploaded_file_id=uploaded_file_id,
                    timestamp=parsed.timestamp,
                    source_dataset=parsed.source_dataset,
                    source_file=parsed.source_file,
                    raw_line_number=parsed.raw_line_number,
                    hostname=parsed.hostname,
                    ip_address=parsed.ip_address,
                    username=parsed.username,
                    event_type=parsed.event_type,
                    event_template=parsed.event_template,
                    severity=parsed.severity,
                    message=parsed.message,
                    status=parsed.status,
                    anomaly_score=parsed.anomaly_score,
                    is_anomaly=parsed.is_anomaly,
                    ground_truth_label=parsed.ground_truth_label,
                    record_hash=rec_hash,
                )
            )

            if len(batch) >= chunk_size:
                db.bulk_save_objects(batch)
                db.commit()
                batch.clear()

        if batch:
            db.bulk_save_objects(batch)
            db.commit()
            batch.clear()
    finally:
        csv_fh.close()
        if hasattr(iterator, "close"):
            iterator.close()

    ts_coverage = (
        round(((parsed_records - missing_counts["timestamp"]) / parsed_records) * 100.0, 2)
        if parsed_records > 0
        else 0.0
    )

    quality_report = {
        "detected_parser": parser.name,
        "total_records": total_records,
        "parsed_records": parsed_records,
        "failed_records": failed_records,
        "duplicate_records": duplicate_records,
        "missing_values": missing_counts,
        "timestamp_coverage_pct": ts_coverage,
        "min_timestamp": min(timestamps).isoformat() if timestamps else None,
        "max_timestamp": max(timestamps).isoformat() if timestamps else None,
        "extracted_fields": sorted(extracted_fields_present),
        "processed_csv_path": str(processed_dir_file),
    }

    if uploaded_file_id is not None:
        up = db.query(UploadedFile).filter(UploadedFile.id == uploaded_file_id).first()
        if up is not None:
            up.detected_parser = parser.name
            up.parse_status = "completed"
            up.total_records = total_records
            up.parsed_records = parsed_records
            up.failed_records = failed_records
            up.duplicate_records = duplicate_records
            up.quality_report_json = quality_report
            db.commit()

    if dataset_id is not None:
        ds = db.query(Dataset).filter(Dataset.id == dataset_id).first()
        if ds is not None:
            ds.processing_status = "completed"
            ds.processed_path = str(processed_dir_file)
            ds.total_lines = total_records
            db.commit()

    return quality_report

"""Log upload, parsing, exploration, and EDA routes."""

from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.api.deps import enforce_rate_limit
from app.core.config import get_settings
from app.core.security import ensure_safe_path, validate_upload_file
from app.db.database import get_db
from app.db.models import Dataset, LogEvent, UploadedFile
from app.schemas.models import ParseLogsRequest
from app.services.eda_service import compute_eda_summary
from app.services.log_ingestion import ingest_log_file
from app.utils.archive_utils import safe_extract_archive
from app.utils.hash_utils import compute_bytes_sha256

router = APIRouter(prefix="/logs", tags=["Logs & Parsing"])


def _resolve_parse_target(
    db: Session,
    dataset_id: int | None,
    uploaded_file_id: int | None,
) -> tuple[Path, str]:
    """Locate the primary log file on disk for a dataset or uploaded file."""
    if uploaded_file_id is not None:
        up = db.query(UploadedFile).filter(UploadedFile.id == uploaded_file_id).first()
        if up is None:
            raise HTTPException(status_code=404, detail="Uploaded file not found.")
        p = Path(up.stored_path)
        if p.is_dir():
            candidates = sorted(
                [
                    f
                    for f in p.rglob("*")
                    if f.is_file() and f.suffix.lower() in {".log", ".txt", ".csv", ".json", ".jsonl"}
                ]
            )
            if not candidates:
                raise HTTPException(status_code=400, detail="No supported log files found in archive.")
            p = candidates[0]
        return p, f"upload_{up.id}"

    if dataset_id is not None:
        ds = db.query(Dataset).filter(Dataset.id == dataset_id).first()
        if ds is None:
            raise HTTPException(status_code=404, detail="Dataset not found.")
        target = ds.extracted_path or ds.raw_path
        if not target:
            raise HTTPException(
                status_code=400,
                detail=f"Dataset '{ds.name}' has not been downloaded yet.",
            )
        p = Path(target)
        if p.is_dir():
            candidates = sorted(
                [
                    f
                    for f in p.rglob("*")
                    if f.is_file() and f.suffix.lower() in {".log", ".txt", ".csv", ".json", ".jsonl"}
                ]
            )
            if not candidates:
                raise HTTPException(
                    status_code=400,
                    detail=f"No log files found inside extracted directory for '{ds.name}'.",
                )
            p = candidates[0]
        return p, ds.name

    raise HTTPException(
        status_code=400, detail="Specify either `dataset_id` or `uploaded_file_id`."
    )


@router.post("/upload", status_code=201, dependencies=[Depends(enforce_rate_limit)])
async def upload_log_file(
    file: UploadFile = File(...),
    auto_parse: bool = Query(default=True),
    parser_name: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Upload, validate, deduplicate, safely extract (if archive), and optionally parse logs."""
    settings = get_settings()
    settings.ensure_directories()

    content = await file.read()
    try:
        safe_name = validate_upload_file(
            file.filename or "uploaded.log", len(content), settings.MAX_UPLOAD_MB
        )
    except ValueError as exc:
        code = 413 if "exceeds limit" in str(exc).lower() else 400
        raise HTTPException(status_code=code, detail=str(exc)) from exc

    file_hash = compute_bytes_sha256(content)
    upload_dir = settings.RAW_DIR / "uploads"
    dest_path = ensure_safe_path(upload_dir, upload_dir / f"{file_hash[:12]}_{safe_name}")
    dest_path.write_bytes(content)

    lower_name = safe_name.lower()
    is_archive = lower_name.endswith((".zip", ".tar", ".tar.gz", ".tgz", ".gz"))
    stored_target = dest_path
    fmt = lower_name.rsplit(".", 1)[-1] if "." in lower_name else "log"

    if is_archive:
        extract_sub = ensure_safe_path(
            settings.EXTRACTED_DIR, settings.EXTRACTED_DIR / f"upload_{file_hash[:12]}"
        )
        try:
            extracted_list = safe_extract_archive(
                dest_path,
                extract_sub,
                max_total_bytes=settings.MAX_EXTRACT_MB * 1024 * 1024,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not extracted_list:
            raise HTTPException(status_code=400, detail="Uploaded archive contained no files.")
        stored_target = extract_sub

    existing_dup = (
        db.query(UploadedFile).filter(UploadedFile.file_sha256 == file_hash).first()
    )

    up_row = UploadedFile(
        original_filename=safe_name,
        stored_path=str(stored_target),
        file_format=fmt,
        file_sha256=file_hash,
        file_size_bytes=len(content),
        parse_status="uploaded",
    )
    db.add(up_row)
    db.commit()
    db.refresh(up_row)

    quality_report = None
    if auto_parse:
        parse_path, src_ds = _resolve_parse_target(db, None, up_row.id)
        quality_report = ingest_log_file(
            db,
            file_path=parse_path,
            source_dataset=src_ds,
            uploaded_file_id=up_row.id,
            parser_name=parser_name,
        )
        db.refresh(up_row)

    return {
        "uploaded_file_id": up_row.id,
        "filename": up_row.original_filename,
        "file_sha256": up_row.file_sha256,
        "duplicate_of_existing_id": existing_dup.id if existing_dup else None,
        "file_size_bytes": up_row.file_size_bytes,
        "parse_status": up_row.parse_status,
        "quality_report": quality_report,
    }


@router.get("/uploads")
def list_uploaded_files(db: Session = Depends(get_db)) -> dict:
    """List user-uploaded log files and their parsing quality summaries."""
    rows = db.query(UploadedFile).order_by(UploadedFile.id.desc()).all()
    return {
        "uploads": [
            {
                "id": u.id,
                "original_filename": u.original_filename,
                "file_format": u.file_format,
                "detected_parser": u.detected_parser,
                "file_size_bytes": u.file_size_bytes,
                "parse_status": u.parse_status,
                "total_records": u.total_records,
                "parsed_records": u.parsed_records,
                "failed_records": u.failed_records,
                "duplicate_records": u.duplicate_records,
                "quality_report": u.quality_report_json,
                "uploaded_at": u.uploaded_at,
            }
            for u in rows
        ]
    }


@router.post("/parse")
def parse_logs(payload: ParseLogsRequest, db: Session = Depends(get_db)) -> dict:
    """Parse and normalize a downloaded LogHub dataset or uploaded log file."""
    target_path, src_ds = _resolve_parse_target(
        db, payload.dataset_id, payload.uploaded_file_id
    )
    try:
        quality = ingest_log_file(
            db=db,
            file_path=target_path,
            source_dataset=src_ds,
            dataset_id=payload.dataset_id,
            uploaded_file_id=payload.uploaded_file_id,
            parser_name=payload.parser_name,
            max_lines=payload.max_lines,
            clear_existing=payload.clear_existing,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"status": "completed", "quality_report": quality}


@router.get("")
def query_logs(
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
    event_type: str | None = None,
    ip_address: str | None = None,
    username: str | None = None,
    severity: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    search: str | None = None,
    only_anomalies: bool = False,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
) -> dict:
    """Search and filter normalized log records with pagination."""
    q = db.query(LogEvent)
    if dataset_id is not None:
        q = q.filter(LogEvent.dataset_id == dataset_id)
    if uploaded_file_id is not None:
        q = q.filter(LogEvent.uploaded_file_id == uploaded_file_id)
    if event_type:
        q = q.filter(LogEvent.event_type == event_type)
    if ip_address:
        q = q.filter(LogEvent.ip_address == ip_address)
    if username:
        q = q.filter(LogEvent.username == username)
    if severity:
        q = q.filter(LogEvent.severity == severity.upper())
    if only_anomalies:
        q = q.filter(LogEvent.is_anomaly == True)  # noqa: E712
    if start_date:
        try:
            q = q.filter(LogEvent.timestamp >= datetime.fromisoformat(start_date))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid start_date format.") from exc
    if end_date:
        try:
            q = q.filter(LogEvent.timestamp <= datetime.fromisoformat(end_date))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid end_date format.") from exc
    if search:
        like_term = f"%{search}%"
        q = q.filter(
            or_(
                LogEvent.message.ilike(like_term),
                LogEvent.event_template.ilike(like_term),
                LogEvent.source_file.ilike(like_term),
            )
        )

    total = q.count()
    rows = (
        q.order_by(LogEvent.id.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "records": [
            {
                "id": r.id,
                "event_id": r.event_id,
                "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                "source_dataset": r.source_dataset,
                "source_file": r.source_file,
                "raw_line_number": r.raw_line_number,
                "hostname": r.hostname,
                "ip_address": r.ip_address,
                "username": r.username,
                "event_type": r.event_type,
                "event_template": r.event_template,
                "severity": r.severity,
                "message": r.message,
                "status": r.status,
                "anomaly_score": r.anomaly_score,
                "is_anomaly": r.is_anomaly,
                "anomaly_category": r.anomaly_category,
                "ground_truth_label": r.ground_truth_label,
            }
            for r in rows
        ],
    }


@router.get("/eda")
def get_logs_eda(
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
    db: Session = Depends(get_db),
) -> dict:
    """Compute live Exploratory Data Analysis metrics for charts and summary tables."""
    return compute_eda_summary(
        db, dataset_id=dataset_id, uploaded_file_id=uploaded_file_id
    )

"""LogHub dataset discovery, download orchestration, and status routes."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import enforce_rate_limit
from app.db.database import get_db
from app.db.init_db import seed_loghub_datasets
from app.db.models import AnalysisJob, Dataset
from app.schemas.models import DatasetDownloadRequest
from app.services.dataset_manager import (
    LOGHUB_LICENSE_AND_CITATIONS,
    get_storage_summary,
    refresh_manifest_from_zenodo,
    start_batch_download_job,
)

router = APIRouter(prefix="/datasets", tags=["Datasets"])


def _serialize_dataset(ds: Dataset) -> dict:
    return {
        "id": ds.id,
        "name": ds.name,
        "category": ds.category,
        "description": ds.description,
        "source_url": ds.source_url,
        "sample_url": ds.sample_url,
        "archive_filename": ds.archive_filename,
        "size_bytes": ds.size_bytes,
        "checksum_type": ds.checksum_type,
        "checksum_value": ds.checksum_value,
        "is_labeled": ds.is_labeled,
        "download_status": ds.download_status,
        "extraction_status": ds.extraction_status,
        "processing_status": ds.processing_status,
        "bytes_downloaded": ds.bytes_downloaded,
        "raw_path": ds.raw_path,
        "extracted_path": ds.extracted_path,
        "processed_path": ds.processed_path,
        "total_lines": ds.total_lines,
        "error_message": ds.error_message,
    }


@router.get("")
def list_datasets(db: Session = Depends(get_db)) -> dict:
    """List official LogHub dataset inventory, local storage, and citations."""
    seed_loghub_datasets(db)
    datasets = db.query(Dataset).order_by(Dataset.id.asc()).all()
    return {
        "datasets": [_serialize_dataset(d) for d in datasets],
        "storage": get_storage_summary(),
        "attribution": LOGHUB_LICENSE_AND_CITATIONS,
    }


@router.post("/refresh", dependencies=[Depends(enforce_rate_limit)])
def refresh_datasets_manifest(db: Session = Depends(get_db)) -> dict:
    """Refresh LogHub manifest sizes, links, and checksums from Zenodo API."""
    return refresh_manifest_from_zenodo(db)


@router.post("/download", status_code=202, dependencies=[Depends(enforce_rate_limit)])
def download_datasets(
    payload: DatasetDownloadRequest,
    db: Session = Depends(get_db),
) -> dict:
    """Start asynchronous download of selected, all, or small-first LogHub datasets."""
    if not payload.download_all and not payload.retry_failed and not payload.datasets:
        raise HTTPException(
            status_code=400,
            detail="Provide `datasets` list, `download_all=true`, or `retry_failed=true`.",
        )

    job = start_batch_download_job(
        db=db,
        dataset_names=payload.datasets,
        download_all=payload.download_all,
        small_first=payload.small_first,
        skip_existing=payload.skip_existing,
        retry_failed=payload.retry_failed,
        mode=payload.mode,
    )
    return {
        "job_uuid": job.job_uuid,
        "status": job.status,
        "parameters": job.parameters_json,
    }


@router.get("/download/status")
def get_download_status(
    job_uuid: str | None = None,
    db: Session = Depends(get_db),
) -> dict:
    """Return latest or specified download job status alongside per-dataset state."""
    q = db.query(AnalysisJob).filter(AnalysisJob.job_type == "download")
    if job_uuid:
        job = q.filter(AnalysisJob.job_uuid == job_uuid).first()
    else:
        job = q.order_by(AnalysisJob.id.desc()).first()

    datasets = db.query(Dataset).order_by(Dataset.id.asc()).all()
    return {
        "job": (
            {
                "job_uuid": job.job_uuid,
                "status": job.status,
                "progress_pct": job.progress_pct,
                "summary": job.summary_metrics_json,
                "error_message": job.error_message,
                "started_at": job.started_at,
                "completed_at": job.completed_at,
            }
            if job
            else None
        ),
        "datasets": [_serialize_dataset(d) for d in datasets],
        "storage": get_storage_summary(),
    }

"""PDF and CSV report generation and secure file download routes."""

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.api.deps import enforce_rate_limit
from app.core.config import get_settings
from app.core.security import ensure_safe_path
from app.db.database import get_db
from app.db.models import GeneratedReport
from app.schemas.models import ReportGenerateRequest
from app.services.report_service import generate_report

router = APIRouter(prefix="/reports", tags=["Reports"])


@router.post("/generate", status_code=201, dependencies=[Depends(enforce_rate_limit)])
def create_report(payload: ReportGenerateRequest, db: Session = Depends(get_db)) -> dict:
    """Generate a ReportLab PDF or CSV report and store metadata."""
    try:
        rpt = generate_report(
            db=db,
            report_type=payload.report_type,
            export_format=payload.export_format,
            dataset_id=payload.dataset_id,
            uploaded_file_id=payload.uploaded_file_id,
            incident_id=payload.incident_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "report_id": rpt.report_id,
        "report_type": rpt.report_type,
        "export_format": rpt.export_format,
        "file_size_bytes": rpt.file_size_bytes,
        "summary_notes": rpt.summary_notes,
        "download_url": f"/reports/download/{rpt.report_id}",
        "generated_at": rpt.generated_at.isoformat(),
    }


@router.get("")
def list_reports(db: Session = Depends(get_db)) -> dict:
    """List previously generated PDF and CSV reports."""
    rows = db.query(GeneratedReport).order_by(GeneratedReport.id.desc()).limit(100).all()
    return {
        "reports": [
            {
                "report_id": r.report_id,
                "report_type": r.report_type,
                "export_format": r.export_format,
                "file_size_bytes": r.file_size_bytes,
                "summary_notes": r.summary_notes,
                "generated_at": r.generated_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.get("/download/{report_id}")
def download_report(report_id: str, db: Session = Depends(get_db)) -> FileResponse:
    """Download generated report after validating path safety inside `reports/`."""
    rpt = db.query(GeneratedReport).filter(GeneratedReport.report_id == report_id).first()
    if rpt is None:
        raise HTTPException(status_code=404, detail="Report not found.")

    settings = get_settings()
    try:
        safe_path = ensure_safe_path(settings.REPORTS_DIR, Path(rpt.file_path))
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="Invalid report path.") from exc

    if not safe_path.exists():
        raise HTTPException(status_code=404, detail="Report file missing on disk.")

    media_type = "application/pdf" if rpt.export_format == "pdf" else "text/csv"
    return FileResponse(
        path=str(safe_path),
        media_type=media_type,
        filename=safe_path.name,
    )

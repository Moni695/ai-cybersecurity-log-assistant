"""Health check and non-sensitive application configuration endpoints."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.database import get_db
from app.db.models import Dataset, Incident, LogEvent
from app.schemas.models import HealthResponse
from app.services.dataset_manager import LOGHUB_LICENSE_AND_CITATIONS, get_storage_summary
from app.services.rag_service import get_rag_service

router = APIRouter(tags=["System & Health"])


@router.get("/health", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    """Verify API, database connectivity, LLM mode, and RAG status."""
    settings = get_settings()
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    rag = get_rag_service()
    if rag.active_backend == "uninitialized":
        rag.load_documents()
        rag_status = f"ready ({rag.requested_backend}, {len(rag.chunks)} docs loaded)"
    else:
        rag_status = rag.active_backend

    return HealthResponse(
        status="ok" if db_ok else "degraded",
        app_name=settings.APP_NAME,
        app_version=settings.APP_VERSION,
        database_connected=db_ok,
        llm_mode=settings.active_llm_mode(),
        rag_backend=rag_status,
        timestamp=datetime.now(timezone.utc),
    )


@router.get("/settings/info")
def get_public_settings(db: Session = Depends(get_db)) -> dict:
    """Return safe configuration status, storage stats, and LogHub attribution."""
    settings = get_settings()
    return {
        "settings": settings.get_public_status(),
        "storage": get_storage_summary(),
        "counts": {
            "datasets": db.query(Dataset).count(),
            "log_events": db.query(LogEvent).count(),
            "incidents": db.query(Incident).count(),
        },
        "attribution": LOGHUB_LICENSE_AND_CITATIONS,
    }

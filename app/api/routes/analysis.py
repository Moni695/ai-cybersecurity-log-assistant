"""ML anomaly detection, evaluation metrics, and analysis result endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import enforce_rate_limit
from app.db.database import get_db
from app.db.models import AnalysisJob, AnomalyResult, Dataset, Incident, LogEvent
from app.ml.trainer import run_analysis_pipeline
from app.schemas.models import AnalysisRunRequest
from app.services.correlation_engine import correlate_events_into_incidents
from app.services.eda_service import compute_eda_summary

router = APIRouter(prefix="/analysis", tags=["ML & Anomaly Analysis"])


@router.post("/run", dependencies=[Depends(enforce_rate_limit)])
def run_analysis(payload: AnalysisRunRequest, db: Session = Depends(get_db)) -> dict:
    """Execute EDA, ML anomaly detection, security heuristics, and optional correlation."""
    try:
        summary = run_analysis_pipeline(
            db=db,
            dataset_id=payload.dataset_id,
            uploaded_file_id=payload.uploaded_file_id,
            algorithm=payload.algorithm,
            contamination=payload.contamination,
            retrain=payload.retrain,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    incidents_created = []
    if payload.run_correlation:
        incs = correlate_events_into_incidents(
            db=db,
            dataset_id=payload.dataset_id,
            uploaded_file_id=payload.uploaded_file_id,
            window_minutes=payload.correlation_window_minutes,
        )
        incidents_created = [
            {
                "id": inc.id,
                "incident_code": inc.incident_code,
                "title": inc.title,
                "risk_level": inc.risk_level,
                "risk_score": inc.risk_score,
                "event_count": inc.event_count,
            }
            for inc in incs
        ]

    summary["incidents_created"] = incidents_created
    return summary


@router.get("/results")
def get_analysis_results(
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
    db: Session = Depends(get_db),
) -> dict:
    """Return latest analysis job metrics plus live workspace KPIs."""
    q = db.query(AnalysisJob).filter(
        AnalysisJob.job_type == "analysis", AnalysisJob.status == "completed"
    )
    if dataset_id is not None:
        q = q.filter(AnalysisJob.dataset_id == dataset_id)
    if uploaded_file_id is not None:
        q = q.filter(AnalysisJob.uploaded_file_id == uploaded_file_id)

    latest = q.order_by(AnalysisJob.id.desc()).first()

    ev_q = db.query(LogEvent)
    inc_q = db.query(Incident)
    if dataset_id is not None:
        ev_q = ev_q.filter(LogEvent.dataset_id == dataset_id)
        inc_q = inc_q.filter(Incident.dataset_id == dataset_id)
    if uploaded_file_id is not None:
        ev_q = ev_q.filter(LogEvent.uploaded_file_id == uploaded_file_id)
        inc_q = inc_q.filter(Incident.uploaded_file_id == uploaded_file_id)

    live_kpis = {
        "total_datasets": db.query(Dataset).count(),
        "downloaded_datasets": db.query(Dataset)
        .filter(Dataset.download_status == "completed")
        .count(),
        "total_log_records": ev_q.count(),
        "anomalies_detected": ev_q.filter(LogEvent.is_anomaly == True).count(),  # noqa: E712
        "potential_incidents": inc_q.count(),
        "high_risk_findings": inc_q.filter(
            Incident.risk_level.in_(["HIGH", "CRITICAL"])
        ).count(),
    }

    eda_live = compute_eda_summary(
        db, dataset_id=dataset_id, uploaded_file_id=uploaded_file_id
    )

    return {
        "kpis": live_kpis,
        "latest_job": (
            {
                "job_uuid": latest.job_uuid,
                "algorithm_used": latest.algorithm_used,
                "completed_at": latest.completed_at,
                "summary": latest.summary_metrics_json,
            }
            if latest
            else None
        ),
        "eda": eda_live,
    }


@router.get("/anomalies")
def list_anomalies(
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
    algorithm: str | None = None,
    category: str | None = None,
    min_score: float = Query(default=0.0, ge=0.0, le=1.0),
    only_flagged: bool = True,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
) -> dict:
    """List scored anomaly records with model explanations and feature contributions."""
    q = db.query(AnomalyResult).join(LogEvent, AnomalyResult.log_event_id == LogEvent.id)
    if dataset_id is not None:
        q = q.filter(LogEvent.dataset_id == dataset_id)
    if uploaded_file_id is not None:
        q = q.filter(LogEvent.uploaded_file_id == uploaded_file_id)
    if algorithm:
        q = q.filter(AnomalyResult.algorithm == algorithm)
    if category:
        q = q.filter(AnomalyResult.anomaly_category == category)
    if only_flagged:
        q = q.filter(AnomalyResult.is_anomaly == True)  # noqa: E712
    if min_score > 0:
        q = q.filter(AnomalyResult.normalized_score >= min_score)

    total = q.count()
    rows = (
        q.order_by(AnomalyResult.normalized_score.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "anomalies": [
            {
                "anomaly_result_id": r.id,
                "log_event_id": r.log_event_id,
                "algorithm": r.algorithm,
                "raw_score": r.raw_score,
                "normalized_score": r.normalized_score,
                "is_anomaly": r.is_anomaly,
                "anomaly_category": r.anomaly_category,
                "feature_contributions": r.feature_contributions_json,
                "explanation": r.explanation,
                "detected_at": r.detected_at.isoformat(),
                "event": {
                    "event_id": r.log_event.event_id,
                    "timestamp": r.log_event.timestamp.isoformat()
                    if r.log_event.timestamp
                    else None,
                    "source_dataset": r.log_event.source_dataset,
                    "source_file": r.log_event.source_file,
                    "ip_address": r.log_event.ip_address,
                    "username": r.log_event.username,
                    "event_type": r.log_event.event_type,
                    "severity": r.log_event.severity,
                    "message": r.log_event.message,
                },
            }
            for r in rows
        ],
    }

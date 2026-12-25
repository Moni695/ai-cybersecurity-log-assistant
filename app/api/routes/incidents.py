"""Event correlation and incident investigation endpoints."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import enforce_rate_limit
from app.db.database import get_db
from app.db.models import Incident, IncidentEvent
from app.schemas.models import CorrelateRequest, IncidentStatusUpdate
from app.services.correlation_engine import correlate_events_into_incidents

router = APIRouter(prefix="/incidents", tags=["Incidents & Correlation"])


def _serialize_incident(inc: Incident) -> dict:
    return {
        "id": inc.id,
        "incident_code": inc.incident_code,
        "dataset_id": inc.dataset_id,
        "uploaded_file_id": inc.uploaded_file_id,
        "title": inc.title,
        "description": inc.description,
        "risk_level": inc.risk_level,
        "risk_score": inc.risk_score,
        "detection_method": inc.detection_method,
        "correlation_reason": inc.correlation_reason,
        "primary_ip": inc.primary_ip,
        "primary_username": inc.primary_username,
        "primary_hostname": inc.primary_hostname,
        "event_count": inc.event_count,
        "window_start": inc.window_start.isoformat() if inc.window_start else None,
        "window_end": inc.window_end.isoformat() if inc.window_end else None,
        "analyst_status": inc.analyst_status,
        "ai_explanation": inc.ai_explanation_json,
        "created_at": inc.created_at.isoformat(),
    }


@router.get("")
def list_incidents(
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
    risk_level: str | None = None,
    db: Session = Depends(get_db),
) -> dict:
    """List correlated incidents ordered by risk score descending."""
    q = db.query(Incident)
    if dataset_id is not None:
        q = q.filter(Incident.dataset_id == dataset_id)
    if uploaded_file_id is not None:
        q = q.filter(Incident.uploaded_file_id == uploaded_file_id)
    if risk_level:
        q = q.filter(Incident.risk_level == risk_level.upper())

    rows = q.order_by(Incident.risk_score.desc(), Incident.id.desc()).all()
    return {"total": len(rows), "incidents": [_serialize_incident(i) for i in rows]}


@router.get("/{incident_id}")
def get_incident_detail(incident_id: int, db: Session = Depends(get_db)) -> dict:
    """Retrieve incident metadata, chronological timeline, and grouped source log evidence."""
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found.")

    links = (
        db.query(IncidentEvent)
        .filter(IncidentEvent.incident_id == incident_id)
        .order_by(IncidentEvent.sequence_order.asc())
        .all()
    )

    timeline = [
        {
            "sequence_order": lk.sequence_order,
            "role_in_incident": lk.role_in_incident,
            "grouping_signal": lk.grouping_signal,
            "log_event_id": lk.log_event.id,
            "event_id": lk.log_event.event_id,
            "timestamp": lk.log_event.timestamp.isoformat()
            if lk.log_event.timestamp
            else None,
            "source_file": lk.log_event.source_file,
            "ip_address": lk.log_event.ip_address,
            "username": lk.log_event.username,
            "hostname": lk.log_event.hostname,
            "event_type": lk.log_event.event_type,
            "severity": lk.log_event.severity,
            "anomaly_score": lk.log_event.anomaly_score,
            "anomaly_category": lk.log_event.anomaly_category,
            "message": lk.log_event.message,
        }
        for lk in links
    ]

    data = _serialize_incident(inc)
    data["timeline"] = timeline
    return data


@router.patch("/{incident_id}")
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdate,
    db: Session = Depends(get_db),
) -> dict:
    """Allow human analysts to update investigation review status."""
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    inc.analyst_status = payload.analyst_status
    db.commit()
    return _serialize_incident(inc)


@router.post("/correlate", dependencies=[Depends(enforce_rate_limit)])
def correlate_incidents(payload: CorrelateRequest, db: Session = Depends(get_db)) -> dict:
    """Run event correlation engine to group related anomalies into incidents."""
    incidents = correlate_events_into_incidents(
        db=db,
        dataset_id=payload.dataset_id,
        uploaded_file_id=payload.uploaded_file_id,
        window_minutes=payload.window_minutes,
        min_events_per_incident=payload.min_events_per_incident,
    )
    return {
        "incidents_created": len(incidents),
        "incidents": [_serialize_incident(i) for i in incidents],
    }

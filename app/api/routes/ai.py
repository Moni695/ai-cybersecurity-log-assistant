"""AI security explanation and RAG-grounded conversational chatbot endpoints."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import enforce_rate_limit
from app.db.database import get_db
from app.db.models import AnomalyResult, ChatHistory, Incident, IncidentEvent, LogEvent
from app.schemas.models import AIChatRequest, AIExplainRequest
from app.services.chatbot_service import handle_chat_turn
from app.services.llm_analyzer import (
    analyze_event_sequence,
    explain_anomaly,
    explain_log_event,
    summarize_incident,
)
from app.services.rag_service import get_rag_service

router = APIRouter(prefix="/ai", tags=["AI & RAG Assistant"])


@router.post("/explain", dependencies=[Depends(enforce_rate_limit)])
def ai_explain(payload: AIExplainRequest, db: Session = Depends(get_db)) -> dict:
    """Generate a structured 6-section security explanation grounded in DB & RAG."""
    rag = get_rag_service()

    if payload.target_type == "incident":
        if payload.incident_id is None:
            raise HTTPException(status_code=400, detail="incident_id is required.")
        inc = db.query(Incident).filter(Incident.id == payload.incident_id).first()
        if inc is None:
            raise HTTPException(status_code=404, detail="Incident not found.")
        links = (
            db.query(IncidentEvent)
            .filter(IncidentEvent.incident_id == inc.id)
            .order_by(IncidentEvent.sequence_order.asc())
            .limit(15)
            .all()
        )
        linked_dicts = [
            {
                "timestamp": lk.log_event.timestamp.isoformat()
                if lk.log_event.timestamp
                else None,
                "event_type": lk.log_event.event_type,
                "ip_address": lk.log_event.ip_address,
                "username": lk.log_event.username,
                "message": lk.log_event.message,
            }
            for lk in links
        ]
        rag_ctx = rag.retrieve(f"{inc.title} {inc.correlation_reason}", top_k=4) if payload.use_rag else []
        res = summarize_incident(
            {
                "incident_code": inc.incident_code,
                "title": inc.title,
                "description": inc.description,
                "risk_level": inc.risk_level,
                "risk_score": inc.risk_score,
                "event_count": inc.event_count,
                "correlation_reason": inc.correlation_reason,
                "primary_ip": inc.primary_ip,
                "primary_username": inc.primary_username,
            },
            linked_dicts,
            rag_context=rag_ctx,
        )
        inc.ai_explanation_json = res
        db.commit()
        return res

    if payload.target_type in {"event", "anomaly"}:
        if payload.log_event_id is None:
            raise HTTPException(status_code=400, detail="log_event_id is required.")
        ev = db.query(LogEvent).filter(LogEvent.id == payload.log_event_id).first()
        if ev is None:
            raise HTTPException(status_code=404, detail="Log event not found.")
        ev_dict = {
            "source_dataset": ev.source_dataset,
            "source_file": ev.source_file,
            "event_type": ev.event_type,
            "severity": ev.severity,
            "ip_address": ev.ip_address,
            "username": ev.username,
            "anomaly_score": ev.anomaly_score,
            "is_anomaly": ev.is_anomaly,
            "anomaly_category": ev.anomaly_category,
            "message": ev.message,
        }
        rag_ctx = (
            rag.retrieve(f"{ev.event_type or ''} {ev.message[:120]}", top_k=3)
            if payload.use_rag
            else []
        )
        if payload.target_type == "anomaly":
            anom = (
                db.query(AnomalyResult)
                .filter(AnomalyResult.log_event_id == ev.id)
                .order_by(AnomalyResult.id.desc())
                .first()
            )
            anom_dict = (
                {
                    "algorithm": anom.algorithm,
                    "normalized_score": anom.normalized_score,
                    "anomaly_category": anom.anomaly_category,
                    "feature_contributions_json": anom.feature_contributions_json,
                }
                if anom
                else {
                    "algorithm": "score_lookup",
                    "normalized_score": ev.anomaly_score,
                    "anomaly_category": ev.anomaly_category,
                    "feature_contributions_json": {},
                }
            )
            return explain_anomaly(anom_dict, ev_dict, rag_context=rag_ctx)
        return explain_log_event(ev_dict, rag_context=rag_ctx)

    # Sequence explanation
    if not payload.event_ids:
        raise HTTPException(status_code=400, detail="event_ids list is required.")
    events = (
        db.query(LogEvent)
        .filter(LogEvent.id.in_(payload.event_ids))
        .order_by(LogEvent.timestamp.asc(), LogEvent.id.asc())
        .all()
    )
    if not events:
        raise HTTPException(status_code=404, detail="No matching events found.")
    ev_list = [
        {
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            "event_type": e.event_type,
            "message": e.message,
        }
        for e in events
    ]
    rag_ctx = rag.retrieve("event sequence suspicious login", top_k=3) if payload.use_rag else []
    return analyze_event_sequence(ev_list, rag_context=rag_ctx)


@router.post("/chat", dependencies=[Depends(enforce_rate_limit)])
def ai_chat(payload: AIChatRequest, db: Session = Depends(get_db)) -> dict:
    """Conversational AI Security Assistant grounded in DB evidence and RAG citations."""
    return handle_chat_turn(
        db=db,
        question=payload.question,
        session_id=payload.session_id,
        dataset_id=payload.dataset_id,
        uploaded_file_id=payload.uploaded_file_id,
        incident_id=payload.incident_id,
        use_rag=payload.use_rag,
    )


@router.get("/chat/{session_id}")
def get_chat_session(session_id: str, db: Session = Depends(get_db)) -> dict:
    """Fetch stored conversation history for a chat session."""
    rows = (
        db.query(ChatHistory)
        .filter(ChatHistory.session_id == session_id)
        .order_by(ChatHistory.id.asc())
        .all()
    )
    return {
        "session_id": session_id,
        "messages": [
            {
                "role": r.role,
                "message": r.message,
                "citations": r.citations_json or [],
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }

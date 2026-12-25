"""Evidence-grounded AI Security Chatbot combining SQLite analytics with RAG knowledge."""

import uuid
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.security import sanitize_log_for_llm
from app.db.models import ChatHistory, Incident, LogEvent
from app.services.llm_analyzer import answer_security_question
from app.services.rag_service import get_rag_service


def _gather_database_evidence(
    db: Session,
    question: str,
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
    incident_id: int | None = None,
) -> dict[str, Any]:
    """Query strictly factual metrics and sample evidence relevant to the user's scope."""
    q_ev = db.query(LogEvent)
    q_inc = db.query(Incident)
    if dataset_id is not None:
        q_ev = q_ev.filter(LogEvent.dataset_id == dataset_id)
        q_inc = q_inc.filter(Incident.dataset_id == dataset_id)
    if uploaded_file_id is not None:
        q_ev = q_ev.filter(LogEvent.uploaded_file_id == uploaded_file_id)
        q_inc = q_inc.filter(Incident.uploaded_file_id == uploaded_file_id)
    if incident_id is not None:
        q_inc = q_inc.filter(Incident.id == incident_id)

    total_events = q_ev.count()
    anomalies_count = q_ev.filter(LogEvent.is_anomaly == True).count()  # noqa: E712
    incidents = q_inc.order_by(Incident.risk_score.desc()).limit(5).all()
    incidents_count = q_inc.count()

    # Top IPs (only where present)
    ip_rows = (
        q_ev.with_entities(LogEvent.ip_address, func.count(LogEvent.id).label("cnt"))
        .filter(LogEvent.ip_address.isnot(None), LogEvent.ip_address != "")
        .group_by(LogEvent.ip_address)
        .order_by(func.count(LogEvent.id).desc())
        .limit(5)
        .all()
    )
    top_ips = [{"ip": r[0], "count": int(r[1])} for r in ip_rows]

    # Top Users (only where present)
    user_rows = (
        q_ev.with_entities(LogEvent.username, func.count(LogEvent.id).label("cnt"))
        .filter(LogEvent.username.isnot(None), LogEvent.username != "")
        .group_by(LogEvent.username)
        .order_by(func.count(LogEvent.id).desc())
        .limit(5)
        .all()
    )
    top_users = [{"username": r[0], "count": int(r[1])} for r in user_rows]

    auth_failures_count = q_ev.filter(
        LogEvent.event_type.in_(["auth_failure", "invalid_user"])
    ).count()

    top_anomalies = (
        q_ev.filter(LogEvent.is_anomaly == True)  # noqa: E712
        .order_by(LogEvent.anomaly_score.desc())
        .limit(5)
        .all()
    )

    evidence: dict[str, Any] = {
        "scope": {
            "dataset_id": dataset_id,
            "uploaded_file_id": uploaded_file_id,
            "incident_id": incident_id,
        },
        "total_events": total_events,
        "anomalies_count": anomalies_count,
        "incidents_count": incidents_count,
        "auth_failures_count": auth_failures_count,
        "top_ips": top_ips,
        "top_users": top_users,
        "top_incidents": [
            {
                "id": inc.id,
                "incident_code": inc.incident_code,
                "title": inc.title,
                "risk_level": inc.risk_level,
                "risk_score": inc.risk_score,
                "event_count": inc.event_count,
                "correlation_reason": inc.correlation_reason,
            }
            for inc in incidents
        ],
        "sample_anomalies": [
            {
                "event_id": ev.event_id,
                "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                "event_type": ev.event_type,
                "category": ev.anomaly_category,
                "score": ev.anomaly_score,
                "ip_address": ev.ip_address,
                "username": ev.username,
                "message": sanitize_log_for_llm(ev.message, max_len=160),
            }
            for ev in top_anomalies
        ],
    }

    if total_events > 0 and not top_ips and "ip" in question.lower():
        evidence["ip_note"] = (
            "The currently analyzed log records do not contain extractable IP address fields."
        )
    if total_events == 0:
        evidence["dataset_note"] = (
            "No parsed log events are currently loaded for this scope; answering from RAG knowledge base."
        )

    return evidence


def handle_chat_turn(
    db: Session,
    question: str,
    session_id: str | None = None,
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
    incident_id: int | None = None,
    use_rag: bool = True,
) -> dict[str, Any]:
    """Process one conversational chatbot turn grounded in DB evidence and RAG citations."""
    sid = session_id or str(uuid.uuid4())

    prior_rows = (
        db.query(ChatHistory)
        .filter(ChatHistory.session_id == sid)
        .order_by(ChatHistory.id.asc())
        .limit(10)
        .all()
    )
    history = [{"role": r.role, "message": r.message[:300]} for r in prior_rows]

    db.add(
        ChatHistory(
            session_id=sid,
            dataset_id=dataset_id,
            uploaded_file_id=uploaded_file_id,
            incident_id=incident_id,
            role="user",
            message=question,
        )
    )
    db.commit()

    evidence = _gather_database_evidence(
        db,
        question=question,
        dataset_id=dataset_id,
        uploaded_file_id=uploaded_file_id,
        incident_id=incident_id,
    )

    rag_results: list[dict[str, Any]] = []
    if use_rag:
        rag = get_rag_service()
        rag_results = rag.retrieve(question, top_k=4)

    ai_reply = answer_security_question(
        question=question,
        evidence_context=evidence,
        rag_context=rag_results,
        history=history,
    )

    reply_text = (
        f"{ai_reply['what_happened']}\n\n"
        f"**Confirmed Facts:** {', '.join(ai_reply.get('confirmed_facts', []))}\n\n"
        f"**Recommended Next Steps:** {'; '.join(ai_reply.get('analyst_investigation_steps', []))}"
    )

    db.add(
        ChatHistory(
            session_id=sid,
            dataset_id=dataset_id,
            uploaded_file_id=uploaded_file_id,
            incident_id=incident_id,
            role="assistant",
            message=reply_text,
            citations_json=ai_reply.get("citations"),
            evidence_refs_json={
                "total_events": evidence["total_events"],
                "anomalies_count": evidence["anomalies_count"],
                "incidents_count": evidence["incidents_count"],
            },
        )
    )
    db.commit()

    return {
        "session_id": sid,
        "answer": reply_text,
        "structured": ai_reply,
        "evidence_summary": {
            "total_events": evidence["total_events"],
            "anomalies_count": evidence["anomalies_count"],
            "incidents_count": evidence["incidents_count"],
            "top_ips": evidence["top_ips"],
        },
        "citations": ai_reply.get("citations", []),
        "mode": ai_reply.get("mode", "deterministic_fallback"),
    }

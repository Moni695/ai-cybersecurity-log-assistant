"""ReportLab PDF and CSV incident/analysis report generation service."""

import csv
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import ensure_safe_path
from app.db.models import (
    AnalysisJob,
    Dataset,
    GeneratedReport,
    Incident,
    IncidentEvent,
    LogEvent,
    UploadedFile,
)
from app.services.dataset_manager import LOGHUB_LICENSE_AND_CITATIONS
from app.services.llm_analyzer import summarize_incident
from app.services.rag_service import get_rag_service


def _safe_para(text: Any, style: ParagraphStyle) -> Paragraph:
    """Escape XML entities before passing untrusted log/message strings to ReportLab."""
    return Paragraph(escape(str(text or "")).replace("\n", "<br/>"), style)


def generate_report(
    db: Session,
    report_type: str = "incident",
    export_format: str = "pdf",
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
    incident_id: int | None = None,
) -> GeneratedReport:
    """Generate a PDF (15 required sections) or CSV report and register it in `generated_reports`."""
    settings = get_settings()
    settings.ensure_directories()

    fmt = export_format.lower().strip()
    if fmt not in {"pdf", "csv"}:
        raise ValueError("export_format must be 'pdf' or 'csv'.")

    rtype = report_type.lower().strip()
    if rtype not in {"incident", "dataset_analysis", "anomaly_detection", "security_summary"}:
        raise ValueError(f"Unsupported report_type: {report_type}")

    now_utc = datetime.now(timezone.utc)
    report_id = f"RPT-{now_utc.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
    out_path = ensure_safe_path(
        settings.REPORTS_DIR, settings.REPORTS_DIR / f"{report_id}.{fmt}"
    )

    # Gather scoped DB records
    ev_q = db.query(LogEvent)
    inc_q = db.query(Incident)
    if dataset_id is not None:
        ev_q = ev_q.filter(LogEvent.dataset_id == dataset_id)
        inc_q = inc_q.filter(Incident.dataset_id == dataset_id)
    if uploaded_file_id is not None:
        ev_q = ev_q.filter(LogEvent.uploaded_file_id == uploaded_file_id)
        inc_q = inc_q.filter(Incident.uploaded_file_id == uploaded_file_id)
    if incident_id is not None:
        inc_q = inc_q.filter(Incident.id == incident_id)

    total_events = ev_q.count()
    anomalies = (
        ev_q.filter(LogEvent.is_anomaly == True)  # noqa: E712
        .order_by(LogEvent.anomaly_score.desc())
        .limit(50)
        .all()
    )
    total_anomalies = ev_q.filter(LogEvent.is_anomaly == True).count()  # noqa: E712
    incidents = inc_q.order_by(Incident.risk_score.desc()).limit(25).all()

    dataset_obj = db.query(Dataset).filter(Dataset.id == dataset_id).first() if dataset_id else None
    upload_obj = (
        db.query(UploadedFile).filter(UploadedFile.id == uploaded_file_id).first()
        if uploaded_file_id
        else None
    )

    # CSV Export path
    if fmt == "csv":
        with out_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            if rtype == "incident":
                writer.writerow(
                    [
                        "incident_code",
                        "title",
                        "risk_level",
                        "risk_score",
                        "event_count",
                        "primary_ip",
                        "primary_username",
                        "window_start",
                        "window_end",
                        "correlation_reason",
                    ]
                )
                for inc in incidents:
                    writer.writerow(
                        [
                            inc.incident_code,
                            inc.title,
                            inc.risk_level,
                            inc.risk_score,
                            inc.event_count,
                            inc.primary_ip or "",
                            inc.primary_username or "",
                            inc.window_start.isoformat() if inc.window_start else "",
                            inc.window_end.isoformat() if inc.window_end else "",
                            inc.correlation_reason,
                        ]
                    )
            else:
                writer.writerow(
                    [
                        "event_id",
                        "timestamp",
                        "source_dataset",
                        "source_file",
                        "ip_address",
                        "username",
                        "event_type",
                        "severity",
                        "anomaly_score",
                        "anomaly_category",
                        "message",
                    ]
                )
                rows = anomalies if rtype == "anomaly_detection" else ev_q.limit(2000).all()
                for ev in rows:
                    writer.writerow(
                        [
                            ev.event_id,
                            ev.timestamp.isoformat() if ev.timestamp else "",
                            ev.source_dataset,
                            ev.source_file,
                            ev.ip_address or "",
                            ev.username or "",
                            ev.event_type or "",
                            ev.severity or "",
                            ev.anomaly_score if ev.anomaly_score is not None else "",
                            ev.anomaly_category,
                            ev.message,
                        ]
                    )
    else:
        # Build comprehensive 15-section ReportLab PDF
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "CyberTitle",
            parent=styles["Heading1"],
            fontSize=16,
            textColor=colors.HexColor("#0f172a"),
            spaceAfter=8,
        )
        h2_style = ParagraphStyle(
            "CyberH2",
            parent=styles["Heading2"],
            fontSize=12,
            textColor=colors.HexColor("#1e3a8a"),
            spaceBefore=10,
            spaceAfter=4,
        )
        body_style = styles["BodyText"]
        small_style = ParagraphStyle("CyberSmall", parent=body_style, fontSize=8.5, leading=11)

        story: list[Any] = []

        # 1. Project/Application Name & 2. Report ID & 3. Generation Timestamp
        story.append(_safe_para(settings.APP_NAME, title_style))
        story.append(
            _safe_para(
                f"Report ID: {report_id} | Type: {rtype.replace('_', ' ').title()} | "
                f"Generated (UTC): {now_utc.isoformat()}",
                body_style,
            )
        )
        story.append(Spacer(1, 0.15 * inch))

        # 4. Dataset Information
        story.append(_safe_para("1. Dataset & Source Information", h2_style))
        ds_info = (
            f"Dataset: {dataset_obj.name} ({dataset_obj.category}, Labeled={dataset_obj.is_labeled})"
            if dataset_obj
            else (
                f"Uploaded File: {upload_obj.original_filename} (Parser={upload_obj.detected_parser}, "
                f"SHA-256={upload_obj.file_sha256[:16]}...)"
                if upload_obj
                else "Scope: All ingested workspace datasets and uploaded logs"
            )
        )
        story.append(_safe_para(ds_info, body_style))

        # 5. Analysis Summary & 6. Total Events Analyzed & 7. Anomaly Statistics
        story.append(_safe_para("2. Analysis Summary & Anomaly Statistics", h2_style))
        cat_counts: dict[str, int] = {}
        for cat in (
            "normal_event",
            "statistical_anomaly",
            "potential_security_activity",
            "confirmed_dataset_anomaly",
        ):
            cat_counts[cat] = ev_q.filter(LogEvent.anomaly_category == cat).count()

        story.append(
            _safe_para(
                f"Total Events Analyzed: {total_events} | Flagged Anomalies: {total_anomalies} | "
                f"Correlated Potential Incidents: {len(incidents)}",
                body_style,
            )
        )
        stats_table_data = [
            ["Category", "Event Count"],
            ["Normal Event", str(cat_counts["normal_event"])],
            ["Statistical Anomaly", str(cat_counts["statistical_anomaly"])],
            ["Potential Security-Related Activity", str(cat_counts["potential_security_activity"])],
            ["Confirmed Dataset-Labeled Anomaly", str(cat_counts["confirmed_dataset_anomaly"])],
        ]
        stats_tbl = Table(stats_table_data, colWidths=[3.8 * inch, 1.8 * inch])
        stats_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                ]
            )
        )
        story.append(stats_tbl)

        # 8. Potential Incidents & 9. Incident Severity
        story.append(_safe_para("3. Potential Incidents & Risk Severity", h2_style))
        if incidents:
            inc_rows = [["Code", "Risk", "Score", "Events", "Title"]]
            for inc in incidents[:15]:
                inc_rows.append(
                    [
                        inc.incident_code,
                        inc.risk_level,
                        f"{inc.risk_score:.1f}",
                        str(inc.event_count),
                        _safe_para(inc.title[:80], small_style),
                    ]
                )
            inc_tbl = Table(
                inc_rows,
                colWidths=[1.0 * inch, 0.85 * inch, 0.65 * inch, 0.65 * inch, 3.2 * inch],
            )
            inc_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ]
                )
            )
            story.append(inc_tbl)
        else:
            story.append(_safe_para("No correlated incidents recorded in this scope.", body_style))

        # 10. Incident Timeline & 11. Supporting Log Evidence
        story.append(_safe_para("4. Incident Timeline & Supporting Log Evidence", h2_style))
        primary_inc = incidents[0] if incidents else None
        linked_event_dicts: list[dict[str, Any]] = []
        if primary_inc is not None:
            links = (
                db.query(IncidentEvent)
                .filter(IncidentEvent.incident_id == primary_inc.id)
                .order_by(IncidentEvent.sequence_order.asc())
                .limit(12)
                .all()
            )
            timeline_rows = [["Seq", "Timestamp", "Role", "IP / User", "Message Excerpt"]]
            for lk in links:
                ev = lk.log_event
                linked_event_dicts.append(
                    {
                        "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                        "event_type": ev.event_type,
                        "ip_address": ev.ip_address,
                        "username": ev.username,
                        "message": ev.message,
                    }
                )
                timeline_rows.append(
                    [
                        str(lk.sequence_order),
                        ev.timestamp.strftime("%Y-%m-%d %H:%M:%S") if ev.timestamp else "N/A",
                        _safe_para(lk.role_in_incident, small_style),
                        _safe_para(f"{ev.ip_address or '-'} / {ev.username or '-'}", small_style),
                        _safe_para(ev.message[:110], small_style),
                    ]
                )
            tl_tbl = Table(
                timeline_rows,
                colWidths=[0.4 * inch, 1.3 * inch, 1.25 * inch, 1.25 * inch, 2.2 * inch],
            )
            tl_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ]
                )
            )
            story.append(tl_tbl)
        elif anomalies:
            for ev in anomalies[:8]:
                story.append(
                    _safe_para(
                        f"- [{ev.timestamp or 'NoTS'}] ({ev.anomaly_category}, score={ev.anomaly_score}): "
                        f"{ev.message[:160]}",
                        small_style,
                    )
                )
        else:
            story.append(_safe_para("No anomalous evidence lines present in scope.", body_style))

        # 12. AI-Generated Explanation & 13. Recommended Investigation Actions
        story.append(_safe_para("5. AI-Generated Explanation & Recommended Actions", h2_style))
        if primary_inc is not None:
            inc_dict = {
                "incident_code": primary_inc.incident_code,
                "title": primary_inc.title,
                "description": primary_inc.description,
                "risk_level": primary_inc.risk_level,
                "risk_score": primary_inc.risk_score,
                "event_count": primary_inc.event_count,
                "correlation_reason": primary_inc.correlation_reason,
                "primary_ip": primary_inc.primary_ip,
                "primary_username": primary_inc.primary_username,
            }
            rag_ctx = get_rag_service().retrieve(primary_inc.title, top_k=3)
            ai_summary = primary_inc.ai_explanation_json or summarize_incident(
                inc_dict, linked_event_dicts, rag_context=rag_ctx
            )
            story.append(
                _safe_para(
                    f"AI Mode: {ai_summary.get('mode', 'deterministic_fallback')} | "
                    f"What happened: {ai_summary.get('what_happened', '')}",
                    body_style,
                )
            )
            story.append(
                _safe_para(f"Why suspicious: {ai_summary.get('why_suspicious', '')}", body_style)
            )
            steps = ai_summary.get("analyst_investigation_steps") or []
            if steps:
                story.append(_safe_para("Recommended Investigation Steps (Human Review Required):", body_style))
                for s in steps:
                    story.append(_safe_para(f"  * {s}", small_style))
        else:
            story.append(
                _safe_para(
                    "Recommended Action: Review parsed log quality metrics and run anomaly correlation "
                    "once sufficient log events are loaded.",
                    body_style,
                )
            )

        # 14. Model Information
        story.append(_safe_para("6. Machine Learning Model Information", h2_style))
        meta_path = settings.ML_MODELS_DIR / "model_metadata.json"
        if meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            story.append(
                _safe_para(
                    f"Trained At: {meta.get('trained_at')} | Samples: {meta.get('total_events_used')} | "
                    f"Ground-Truth Labels Present: {meta.get('has_ground_truth_labels')} | "
                    f"Algorithms Benchmarked: {', '.join((meta.get('comparison') or {}).keys())}",
                    small_style,
                )
            )
        else:
            latest_job = (
                db.query(AnalysisJob)
                .filter(AnalysisJob.job_type == "analysis")
                .order_by(AnalysisJob.id.desc())
                .first()
            )
            algo_info = latest_job.algorithm_used if latest_job else "Not yet trained"
            story.append(_safe_para(f"Active ML Algorithm: {algo_info}", small_style))

        # 15. Limitations, Confidence Notes & LogHub Attribution
        story.append(_safe_para("7. Limitations, Confidence Notes & Attribution", h2_style))
        story.append(
            _safe_para(
                "Important Notice: Statistical anomaly scores indicate deviation from baseline behavior "
                "and do not independently confirm a cyberattack. Security findings require verification by a "
                "human analyst. This tool performs defensive read-only analytics and executes no automated blocking.",
                small_style,
            )
        )
        for cite in LOGHUB_LICENSE_AND_CITATIONS["citations"]:
            story.append(_safe_para(f"Dataset Citation: {cite}", small_style))

        doc = SimpleDocTemplate(str(out_path), pagesize=A4)
        doc.build(story)

    size_bytes = out_path.stat().st_size
    report_row = GeneratedReport(
        report_id=report_id,
        report_type=rtype,
        export_format=fmt,
        dataset_id=dataset_id,
        uploaded_file_id=uploaded_file_id,
        incident_id=incident_id,
        file_path=str(out_path),
        file_size_bytes=size_bytes,
        summary_notes=f"Generated {rtype} ({fmt.upper()}) across {total_events} events.",
    )
    db.add(report_row)
    db.commit()
    db.refresh(report_row)
    return report_row

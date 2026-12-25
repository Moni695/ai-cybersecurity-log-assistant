"""Generate valid ReportLab PDF test files and a sample 15-section Incident PDF report."""

import sys
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.core.config import get_settings
from app.db.database import get_session_factory
from app.db.init_db import init_database
from app.db.models import LogEvent
from app.ml.trainer import run_analysis_pipeline
from app.services.correlation_engine import correlate_events_into_incidents
from app.services.log_ingestion import ingest_log_file
from app.services.report_service import generate_report


def _write_text_pdf(out_path: Path, title: str, lines: list[str]) -> None:
    """Render a clean readable PDF using ReportLab."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    story = [Paragraph(escape(title), styles["Heading1"]), Spacer(1, 12)]
    for line in lines:
        story.append(Paragraph(escape(line), styles["Code"]))
    doc = SimpleDocTemplate(str(out_path), pagesize=A4)
    doc.build(story)


def main() -> None:
    settings = get_settings()
    pdf_dir = settings.SAMPLES_DIR / "pdfs"
    pdf_dir.mkdir(parents=True, exist_ok=True)

    # 1. Sample SSH brute-force log PDF
    ssh_lines = (settings.SAMPLES_DIR / "demo_openssh.log").read_text(encoding="utf-8").splitlines()
    ssh_pdf = pdf_dir / "sample_ssh_bruteforce_logs.pdf"
    _write_text_pdf(ssh_pdf, "Sample OpenSSH Authentication Logs", ssh_lines)
    print(f"[OK] Created {ssh_pdf}")

    # 2. Sample Apache error log PDF
    apache_lines = (settings.SAMPLES_DIR / "sample_apache.log").read_text(encoding="utf-8").splitlines()
    apache_pdf = pdf_dir / "sample_apache_web_errors.pdf"
    _write_text_pdf(apache_pdf, "Sample Apache HTTP Server Error Logs", apache_lines)
    print(f"[OK] Created {apache_pdf}")

    # 3. Sample Cybersecurity Knowledge Reference PDF
    kb_lines = [
        "MITRE ATT&CK T1110 Brute Force & T1078 Valid Accounts Reference",
        "Repeated SSH authentication failures from a single IP followed by an Accepted password event",
        "should be triaged by a security analyst to determine unauthorized access vs misconfiguration.",
        "Apache HTTP 403 Forbidden bursts often indicate automated directory enumeration.",
        "An ML anomaly score measures deviation from baseline behavior, not automatic attack confirmation.",
    ]
    kb_pdf = pdf_dir / "sample_cybersecurity_reference.pdf"
    _write_text_pdf(kb_pdf, "Cybersecurity Triage Reference Guide", kb_lines)
    print(f"[OK] Created {kb_pdf}")

    # 4. Generate a real 15-section Incident PDF using the project's ReportLab pipeline
    init_database(seed_datasets=True)
    factory = get_session_factory()
    with factory() as db:
        if db.query(LogEvent).filter(LogEvent.source_dataset == "OpenSSH_TestPDF").count() == 0:
            ingest_log_file(
                db,
                file_path=settings.SAMPLES_DIR / "demo_openssh.log",
                source_dataset="OpenSSH_TestPDF",
                clear_existing=False,
            )
        run_analysis_pipeline(db, algorithm="isolation_forest", retrain=True)
        incidents = correlate_events_into_incidents(db, window_minutes=10, min_events_per_incident=3)
        inc_id = incidents[0].id if incidents else None
        rpt = generate_report(
            db,
            report_type="incident",
            export_format="pdf",
            incident_id=inc_id,
        )
        print(f"[OK] Generated full project Incident PDF Report: {rpt.file_path}")


if __name__ == "__main__":
    main()

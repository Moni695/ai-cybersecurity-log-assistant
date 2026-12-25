"""Generate an MCA Final-Year Project PowerPoint presentation (.pptx) using python-pptx."""

import sys
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.util import Inches, Pt


SLIDES = [
    (
        "AI Cybersecurity Log Analysis Assistant",
        [
            "MCA Final-Year Individual Project",
            "Domain: AI/ML, Generative AI (RAG + LLM), Cybersecurity & Log Analytics",
            "Stack: Python 3.12 | FastAPI | Streamlit | Scikit-learn | SQLAlchemy | ChromaDB | ReportLab",
        ],
    ),
    (
        "Problem Statement",
        [
            "System logs vary widely across OpenSSH, Apache, Linux, Windows, HDFS, BGL, CSV, and JSON.",
            "Large log archives (up to 29+ GiB) exhaust laptop RAM if not streamed in chunks.",
            "Conventional anomaly detectors conflate statistical outliers with confirmed cyberattacks.",
            "Analysts lack unified event correlation, grounded AI explanations, and audit-ready reports.",
        ],
    ),
    (
        "Project Objectives",
        [
            "Official LogHub Dataset Manager (19 datasets, Zenodo API, resume, checksums, safe extraction).",
            "Extensible Parser Registry producing a 14-field normalized schema with nullable fields.",
            "ML Benchmarking: Isolation Forest, LOF, Statistical Baseline & Supervised RF.",
            "Entity-Anchored Event Correlation & Security Heuristics with explicit grouping reasons.",
            "RAG Knowledge Assistant + Prompt-Guarded LLM (with Offline Fallback) + ReportLab PDFs.",
        ],
    ),
    (
        "System Architecture",
        [
            "Frontend: 8-Page Dark SOC Streamlit Dashboard communicating over REST HTTP.",
            "Backend: FastAPI + Pydantic v2 + Uvicorn + Background Jobs + Rate Limiting.",
            "Persistence: 10-table SQLAlchemy ORM (SQLite WAL default; optional MySQL).",
            "Storage Isolation: Immutable data/raw/, extracted/, processed/, ml_models/, reports/.",
        ],
    ),
    (
        "Official LogHub Dataset Integration",
        [
            "Source: github.com/logpai/loghub & Zenodo DOI 10.5281/zenodo.1144100.",
            "Supports both lightweight 2k sample logs and full Zenodo archive downloads.",
            "Pre-download disk space check, HTTP Range resume, MD5/SHA-256 verification.",
            "ZipSlip / Tar traversal defense during archive extraction.",
        ],
    ),
    (
        "Intelligent Log Parsing & Data Quality",
        [
            "Auto-detects .log, .txt, .csv, .json, .jsonl, and compressed archives.",
            "Dedicated parsers: OpenSSH, Apache, Linux, Windows, HDFS, BGL, Hadoop, Spark, ZooKeeper, OpenStack.",
            "Preserves NULL for missing attributes (e.g., BGL has no IPs/usernames; never fabricated).",
            "Audits total, parsed, failed, duplicate rows, and timestamp coverage percentage.",
        ],
    ),
    (
        "Machine Learning Anomaly Detection Pipeline",
        [
            "Features: event/template frequency, sequence bigrams, inter-arrival delta, rolling bursts, cyclic hour.",
            "Preprocessing: ColumnTransformer (Median Imputer + StandardScaler + OneHotEncoder).",
            "4-Tier Output Taxonomy: Normal Event | Statistical Anomaly | Potential Security Activity | Confirmed Dataset Anomaly.",
            "Strict evaluation integrity: accuracy/F1 only computed when ground-truth labels exist.",
        ],
    ),
    (
        "Security Rules & Event Correlation",
        [
            "Detects repeated auth failures, failure-followed-by-success, access-denied bursts & error cascades.",
            "Correlation groups events only when explicit anchors match (IP, username, host, template) inside window.",
            "Prevents false correlation of unrelated co-occurring background events.",
            "Outputs chronological timelines, risk score (0-100), and human-review status tracking.",
        ],
    ),
    (
        "LLM Integration & RAG Knowledge Assistant",
        [
            "Supports OpenAI, Gemini, local Ollama, and Deterministic Offline Fallback Mode.",
            "Prompt-injection defense wraps untrusted log messages inside <untrusted_log_data> tags.",
            "RAG indexes MITRE ATT&CK, OWASP, NIST SP 800-61, and OS/Web logging guides.",
            "Uses SentenceTransformers + ChromaDB/FAISS (with TF-IDF fallback) and cites real sources only.",
        ],
    ),
    (
        "8-Page SOC Dashboard & ReportLab PDFs",
        [
            "Pages: Dashboard, Dataset Manager, Log Explorer, Anomaly Detection, Incident Investigation, AI Assistant, Reports, Settings.",
            "ReportLab generates 15-section incident & analysis PDFs plus CSV exports.",
            "Includes full testing strategy (Pytest unit, integration, security & E2E checks).",
            "Ready for local CPU-only Windows 10/11 deployment or Docker Compose.",
        ],
    ),
]


def build_pptx(output_path: Path) -> None:
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    bg_color = RGBColor(11, 17, 32)
    accent = RGBColor(56, 189, 248)
    text_white = RGBColor(241, 245, 249)

    for title_text, bullets in SLIDES:
        slide = prs.slides.add_slide(blank_layout)
        bg = slide.background.fill
        bg.solid()
        bg.fore_color.rgb = bg_color

        title_box = slide.shapes.add_textbox(Inches(0.8), Inches(0.6), Inches(11.7), Inches(1.1))
        tf_title = title_box.text_frame
        tf_title.word_wrap = True
        p_t = tf_title.paragraphs[0]
        p_t.text = title_text
        p_t.font.size = Pt(32)
        p_t.font.bold = True
        p_t.font.color.rgb = accent

        body_box = slide.shapes.add_textbox(Inches(0.9), Inches(1.9), Inches(11.5), Inches(4.9))
        tf_body = body_box.text_frame
        tf_body.word_wrap = True
        for idx, bullet in enumerate(bullets):
            p = tf_body.paragraphs[0] if idx == 0 else tf_body.add_paragraph()
            p.text = f"•  {bullet}"
            p.font.size = Pt(20)
            p.font.color.rgb = text_white
            p.space_after = Pt(14)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(output_path))
    print(f"[OK] Saved presentation to {output_path}")


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[1] / "docs" / "academic" / "AI_Cybersecurity_Log_Analysis_Assistant.pptx"
    build_pptx(out)

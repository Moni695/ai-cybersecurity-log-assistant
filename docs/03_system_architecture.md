# System Architecture

**Project:** AI Cybersecurity Log Analysis Assistant  
**Architecture Style:** Modular Layered Client–Server Architecture (FastAPI Backend + Streamlit Frontend + Local ML/RAG Workers + SQLite/SQLAlchemy Storage)

---

## 1. Architectural Overview

The system separates presentation, REST orchestration, domain intelligence, persistence, and storage so that heavy data processing (dataset downloads, multi-megabyte log parsing, scikit-learn training, vector indexing, and PDF rendering) never blocks UI interaction and can be independently tested via Pytest and Swagger UI.

```mermaid
flowchart TD
    User["Security Analyst / MCA Evaluator"] --> UI["Streamlit SOC Dashboard (8 Pages)"]
    UI -->|HTTP REST + JSON| API["FastAPI Backend + Pydantic Validation"]

    subgraph CoreServices["Domain & Intelligence Services"]
        DM["Dataset Manager (LogHub + Zenodo API)"]
        PE["Parser Registry & Normalizer (10+ Parsers)"]
        EDA["EDA & Quality Profiler"]
        ML["ML Anomaly Pipeline (IF, LOF, Stats, Supervised)"]
        SEC["Security Rules & Correlation Engine"]
        LLM["LLM Analyzer (LangChain + Offline Fallback)"]
        RAG["RAG Pipeline (SentenceTransformers + ChromaDB/FAISS)"]
        REP["Report Generator (ReportLab PDF + CSV)"]
    end

    API --> CoreServices

    subgraph Persistence["Storage & State Layer"]
        DB["SQLite / Optional MySQL (SQLAlchemy 10 Tables)"]
        RAW["data/raw/ (Immutable Archives)"]
        EXT["data/extracted/ & data/processed/"]
        MOD["ml_models/ (Joblib Serialized Pipelines)"]
        VDB["data/vector_store/ (ChromaDB / FAISS)"]
        KB["knowledge_base/ (OWASP, MITRE, OS/Web Docs)"]
        OUT["reports/ (Generated PDFs & CSVs)"]
    end

    DM --> RAW
    DM --> EXT
    DM --> DB
    PE --> EXT
    PE --> DB
    EDA --> DB
    ML --> MOD
    ML --> DB
    SEC --> DB
    RAG --> KB
    RAG --> VDB
    LLM --> RAG
    LLM --> DB
    REP --> DB
    REP --> OUT
```

---

## 2. End-to-End Data & Control Flow

1. **Acquisition Stage:** Dataset Manager queries `github.com/logpai/loghub` metadata and `zenodo.org/api/records/{id}`, checks disk availability, streams downloads to `data/raw/` with HTTP `Range` resume, verifies checksums, and safely extracts into `data/extracted/`.
2. **Ingestion & Normalization Stage:** Uploaded files (`POST /logs/upload`) or extracted datasets (`POST /logs/parse`) pass through format detection and the `ParserRegistry`. Records are processed in configurable streaming batches (`chunk_size`) into the 14-field normalized schema and persisted to `log_events`, with quality stats saved to `uploaded_files` / `datasets`.
3. **Analytics & ML Detection Stage:** `POST /analysis/run` executes:
   - EDA aggregations (hourly/daily counts, top templates, severity, missing-value ratios, conditional IP/user metrics).
   - Feature engineering (`OneHotEncoder`, `StandardScaler`, temporal intervals, frequency windows).
   - Inference using Isolation Forest, LOF, Statistical Baseline, and optional Supervised Classifier (on labeled datasets), classifying outputs into the 4-tier taxonomy (`normal_event`, `statistical_anomaly`, `potential_security_activity`, `confirmed_dataset_anomaly`).
4. **Security Rules & Event Correlation Stage:** `POST /incidents/correlate` combines rule hits (e.g., repeated SSH auth failures followed by success) with ML anomalies inside a configurable correlation time window, grouping events only when explicit correlation keys match and recording explicit grouping reasons in `incidents` and `incident_events`.
5. **AI Explanation & RAG Stage:**
   - `POST /ai/explain` gathers verified evidence rows and correlation context from SQLite, sanitizes untrusted log lines against prompt injection, optionally retrieves relevant security guidance via RAG, and calls the configured LLM (or deterministic fallback template).
   - `POST /ai/chat` resolves dataset/incident aggregates from SQLite + top-K vector chunks from `knowledge_base/` so answers remain grounded in real data and cite real sources.
6. **Reporting Stage:** `POST /reports/generate` compiles summary KPIs, timeline tables, evidence excerpts, model metrics, limitations, and AI findings into a downloadable ReportLab PDF or CSV file.

---

## 3. Complete Project Folder Structure

```text
ai-cyber-log-assistant/
├── app/
│   ├── __init__.py
│   ├── main.py                      # FastAPI entry point, lifespan, CORS, router registration
│   ├── core/
│   │   ├── config.py                # Pydantic BaseSettings (.env loading, safe paths, limits)
│   │   ├── logging_config.py        # Privacy-conscious structured logging setup
│   │   └── security.py              # Path-traversal guard, upload validation, prompt sanitizer
│   ├── db/
│   │   ├── database.py              # SQLAlchemy engine, SessionLocal, SQLite/MySQL URL support
│   │   ├── models.py                # 10 ORM models with indexes & constraints
│   │   └── init_db.py               # Idempotent schema creation & seeding helper
│   ├── schemas/
│   │   ├── common.py                # Shared health & pagination schemas
│   │   ├── dataset.py               # Dataset manifest & download request/status schemas
│   │   ├── log.py                   # Normalized log event, upload & quality schemas
│   │   ├── analysis.py              # EDA, anomaly result & job schemas
│   │   ├── incident.py              # Incident, timeline & correlation schemas
│   │   ├── ai.py                    # Explanation & chat request/response schemas
│   │   └── report.py                # Report generation & download metadata schemas
│   ├── api/
│   │   ├── deps.py                  # Dependency injection (DB session, settings)
│   │   └── routes/
│   │       ├── health.py            # GET /health
│   │       ├── datasets.py          # GET /datasets, POST /datasets/download, GET /status
│   │       ├── logs.py              # POST /logs/upload, GET /logs, POST /logs/parse
│   │       ├── analysis.py          # POST /analysis/run, GET /analysis/results, /anomalies
│   │       ├── incidents.py         # GET /incidents, /{id}, POST /incidents/correlate
│   │       ├── ai.py                # POST /ai/explain, POST /ai/chat
│   │       └── reports.py           # POST /reports/generate, GET /reports/download/{id}
│   ├── parsers/
│   │   ├── base.py                  # BaseLogParser ABC, NormalizedLog dataclass, regex utils
│   │   ├── registry.py              # ParserRegistry & auto-format detector
│   │   ├── linux_parser.py          # Linux syslog parser
│   │   ├── windows_parser.py        # Windows CBS/Event log parser
│   │   ├── openssh_parser.py        # OpenSSH auth/sshd parser
│   │   ├── apache_parser.py         # Apache error/access log parser
│   │   ├── hdfs_parser.py           # HDFS_v1/v2/v3 parser (+ block label mapping)
│   │   ├── bgl_parser.py            # Blue Gene/L parser (+ alert label extraction)
│   │   ├── hadoop_parser.py         # Hadoop MapReduce parser
│   │   ├── spark_parser.py          # Spark job log parser
│   │   ├── zookeeper_parser.py      # ZooKeeper service log parser
│   │   ├── openstack_parser.py      # OpenStack log parser
│   │   ├── structured_parser.py     # Generic CSV / JSON log parser
│   │   └── generic_parser.py        # Configurable fallback regex/line parser
│   ├── ml/
│   │   ├── features.py              # Time-window, frequency, interval, categorical feature builder
│   │   ├── preprocessor.py          # ColumnTransformer (StandardScaler + OneHotEncoder)
│   │   ├── statistical.py           # Z-score / IQR / baseline frequency detector
│   │   ├── unsupervised.py          # Isolation Forest & Local Outlier Factor wrappers
│   │   ├── supervised.py            # Optional supervised classifier for labeled LogHub datasets
│   │   ├── evaluator.py             # Precision, Recall, F1, ROC-AUC, PR-AUC, FPR, Confusion Matrix
│   │   └── trainer.py               # End-to-end training, comparison & joblib serialization
│   ├── services/
│   │   ├── dataset_manager.py       # Zenodo/GitHub manifest, HTTP resume, checksums, safe extract
│   │   ├── log_ingestion.py         # Streaming ingestion, deduplication, quality report generation
│   │   ├── eda_service.py           # Exploratory Data Analysis statistics & chart payloads
│   │   ├── security_analyzer.py     # Rule engine (auth failures, sequences, access-denied bursts)
│   │   ├── correlation_engine.py    # Multi-signal time-window incident grouping
│   │   ├── llm_analyzer.py          # Structured 6-part LLM analysis + offline fallback mode
│   │   ├── rag_service.py           # Document loader, chunker, SentenceTransformer, Chroma/FAISS
│   │   ├── chatbot_service.py       # Evidence-grounded conversational Q&A + chat persistence
│   │   └── report_service.py        # ReportLab PDF builder & CSV exporter
│   └── utils/
│       ├── archive_utils.py         # Safe ZIP/TAR extraction with ZipSlip protection
│       └── hash_utils.py            # Streaming SHA-256 / MD5 verification
├── frontend/
│   ├── app.py                       # Streamlit main landing / SOC layout & shared CSS theme
│   ├── api_client.py                # Typed HTTP client wrapper calling FastAPI
│   ├── components/
│   │   ├── theme.py                 # Dark SOC CSS styling & Plotly layout helpers
│   │   └── widgets.py               # Reusable metric cards, badges, evidence tables
│   └── pages/
│       ├── 1_Dashboard.py
│       ├── 2_Dataset_Manager.py
│       ├── 3_Log_Explorer.py
│       ├── 4_Anomaly_Detection.py
│       ├── 5_Incident_Investigation.py
│       ├── 6_AI_Security_Assistant.py
│       ├── 7_Reports.py
│       └── 8_Settings.py
├── data/
│   ├── raw/                         # Immutable downloaded LogHub archives
│   ├── extracted/                   # Safely extracted raw dataset files
│   ├── processed/                   # Normalized structured CSV/Parquet caches
│   ├── samples/                     # Small 2k samples for instant testing/demo
│   ├── metadata/                    # SQLite DB, manifest cache, download state
│   └── vector_store/                # Persistent ChromaDB / FAISS index
├── knowledge_base/                  # Curated cybersecurity references (OWASP, MITRE, OS/SSH/Apache, NIST)
├── ml_models/                       # Serialized .joblib pipelines, encoders & evaluation JSONs
├── reports/                         # Generated PDF & CSV incident/analysis reports
├── scripts/
│   ├── init_db.py                   # CLI to initialize/migrate database
│   ├── download_samples.py          # CLI to fetch small LogHub samples
│   ├── train_models.py              # CLI to train & evaluate ML models on LogHub data
│   ├── build_rag_index.py           # CLI to chunk & index knowledge_base/ into ChromaDB/FAISS
│   └── start_windows.bat            # Helper script launching FastAPI + Streamlit on Windows
├── tests/
│   ├── conftest.py
│   ├── test_dataset_manager.py
│   ├── test_parsers.py
│   ├── test_eda_and_ml.py
│   ├── test_security_and_correlation.py
│   ├── test_llm_and_rag.py
│   ├── test_database.py
│   ├── test_api_endpoints.py
│   ├── test_reports.py
│   └── test_security_controls.py
├── docs/                            # Phase 1 specs + Phase 18 academic report, PPT & viva guide
├── .env.example
├── .gitignore
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── README.md
```

---

## 4. Trust Boundaries & Security Design

- **Untrusted Input Boundary:** All uploaded log files and downloaded archives enter through validated endpoints or checksum-verified downloaders. Archive extraction validates canonical destination paths (`Path.resolve()` relative check) before creating files.
- **Database Boundary:** All queries use SQLAlchemy ORM parameterized expressions; raw SQL string interpolation is prohibited.
- **LLM Boundary:** System prompts explicitly mark log payloads inside `<untrusted_log_data>...</untrusted_log_data>` blocks and forbid following any commands inside log text. When LLM credentials are absent, `llm_analyzer.py` transparently enters **Deterministic Fallback Mode** using verified database records and RAG snippets.
- **Secret Isolation:** `.env` values are loaded strictly inside `app/core/config.py` and masked/omitted from all API responses and UI pages.

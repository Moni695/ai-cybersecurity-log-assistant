# MCA Final-Year Project Report
## AI Cybersecurity Log Analysis Assistant

---

## 1. Abstract
Modern computing environments produce vast volumes of heterogeneous system and application logs across operating systems, distributed clusters, and authentication daemons. Manual triage of these logs is slow, error-prone, and vulnerable to alert fatigue. The **AI Cybersecurity Log Analysis Assistant** is a modular, CPU-compatible defensive analytics platform designed for real-world **LogHub** datasets and custom log uploads. It integrates automated dataset management (`github.com/logpai/loghub` and Zenodo DOI `10.5281/zenodo.1144100`), a 13-parser normalization registry, Exploratory Data Analysis (EDA), Scikit-learn anomaly detection (Isolation Forest, Local Outlier Factor, Statistical Thresholding, and optional Supervised Random Forest), security heuristics, time-window event correlation, Retrieval-Augmented Generation (RAG) over curated MITRE/OWASP/NIST references, LLM explanation with deterministic offline fallback and prompt-injection defense, a FastAPI REST backend, SQLite/SQLAlchemy persistence, an 8-page Security Operations Center (SOC) Streamlit dashboard, and automated ReportLab PDF/CSV reporting.

---

## 2. Introduction
System logs capture operational events, authentication attempts, web server errors, and cluster faults. While Security Information and Event Management (SIEM) platforms aggregate logs, many small-to-medium organizations and students lack accessible tools combining normalized parsing, transparent ML anomaly detection, explicit event correlation, and grounded AI explanation on standard commodity hardware. This project builds an end-to-end defensive log analytics workbench that turns raw multi-format logs into structured insights and audit-ready PDF reports.

---

## 3. Problem Statement
1. Heterogeneous log formats (`OpenSSH`, `Apache`, `Linux`, `Windows`, `HDFS`, `BGL`, `CSV`, `JSON`) lack a unified schema.
2. Multi-gigabyte log corpora exceed consumer laptop RAM if loaded naively.
3. Unsupervised ML detectors frequently confuse statistical outliers with confirmed cyberattacks.
4. Black-box anomaly scores lack evidence-linked human explanations, timeline correlation, and authoritative reference citations.

---

## 4. Objectives
1. Implement an official LogHub dataset manager with resume, checksum validation, disk-space checks, and ZipSlip-safe extraction while preserving raw files unmodified.
2. Build an extensible parser registry producing a common 14-field schema with nullable missing fields and data-quality audits.
3. Provide interactive EDA without assuming all logs contain IP or user attributes.
4. Train and compare Isolation Forest, LOF, Statistical Baseline, and optional Supervised classifiers across a 4-tier classification taxonomy.
5. Correlate anomalies and rule matches into explainable incidents using explicit anchors and configurable time windows.
6. Deliver RAG-grounded AI explanations and chat with prompt-injection defenses and offline deterministic fallback.
7. Expose all workflows via FastAPI REST endpoints, an 8-page dark SOC Streamlit UI, and ReportLab PDF/CSV exports.

---

## 5. Existing System
Existing workflows rely on manual `grep`/regex scripting, expensive commercial SIEM appliances, or isolated Jupyter notebooks that lack persistent relational storage, interactive UI exploration, automated correlation timelines, grounded RAG citations, and downloadable PDF reporting. Furthermore, naive AI wrappers often send full raw log files to external LLMs without prompt-injection fencing, risking cost spikes, privacy leakage, and hallucinated findings.

---

## 6. Proposed System
The proposed system follows a clean client–server architecture:
- **Backend (`app/`):** FastAPI + Pydantic v2 + SQLAlchemy ORM (10 tables in SQLite with optional MySQL support).
- **Parsing & Streaming (`app/parsers/`, `app/services/log_ingestion.py`):** Chunked streaming ingestion preserving memory ceilings.
- **Analytics & ML (`app/services/eda_service.py`, `app/ml/`):** Reusable `ColumnTransformer` preprocessing + 4 anomaly algorithms + 4-tier taxonomy.
- **Security & Correlation (`app/services/security_analyzer.py`, `app/services/correlation_engine.py`):** Evidence-backed security rules and explicit entity-anchored correlation.
- **GenAI & RAG (`app/services/rag_service.py`, `llm_analyzer.py`, `chatbot_service.py`):** Curated security knowledge base with ChromaDB/FAISS (and TF-IDF fallback) + configurable OpenAI/Gemini/Ollama or deterministic fallback.
- **Frontend (`frontend/`):** 8-page SOC Streamlit dashboard consuming FastAPI endpoints exclusively.

---

## 7. System Requirements
Refer to [01_project_requirements_specification.md](file:///c:/Users/moni/Downloads/manu/docs/01_project_requirements_specification.md) and [02_software_requirements_specification.md](file:///c:/Users/moni/Downloads/manu/docs/02_software_requirements_specification.md) for complete functional and non-functional specifications.

---

## 8. Hardware Requirements
- **Processor:** 64-bit multi-core CPU (Intel Core i5 / AMD Ryzen 5 or equivalent; no discrete GPU required).
- **RAM:** 8 GB minimum (16 GB recommended for multi-hundred-megabyte log subsets).
- **Disk Storage:** 5 GB minimum for base application + 2k sample LogHub datasets; 80+ GB if storing all full Zenodo archives locally.

---

## 9. Software Requirements
- **OS:** Windows 10 / Windows 11 (64-bit) or Docker Linux container.
- **Runtime:** Python 3.12 (or compatible 3.11+).
- **Key Libraries:** FastAPI, Uvicorn, Pydantic v2, SQLAlchemy, Pandas, NumPy, Scikit-learn, Joblib, Plotly, Matplotlib, Streamlit, LangChain, Sentence-Transformers, ChromaDB, FAISS-CPU, ReportLab, Pytest.

---

## 10. System Architecture
Detailed component architecture is documented in [03_system_architecture.md](file:///c:/Users/moni/Downloads/manu/docs/03_system_architecture.md).

---

## 11. Data Flow Diagram (DFD)

### DFD Level 0 (Context Diagram)
```mermaid
flowchart LR
    Analyst["Security Analyst"] -->|Upload Logs / Queries / Settings| System["AI Cybersecurity Log Analysis Assistant"]
    LogHub["Official LogHub & Zenodo"] -->|Archives & 2k Samples| System
    LLM["Configurable LLM Provider (Optional)"] <-->|Sanitized Evidence Prompts| System
    System -->|SOC Charts, Incidents, Chat & PDF Reports| Analyst
```

### DFD Level 1 (Core Processing Pipeline)
```mermaid
flowchart TD
    D1["1.0 Dataset & Upload Ingestion"] --> DS1[("data/raw & extracted")]
    D1 --> D2["2.0 Parser Registry & Quality Audit"]
    D2 --> DB[("SQLite: log_events & uploaded_files")]
    DB --> D3["3.0 EDA & ML Feature Extraction"]
    D3 --> D4["4.0 Anomaly Scoring & Security Rules"]
    D4 --> DB
    D4 --> D5["5.0 Event Correlation Engine"]
    D5 --> DB
    KB[("knowledge_base & vector_store")] --> D6["6.0 RAG + LLM Assistant"]
    DB --> D6
    DB --> D7["7.0 ReportLab PDF & CSV Export"]
```

---

## 12. Use Case Diagram

```mermaid
flowchart LR
    User(["Security Analyst / Admin"])
    UC1(["Download & Verify LogHub Datasets"])
    UC2(["Upload & Parse Custom Log Files"])
    UC3(["Explore Logs & EDA Visualizations"])
    UC4(["Run ML Anomaly Detection & Compare Models"])
    UC5(["Investigate Correlated Incidents & Update Status"])
    UC6(["Chat with RAG Security Assistant"])
    UC7(["Generate & Download PDF / CSV Reports"])

    User --> UC1
    User --> UC2
    User --> UC3
    User --> UC4
    User --> UC5
    User --> UC6
    User --> UC7
```

---

## 13. ER Diagram
The 10-table normalized Entity-Relationship model (`users`, `datasets`, `uploaded_files`, `log_events`, `analysis_jobs`, `anomaly_results`, `incidents`, `incident_events`, `chat_history`, `generated_reports`) is illustrated in [04_database_design.md](file:///c:/Users/moni/Downloads/manu/docs/04_database_design.md#L15-L98).

---

## 14. UML Diagrams

### UML Sequence Diagram (Upload to PDF Report Workflow)
```mermaid
sequenceDiagram
    participant U as Analyst (Streamlit UI)
    participant API as FastAPI Backend
    participant P as ParserRegistry & Ingestion
    participant ML as ML Trainer & Rules
    participant C as Correlation Engine
    participant AI as LLM Analyzer + RAG
    participant R as ReportLab Service

    U->>API: POST /logs/upload
    API->>P: validate & stream-parse chunks
    P-->>API: quality_report + DB rows
    U->>API: POST /analysis/run
    API->>ML: extract features + IF/LOF/Stats + rules
    ML->>C: correlate_events_into_incidents()
    C-->>API: incidents + summary metrics
    U->>API: POST /ai/explain
    API->>AI: retrieve RAG docs + sanitize logs + summarize
    AI-->>U: 6-part grounded explanation + citations
    U->>API: POST /reports/generate
    API->>R: render 15-section PDF
    R-->>U: FileResponse (.pdf download)
```

---

## 15. Module Description
Detailed class and function responsibilities for every module (`core`, `utils`, `db`, `parsers`, `ml`, `services`, `api`, `frontend`) are documented in [05_module_description.md](file:///c:/Users/moni/Downloads/manu/docs/05_module_description.md).

---

## 16. Dataset Description
The system catalogs all 19 official **LogHub** datasets (`HDFS_v1`, `HDFS_v2`, `HDFS_v3`, `Hadoop`, `Spark`, `Zookeeper`, `OpenStack`, `BGL`, `HPC`, `Thunderbird`, `Windows`, `Linux`, `Mac`, `Android_v1`, `Android_v2`, `HealthApp`, `Apache`, `OpenSSH`, `Proxifier`) sourced from `https://github.com/logpai/loghub` and Zenodo DOI `10.5281/zenodo.1144100`. Size estimates, label availability, and checksum retrieval are documented in [02_software_requirements_specification.md](file:///c:/Users/moni/Downloads/manu/docs/02_software_requirements_specification.md#L33-L68).

---

## 17. Machine Learning Methodology
1. **Feature Extraction (`app/ml/features.py`):** Extracts 13 numerical features (`event_freq`, `sequence_freq`, `delta_seconds`, `error_freq_window`, `auth_failure_freq`, `user_activity_freq`, `ip_activity_freq`, `template_freq`, `hour_sin`, `hour_cos`, `repeated_event_streak`, `rolling_window_count`, `msg_length`) and 3 categorical features (`event_type`, `severity`, `source_dataset`).
2. **Preprocessing (`app/ml/preprocessor.py`):** `ColumnTransformer` combining median imputation + `StandardScaler` with constant imputation + `OneHotEncoder(handle_unknown="ignore")`.
3. **Models Compared:** `IsolationForestDetector`, `LOFDetector(novelty=True)`, `StatisticalThresholdDetector` (Z-score), and `SupervisedLogClassifier` (Random Forest trained strictly when ground-truth labels exist).
4. **4-Tier Classification Output:** `normal_event`, `statistical_anomaly`, `potential_security_activity`, and `confirmed_dataset_anomaly`.

---

## 18. RAG Architecture
Curated documents in `knowledge_base/` (MITRE ATT&CK, OWASP, NIST SP 800-61, OpenSSH/Linux/Windows/Apache references) are cleaned, split into 600-character overlapping chunks (`overlap=100`), embedded using CPU-friendly `all-MiniLM-L6-v2` into persistent ChromaDB or FAISS (with deterministic TF-IDF fallback), and retrieved alongside source metadata so no citations are ever fabricated.

---

## 19. Implementation Details
- **FastAPI Entrypoint:** [app/main.py](file:///c:/Users/moni/Downloads/manu/app/main.py) exposing 18+ routes across 7 routers (`health`, `datasets`, `logs`, `analysis`, `incidents`, `ai`, `reports`).
- **Database Layer:** [app/db/models.py](file:///c:/Users/moni/Downloads/manu/app/db/models.py) implementing all 10 tables with SQLite WAL journaling and foreign-key enforcement.
- **Frontend UI:** [frontend/app.py](file:///c:/Users/moni/Downloads/manu/frontend/app.py) and `frontend/pages/1_Dashboard.py` through `8_Settings.py`.

---

## 20. Testing
Automated verification is organized into 6 Pytest modules inside `tests/`:
- [test_dataset_manager.py](file:///c:/Users/moni/Downloads/manu/tests/test_dataset_manager.py)
- [test_parsers.py](file:///c:/Users/moni/Downloads/manu/tests/test_parsers.py)
- [test_eda_and_ml.py](file:///c:/Users/moni/Downloads/manu/tests/test_eda_and_ml.py)
- [test_security_and_correlation.py](file:///c:/Users/moni/Downloads/manu/tests/test_security_and_correlation.py)
- [test_llm_and_rag.py](file:///c:/Users/moni/Downloads/manu/tests/test_llm_and_rag.py)
- [test_api_e2e_and_security.py](file:///c:/Users/moni/Downloads/manu/tests/test_api_e2e_and_security.py)

To execute and record observed results locally on Windows:
```bat
pytest -v --cov=app --cov-report=term-missing
```

---

## 21. Results and Discussion
> **Note on Observed Metrics Integrity:** Metrics below should be populated exclusively from your actual local execution of `pytest -v`, `scripts/train_models.py`, and labeled LogHub benchmarks (`BGL` / `HDFS_v1`). Never insert estimated or fabricated metrics.

| Evaluation Target | Algorithm | Precision | Recall | F1-Score | ROC-AUC | FPR | Notes |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `BGL` (Labeled) | Isolation Forest | *[Run locally]* | *[Run locally]* | *[Run locally]* | *[Run locally]* | *[Run locally]* | Unsupervised score vs ground truth |
| `BGL` (Labeled) | Local Outlier Factor | *[Run locally]* | *[Run locally]* | *[Run locally]* | *[Run locally]* | *[Run locally]* | Unsupervised novelty detection |
| `BGL` (Labeled) | Supervised RF | *[Run locally]* | *[Run locally]* | *[Run locally]* | *[Run locally]* | *[Run locally]* | Stratified train/val/test split |
| `OpenSSH` (Unlabeled) | Isolation Forest + Rules | N/A | N/A | N/A | N/A | N/A | Reports score quantiles & rule evidence |

---

## 22. Screenshots Checklist
After running `uvicorn` and `streamlit run frontend/app.py`, capture screenshots of:
1. `1_Dashboard` showing live KPIs and Plotly charts.
2. `2_Dataset_Manager` showing the 19 LogHub datasets and storage summary.
3. `3_Log_Explorer` showing file upload, data-quality report, and raw/parsed views.
4. `4_Anomaly_Detection` showing model comparison table and score histogram.
5. `5_Incident_Investigation` showing correlated timeline and AI 6-section explanation.
6. `6_AI_Security_Assistant` showing chat response with RAG citations.
7. `7_Reports` showing generated PDF report download.
8. FastAPI Swagger UI (`http://127.0.0.1:8000/docs`).

---

## 23. Advantages
1. End-to-end unified workflow from raw LogHub download to PDF report.
2. Works fully on standard CPU laptops without GPU or mandatory paid LLM API keys.
3. Strong ethical & security guardrails (ZipSlip protection, prompt-injection fencing, no fabricated attack claims, human-in-the-loop review).
4. Modular, test-driven Python architecture easily extensible with new parsers or ML models.

---

## 24. Limitations
1. Large multi-gigabyte LogHub datasets (`Windows` 26.09 GiB, `Thunderbird` 29.60 GiB) require significant disk space and chunked ingestion time on single-node SQLite.
2. Unlabeled datasets cannot compute ground-truth Precision/Recall without manual analyst labeling.
3. Deterministic offline fallback mode synthesizes template explanations cleanly from DB evidence, whereas full natural-language synthesis requires configuring an OpenAI, Gemini, or local Ollama model.

---

## 25. Future Enhancements
1. Optional PostgreSQL/TimescaleDB backend for enterprise-scale log retention.
2. Streaming log ingestion via Kafka or Syslog UDP/TCP collector.
3. Deep-learning log sequence models (e.g., Drain3 template miner + LogBERT/Transformer encoders) when GPU hardware is available.
4. Role-based multi-tenant authentication with SSO/JWT tokens.

---

## 26. Conclusion
The **AI Cybersecurity Log Analysis Assistant** successfully bridges academic log analytics research (LogHub) and practical defensive Security Operations Center workflows. By combining deterministic multi-format parsing, transparent ML anomaly detection, entity-anchored event correlation, cited RAG knowledge retrieval, guarded LLM explanations, and ReportLab PDF reporting, the project fulfills every engineering and academic objective for an MCA final-year capstone.

---

## 27. References
1. Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. *"Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics."* IEEE ISSRE, 2023. (`https://github.com/logpai/loghub`, DOI: `10.5281/zenodo.1144100`)
2. Zhihan Jiang, Jinyang Liu, Junjie Huang, Yichen Li, Yintong Huo, Jiazhen Gu, Zhuangbin Chen, Jieming Zhu, Michael R. Lyu. *"A Large-scale Evaluation for Log Parsing Techniques: How Far are We?"* ACM SIGSOFT ISSTA, 2024 (Loghub-2.0).
3. MITRE ATT&CK Enterprise Matrix — T1110 Brute Force, T1078 Valid Accounts (`https://attack.mitre.org/`).
4. OWASP Logging & Authentication Cheat Sheets (`https://cheatsheetseries.owasp.org/`).
5. NIST Special Publication 800-61 Rev. 2 — *Computer Security Incident Handling Guide* (`https://csrc.nist.gov/`).
6. Scikit-learn Documentation (`IsolationForest`, `LocalOutlierFactor`, `RandomForestClassifier`).
7. FastAPI, SQLAlchemy, Streamlit, LangChain, ChromaDB, Sentence-Transformers, and ReportLab official documentation.

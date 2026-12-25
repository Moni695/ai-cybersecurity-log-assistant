# Project Demonstration Script, Viva Q&A, User Manual & Resume Summary

---

## 1. Live Demonstration Script (10-Minute MCA Evaluation Flow)

1. **Startup (1 min):**
   - Activate `.venv` in Windows Command Prompt and launch `scripts\start_windows.bat`.
   - Show FastAPI Swagger docs at `http://127.0.0.1:8000/docs` and Streamlit SOC Dashboard at `http://localhost:8501`.
2. **Dataset Manager (2 min):**
   - Open **Page 2: Dataset Manager**; show the 19 official LogHub datasets, disk free-space indicator, and ISSRE 2023 / ISSTA 2024 attribution.
   - Download `OpenSSH` and `BGL` 2k samples (or show already cached samples) and parse into SQLite.
3. **Log Explorer & Quality Report (1.5 min):**
   - Open **Page 3: Log Explorer**; upload [demo_openssh.log](file:///c:/Users/moni/Downloads/manu/data/samples/demo_openssh.log).
   - Highlight the automatic parser detection (`openssh`), parsed/failed/duplicate counters, and raw vs normalized tabs.
4. **Anomaly Detection & ML Comparison (2 min):**
   - Open **Page 4: Anomaly Detection**; run `isolation_forest` with `Auto-Correlate Incidents` enabled.
   - Explain the 4-tier classification breakdown (why a statistical anomaly is NOT blindly labeled a cyberattack) and show model comparison metrics on labeled `BGL` vs score distribution on `OpenSSH`.
5. **Incident Investigation & AI Explanation (1.5 min):**
   - Open **Page 5: Incident Investigation**; select the `173.234.31.186` incident (`Failed password` followed by `Accepted password`).
   - Show the correlation rationale, chronological timeline, human-review status dropdown, and click **Generate AI Explanation** to show the 6 structured sections + RAG citations.
6. **AI Security Assistant & PDF Report Download (2 min):**
   - Open **Page 6: AI Security Assistant**; ask *"Which IP addresses generated the most events?"* and *"What does repeated SSH authentication failure indicate?"*.
   - Open **Page 7: Reports**; generate a PDF Incident Report, download it, and open the ReportLab PDF showing all 15 sections.

---

## 2. MCA Viva Questions & Model Answers

1. **Q: Why did you separate FastAPI and Streamlit instead of putting everything inside Streamlit?**  
   **A:** Separating FastAPI as a REST backend enables clean separation of concerns, strict Pydantic input validation, background job handling, Swagger API documentation, and automated `TestClient` integration tests independent of UI rendering.
2. **Q: How does your system process multi-gigabyte LogHub logs on a regular Windows laptop without running out of RAM?**  
   **A:** Ingestion streams files line-by-line in configurable chunks (`INGEST_CHUNK_SIZE=5000`) with bulk SQLAlchemy inserts, and heavy downloads stream in 64 KiB chunks directly to disk.
3. **Q: Why do you distinguish `statistical_anomaly` from `potential_security_activity`?**  
   **A:** Unsupervised models like Isolation Forest flag statistical outliers (such as a rare maintenance script or traffic spike). Labeling every outlier a cyberattack creates false alarms; combining ML scores with explicit security heuristics and correlation evidence reduces false positives.
4. **Q: What happens when a dataset like `BGL` or `HDFS` has no IP addresses or usernames?**  
   **A:** Our 14-field schema keeps `ip_address` and `username` strictly nullable (`NULL`), EDA conditionally disables IP/user charts when absent, and feature engineering safely assigns `0.0` frequency without inventing synthetic IPs.
5. **Q: How does your Event Correlation Engine avoid grouping unrelated events?**  
   **A:** Events are never grouped solely by time proximity. Correlation requires sharing an explicit entity anchor (`ip_address`, `username`, `hostname`, or `source_file + template`) inside the configured window, and stores the exact `correlation_reason`.
6. **Q: How do you protect the LLM from prompt-injection attacks hidden inside malicious log lines?**  
   **A:** Untrusted log messages are stripped of control characters, bracket-escaped, truncated, wrapped in `<untrusted_log_data>` tags, and paired with system prompt instructions forbidding instruction execution from log content.
7. **Q: How does the application work if an evaluator tests it without an OpenAI or Gemini API key?**  
   **A:** `services/llm_analyzer.py` automatically switches to **Deterministic Offline Fallback Mode**, generating structured 6-section explanations strictly from verified database evidence and local RAG chunks.
8. **Q: How do you prevent ZipSlip or path traversal attacks during archive extraction and file upload/download?**  
   **A:** Upload filenames are sanitized and allowlisted; archive extraction verifies every entry's canonical resolved path (`Path.resolve().relative_to(base_dir)`) and rejects symlinks/hardlinks and oversized uncompressed payloads.
9. **Q: Why use SQLite with WAL mode initially, and how is MySQL supported?**  
   **A:** SQLite requires zero external DB server setup for local Windows evaluation, and `PRAGMA journal_mode=WAL` supports concurrent reads during background ingestion. Switching to MySQL requires only updating `DATABASE_URL` in `.env` (`mysql+pymysql://...`).
10. **Q: How do you prevent fabricated citations in the RAG assistant?**  
    **A:** Every chunk stored in ChromaDB/FAISS/TF-IDF carries verified `source_title`, `source_url`, and `section` metadata parsed directly from curated documents in `knowledge_base/`.

---

## 3. Resume Project Description

> **AI Cybersecurity Log Analysis Assistant** | *Python, FastAPI, Streamlit, Scikit-learn, SQLAlchemy, LangChain, ChromaDB, ReportLab*
> - Engineered a modular defensive SIEM-style log analytics platform supporting 19 official **LogHub** benchmark datasets and custom `.log/.csv/.json` uploads with ZipSlip-safe extraction and streaming chunk ingestion.
> - Built a 13-parser registry normalizing heterogeneous OS, server, and distributed system logs into a 14-field SQLite/SQLAlchemy schema (10 tables) with data-quality auditing.
> - Implemented and benchmarked Isolation Forest, Local Outlier Factor, Statistical Thresholding, and Supervised Random Forest models alongside entity-anchored time-window event correlation.
> - Integrated a RAG knowledge assistant (Sentence Transformers + ChromaDB/FAISS + TF-IDF fallback) and prompt-injection-hardened LLM analyzer with offline fallback and automated 15-section ReportLab PDF incident reporting.

---

## 4. Phase 19 Final Acceptance Checklist (Verify Locally After Execution)

- [x] Complete modular source code implemented across `app/`, `frontend/`, `scripts/`, `knowledge_base/`, `tests/`, `docs/`.
- [x] Official LogHub dataset downloader, resume, checksums, and raw immutability implemented.
- [x] 13 parsers + registry + quality reports implemented.
- [x] EDA, ML models, security rules, and correlation engine implemented.
- [x] LLM analyzer (with fallback + prompt-injection defense), RAG pipeline, and grounded chatbot implemented.
- [x] 18+ FastAPI endpoints, 10-table SQLAlchemy DB, 8-page Streamlit UI, and ReportLab PDF/CSV exporter implemented.
- [x] Pytest suite, Dockerfile, `docker-compose.yml`, README, and MCA academic docs created.
- [ ] **Local Windows Execution Pending:** Run `pip install -r requirements.txt`, `init_db.py`, `download_samples.py`, `train_models.py`, `pytest -v`, and capture live UI screenshots (blocked in this session due to `powershell` missing from runner `%PATH%`).

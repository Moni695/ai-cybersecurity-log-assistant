# 10–12 Week Development Roadmap

**Project:** AI Cybersecurity Log Analysis Assistant (MCA Final-Year Individual Project)  
**Schedule Horizon:** 12 Weeks mapped directly across Phases 1–19

---

## Roadmap Overview

| Week | Phase(s) | Milestone & Core Deliverables | Verification Gate |
| :---: | :---: | :--- | :--- |
| **Week 1** | Phase 1 | Complete requirements analysis, architecture, DB schema, module specs, and testing strategy (`docs/01`–`07`). | All 7 design docs reviewed & baseline approved. |
| **Week 2** | Phase 2 | Initialize repo, Python 3.12 venv, `.env.example`, folder hierarchy, `dataset_manager.py`, Zenodo/GitHub manifest resolver, HTTP Range resume downloader, checksum & safe archive extraction. | Download small LogHub samples (`Proxifier`, `Linux`, `Apache_2k`) with verified checksums & untouched `data/raw/`. |
| **Week 3** | Phase 3 | Implement `NormalizedLog` schema, `ParserRegistry`, 10+ LogHub parsers (`OpenSSH`, `Apache`, `Linux`, `Windows`, `HDFS`, `BGL`, `Hadoop`, `Spark`, `Zookeeper`, `OpenStack`) + CSV/JSON/Generic parsers + data-quality profiler. | Pytest parser suite passes positive, empty, malformed, and missing-field tests. |
| **Week 4** | Phase 4 & 12 | Finalize 10-table SQLAlchemy ORM (`cyberlog.db`), `scripts/init_db.py`, streaming log ingestion (`log_ingestion.py`), deduplication, and `eda_service.py` (hourly/daily, templates, severity, conditional IP/user analytics). | Database roundtrip tests + EDA output verified on real OpenSSH/Apache/BGL samples. |
| **Week 5** | Phase 5 | Implement feature extraction, preprocessing pipeline (`StandardScaler`, `OneHotEncoder`), Isolation Forest, LOF, Statistical Baseline, optional Supervised classifier (on HDFS/BGL), `trainer.py`, and model serialization in `ml_models/`. | Model training CLI completes on CPU; metrics JSON & confusion matrix generated accurately. |
| **Week 6** | Phase 6 & 7 | Build `security_analyzer.py` (auth failure bursts, failure->success chains, access denied) and `correlation_engine.py` (configurable windows, explicit anchor signals, grouping explanations). | Correlation tests verify grouping reasons and reject unrelated co-occurring events. |
| **Week 7** | Phase 8 & 9 | Curate `knowledge_base/` (OWASP, MITRE ATT&CK, NIST, SSH/Apache/Linux/Windows docs), build `rag_service.py` (SentenceTransformers + ChromaDB/FAISS), and implement `llm_analyzer.py` with prompt-injection guards + offline fallback. | RAG retrieval returns real cited chunks; LLM fallback works cleanly without API key. |
| **Week 8** | Phase 10 & 11 | Implement `chatbot_service.py` (DB evidence + RAG context) and complete all 18 FastAPI endpoints (`api/routes/*`), Pydantic validation, background jobs, and Swagger UI docs. | FastAPI `TestClient` integration tests pass across all 18 endpoints. |
| **Week 9** | Phase 13 (Part 1) | Build dark SOC Streamlit shell (`frontend/app.py`, `api_client.py`, theme CSS) and Pages 1–4 (`Dashboard`, `Dataset Manager`, `Log Explorer`, `Anomaly Detection`). | Live UI communicates exclusively with FastAPI; zero hardcoded metrics. |
| **Week 10** | Phase 13 (Part 2) & 14 | Build Pages 5–8 (`Incident Investigation`, `AI Security Assistant`, `Reports`, `Settings`) and `report_service.py` (15-section ReportLab PDF + CSV export). | End-to-end UI upload -> parse -> analyze -> correlate -> PDF download verified. |
| **Week 11** | Phase 15 & 16 | Full Pytest suite (unit, integration, negative, large-file RAM ceiling, ZipSlip, upload ceiling, prompt-injection tests), bug fixing, Dockerization (`Dockerfile`, `docker-compose.yml`). | 100% Pytest pass rate; security & edge-case checks validated. |
| **Week 12** | Phase 17, 18 & 19 | Final Windows deployment test on clean venv, capture real dashboard screenshots, compile MCA Project Report (27 sections), PPT presentation, Viva Q&A, Demo Script, and User Manual. | All 22 Final Acceptance Criteria checked off. |

---

## Key Risk Mitigation Notes
- **Large Dataset RAM/Disk Risk:** Multi-gigabyte LogHub files (`Windows`, `Thunderbird`, `HDFS_v2`) are never loaded whole into Pandas; ingestion processes in configurable chunks (e.g., 10,000 lines), and users can run full workflows using small datasets (`Proxifier`, `Linux`, `Zookeeper`, `OpenSSH`) or 2k samples on standard laptops.
- **LLM API Cost / Availability Risk:** Configurable provider + offline deterministic fallback ensures every feature (including grading/viva demos without internet or paid keys) remains operational.
- **Evaluation Integrity Risk:** Unlabeled datasets report anomaly scores and rule hits without inventing precision/recall accuracy; supervised metrics are evaluated strictly on ground-truth labeled sets (`HDFS_v1`, `HDFS_v3`, `BGL`, `Thunderbird`).

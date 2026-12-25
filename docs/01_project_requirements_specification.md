# Project Requirements Specification (PRS)

**Project Title:** AI Cybersecurity Log Analysis Assistant  
**Project Type:** MCA Final-Year Individual Project  
**Target Platform:** Windows 10/11 (CPU-compatible local execution; optional Docker deployment)  
**Primary Stack:** Python 3.12, FastAPI, Streamlit, Scikit-learn, SQLAlchemy (SQLite / optional MySQL), LangChain, Sentence Transformers, ChromaDB / FAISS, ReportLab

---

## 1. Executive Summary

Modern IT infrastructures generate massive volumes of heterogeneous log files across operating systems, web servers, distributed clusters, and authentication services. Security analysts and system administrators face severe alert fatigue, fragmented log formats, and manual correlation bottlenecks when triaging anomalies or investigating potential security events.

The **AI Cybersecurity Log Analysis Assistant** is an end-to-end, defensive log analytics and security investigation platform built around real-world **LogHub** system log datasets and user-uploaded log files. It integrates deterministic log parsing, exploratory data analytics (EDA), unsupervised and supervised machine learning anomaly detection, rule-based security heuristics, multi-signal event correlation, Retrieval-Augmented Generation (RAG) grounded in authoritative cybersecurity documentation, LLM-assisted explanation with strict anti-hallucination and prompt-injection safeguards, and automated PDF/CSV reporting.

---

## 2. Problem Statement

1. **Format Heterogeneity:** System logs (OpenSSH, Apache, Linux syslog, Windows Event Log, HDFS, BGL, etc.) lack a uniform schema, making cross-source querying and correlation difficult.
2. **Volume vs. Hardware Limits:** Real system logs range from megabytes to tens of gigabytes (e.g., Windows at 26.09 GiB, Thunderbird at 29.60 GiB), requiring streaming/batch processing on standard consumer laptops without GPU hardware.
3. **Conflation of Anomalies and Cyberattacks:** Naive anomaly detectors label statistical outliers as cyberattacks without supporting evidence, leading to high false-positive rates and misleading incident claims.
4. **Lack of Grounded Contextual Explanations:** Standalone ML scores do not explain *why* an event is suspicious, *what* evidence supports it, or *what* defensive triage steps an analyst should verify next.

---

## 3. Project Objectives

1. Build an automated, checksum-verified **LogHub Dataset Manager** that discovers, downloads, resumes, safely extracts, inventories, and protects official LogHub datasets without altering raw files.
2. Develop a **modular Parser Registry** converting `.txt`, `.log`, `.csv`, `.json`, and supported archives into a common 14-field normalized schema with nullable fields (never fabricating absent attributes) and data-quality reports.
3. Provide an interactive **Exploratory Data Analysis (EDA)** engine covering temporal patterns, error/severity distributions, IP/user activity (where present), missing-value diagnostics, and sequence summaries.
4. Implement and benchmark a **Machine Learning Anomaly Detection Pipeline** comparing Isolation Forest, Local Outlier Factor (LOF), statistical thresholds, and optional supervised models on labeled datasets (e.g., HDFS_v1, HDFS_v3, BGL, Thunderbird), distinguishing four event states:
   - Normal Event
   - Statistical Anomaly
   - Potential Security-Related Activity
   - Confirmed Dataset-Labeled Anomaly
5. Build a **Security Event & Correlation Engine** that links related log records using configurable time windows and explicit correlation keys (IP, username, hostname, sequence, template) with transparent grouping reasons.
6. Integrate a **Configurable LLM + RAG Knowledge Assistant** backed by Sentence Transformers and ChromaDB/FAISS, citing official security documentation without fabricating references, and supporting a deterministic offline fallback mode when no LLM API key is configured.
7. Expose all operations via a documented **FastAPI REST API** backed by **SQLite/SQLAlchemy** and consumed by an 8-page **SOC-themed Streamlit Dashboard**.
8. Generate downloadable, audit-ready **ReportLab PDF and CSV Incident Reports** containing evidence, timelines, model metadata, and confidence/limitation notes.

---

## 4. Scope and Boundaries

### In Scope (Defensive Analytics)
- Log collection management (official LogHub repository & authorized user log uploads).
- Format detection, schema normalization, and quality auditing.
- Statistical EDA, ML anomaly scoring, rule-assisted security pattern flagging, and event correlation.
- Read-only AI explanations, conversational investigation over analyzed DB evidence, and RAG cybersecurity Q&A.
- PDF/CSV incident and dataset reporting.

### Strictly Out of Scope (Safety & Ethical Guardrails)
- **No automated active response:** The system must never block IP addresses, disable user accounts, modify firewall rules, or execute OS-level remediation commands. All findings require human analyst review.
- **No fabricated claims:** The system must never invent timestamps, IPs, usernames, attack labels, citations, or performance metrics.
- **No full-dataset LLM dumps:** Only summarized findings, aggregated statistics, and relevant log slices are passed to LLMs.
- **Prompt injection resistance:** Uploaded log messages are treated strictly as untrusted data.

---

## 5. High-Level Functional Requirements

| Req ID | Category | Requirement Summary |
| :--- | :--- | :--- |
| FR-01 | Dataset Mgmt | Discover official LogHub manifest; display sizes & disk space; support single/bulk/small-first downloads, HTTP resume, checksum checks, safe archive extraction, and raw immutability. |
| FR-02 | Log Parsing | Auto-detect `.txt`, `.log`, `.csv`, `.json`, and supported archives; normalize into the 14-field schema via dataset-specific parsers + generic fallback; produce data-quality reports. |
| FR-03 | EDA | Compute event frequency, hourly/daily histograms, severity/error counts, IP/username top-N (only where fields exist), missing-value profile, and template sequences. |
| FR-04 | ML Pipeline | Extract numerical/categorical features; train, evaluate, serialize, and infer using Isolation Forest, LOF, Statistical Baseline, and optional supervised classifier on labeled datasets. |
| FR-05 | Security Rules | Detect repeated auth failures, failure-then-success chains, access-denied bursts, and abnormal error sequences with explicit evidence and risk levels. |
| FR-06 | Correlation | Group related events across configurable time windows using IP, user, host, file, template, and sequence signals with explicit grouping rationale. |
| FR-07 | LLM & RAG | Provide structured 6-part security explanations (`services/llm_analyzer.py`), ChromaDB/FAISS RAG over curated official security docs with citations, and interactive dataset-grounded chat. |
| FR-08 | API & DB | Provide 18 REST endpoints via FastAPI + Swagger UI; persist state across 10 normalized SQLAlchemy tables in SQLite (with optional MySQL URL support). |
| FR-09 | Frontend | Deliver an 8-page SOC-themed Streamlit app communicating with FastAPI without exposing API secrets. |
| FR-10 | Reporting | Export structured PDF reports via ReportLab and tabular CSV exports for incidents, datasets, and anomalies. |

---

## 6. Non-Functional Requirements

- **Portability & Resource Efficiency:** Runs on standard Windows 10/11 laptops (8–16 GB RAM, CPU-only) using chunked file reading (`chunksize`) and `scikit-learn` / CPU embeddings (`all-MiniLM-L6-v2`).
- **Security:** Upload extension & size validation, ZipSlip/Tar path-traversal rejection, parameterized SQLAlchemy queries, environment-based secrets (`.env`), rate-limited/validated API payloads, and sanitized log rendering.
- **Maintainability:** Modular layered architecture separating `api/`, `services/`, `parsers/`, `ml/`, `rag/`, `db/`, `reporting/`, and `frontend/`.
- **Observability:** Structured Python `logging` with privacy-conscious redaction of sensitive values where appropriate.
- **Attribution:** Preserves official LogHub license terms and ISSRE 2023 / ISSTA 2024 academic citations across UI, repository, and documentation.

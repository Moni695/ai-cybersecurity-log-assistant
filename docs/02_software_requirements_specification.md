# Software Requirements Specification (SRS)

**Project:** AI Cybersecurity Log Analysis Assistant  
**Document Standard:** Adapted from IEEE Std 830 / ISO/IEC/IEEE 29148  
**Version:** 1.0 (Phase 1 Baseline)

---

## 1. Purpose and Intended Audience

This SRS defines the software behavior, external interfaces, data constraints, technology stack, and operational requirements for the **AI Cybersecurity Log Analysis Assistant**. It guides implementation across backend services, ML pipelines, RAG/LLM components, database models, Streamlit UI, and automated Pytest verification.

---

## 2. System Environment & Hardware/Software Constraints

### 2.1 Target Hardware (Windows Laptop Baseline)
- **Processor:** 64-bit x86_64 multi-core CPU (Intel Core i5 / AMD Ryzen 5 or higher recommended; no discrete GPU required).
- **Memory:** Minimum 8 GB RAM (16 GB recommended when processing multi-gigabyte datasets such as HDFS_v1 or BGL).
- **Storage:** Minimum 5 GB free disk space for basic application + small/sample LogHub datasets; 80+ GB recommended if downloading the full multi-dataset LogHub archive collection (e.g., Thunderbird 29.60 GiB, Windows 26.09 GiB, HDFS_v2 16.06 GiB).
- **Network:** Internet access required for LogHub archive download and cloud LLM APIs; optional once datasets and local RAG embeddings are cached (offline fallback mode supported).

### 2.2 Software Stack
- **Operating System:** Windows 10 / Windows 11 (64-bit); Linux container compatibility via Docker.
- **Language:** Python 3.12 (or compatible 3.11+ supported by all pinned dependencies).
- **Backend Framework:** FastAPI, Uvicorn, Pydantic v2, Python-Multipart.
- **Database & ORM:** SQLAlchemy 2.0+, SQLite 3 (default), PyMySQL (optional MySQL support).
- **Data & ML:** Pandas, NumPy, Scikit-learn, SciPy, Joblib.
- **Visualization & Frontend:** Streamlit, Plotly, Matplotlib.
- **GenAI & RAG:** LangChain, Sentence-Transformers (`all-MiniLM-L6-v2` CPU model), ChromaDB (primary) / FAISS (supported alternative), configurable LLM provider (OpenAI-compatible / Gemini / Ollama local model + deterministic offline fallback).
- **Reporting & Testing:** ReportLab, Pytest, HTTPX.

---

## 3. External Interface Specifications

### 3.1 Official LogHub Dataset Source Interface
- **GitHub Repository:** `https://github.com/logpai/loghub` (provides 2k sample logs such as `Apache/Apache_2k.log` and dataset documentation).
- **Zenodo Persistent DOI:** `https://zenodo.org/doi/10.5281/zenodo.1144100` (concept DOI resolving to Zenodo dataset records such as `https://zenodo.org/records/8196385` and REST metadata API `https://zenodo.org/api/records/8196385`).
- **Download Strategy:** Query official Zenodo REST record metadata to retrieve exact filenames, byte sizes, checksums (`md5`/`sha256`), and authorized file download links rather than hardcoding fragile URLs.
- **Directory Isolation:**
  - `data/raw/` — Immutable downloaded archives and raw reference files.
  - `data/extracted/` — Safely extracted log files.
  - `data/processed/` — Normalized Parquet/CSV structured outputs.
  - `data/samples/` — Lightweight 2k/demo samples for rapid testing and offline demos.
  - `data/metadata/` — SQLite database, manifest cache JSON, and download state checkpoints.

### 3.2 Complete LogHub Dataset Catalog Scope
The dataset manager maintains a structured manifest covering all 19 datasets from the official LogHub collection (stats verified from `logpai/loghub` metadata):

| Dataset | Category | Labeled | Approximate Raw Size | Approximate Line Count |
| :--- | :--- | :---: | :---: | :---: |
| `HDFS_v1` | Distributed Systems | Yes | 1.47 GiB | 11,175,629 |
| `HDFS_v2` | Distributed Systems | No | 16.06 GiB | 71,118,073 |
| `HDFS_v3` | Distributed Systems | Yes | 2.96 GiB | 14,778,079 |
| `Hadoop` | Distributed Systems | Failure-injected | 48.61 MiB | 394,308 |
| `Spark` | Distributed Systems | No | 2.75 GiB | Dynamic via manifest |
| `Zookeeper` | Distributed Systems | No | 9.95 MiB | 74,380 |
| `OpenStack` | Distributed Systems | Failure-injected | 58.61 MiB | 207,820 |
| `BGL` | Supercomputers | Yes | 708.76 MiB | 4,747,963 |
| `HPC` | Supercomputers | No | 32.00 MiB | Dynamic via manifest |
| `Thunderbird` | Supercomputers | Yes | 29.60 GiB | 211,212,192 |
| `Windows` | Operating Systems | No | 26.09 GiB | 114,608,388 |
| `Linux` | Operating Systems | No | 2.25 MiB | Dynamic via manifest |
| `Mac` | Operating Systems | No | 16.09 MiB | Dynamic via manifest |
| `Android_v1` | Mobile Systems | No | 183.37 MiB | 1,555,005 |
| `Android_v2` | Mobile Systems | No | 3.38 GiB | Dynamic via manifest |
| `HealthApp` | Standalone Software | No | 22.44 MiB | 253,395 |
| `Apache` | Server Applications | No | Resolved via Zenodo / 2k sample | ~56,481 (full) |
| `OpenSSH` | Server Applications | No | 70.02 MiB | 655,146 |
| `Proxifier` | Standalone Software | No | 2.42 MiB | 21,329 |

*Note: Exact archive sizes and checksums for every file are fetched live from the Zenodo record API before download, and disk space availability is verified prior to transfer.*

---

## 4. REST API Interface Specification (FastAPI)

All endpoints return JSON (except file downloads) with Pydantic request/response schemas and HTTP status codes (`200`, `201`, `202`, `400`, `404`, `413`, `422`, `500`):

| Method | Endpoint | Purpose | Async / Sync |
| :--- | :--- | :--- | :---: |
| `GET` | `/health` | Service health, DB connectivity, LLM/RAG readiness, storage stats. | Sync |
| `GET` | `/datasets` | List LogHub manifest + local download/extraction/processed status. | Sync |
| `POST` | `/datasets/download` | Start download of selected, all, or small-first LogHub datasets. | Async (Job) |
| `GET` | `/datasets/download/status` | Poll byte progress, checksum verification, extraction status, errors. | Sync |
| `POST` | `/logs/upload` | Validate & ingest `.txt`, `.log`, `.csv`, `.json`, or safe archive. | Sync / Job |
| `GET` | `/logs` | Paginated query of parsed `log_events` with date/IP/user/type/dataset filters. | Sync |
| `POST` | `/logs/parse` | Run format detection & normalization on an uploaded file or extracted dataset. | Async (Job) |
| `POST` | `/analysis/run` | Execute EDA, ML anomaly scoring, and rule detection on target dataset/file. | Async (Job) |
| `GET` | `/analysis/results` | Fetch summary EDA metrics, quality reports, model metrics, and job status. | Sync |
| `GET` | `/analysis/anomalies` | Query flagged anomalies filtered by algorithm, category, score threshold. | Sync |
| `GET` | `/incidents` | List correlated incident groups sorted by risk score/timestamp. | Sync |
| `GET` | `/incidents/{incident_id}` | Fetch detailed incident timeline, linked events, evidence, and grouping reasons. | Sync |
| `POST` | `/incidents/correlate` | Run event correlation engine with configurable time window & rules. | Async (Job) |
| `POST` | `/ai/explain` | Generate structured 6-section AI explanation for an event, anomaly, or incident. | Sync |
| `POST` | `/ai/chat` | Conversational security & RAG assistant grounded in DB evidence + vector docs. | Sync |
| `POST` | `/reports/generate` | Generate PDF (ReportLab) or CSV report for incident, dataset, or anomalies. | Sync / Job |
| `GET` | `/reports/download/{report_id}` | Stream generated PDF/CSV file with `Content-Disposition` validation. | Sync |

---

## 5. Frontend Interface Specification (Streamlit 8-Page SOC UI)

| Page | Core Capabilities |
| :--- | :--- |
| **1. Dashboard** | KPI cards (datasets, events, anomalies, incidents, high-risk findings), activity timeline, anomaly & severity charts, recent incidents, dataset summary (all queried live from API). |
| **2. Dataset Manager** | Official LogHub table with sizes, descriptions, disk check, Download All / Selected / Small-First, skip-existing toggle, retry failed, live progress bar, extraction & storage monitor, citation notice. |
| **3. Log Explorer** | File upload widget, dataset selector, multi-facet filtering (date range, event type, IP, username, severity, search text), raw vs. parsed side-by-side table, data-quality report panel. |
| **4. Anomaly Detection** | Algorithm selector (`IsolationForest`, `LOF`, `Statistical`, `Supervised`), score distribution plot, 4-tier anomaly category breakdown, model comparison metrics (Precision/Recall/F1/ROC-AUC on labeled data), false-positive triage notes. |
| **5. Incident Investigation** | Incident selector, risk badge, grouping rationale, interactive timeline, linked raw/parsed evidence table, one-click AI explanation panel, human-review investigation checklist. |
| **6. AI Security Assistant** | Multi-turn SOC chatbot with mode toggle (Dataset Evidence Q&A / Cybersecurity Knowledge RAG / Combined), inline retrieved citations, prompt-guardrails indicator, conversation history. |
| **7. Reports** | Report builder (Incident, Dataset Analysis, Anomaly Detection, Security Summary), format selector (`PDF` / `CSV`), historical report archive, direct download links. |
| **8. Settings** | Read-only status of configured LLM provider & env-var instructions (never displaying secrets), detection thresholds, correlation window defaults, storage path overview, attribution & version info. |

---

## 6. Security & Compliance Requirements

1. **Upload & Archive Security:** Allowlisted extensions (`.log`, `.txt`, `.csv`, `.json`, `.zip`, `.tar`, `.gz`, `.tgz`), strict configurable max upload byte limit (e.g., `MAX_UPLOAD_MB`), filename sanitization, and `os.path.realpath` prefix verification preventing ZipSlip/Tar path traversal (`..` or absolute paths rejected).
2. **Secret Hygiene:** All API keys reside exclusively in `.env` (excluded via `.gitignore`). Frontend displays configuration state (`Configured` / `Not Configured — Offline Fallback Active`) without ever returning key values over API responses.
3. **Prompt Injection Defense:** Log content passed to LLM prompts is stripped of control characters, length-bounded, enclosed in explicit untrusted-data delimiters, and accompanied by system instructions forbidding instruction execution from log payloads.
4. **Defensive Boundary:** Human-in-the-loop guidance only; no automated firewall/account execution hooks.
5. **Attribution Compliance:** Required LogHub ISSRE 2023 and LogHub-2.0 ISSTA 2024 citations and license notices shipped in `README.md`, Dataset Manager UI, and generated PDF reports.

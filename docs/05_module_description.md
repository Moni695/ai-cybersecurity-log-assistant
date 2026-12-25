# Module Description

**Project:** AI Cybersecurity Log Analysis Assistant  
**Design Paradigm:** Modular Python packages with explicit contracts (Pydantic schemas + abstract base classes + registry pattern).

---

## 1. Core Infrastructure (`app/core/` & `app/utils/`)

- **`app/core/config.py`**: Loads environment variables from `.env` via Pydantic Settings. Defines safe directory paths (`data/raw`, `data/extracted`, `data/processed`, `data/samples`, `data/metadata`, `data/vector_store`, `ml_models`, `reports`, `knowledge_base`), upload size limits (`MAX_UPLOAD_MB`), chunk sizes (`INGEST_CHUNK_SIZE`), correlation window defaults, and LLM/RAG configuration without exposing secrets.
- **`app/core/security.py`**:
  - Filename sanitizer (`sanitize_filename`) stripping directory components and disallowed characters.
  - Upload validator verifying extension allowlist (`.log`, `.txt`, `.csv`, `.json`, `.zip`, `.tar`, `.gz`, `.tgz`), non-empty payloads, and byte ceilings.
  - Prompt-injection sanitizer (`sanitize_log_for_llm`) escaping delimiter tags and isolating log text inside `<untrusted_log_data>` fences.
- **`app/utils/archive_utils.py`**: Safe ZIP and TAR extraction verifying every archive entry via `Path.resolve()` prefix enforcement (preventing ZipSlip / symlink traversal), plus max uncompressed size guards against zip bombs.
- **`app/utils/hash_utils.py`**: Streaming SHA-256 and MD5 checksum calculation (`64 KiB` blocks) for constant-RAM archive verification and file deduplication.

---

## 2. LogHub Dataset Management Module (`app/services/dataset_manager.py`)

### Responsibilities
1. **Official Manifest Discovery:** Queries the official `logpai/loghub` metadata and Zenodo Records API (`https://zenodo.org/api/records/8196385` via concept DOI `10.5281/zenodo.1144100`) and caches normalized dataset catalog entries in `data/metadata/loghub_manifest.json` + the `datasets` SQLite table.
2. **Pre-Download Checks:** Displays raw archive sizes, calculates remaining local disk space (`shutil.disk_usage`), and warns/blocks if free space is insufficient.
3. **Resilient Streaming Downloader:** Supports HTTP `Range` resumption (`Accept-Ranges: bytes`), progress callbacks persisted to DB, `skip_existing`, `small_first` sorting (e.g., `Proxifier` 2.42 MiB, `Linux` 2.25 MiB, `Zookeeper` 9.95 MiB before multi-GiB sets), single-dataset download, and retry on failed downloads.
4. **Integrity & Immutability:** Verifies downloaded files against Zenodo MD5/SHA-256 checksums before marking `completed`; preserves `data/raw/` strictly read-only and extracts exclusively into `data/extracted/`.
5. **Attribution Registry:** Embeds official LogHub license and citations (ISSRE 2023 + LogHub-2.0 ISSTA 2024).

---

## 3. Intelligent Log Parsing & Preprocessing Engine (`app/parsers/` & `app/services/log_ingestion.py`)

### Common Normalized Schema (`NormalizedLog`)
Every parser returns objects matching:
- `event_id` (UUID / deterministic hash)
- `timestamp` (UTC `datetime | None`)
- `source_dataset` (`str`)
- `source_file` (`str`)
- `hostname` (`str | None`)
- `ip_address` (`str | None`)
- `username` (`str | None`)
- `event_type` (`str | None`)
- `event_template` (`str | None` — parameterized template with `<*>` tokens)
- `severity` (`str | None`)
- `message` (`str`)
- `status` (`str | None`)
- `anomaly_score` (`float | None`)
- `is_anomaly` (`bool`, default `False`)

### Parser Registry (`app/parsers/registry.py`)
Auto-detects format from file extension + first N sample lines (header sniffing) and selects the specialized parser:
- **`OpenSSHParser`**: Parses syslog timestamp, host, PID, auth outcome (`Failed password`, `Accepted password/publickey`, `Invalid user`), source IP, port, and username.
- **`ApacheParser`**: Parses Apache error logs (`[timestamp] [severity] [client IP] message`) and combined access logs (IP, timestamp, HTTP method/path, status code, user-agent).
- **`LinuxParser`**: Parses `/var/log/messages` / syslog lines (timestamp, host, service/PID, message, optional `rhost` / `user` extraction).
- **`WindowsParser`**: Parses Windows CBS/Event log records (timestamp, level, component, message, event codes).
- **`HDFSParser`**: Parses HDFS DataNode/NameNode logs (`YYMMDD HHMMSS PID LEVEL class: message`), extracts `blk_<id>` templates, and joins optional `anomaly_label.csv` ground-truth labels where available.
- **`BGLParser`**: Parses Blue Gene/L supercomputer logs (alert label `-` vs alert tag, epoch/date, node ID, facility, severity, message).
- **`HadoopParser`**, **`SparkParser`**, **`ZookeeperParser`**, **`OpenStackParser`**: Dedicated regex + field extractors matching each LogHub schema.
- **`StructuredParser`**: Handles `.csv` and `.json`/JSONL files via configurable column/key alias mapping (`timestamp`/`time`/`date`, `ip`/`client_ip`/`src_ip`, `user`/`username`, `level`/`severity`, `msg`/`message`).
- **`GenericParser`**: Configurable regex + fallback heuristics extracting ISO/syslog timestamps, IPv4/IPv6 addresses, and severity keywords without inventing absent fields.

### Data Quality Audit (`log_ingestion.py`)
Streams files in chunks and generates a `quality_report_json` containing:
- `total_records`, `parsed_records`, `failed_records`, `duplicate_records`
- `missing_value_counts` per schema field
- `timestamp_coverage_pct`, `min_timestamp`, `max_timestamp`
- `extracted_fields_present` (list of non-null fields discovered in the file)

---

## 4. Exploratory Data Analysis Module (`app/services/eda_service.py`)

Computes dataset-aware statistics from `log_events` without assuming IP or username presence:
- Event frequency over time (hourly & daily buckets).
- Top `event_type` and `event_template` distributions.
- Severity (`INFO`, `WARN`, `ERROR`, `CRITICAL`) distribution.
- Conditional IP activity top-N (only computed and rendered when `ip_address` non-null count > 0).
- Conditional Username activity top-N (only computed when `username` non-null count > 0).
- Missing-value matrix across normalized columns.
- Cross-dataset summary comparisons and common N-gram event transitions.

---

## 5. Machine Learning Anomaly Detection Pipeline (`app/ml/`)

### Feature Engineering (`app/ml/features.py`)
Builds window-level and event-level features compatible with sparse logs:
- Rolling window event counts (`1m`, `5m`, `15m`)
- Time interval since previous event (`delta_seconds`)
- Template rarity / inverse document frequency (`template_freq`)
- Error/warning ratio in window
- Auth failure count & failure-to-success ratio (when auth events exist)
- Unique IP / username burst rate per window (0-safe masked when absent)
- Cyclical hour-of-day (`sin`/`cos`) + categorical encoding (`OneHotEncoder` on `event_type`, `severity`, `source_dataset`) + `StandardScaler`.

### Algorithms & Evaluation (`unsupervised.py`, `statistical.py`, `supervised.py`, `evaluator.py`, `trainer.py`)
1. **Isolation Forest** (`scikit-learn` `IsolationForest`, CPU `n_jobs=-1`)
2. **Local Outlier Factor** (`LocalOutlierFactor(novelty=True)` trained on baseline normal slice)
3. **Statistical Threshold Detector** (rolling Z-score / IQR on window frequency & inter-arrival gaps)
4. **Optional Supervised Classifier** (`RandomForestClassifier` / `LogisticRegression`) evaluated strictly on labeled datasets (`HDFS_v1`, `HDFS_v3`, `BGL`, `Thunderbird`) using train/val/test splits.

### 4-Tier Classification Output
- `normal_event`: Within baseline ML scores and no rule triggers.
- `statistical_anomaly`: Exceeds ML/statistical score threshold, no confirmed security rule or ground-truth label.
- `potential_security_activity`: Triggered by security heuristics + anomaly context (requires human investigation).
- `confirmed_dataset_anomaly`: Ground-truth labeled anomaly from an annotated LogHub benchmark dataset.

Models and fitted `ColumnTransformer` preprocessors are saved via `joblib` in `ml_models/` alongside JSON evaluation metrics (Precision, Recall, F1, ROC-AUC, PR-AUC, FPR, Confusion Matrix — clearly marking unsupervised datasets as score-only without fabricated accuracy).

---

## 6. Security Event & Correlation Engines (`security_analyzer.py`, `correlation_engine.py`)

- **Configurable Detection Rules:**
  1. Repeated authentication failures (`>= N` failures within `W` minutes from same IP/user)
  2. Failure-followed-by-success sequence (`>= N` failed logins followed by `Accepted` within `W` minutes)
  3. Access-denied / HTTP 401/403/404 burst
  4. High-frequency event / error burst
  5. Repeated service restarts / critical error cascades
  6. Unusual off-hours or sudden user/host volume shift
- **Correlation Engine:** Groups anomalous & rule-flagged events within configurable time window `delta_t` ONLY when at least one explicit shared anchor matches (`ip_address`, `username`, `hostname`, `source_file + block_id/session`, or sequential template rule). Stores explicit `correlation_reason` and per-event `grouping_signal` in `incidents` + `incident_events`.

---

## 7. LLM Integration & RAG Knowledge Assistant (`llm_analyzer.py`, `rag_service.py`, `chatbot_service.py`)

### `services/llm_analyzer.py`
Implements the 6 required functions:
1. `explain_log_event(event, context)`
2. `summarize_incident(incident, linked_events)`
3. `explain_anomaly(anomaly_result, event, features)`
4. `analyze_event_sequence(events)`
5. `recommend_investigation_steps(incident, rag_context)`
6. `answer_security_question(question, evidence_context, rag_context, history)`

Every response enforces a structured 6-section schema:
1. What happened?
2. What evidence was detected?
3. Why is it suspicious?
4. What is the possible impact?
5. What should the analyst investigate?
6. What additional information is required?

Also separates **Confirmed Facts**, **Possible Explanations**, and **Analyst Recommendations**, with automatic fallback to deterministic evidence synthesis when no external LLM key or local Ollama endpoint is active.

### `services/rag_service.py`
- Loads curated markdown/text references from `knowledge_base/` (OWASP Authentication/Logging cheat sheets, MITRE ATT&CK tactic/technique summaries, Linux/OpenSSH/Windows/Apache logging guides, NIST SP 800-61 incident response playbook).
- Cleans & splits text into overlapping chunks (`chunk_size=600`, `overlap=100`).
- Embeds using CPU-friendly `sentence-transformers/all-MiniLM-L6-v2` and stores vectors persistently in ChromaDB (`data/vector_store/`) with optional FAISS index export.
- Returns top-K passages with verified `source_title`, `source_url`, and `section` citations.

---

## 8. Report Generation Module (`app/services/report_service.py`)

Uses **ReportLab** (`SimpleDocTemplate`, `Paragraph`, `Table`, `Spacer`) to produce structured PDFs containing all 15 required report elements:
1. Application name & branding
2. Report ID & generation UTC timestamp
3. Dataset / file metadata
4. Executive analysis summary
5. Total events analyzed & quality summary
6. Anomaly statistics across algorithms
7. Detected potential incidents table
8. Incident risk/severity ratings
9. Chronological incident timeline
10. Supporting log evidence excerpts
11. AI-generated explanation (facts vs. hypotheses vs. steps)
12. Recommended human-review actions
13. ML model & feature metadata
14. Limitations, false-positive caveats & confidence notes
15. Official LogHub dataset attribution & references

Also exports filtered datasets, anomalies, and incidents to UTF-8 CSV files.

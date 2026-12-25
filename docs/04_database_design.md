# Database Design

**Database Engine:** SQLite 3 (default local deployment at `data/metadata/cyberlog.db`) with SQLAlchemy 2.0 ORM and optional MySQL (`mysql+pymysql://...`) support via `DATABASE_URL`.

---

## 1. Design Principles

1. **Normalized Schema:** Avoid duplicating multi-kilobyte raw logs across analysis tables; `anomaly_results` and `incident_events` reference `log_events.id` via foreign keys.
2. **Nullable Sparse Fields:** Since LogHub datasets differ (e.g., BGL contains node IDs without IP addresses or usernames, whereas OpenSSH contains IPs and usernames), `ip_address`, `username`, `hostname`, `severity`, and `status` are strictly nullable (`NULL`), never filled with synthetic values.
3. **Indexed High-Frequency Filters:** Composite and single-column indexes support fast Streamlit Log Explorer queries and correlation lookups by `timestamp`, `source_dataset`, `ip_address`, `username`, `event_type`, and `is_anomaly`.
4. **Deduplication Support:** `uploaded_files` stores a `file_sha256` hash to detect duplicate file uploads, and `log_events` tracks `record_hash` + `raw_line_number` to identify duplicate log entries during ingestion quality audits.

---

## 2. Entity-Relationship Diagram

```mermaid
erDiagram
    USERS ||--o{ UPLOADED_FILES : uploads
    USERS ||--o{ ANALYSIS_JOBS : triggers
    USERS ||--o{ CHAT_HISTORY : asks
    DATASETS ||--o{ LOG_EVENTS : contains
    DATASETS ||--o{ ANALYSIS_JOBS : analyzed_by
    DATASETS ||--o{ INCIDENTS : source_of
    DATASETS ||--o{ GENERATED_REPORTS : documented_in
    UPLOADED_FILES ||--o{ LOG_EVENTS : parsed_into
    UPLOADED_FILES ||--o{ ANALYSIS_JOBS : evaluated_by
    ANALYSIS_JOBS ||--o{ ANOMALY_RESULTS : produces
    LOG_EVENTS ||--o{ ANOMALY_RESULTS : scored_in
    INCIDENTS ||--o{ INCIDENT_EVENTS : groups
    LOG_EVENTS ||--o{ INCIDENT_EVENTS : linked_to
    INCIDENTS ||--o{ GENERATED_REPORTS : reported_in
    INCIDENTS ||--o{ CHAT_HISTORY : discussed_in

    DATASETS {
        int id PK
        string name UK
        string category
        string source_url
        bigint size_bytes
        string checksum_type
        string checksum_value
        boolean is_labeled
        string download_status
        string extraction_status
        string processing_status
        string raw_path
        string extracted_path
        string processed_path
        bigint total_lines
        datetime downloaded_at
    }

    UPLOADED_FILES {
        int id PK
        int user_id FK
        string original_filename
        string stored_path
        string file_format
        string file_sha256
        bigint file_size_bytes
        string parse_status
        int total_records
        int parsed_records
        int failed_records
        int duplicate_records
        json quality_report_json
        datetime uploaded_at
    }

    LOG_EVENTS {
        bigint id PK
        string event_id UK
        int dataset_id FK
        int uploaded_file_id FK
        datetime timestamp
        string source_dataset
        string source_file
        int raw_line_number
        string hostname
        string ip_address
        string username
        string event_type
        string event_template
        string severity
        text message
        string status
        float anomaly_score
        boolean is_anomaly
        string anomaly_category
        string ground_truth_label
        string record_hash
        datetime created_at
    }
```

---

## 3. Detailed Table Specifications (10 Tables)

### Table 1: `users` (Optional Analyst Accounts)
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | Integer | PK, AutoIncrement | Unique user identifier |
| `username` | String(64) | Unique, Not Null | Analyst login handle |
| `email` | String(128) | Unique, Nullable | Optional contact |
| `hashed_password` | String(255) | Not Null | Bcrypt/Argon2 password hash (never plaintext) |
| `role` | String(32) | Default `'analyst'` | `'analyst'` or `'admin'` |
| `is_active` | Boolean | Default `True` | Account active status |
| `created_at` | DateTime | Default `UTC now` | Creation timestamp |

*Note: When single-user local mode is enabled, nullable `user_id` allows frictionless local operation without mandatory sign-in.*

### Table 2: `datasets`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | Integer | PK | Dataset ID |
| `name` | String(64) | Unique, Not Null, Index | Official LogHub key (e.g., `HDFS_v1`, `OpenSSH`) |
| `category` | String(64) | Not Null | Distributed, Supercomputer, OS, Mobile, Server |
| `description` | Text | Not Null | Official description & license attribution |
| `source_url` | String(512) | Not Null | Official Zenodo / GitHub raw URL |
| `archive_filename` | String(128) | Nullable | e.g., `OpenSSH.tar.gz` |
| `size_bytes` | BigInteger | Nullable | Official byte size from Zenodo manifest |
| `checksum_type` | String(16) | Nullable | `md5` or `sha256` |
| `checksum_value` | String(128) | Nullable | Expected official checksum |
| `is_labeled` | Boolean | Default `False` | Whether dataset contains anomaly ground-truth labels |
| `download_status` | String(32) | Default `'not_downloaded'` | `not_downloaded`, `downloading`, `paused`, `completed`, `failed` |
| `extraction_status` | String(32) | Default `'pending'` | `pending`, `extracting`, `completed`, `failed` |
| `processing_status` | String(32) | Default `'pending'` | `pending`, `processing`, `completed`, `failed` |
| `bytes_downloaded` | BigInteger | Default `0` | Resume progress tracker |
| `raw_path` | String(512) | Nullable | Immutable path under `data/raw/` |
| `extracted_path` | String(512) | Nullable | Path under `data/extracted/` |
| `processed_path` | String(512) | Nullable | Path under `data/processed/` |
| `total_lines` | BigInteger | Nullable | Discovered or parsed line count |
| `error_message` | Text | Nullable | Last download/extraction failure reason |
| `created_at` | DateTime | Default `UTC now` | Manifest registration timestamp |
| `updated_at` | DateTime | OnUpdate `UTC now` | Last status update |

### Table 3: `uploaded_files`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | Integer | PK | Upload record ID |
| `user_id` | Integer | FK -> `users.id`, Nullable | Optional uploader |
| `original_filename` | String(255) | Not Null | Sanitized original file name |
| `stored_path` | String(512) | Not Null | Saved path under `data/raw/uploads/` |
| `file_format` | String(32) | Not Null | `log`, `txt`, `csv`, `json`, `zip`, `tar` |
| `detected_parser` | String(64) | Nullable | Matched parser name (e.g., `openssh`, `generic`) |
| `file_sha256` | String(64) | Index, Not Null | Duplicate upload check |
| `file_size_bytes` | BigInteger | Not Null | File size in bytes |
| `parse_status` | String(32) | Default `'uploaded'` | `uploaded`, `parsing`, `completed`, `failed` |
| `total_records` | Integer | Default `0` | Total lines inspected |
| `parsed_records` | Integer | Default `0` | Successfully parsed rows |
| `failed_records` | Integer | Default `0` | Unparseable/malformed rows |
| `duplicate_records` | Integer | Default `0` | Duplicate rows detected |
| `quality_report_json` | JSON | Nullable | Missing values, timestamp coverage, extracted fields |
| `uploaded_at` | DateTime | Default `UTC now` | Upload timestamp |

### Table 4: `log_events`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | BigInteger | PK | Surrogate integer key for fast joins |
| `event_id` | String(64) | Unique, Not Null | UUID / deterministic event identifier |
| `dataset_id` | Integer | FK -> `datasets.id`, Nullable, Index | Source LogHub dataset |
| `uploaded_file_id` | Integer | FK -> `uploaded_files.id`, Nullable, Index | Source uploaded file |
| `timestamp` | DateTime | Nullable, Index | Normalized UTC timestamp (null if absent in raw log) |
| `source_dataset` | String(64) | Not Null, Index | Dataset or `'custom_upload'` |
| `source_file` | String(255) | Not Null | Source filename inside dataset/upload |
| `raw_line_number` | Integer | Not Null | Original line number for traceability |
| `hostname` | String(128) | Nullable, Index | Extracted hostname |
| `ip_address` | String(45) | Nullable, Index | Extracted IPv4/IPv6 address |
| `username` | String(128) | Nullable, Index | Extracted username |
| `event_type` | String(64) | Nullable, Index | e.g., `auth_failure`, `http_error`, `block_op` |
| `event_template` | Text | Nullable | Extracted parameterized log template |
| `severity` | String(32) | Nullable, Index | `INFO`, `WARNING`, `ERROR`, `CRITICAL`, etc. |
| `message` | Text | Not Null | Normalized log message text |
| `status` | String(32) | Nullable | Operation status / HTTP code / outcome |
| `anomaly_score` | Float | Nullable | Latest composite or primary ML anomaly score |
| `is_anomaly` | Boolean | Default `False`, Index | Flagged anomaly state |
| `anomaly_category` | String(48) | Default `'normal_event'` | 4-tier classification label |
| `ground_truth_label` | String(32) | Nullable | Original dataset label where provided |
| `record_hash` | String(64) | Index | Hash of `(source_file, timestamp, message)` for dedup |
| `created_at` | DateTime | Default `UTC now` | Ingestion timestamp |

### Table 5: `analysis_jobs`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | Integer | PK | Job ID |
| `job_uuid` | String(64) | Unique, Not Null | Public async job identifier |
| `user_id` | Integer | FK -> `users.id`, Nullable | Triggering user |
| `dataset_id` | Integer | FK -> `datasets.id`, Nullable | Target dataset |
| `uploaded_file_id` | Integer | FK -> `uploaded_files.id`, Nullable | Target uploaded file |
| `job_type` | String(32) | Not Null | `download`, `parse`, `analysis`, `ml_train`, `correlate` |
| `status` | String(32) | Default `'queued'` | `queued`, `running`, `completed`, `failed` |
| `algorithm_used` | String(64) | Nullable | e.g., `isolation_forest`, `lof`, `ensemble` |
| `progress_pct` | Float | Default `0.0` | Progress `0.0`–`100.0` |
| `parameters_json` | JSON | Nullable | Thresholds, window size, sample limits |
| `summary_metrics_json` | JSON | Nullable | EDA + ML evaluation summary |
| `error_message` | Text | Nullable | Failure stack/message |
| `started_at` | DateTime | Nullable | Execution start |
| `completed_at` | DateTime | Nullable | Execution end |

### Table 6: `anomaly_results`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | BigInteger | PK | Result ID |
| `job_id` | Integer | FK -> `analysis_jobs.id`, Not Null, Index | Run reference |
| `log_event_id` | BigInteger | FK -> `log_events.id`, Not Null, Index | Linked normalized event |
| `algorithm` | String(48) | Not Null, Index | `isolation_forest`, `lof`, `statistical`, `supervised_rf`, `rule_engine` |
| `raw_score` | Float | Not Null | Model-native score |
| `normalized_score` | Float | Not Null | Scaled `[0.0, 1.0]` anomaly score |
| `is_anomaly` | Boolean | Not Null, Index | Binary model prediction |
| `anomaly_category` | String(48) | Not Null | `normal_event`, `statistical_anomaly`, `potential_security_activity`, `confirmed_dataset_anomaly` |
| `feature_contributions_json` | JSON | Nullable | Top contributing features / z-scores |
| `explanation` | Text | Nullable | Deterministic rule/feature reason |
| `detected_at` | DateTime | Default `UTC now` | Detection timestamp |

### Table 7: `incidents`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | Integer | PK | Internal ID |
| `incident_code` | String(32) | Unique, Not Null | Human-friendly ID (e.g., `INC-2026-0001`) |
| `dataset_id` | Integer | FK -> `datasets.id`, Nullable | Primary source dataset |
| `uploaded_file_id` | Integer | FK -> `uploaded_files.id`, Nullable | Primary uploaded file |
| `title` | String(255) | Not Null | Concise descriptive incident title |
| `description` | Text | Not Null | Evidence-backed summary |
| `risk_level` | String(16) | Not Null, Index | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `risk_score` | Float | Not Null | `0.0`–`100.0` composite score |
| `detection_method` | String(64) | Not Null | `rules+ml+correlation` |
| `correlation_reason` | Text | Not Null | Explicit reason events were grouped |
| `primary_ip` | String(45) | Nullable, Index | Correlated IP if applicable |
| `primary_username` | String(128) | Nullable, Index | Correlated username if applicable |
| `primary_hostname` | String(128) | Nullable | Correlated host if applicable |
| `event_count` | Integer | Not Null | Total grouped events |
| `window_start` | DateTime | Nullable | First event timestamp |
| `window_end` | DateTime | Nullable | Last event timestamp |
| `ai_explanation_json` | JSON | Nullable | Cached 6-part LLM/fallback explanation |
| `analyst_status` | String(32) | Default `'open_review'` | `open_review`, `investigating`, `false_positive`, `closed` |
| `created_at` | DateTime | Default `UTC now` | Creation time |

### Table 8: `incident_events`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | BigInteger | PK | Junction ID |
| `incident_id` | Integer | FK -> `incidents.id`, Not Null, Index | Parent incident |
| `log_event_id` | BigInteger | FK -> `log_events.id`, Not Null, Index | Member event |
| `sequence_order` | Integer | Not Null | Chronological order inside incident |
| `role_in_incident` | String(64) | Not Null | e.g., `trigger_failure`, `follow_up_success`, `anomalous_spike` |
| `grouping_signal` | String(128) | Not Null | e.g., `same_ip + 5m_window + auth_sequence` |

### Table 9: `chat_history`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | Integer | PK | Message ID |
| `session_id` | String(64) | Not Null, Index | Conversation session UUID |
| `user_id` | Integer | FK -> `users.id`, Nullable | Optional user |
| `dataset_id` | Integer | FK -> `datasets.id`, Nullable | Grounding dataset context |
| `uploaded_file_id` | Integer | FK -> `uploaded_files.id`, Nullable | Grounding uploaded file context |
| `incident_id` | Integer | FK -> `incidents.id`, Nullable | Grounding incident context |
| `role` | String(16) | Not Null | `user` or `assistant` |
| `message` | Text | NotNull | Chat utterance |
| `citations_json` | JSON | Nullable | Retrieved RAG document titles/URLs/snippets |
| `evidence_refs_json` | JSON | Nullable | Referenced DB event/incident IDs |
| `created_at` | DateTime | Default `UTC now` | Timestamp |

### Table 10: `generated_reports`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | Integer | PK | Surrogate ID |
| `report_id` | String(64) | Unique, Not Null | Public report ID (e.g., `RPT-20261223-A1B2`) |
| `report_type` | String(32) | Not Null | `incident`, `dataset_analysis`, `anomaly_detection`, `security_summary` |
| `export_format` | String(16) | Not Null | `pdf` or `csv` |
| `dataset_id` | Integer | FK -> `datasets.id`, Nullable | Target dataset |
| `uploaded_file_id` | Integer | FK -> `uploaded_files.id`, Nullable | Target uploaded file |
| `incident_id` | Integer | FK -> `incidents.id`, Nullable | Target incident |
| `file_path` | String(512) | Not Null | Output path under `reports/` |
| `file_size_bytes` | BigInteger | Not Null | Output file size |
| `summary_notes` | Text | Nullable | Scope & model/limitation note |
| `generated_at` | DateTime | Default `UTC now` | Generation timestamp |

---

## 4. Indexing & Migration Strategy

- **Composite Indexes on `log_events`:**
  - `idx_log_dataset_ts (dataset_id, timestamp)`
  - `idx_log_upload_ts (uploaded_file_id, timestamp)`
  - `idx_log_ip_ts (ip_address, timestamp)`
  - `idx_log_user_ts (username, timestamp)`
  - `idx_log_anomaly (is_anomaly, anomaly_category)`
- **SQLite Optimization:** Enable `PRAGMA journal_mode=WAL;` and `PRAGMA foreign_keys=ON;` on connection initialization for concurrent Streamlit reads during FastAPI background writes.
- **Migrations:** Managed via `scripts/init_db.py` (idempotent `Base.metadata.create_all` + version table check) and optional Alembic migration scripts for MySQL deployments.

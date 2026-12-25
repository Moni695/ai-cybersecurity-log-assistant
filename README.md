# AI Cybersecurity Log Analysis Assistant

An end-to-end, defensive **AI Cybersecurity Log Analysis Assistant** (MCA Final-Year Project) combining **LogHub** benchmark datasets, multi-format log parsing, Exploratory Data Analysis (EDA), **Scikit-learn** anomaly detection, security heuristics, multi-signal event correlation, **RAG** (Sentence Transformers + ChromaDB/FAISS with TF-IDF fallback), **LLM** explanations (with deterministic offline fallback), **FastAPI**, **SQLite/SQLAlchemy**, **ReportLab PDF reporting**, and a dark SOC-themed **8-page Streamlit dashboard**.

---

## Key Capabilities

1. **Official LogHub Dataset Manager (`app/services/dataset_manager.py`):**
   - Catalogs all 19 official LogHub datasets (`HDFS_v1/v2/v3`, `Hadoop`, `Spark`, `Zookeeper`, `OpenStack`, `BGL`, `HPC`, `Thunderbird`, `Windows`, `Linux`, `Mac`, `Android_v1/v2`, `HealthApp`, `Apache`, `OpenSSH`, `Proxifier`).
   - Resolves live sizes, checksums, and download links via the Zenodo Records API (`10.5281/zenodo.1144100` / `zenodo.org/api/records/8196385`) and supports 2k GitHub samples for lightweight laptop workflows.
   - HTTP `Range` resume, disk-space pre-checks, MD5/SHA-256 verification, immutable `data/raw/`, and ZipSlip-safe archive extraction.
2. **Modular Parser Registry (`app/parsers/`):**
   - Auto-detects `.txt`, `.log`, `.csv`, `.json`, `.jsonl`, and supported archives.
   - Includes dedicated parsers for `OpenSSH`, `Apache`, `Linux`, `Windows`, `HDFS`, `BGL`, `Hadoop`, `Spark`, `Zookeeper`, `OpenStack`, `StructuredCSV`, `StructuredJSON`, and configurable `GenericParser`.
   - Normalizes into a 14-field schema with nullable fields (never fabricating absent IPs or usernames) and generates data-quality reports.
3. **EDA & CPU-Friendly ML Pipeline (`app/services/eda_service.py`, `app/ml/`):**
   - Compares **Isolation Forest**, **Local Outlier Factor** (`novelty=True`), **Statistical Thresholding**, and optional **Supervised Random Forest** (on labeled LogHub datasets such as `BGL` / `HDFS`).
   - Distinguishes `normal_event`, `statistical_anomaly`, `potential_security_activity`, and `confirmed_dataset_anomaly`.
4. **Security Rules & Event Correlation (`app/services/security_analyzer.py`, `app/services/correlation_engine.py`):**
   - Detects repeated auth failures, failure-then-success sequences, access-denied bursts, multi-user probing, and error cascades.
   - Groups related events within configurable time windows only when explicit entity anchors match (`ip_address`, `username`, `hostname`, or shared template anomaly).
5. **LLM Analyzer, RAG Knowledge Base & AI Chatbot (`app/services/llm_analyzer.py`, `rag_service.py`, `chatbot_service.py`):**
   - Configurable OpenAI / Gemini / Ollama integration with prompt-injection fencing (`<untrusted_log_data>`) and **Deterministic Offline Fallback Mode** when no API key is set.
   - Curated `knowledge_base/` (MITRE ATT&CK, OWASP, NIST SP 800-61, OpenSSH/Linux/Windows/Apache security guides) indexed via ChromaDB / FAISS (with TF-IDF fallback).
6. **FastAPI Backend & 8-Page Streamlit Dashboard & ReportLab Reports:**
   - Complete REST API documented at `http://127.0.0.1:8000/docs`.
   - 8 SOC pages (`Dashboard`, `Dataset Manager`, `Log Explorer`, `Anomaly Detection`, `Incident Investigation`, `AI Security Assistant`, `Reports`, `Settings`).
   - Export 15-section PDF incident/analysis reports and CSV exports.

---

## Windows Installation & Startup Guide (Python 3.12, CPU-Only)

Open **Command Prompt (`cmd.exe`)** in the project directory:

```bat
cd /d c:\Users\moni\Downloads\manu

:: 1. Create and activate Python virtual environment
python -m venv .venv
.venv\Scripts\activate.bat

:: 2. Upgrade pip and install dependencies
python -m pip install --upgrade pip setuptools wheel
pip install -r requirements.txt

:: 3. Configure environment variables (optional LLM API keys)
copy .env.example .env

:: 4. Initialize SQLite database & seed LogHub manifest
python scripts\init_db.py

:: 5. Download lightweight official LogHub 2k samples (no multi-GB download required)
python scripts\download_samples.py --datasets OpenSSH Apache Linux Proxifier BGL

:: 6. Train & save initial ML anomaly detection models
python scripts\train_models.py --dataset OpenSSH --max-lines 2000

:: 7. Build RAG cybersecurity knowledge index
python scripts\build_rag_index.py

:: 8. Run Pytest verification suite
pytest -v

:: 9. Start FastAPI backend (Terminal 1) and Streamlit UI (Terminal 2)
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
streamlit run frontend\app.py --server.port 8501
```

Or use the convenience launcher after setup:
```bat
scripts\start_windows.bat
```

- **Streamlit SOC Dashboard:** `http://localhost:8501`
- **FastAPI Swagger Docs:** `http://127.0.0.1:8000/docs`

---

## Docker Deployment (Optional)

```bat
copy .env.example .env
docker compose up --build
```

---

## Official LogHub Dataset Attribution & Citations

This project uses datasets from the official **LogHub** repository (`https://github.com/logpai/loghub`, Zenodo DOI `https://zenodo.org/doi/10.5281/zenodo.1144100`) strictly for academic and defensive research purposes:

- **LogHub (ISSRE 2023):** Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. *"Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics."* IEEE International Symposium on Software Reliability Engineering (ISSRE), 2023.
- **LogHub-2.0 (ISSTA 2024):** Zhihan Jiang, Jinyang Liu, Junjie Huang, Yichen Li, Yintong Huo, Jiazhen Gu, Zhuangbin Chen, Jieming Zhu, Michael R. Lyu. *"A Large-scale Evaluation for Log Parsing Techniques: How Far are We?"* ACM SIGSOFT International Symposium on Software Testing and Analysis (ISSTA), 2024.

---

## Defensive Security Notice

This application is built strictly for **defensive cybersecurity analytics and authorized log investigation**. It does not execute automated IP blocking, account lockouts, or firewall changes; all findings and AI recommendations require human analyst review.

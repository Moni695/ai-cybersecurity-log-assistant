"""Page 8: Application Settings, Safe Provider Status & Attribution."""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import streamlit as st

from frontend.api_client import APIClient
from frontend.components.theme import apply_soc_theme
from frontend.components.widgets import render_sidebar_status

st.set_page_config(page_title="Settings", page_icon="⚙️", layout="wide")
client = APIClient()
render_sidebar_status(client)
apply_soc_theme(
    "System Settings & Configuration",
    "Read-only view of environment configuration, thresholds, storage paths, and citations (secrets never exposed)",
    status_badge="Secure Config",
    icon="⚙️",
)

try:
    info = client.settings_info()
    cfg = info.get("settings", {})
    storage = info.get("storage", {})
    counts = info.get("counts", {})
    attribution = info.get("attribution", {})
except Exception as exc:
    st.error(f"Could not fetch settings info: {exc}")
    st.stop()

col1, col2 = st.columns(2)

with col1:
    st.subheader("LLM & RAG Configuration")
    st.write(f"**Configured Provider:** `{cfg.get('llm_configured_provider')}`")
    st.write(f"**Active Runtime Mode:** `{cfg.get('llm_active_mode')}`")
    st.write(f"**OpenAI API Key Present:** `{cfg.get('openai_key_configured')}` (Model: `{cfg.get('openai_model')}`)")
    st.write(f"**Gemini API Key Present:** `{cfg.get('gemini_key_configured')}` (Model: `{cfg.get('gemini_model')}`)")
    st.write(f"**Ollama Local Endpoint Model:** `{cfg.get('ollama_model')}`")
    st.write(f"**RAG Vector Backend:** `{cfg.get('vector_backend')}` | Embedding: `{cfg.get('embedding_model')}`")

    with st.expander("🔑 How to Configure API Keys Safely (.env)"):
        st.markdown(
            """
            1. Copy `.env.example` to `.env` in the project root.
            2. Set `OPENAI_API_KEY=...` or `GEMINI_API_KEY=...`, or start Ollama locally (`LLM_PROVIDER=ollama`).
            3. Restart FastAPI (`uvicorn app.main:app --reload`).
            4. Never paste API keys into Streamlit UI inputs or commit `.env` to Git.
            5. If no key is provided, the system automatically runs in **Deterministic Offline Fallback Mode**.
            """
        )

with col2:
    st.subheader("Detection Thresholds & Limits")
    st.write(f"**Max Upload Size:** `{cfg.get('max_upload_mb')} MB`")
    st.write(f"**Max Archive Extract Limit:** `{cfg.get('max_extract_mb')} MB`")
    st.write(f"**Ingest Stream Chunk Size:** `{cfg.get('ingest_chunk_size')} lines`")
    st.write(f"**Default Correlation Window:** `{cfg.get('default_correlation_window_minutes')} min`")
    st.write(f"**Default ML Contamination:** `{cfg.get('default_contamination')}`")

    st.subheader("Database & Storage Paths")
    st.json(cfg.get("storage_paths", {}))
    st.caption(
        f"DB Counts — Datasets: {counts.get('datasets', 0)} | "
        f"Log Events: {counts.get('log_events', 0)} | "
        f"Incidents: {counts.get('incidents', 0)}"
    )
    st.caption(
        f"Free Disk Space: {storage.get('disk_free_bytes', 0) / (1024**3):.2f} GiB"
    )

st.markdown("---")
st.subheader("Official Dataset Attribution & License")
st.write(attribution.get("license_notice", ""))
for cite in attribution.get("citations", []):
    st.markdown(f"- {cite}")
st.markdown(f"- Official GitHub: {attribution.get('repository_url', '')}")
st.markdown(f"- Zenodo Persistent DOI: {attribution.get('zenodo_doi', '')}")

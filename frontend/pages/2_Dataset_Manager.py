"""Page 2: Official LogHub Dataset Manager (download, resume, extract, storage, parse)."""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient
from frontend.components.theme import apply_soc_theme
from frontend.components.widgets import render_sidebar_status

st.set_page_config(page_title="Dataset Manager", page_icon="📦", layout="wide")
client = APIClient()
render_sidebar_status(client)
apply_soc_theme(
    "LogHub Dataset Manager",
    "Official logpai/loghub & Zenodo (10.5281/zenodo.1144100) Acquisition, Verification & Storage",
    status_badge="Catalog Ready",
    icon="📦",
)

try:
    data = client.list_datasets()
except Exception as exc:
    st.error(f"Could not load datasets: {exc}")
    st.stop()

datasets = data.get("datasets", [])
storage = data.get("storage", {})
attribution = data.get("attribution", {})

# Storage KPIs
s1, s2, s3, s4 = st.columns(4)
s1.metric("Raw Archives", f"{storage.get('raw_bytes', 0) / (1024**2):.2f} MiB")
s2.metric("Extracted Files", f"{storage.get('extracted_bytes', 0) / (1024**2):.2f} MiB")
s3.metric("Processed CSVs", f"{storage.get('processed_bytes', 0) / (1024**2):.2f} MiB")
s4.metric("Disk Free Space", f"{storage.get('disk_free_bytes', 0) / (1024**3):.2f} GiB")

col_refresh, col_status = st.columns([1, 3])
with col_refresh:
    if st.button("🔄 Refresh Zenodo Manifest"):
        try:
            res = client.refresh_datasets()
            st.success(f"Manifest refresh: {res}")
            st.rerun()
        except Exception as exc:
            st.error(str(exc))

st.subheader("Official LogHub Collection (19 Datasets)")
df_ds = pd.DataFrame(datasets)
if not df_ds.empty:
    display_df = df_ds[
        [
            "id",
            "name",
            "category",
            "is_labeled",
            "size_bytes",
            "download_status",
            "extraction_status",
            "processing_status",
            "total_lines",
            "description",
        ]
    ].copy()
    display_df["size_mib"] = display_df["size_bytes"].apply(
        lambda b: f"{b / (1024**2):.2f}" if pd.notna(b) and b else "Dynamic"
    )
    st.dataframe(
        display_df.drop(columns=["size_bytes"]),
        use_container_width=True,
        hide_index=True,
    )

st.markdown("---")
st.subheader("Download & Extract Controls")

c_left, c_right = st.columns(2)
with c_left:
    dl_mode = st.radio(
        "Download Mode",
        ["sample", "full"],
        format_func=lambda m: (
            "Lightweight 2k Sample Logs (GitHub raw — ideal for quick laptop demo)"
            if m == "sample"
            else "Full Official Archives (Zenodo — verify free disk space first!)"
        ),
    )
    selected_names = st.multiselect(
        "Select Specific Datasets",
        [d["name"] for d in datasets],
        default=["OpenSSH", "Apache", "Linux"],
    )

with c_right:
    small_first = st.checkbox("Download small datasets first", value=True)
    skip_existing = st.checkbox("Skip already downloaded datasets", value=True)
    b1, b2, b3 = st.columns(3)
    if b1.button("⬇️ Download Selected", type="primary"):
        try:
            job = client.download_datasets(
                {
                    "datasets": selected_names,
                    "download_all": False,
                    "small_first": small_first,
                    "skip_existing": skip_existing,
                    "mode": dl_mode,
                }
            )
            st.session_state["last_dl_job"] = job["job_uuid"]
            st.success(f"Download job started: `{job['job_uuid']}`")
        except Exception as exc:
            st.error(str(exc))

    if b2.button("⬇️ Download All"):
        try:
            job = client.download_datasets(
                {
                    "download_all": True,
                    "small_first": small_first,
                    "skip_existing": skip_existing,
                    "mode": dl_mode,
                }
            )
            st.session_state["last_dl_job"] = job["job_uuid"]
            st.success(f"Bulk download job started: `{job['job_uuid']}`")
        except Exception as exc:
            st.error(str(exc))

    if b3.button("🔁 Retry Failed"):
        try:
            job = client.download_datasets(
                {"retry_failed": True, "mode": dl_mode, "skip_existing": False}
            )
            st.session_state["last_dl_job"] = job["job_uuid"]
            st.info(f"Retry job started: `{job['job_uuid']}`")
        except Exception as exc:
            st.error(str(exc))

if st.button("📊 Check Download Progress"):
    try:
        st_res = client.download_status(st.session_state.get("last_dl_job"))
        job_info = st_res.get("job")
        if job_info:
            st.progress(min(1.0, float(job_info.get("progress_pct", 0)) / 100.0))
            st.json(job_info)
        else:
            st.info("No download jobs recorded yet.")
    except Exception as exc:
        st.error(str(exc))

st.markdown("---")
st.subheader("Parse Downloaded Dataset into Normalized Database")
downloaded_ds = [d for d in datasets if d["download_status"] == "completed"]
if downloaded_ds:
    p_col1, p_col2, p_col3 = st.columns([2, 1, 1])
    ds_to_parse = p_col1.selectbox(
        "Select Downloaded Dataset",
        [f"{d['id']}: {d['name']}" for d in downloaded_ds],
    )
    max_lines = p_col2.number_input("Max Lines to Parse", min_value=100, max_value=200000, value=10000, step=1000)
    if p_col3.button("⚙️ Parse Dataset", type="primary"):
        ds_id = int(ds_to_parse.split(":", 1)[0])
        try:
            with st.spinner("Parsing and normalizing logs into SQLite..."):
                res = client.parse_logs({"dataset_id": ds_id, "max_lines": int(max_lines)})
            st.success("Dataset parsed successfully!")
            st.json(res.get("quality_report"))
        except Exception as exc:
            st.error(str(exc))
else:
    st.info("Download at least one sample or full LogHub dataset above to parse it.")

with st.expander("📜 Official LogHub License & Academic Citations"):
    st.write(attribution.get("license_notice", ""))
    for cite in attribution.get("citations", []):
        st.markdown(f"- {cite}")
    st.markdown(f"- GitHub: {attribution.get('repository_url', '')}")
    st.markdown(f"- Zenodo DOI: {attribution.get('zenodo_doi', '')}")

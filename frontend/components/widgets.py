"""Reusable compact collapsible sidebar navigation, backend health, and scope selector."""

from typing import Any

import streamlit as st

from frontend.api_client import APIClient
from frontend.components.theme import _clean_html


NAV_PAGES = [
    ("app.py", "Overview Hub", "🏠"),
    ("pages/1_Dashboard.py", "SOC Dashboard", "📊"),
    ("pages/2_Dataset_Manager.py", "Dataset Manager", "📦"),
    ("pages/3_Log_Explorer.py", "Log Explorer", "🔍"),
    ("pages/4_Anomaly_Detection.py", "Anomaly Detection", "🧠"),
    ("pages/5_Incident_Investigation.py", "Incidents", "🚨"),
    ("pages/6_AI_Security_Assistant.py", "AI Assistant", "💬"),
    ("pages/7_Reports.py", "Reports", "📄"),
    ("pages/8_Settings.py", "Settings", "⚙️"),
]


def render_sidebar_status(client: APIClient) -> dict[str, Any] | None:
    """Render compact icon-based collapsible sidebar navigation and backend status."""
    with st.sidebar:
        st.markdown(
            _clean_html(
                """
                <div style="display:flex;align-items:center;gap:9px;padding:4px 4px 10px 4px;border-bottom:1px solid #1e293b;margin-bottom:10px;">
                    <span style="font-size:1.25rem;">🛡️</span>
                    <div>
                        <div style="font-weight:700;font-size:0.95rem;color:#f8fafc;">CyberLog SOC</div>
                        <div style="font-size:0.72rem;color:#64748b;">AI Log Analytics</div>
                    </div>
                </div>
                """
            ),
            unsafe_allow_html=True,
        )

        for page_path, label, icon in NAV_PAGES:
            st.page_link(page_path, label=label, icon=icon, use_container_width=True)

        st.markdown("<hr style='border-color:#1e293b;margin:10px 0;'>", unsafe_allow_html=True)

        try:
            health = client.health()
            st.markdown(
                _clean_html(
                    f"""
                    <div style="background:#0c1322;border:1px solid #1e293b;border-radius:10px;padding:10px;font-size:0.76rem;">
                        <div style="color:#10b981;font-weight:700;margin-bottom:4px;">● API Online</div>
                        <div style="color:#94a3b8;">DB: <code>{'OK' if health.get('database_connected') else 'ERR'}</code></div>
                        <div style="color:#94a3b8;">LLM: <code>{health.get('llm_mode')}</code></div>
                        <div style="color:#94a3b8;">RAG: <code>{health.get('rag_backend')}</code></div>
                    </div>
                    """
                ),
                unsafe_allow_html=True,
            )
            return health
        except Exception as exc:
            st.error("API Offline")
            st.caption(str(exc))
            if st.button("🔄 Retry API", use_container_width=True):
                st.rerun()
            st.caption("Local start: `python scripts\\run_all.py`")
            return None


def select_analysis_scope(
    client: APIClient, key_prefix: str = "scope"
) -> tuple[int | None, int | None, str]:
    """Provide consistent scope selector (All / LogHub Dataset / Uploaded File)."""
    try:
        ds_list = client.list_datasets().get("datasets", [])
        up_list = client.list_uploads().get("uploads", [])
    except Exception:
        return None, None, "All Data"

    options: list[tuple[str, int | None, int | None]] = [("All Ingested Logs", None, None)]
    for d in ds_list:
        if (d.get("total_lines") or 0) > 0 or d.get("download_status") == "completed":
            options.append((f"Dataset: {d['name']}", d["id"], None))
    for u in up_list:
        options.append(
            (f"Upload #{u['id']}: {u['original_filename']}", None, u["id"])
        )

    labels = [o[0] for o in options]
    chosen_label = st.selectbox(
        "Target Data Scope", labels, key=f"{key_prefix}_select_scope"
    )
    for lbl, did, uid in options:
        if lbl == chosen_label:
            return did, uid, lbl
    return None, None, "All Data"

"""Page 4: Machine Learning Anomaly Detection, Model Evaluation & False-Positive Triage."""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient
from frontend.components.theme import (
    apply_soc_theme,
    render_bar_chart,
    render_histogram_chart,
)
from frontend.components.widgets import render_sidebar_status, select_analysis_scope

st.set_page_config(page_title="Anomaly Detection", page_icon="🧠", layout="wide")
client = APIClient()
render_sidebar_status(client)
apply_soc_theme(
    "ML Anomaly Detection & Evaluation",
    "Compare Isolation Forest, LOF, Statistical Thresholds, and Supervised Classifiers (CPU-ready)",
    status_badge="ML Pipeline",
    icon="🧠",
)

with st.expander("ℹ️ Understanding the 4 Anomaly Classifications", expanded=False):
    st.markdown(
        """
        - **`normal_event`**: Behavior consistent with learned baseline activity.
        - **`statistical_anomaly`**: Outlier detected by ML or Z-score thresholding without confirmed security semantics. **Not automatically a cyberattack.**
        - **`potential_security_activity`**: Event supported by defensive security heuristics (e.g., auth failure bursts, access-denied spikes). Requires analyst triage.
        - **`confirmed_dataset_anomaly`**: Record carrying an explicit ground-truth anomaly tag from a labeled LogHub dataset (e.g., BGL / HDFS).
        """
    )

dataset_id, uploaded_file_id, scope_label = select_analysis_scope(client, "anom")

st.subheader("Run ML Detection Pipeline")
c1, c2, c3, c4 = st.columns(4)
algorithm = c1.selectbox(
    "Primary Scoring Algorithm",
    ["isolation_forest", "lof", "statistical", "supervised_rf"],
)
contamination = c2.slider("Contamination / Sensitivity", 0.01, 0.25, 0.05, 0.01)
retrain = c3.checkbox("Retrain & Save Models", value=True)
auto_correlate = c4.checkbox("Auto-Correlate Incidents", value=True)

if st.button("⚡ Run ML & Security Analysis", type="primary"):
    try:
        with st.spinner(f"Training/evaluating models on {scope_label}..."):
            run_res = client.run_analysis(
                {
                    "dataset_id": dataset_id,
                    "uploaded_file_id": uploaded_file_id,
                    "algorithm": algorithm,
                    "contamination": float(contamination),
                    "retrain": retrain,
                    "run_correlation": auto_correlate,
                    "correlation_window_minutes": 10,
                }
            )
        st.success(
            f"Analyzed {run_res['total_events_analyzed']} events! "
            f"Security findings: {run_res['security_findings_count']} | "
            f"Incidents created: {len(run_res.get('incidents_created', []))}"
        )
    except Exception as exc:
        st.error(f"Analysis failed: {exc}")

st.markdown("---")
try:
    res = client.get_analysis_results(dataset_id=dataset_id, uploaded_file_id=uploaded_file_id)
    latest = res.get("latest_job")
    if latest and latest.get("summary"):
        summ = latest["summary"]
        comp = summ.get("model_comparison", {})
        if comp:
            st.subheader("Model Comparison & Evaluation")
            comp_rows = []
            for algo_name, metrics in comp.items():
                comp_rows.append(
                    {
                        "Algorithm": algo_name,
                        "Mode": metrics.get("evaluation_mode"),
                        "Samples": metrics.get("total_samples"),
                        "Flagged": metrics.get("flagged_anomalies"),
                        "Rate (%)": metrics.get("anomaly_rate_pct"),
                        "Precision": metrics.get("precision"),
                        "Recall": metrics.get("recall"),
                        "F1": metrics.get("f1_score"),
                        "ROC-AUC": metrics.get("roc_auc"),
                        "FPR": metrics.get("false_positive_rate"),
                    }
                )
            st.dataframe(pd.DataFrame(comp_rows), use_container_width=True, hide_index=True)

        feat_imp = summ.get("feature_importance", {})
        if feat_imp:
            df_imp = pd.DataFrame(
                [{"Feature": k, "Importance / Deviation": v} for k, v in feat_imp.items()]
            )
            render_bar_chart(
                df_imp,
                x="Importance / Deviation",
                y="Feature",
                title="Top Contributing Features",
                horizontal=True,
                color_hex="#10b981",
            )

    st.subheader("Detected Anomalies & False-Positive Investigation")
    f1, f2 = st.columns(2)
    cat_filter = f1.selectbox(
        "Filter by Anomaly Category",
        [
            "All",
            "potential_security_activity",
            "statistical_anomaly",
            "confirmed_dataset_anomaly",
        ],
    )
    min_score = f2.slider("Minimum Normalized Score", 0.0, 1.0, 0.0, 0.05)

    anom_resp = client.list_anomalies(
        {
            "dataset_id": dataset_id,
            "uploaded_file_id": uploaded_file_id,
            "category": cat_filter,
            "min_score": min_score,
            "page_size": 100,
        }
    )
    anom_list = anom_resp.get("anomalies", [])
    if anom_list:
        df_anom = pd.DataFrame(
            [
                {
                    "log_event_id": a["log_event_id"],
                    "timestamp": a["event"]["timestamp"],
                    "algorithm": a["algorithm"],
                    "score": a["normalized_score"],
                    "category": a["anomaly_category"],
                    "ip": a["event"]["ip_address"],
                    "user": a["event"]["username"],
                    "explanation": a["explanation"],
                    "message": a["event"]["message"][:120],
                }
                for a in anom_list
            ]
        )
        render_histogram_chart(
            df_anom, x="score", color_col="category", title="Anomaly Score Distribution"
        )
        st.dataframe(df_anom, use_container_width=True, hide_index=True)

        sel_ev_id = st.selectbox(
            "Inspect Anomaly with AI Assistant (False-Positive Triage)",
            [a["log_event_id"] for a in anom_list[:25]],
        )
        if st.button("🤖 Explain Selected Anomaly"):
            with st.spinner("Generating grounded explanation..."):
                exp = client.ai_explain({"target_type": "anomaly", "log_event_id": sel_ev_id})
            st.json(exp)
    else:
        st.info("No anomalies flagged yet for this scope. Click 'Run ML & Security Analysis' above.")
except Exception as exc:
    st.error(f"Error loading anomaly analysis: {exc}")

"""Page 6: AI Security Assistant Chatbot grounded in analyzed log evidence & RAG."""

import sys
import uuid
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import streamlit as st

from frontend.api_client import APIClient
from frontend.components.theme import apply_soc_theme
from frontend.components.widgets import render_sidebar_status, select_analysis_scope

st.set_page_config(page_title="AI Security Assistant", page_icon="💬", layout="wide")
client = APIClient()
render_sidebar_status(client)
apply_soc_theme(
    "AI Security Assistant (Log Analysis + RAG)",
    "Ask questions about analyzed LogHub/uploaded logs or cybersecurity concepts with cited references",
    status_badge="RAG Grounded",
    icon="💬",
)

if "chat_session_id" not in st.session_state:
    st.session_state["chat_session_id"] = str(uuid.uuid4())
if "chat_messages" not in st.session_state:
    st.session_state["chat_messages"] = []

c_scope, c_rag, c_reset = st.columns([3, 1, 1])
with c_scope:
    dataset_id, uploaded_file_id, _ = select_analysis_scope(client, "chat")
use_rag = c_rag.checkbox("Enable RAG Citations", value=True)
if c_reset.button("🗑️ New Chat Session"):
    st.session_state["chat_session_id"] = str(uuid.uuid4())
    st.session_state["chat_messages"] = []
    st.rerun()

st.markdown("**Quick Prompts:**")
q_cols = st.columns(4)
quick_prompts = [
    "Analyze my current log data and show suspicious activities.",
    "Which IP addresses generated the most events?",
    "What does repeated SSH authentication failure indicate?",
    "What is the meaning of an Apache 403 error and what is an anomaly score?",
]
clicked_prompt = None
for idx, qp in enumerate(quick_prompts):
    if q_cols[idx].button(qp[:42] + "...", key=f"qp_{idx}"):
        clicked_prompt = qp

for msg in st.session_state["chat_messages"]:
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])
        if msg.get("citations"):
            with st.expander("📚 Source Citations"):
                for cite in msg["citations"]:
                    st.markdown(
                        f"- **{cite.get('source_title')}** ({cite.get('section')}) — {cite.get('source_url')}"
                    )

user_input = st.chat_input("Ask about analyzed logs, incidents, anomaly scores, or MITRE/OWASP concepts...")
active_question = clicked_prompt or user_input

if active_question:
    st.session_state["chat_messages"].append({"role": "user", "content": active_question})
    with st.chat_message("user"):
        st.markdown(active_question)

    with st.chat_message("assistant"):
        with st.spinner("Querying database evidence & RAG knowledge base..."):
            try:
                reply = client.ai_chat(
                    {
                        "question": active_question,
                        "session_id": st.session_state["chat_session_id"],
                        "dataset_id": dataset_id,
                        "uploaded_file_id": uploaded_file_id,
                        "use_rag": use_rag,
                    }
                )
                ans = reply["answer"]
                cites = reply.get("citations", [])
                st.markdown(ans)
                st.caption(
                    f"Mode: `{reply.get('mode')}` | Grounded Events: `{reply.get('evidence_summary', {}).get('total_events', 0)}`"
                )
                if cites:
                    with st.expander("📚 Source Citations"):
                        for cite in cites:
                            st.markdown(
                                f"- **{cite.get('source_title')}** ({cite.get('section')}) — {cite.get('source_url')}"
                            )
                st.session_state["chat_messages"].append(
                    {"role": "assistant", "content": ans, "citations": cites}
                )
            except Exception as exc:
                st.error(f"Chatbot request failed: {exc}")

"""Modern Dark SOC Theme, KPI Sparkline Cards, Progress Lists, and Plotly/Altair Charts."""

from html import escape
from typing import Any

import pandas as pd
import streamlit as st

try:
    import plotly.express as px
    import plotly.graph_objects as go

    _HAS_PLOTLY = True
except ImportError:
    px = None
    go = None
    _HAS_PLOTLY = False

import altair as alt


SOC_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    }

    .stApp {
        background: radial-gradient(circle at 15% 0%, #0f172a 0%, #070b14 55%, #050811 100%);
        color: #e2e8f0;
    }

    .block-container {
        padding-top: 1.25rem !important;
        padding-bottom: 2.5rem !important;
        padding-left: 1.75rem !important;
        padding-right: 1.75rem !important;
        max-width: 1480px;
    }

    /* Compact collapsible sidebar */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0a101f 0%, #070b14 100%);
        border-right: 1px solid #1e293b;
        min-width: 220px;
    }
    section[data-testid="stSidebar"] .block-container {
        padding: 1rem 0.75rem !important;
    }
    section[data-testid="stSidebar"] a[data-testid="stPageLink-NavLink"] {
        border-radius: 8px;
        padding: 0.42rem 0.65rem;
        margin-bottom: 2px;
        border: 1px solid transparent;
        transition: all 0.15s ease;
    }
    section[data-testid="stSidebar"] a[data-testid="stPageLink-NavLink"]:hover {
        background-color: #131c31;
        border-color: #1e293b;
    }

    /* Top SOC Header */
    .soc-topbar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 12px;
        background: rgba(12, 19, 34, 0.85);
        border: 1px solid #1e293b;
        border-radius: 14px;
        padding: 14px 20px;
        margin-bottom: 18px;
        backdrop-filter: blur(8px);
    }
    .soc-topbar-title {
        display: flex;
        align-items: center;
        gap: 12px;
    }
    .soc-logo-badge {
        width: 38px;
        height: 38px;
        border-radius: 10px;
        background: linear-gradient(135deg, #2563eb 0%, #0ea5e9 100%);
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 1.15rem;
        box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35);
    }
    .soc-title-text h2 {
        margin: 0;
        font-size: 1.28rem;
        font-weight: 700;
        color: #f8fafc;
        letter-spacing: -0.01em;
    }
    .soc-title-text p {
        margin: 2px 0 0 0;
        font-size: 0.82rem;
        color: #94a3b8;
    }
    .soc-pill-live {
        display: inline-flex;
        align-items: center;
        gap: 7px;
        padding: 5px 12px;
        border-radius: 999px;
        background: #0f172a;
        border: 1px solid #1e293b;
        font-size: 0.78rem;
        font-weight: 600;
        color: #cbd5e1;
    }
    .soc-dot-green {
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: #10b981;
        box-shadow: 0 0 8px #10b981;
        display: inline-block;
    }

    /* Unified 5-KPI Sparkline Strip */
    .kpi-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
        gap: 12px;
        background: rgba(12, 19, 34, 0.9);
        border: 1px solid #1e293b;
        border-radius: 14px;
        padding: 14px;
        margin-bottom: 18px;
    }
    .kpi-card {
        background: #0b1221;
        border: 1px solid #172033;
        border-radius: 10px;
        padding: 12px 14px;
        display: flex;
        justify-content: space-between;
        align-items: flex-end;
        transition: border-color 0.2s ease;
    }
    .kpi-card:hover {
        border-color: #334155;
    }
    .kpi-label {
        font-size: 0.78rem;
        color: #94a3b8;
        font-weight: 500;
        margin-bottom: 6px;
    }
    .kpi-value-row {
        display: flex;
        align-items: baseline;
        gap: 7px;
    }
    .kpi-value {
        font-size: 1.6rem;
        font-weight: 700;
        color: #f8fafc;
        line-height: 1.1;
    }
    .kpi-trend {
        font-size: 0.75rem;
        font-weight: 600;
    }
    .kpi-bars {
        display: flex;
        align-items: flex-end;
        gap: 3px;
        height: 36px;
        padding-left: 8px;
    }
    .kpi-bar {
        width: 5px;
        border-radius: 2px 2px 0 0;
        min-height: 4px;
    }

    /* Section Card Wrapper */
    .soc-card {
        background: #0c1322;
        border: 1px solid #1e293b;
        border-radius: 14px;
        padding: 16px 18px;
        margin-bottom: 14px;
    }
    .soc-card-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 12px;
    }
    .soc-card-title {
        font-size: 0.95rem;
        font-weight: 600;
        color: #f1f5f9;
        margin: 0;
    }
    .soc-card-sub {
        font-size: 0.76rem;
        color: #64748b;
    }

    /* Progress List Rows (Top Event Types / Connected Datasets) */
    .prog-row {
        display: grid;
        grid-template-columns: 1.4fr 1.6fr 0.45fr;
        align-items: center;
        gap: 10px;
        padding: 7px 0;
        border-bottom: 1px solid #131c31;
    }
    .prog-row:last-child { border-bottom: none; }
    .prog-label {
        font-size: 0.82rem;
        color: #cbd5e1;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
        min-width: 0;
    }
    .prog-track {
        background: #172033;
        height: 7px;
        border-radius: 999px;
        overflow: hidden;
    }
    .prog-fill {
        height: 100%;
        border-radius: 999px;
    }
    .prog-val {
        font-size: 0.8rem;
        font-weight: 600;
        color: #94a3b8;
        text-align: right;
    }

    /* Alert / Incident Feed Rows */
    .alert-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
        padding: 9px 10px;
        border-radius: 10px;
        background: #090f1c;
        border: 1px solid #172033;
        margin-bottom: 8px;
    }
    .alert-left {
        display: flex;
        align-items: center;
        gap: 10px;
        min-width: 0;
        flex: 1;
    }
    .alert-left > div:last-child {
        min-width: 0;
        flex: 1;
    }
    .alert-icon {
        width: 32px;
        height: 32px;
        border-radius: 50%;
        background: #131c31;
        border: 1px solid #1e293b;
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 0.85rem;
        flex-shrink: 0;
    }
    .alert-title {
        font-size: 0.83rem;
        font-weight: 600;
        color: #f1f5f9;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
        max-width: 100%;
    }
    .alert-meta {
        font-size: 0.74rem;
        color: #64748b;
    }

    /* Risk Pills */
    .soc-badge {
        display: inline-block;
        padding: 2px 10px;
        border-radius: 999px;
        font-size: 0.73rem;
        font-weight: 700;
        letter-spacing: 0.02em;
        white-space: nowrap;
    }
    .badge-critical { background: rgba(239, 68, 68, 0.14); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.55); }
    .badge-high { background: rgba(245, 158, 11, 0.14); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.55); }
    .badge-medium { background: rgba(59, 130, 246, 0.14); color: #60a5fa; border: 1px solid rgba(59, 130, 246, 0.55); }
    .badge-low { background: rgba(16, 185, 129, 0.14); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.55); }

    /* Standard Streamlit metric fallback polish */
    div[data-testid="stMetric"] {
        background: #0c1322;
        border: 1px solid #1e293b;
        border-radius: 12px;
        padding: 12px 14px;
    }
    div[data-testid="stMetricLabel"] p {
        color: #94a3b8 !important;
        font-size: 0.78rem !important;
        font-weight: 600 !important;
    }
    div[data-testid="stMetricValue"] {
        color: #f8fafc !important;
    }

    /* Native container styling */
    div[data-testid="stVerticalBlockBorderWrapper"] {
        border-color: #1e293b !important;
        border-radius: 14px !important;
        background-color: #0c1322 !important;
    }

    .desktop-spacer {
        height: 26px;
    }

    @media (max-width: 768px) {
        .block-container {
            padding-top: 0.75rem !important;
            padding-left: 0.8rem !important;
            padding-right: 0.8rem !important;
        }
        .desktop-spacer {
            display: none;
        }
        .soc-topbar {
            padding: 11px 14px;
            border-radius: 12px;
        }
        .soc-title-text h2 {
            font-size: 1.05rem;
        }
        .kpi-grid {
            grid-template-columns: 1fr 1fr;
            gap: 8px;
            padding: 10px;
        }
        .kpi-value {
            font-size: 1.25rem;
        }
    }

    @media (max-width: 440px) {
        .kpi-grid {
            grid-template-columns: 1fr;
        }
    }
</style>
"""


def _clean_html(raw: str) -> str:
    """Collapse indentation so CommonMark never renders HTML blocks as <pre><code>."""
    return " ".join(line.strip() for line in raw.splitlines() if line.strip())


def apply_soc_theme(
    page_title: str,
    subtitle: str = "",
    status_badge: str = "SOC Live",
    icon: str = "🛡️",
) -> None:
    """Inject modern SOC dark theme CSS and clean horizontal header."""
    st.markdown(_clean_html(SOC_CSS), unsafe_allow_html=True)
    sub_html = f"<p>{escape(subtitle)}</p>" if subtitle else ""
    st.markdown(
        _clean_html(
            f"""
            <div class="soc-topbar">
                <div class="soc-topbar-title">
                    <div class="soc-logo-badge">{escape(icon)}</div>
                    <div class="soc-title-text">
                        <h2>{escape(page_title)}</h2>
                        {sub_html}
                    </div>
                </div>
                <div class="soc-pill-live">
                    <span class="soc-dot-green"></span>
                    <span>{escape(status_badge)}</span>
                </div>
            </div>
            """
        ),
        unsafe_allow_html=True,
    )


def render_kpi_sparkline_strip(cards: list[dict[str, Any]]) -> None:
    """Render 5-column KPI card strip with real counts, trend labels, and inline bar sparklines.

    Each item: `{label, value, trend_text, color, series: list[int|float]}`.
    """
    card_blocks: list[str] = []
    for c in cards:
        series = c.get("series") or [1, 1, 1, 1, 1, 1, 1]
        max_val = max(max(series), 1)
        color = c.get("color", "#3b82f6")
        bars_html = ""
        for idx, val in enumerate(series[-7:]):
            height_px = max(5, int((val / max_val) * 34))
            opacity = "1.0" if idx == len(series[-7:]) - 1 else "0.78"
            bars_html += (
                f'<div class="kpi-bar" style="height:{height_px}px;'
                f'background:{color};opacity:{opacity};"></div>'
            )

        trend = escape(str(c.get("trend_text") or ""))
        card_blocks.append(
            _clean_html(
                f"""
                <div class="kpi-card">
                    <div>
                        <div class="kpi-label">{escape(str(c['label']))}</div>
                        <div class="kpi-value-row">
                            <span class="kpi-value">{escape(str(c['value']))}</span>
                            <span class="kpi-trend" style="color:{color};">{trend}</span>
                        </div>
                    </div>
                    <div class="kpi-bars">{bars_html}</div>
                </div>
                """
            )
        )

    st.markdown(
        f'<div class="kpi-grid">{"".join(card_blocks)}</div>',
        unsafe_allow_html=True,
    )


def render_progress_list_card(
    title: str,
    subtitle: str,
    items: list[dict[str, Any]],
    empty_msg: str = "No records available yet.",
) -> None:
    """Render Sentrix-style colored horizontal progress bars inside a dark card."""
    palette = ["#ef4444", "#f59e0b", "#3b82f6", "#10b981", "#8b5cf6", "#f97316"]
    if not items:
        body = f'<div class="alert-meta">{escape(empty_msg)}</div>'
    else:
        max_val = max(max(float(i["value"]) for i in items), 1.0)
        rows = []
        for idx, item in enumerate(items[:6]):
            pct = max(4, min(100, int((float(item["value"]) / max_val) * 100)))
            color = item.get("color") or palette[idx % len(palette)]
            rows.append(
                _clean_html(
                    f"""
                    <div class="prog-row">
                        <div class="prog-label" title="{escape(str(item['label']))}">{escape(str(item['label']))}</div>
                        <div class="prog-track">
                            <div class="prog-fill" style="width:{pct}%;background:{color};"></div>
                        </div>
                        <div class="prog-val">{escape(str(item.get('display_value', item['value'])))}</div>
                    </div>
                    """
                )
            )
        body = "".join(rows)

    st.markdown(
        _clean_html(
            f"""
            <div class="soc-card">
                <div class="soc-card-header">
                    <span class="soc-card-title">{escape(title)}</span>
                    <span class="soc-card-sub">{escape(subtitle)}</span>
                </div>
                {body}
            </div>
            """
        ),
        unsafe_allow_html=True,
    )


def render_recent_alerts_card(
    title: str,
    subtitle: str,
    incidents: list[dict[str, Any]],
) -> None:
    """Render Sentrix-style alert/incident list card with risk badges."""
    if not incidents:
        body = '<div class="alert-meta">No correlated incidents or alerts yet.</div>'
    else:
        icon_map = {
            "CRITICAL": "🔺",
            "HIGH": "🛡️",
            "MEDIUM": "⚡",
            "LOW": "ℹ️",
        }
        rows = []
        for inc in incidents[:4]:
            lvl = str(inc.get("risk_level", "LOW")).upper()
            icon = icon_map.get(lvl, "🔔")
            meta_parts = [inc.get("incident_code", "INC")]
            if inc.get("primary_ip"):
                meta_parts.append(str(inc["primary_ip"]))
            elif inc.get("primary_username"):
                meta_parts.append(str(inc["primary_username"]))
            meta_parts.append(f"{inc.get('event_count', 0)} events")
            rows.append(
                _clean_html(
                    f"""
                    <div class="alert-row">
                        <div class="alert-left">
                            <div class="alert-icon">{icon}</div>
                            <div>
                                <div class="alert-title" title="{escape(str(inc.get('title', '')))}">{escape(str(inc.get('title', '')))}</div>
                                <div class="alert-meta">{escape(' • '.join(meta_parts))}</div>
                            </div>
                        </div>
                        {risk_badge_html(lvl)}
                    </div>
                    """
                )
            )
        body = "".join(rows)

    st.markdown(
        _clean_html(
            f"""
            <div class="soc-card">
                <div class="soc-card-header">
                    <span class="soc-card-title">{escape(title)}</span>
                    <span class="soc-card-sub">{escape(subtitle)}</span>
                </div>
                {body}
            </div>
            """
        ),
        unsafe_allow_html=True,
    )


def style_plotly_dark(fig: Any) -> Any:
    """Apply consistent dark SOC layout to Plotly charts."""
    fig.update_layout(
        paper_bgcolor="#0c1322",
        plot_bgcolor="#090f1c",
        font=dict(color="#cbd5e1", family="Inter, sans-serif"),
        margin=dict(l=28, r=18, t=42, b=30),
        legend=dict(orientation="h", yanchor="bottom", y=-0.28, xanchor="center", x=0.5),
    )
    fig.update_xaxes(gridcolor="#172033", zerolinecolor="#1e293b")
    fig.update_yaxes(gridcolor="#172033", zerolinecolor="#1e293b")
    return fig


def _style_altair_dark(chart: alt.Chart, title: str) -> alt.Chart:
    return (
        chart.properties(title=title, height=300)
        .configure(background="#0c1322")
        .configure_axis(labelColor="#94a3b8", titleColor="#cbd5e1", gridColor="#172033", domainColor="#1e293b")
        .configure_title(color="#f8fafc", fontSize=14, anchor="start")
        .configure_legend(labelColor="#cbd5e1", titleColor="#94a3b8", orient="bottom")
        .configure_view(strokeWidth=0)
    )


def render_area_activity_chart(
    df: pd.DataFrame,
    x: str,
    y: str,
    color_col: str | None = None,
    title: str = "Event & Anomaly Activity",
) -> None:
    """Render smooth layered spline area chart matching the modern SOC dashboard style."""
    if len(df) <= 1:
        render_bar_chart(df, x=x, y=y, title=title, color_col=color_col, color_hex="#3b82f6")
        return

    if _HAS_PLOTLY and px is not None:
        color_map = {
            "INFO": "#3b82f6",
            "WARNING": "#f59e0b",
            "ERROR": "#ef4444",
            "CRITICAL": "#dc2626",
            "Total Events": "#3b82f6",
            "Anomalies": "#ef4444",
        }
        if color_col:
            fig = px.area(
                df,
                x=x,
                y=y,
                color=color_col,
                title=title,
                line_shape="spline",
                color_discrete_map=color_map,
            )
        else:
            fig = px.area(df, x=x, y=y, title=title, line_shape="spline")
            fig.update_traces(line_color="#3b82f6", fillcolor="rgba(59,130,246,0.18)")
        st.plotly_chart(style_plotly_dark(fig), use_container_width=True)
        return

    enc_kwargs: dict[str, Any] = {
        "x": alt.X(x, type="ordinal"),
        "y": alt.Y(y, type="quantitative", stack=None),
        "tooltip": list(df.columns),
    }
    if color_col:
        enc_kwargs["color"] = alt.Color(
            color_col,
            type="nominal",
            scale=alt.Scale(
                range=["#3b82f6", "#ef4444", "#f59e0b", "#10b981", "#8b5cf6"]
            ),
        )
        mark = alt.Chart(df).mark_area(
            line=True, opacity=0.25, interpolate="monotone"
        )
    else:
        mark = alt.Chart(df).mark_area(
            line={"color": "#3b82f6"},
            color=alt.Gradient(
                gradient="linear",
                stops=[
                    alt.GradientStop(color="rgba(59, 130, 246, 0.45)", offset=0),
                    alt.GradientStop(color="rgba(59, 130, 246, 0.02)", offset=1),
                ],
                x1=1,
                x2=1,
                y1=0,
                y2=1,
            ),
            interpolate="monotone",
        )
    st.altair_chart(_style_altair_dark(mark.encode(**enc_kwargs), title), use_container_width=True)


def render_bar_chart(
    df: pd.DataFrame,
    x: str,
    y: str,
    title: str,
    color_col: str | None = None,
    color_hex: str = "#3b82f6",
    horizontal: bool = False,
) -> None:
    """Render interactive bar chart using Plotly if installed, else Altair."""
    if _HAS_PLOTLY and px is not None:
        kwargs: dict[str, Any] = {
            "x": x,
            "y": y,
            "title": title,
            "orientation": "h" if horizontal else "v",
        }
        if color_col:
            kwargs["color"] = color_col
        fig = px.bar(df, **kwargs)
        if not color_col:
            fig.update_traces(marker_color=color_hex)
        st.plotly_chart(style_plotly_dark(fig), use_container_width=True)
        return

    enc_kwargs: dict[str, Any] = {
        "x": alt.X(x, type="quantitative" if horizontal else "nominal"),
        "y": alt.Y(y, type="nominal" if horizontal else "quantitative"),
        "tooltip": list(df.columns),
    }
    if color_col:
        enc_kwargs["color"] = alt.Color(
            color_col,
            type="nominal",
            scale=alt.Scale(range=["#10b981", "#f59e0b", "#ef4444", "#8b5cf6", "#3b82f6"]),
        )
        mark = alt.Chart(df).mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
    else:
        mark = alt.Chart(df).mark_bar(
            color=color_hex, cornerRadiusTopLeft=4, cornerRadiusTopRight=4
        )
    st.altair_chart(_style_altair_dark(mark.encode(**enc_kwargs), title), use_container_width=True)


def render_pie_chart(df: pd.DataFrame, names: str, values: str, title: str) -> None:
    """Render donut chart using Plotly if installed, else Altair arc chart."""
    if _HAS_PLOTLY and px is not None:
        fig = px.pie(df, names=names, values=values, title=title, hole=0.55)
        st.plotly_chart(style_plotly_dark(fig), use_container_width=True)
        return

    chart = (
        alt.Chart(df)
        .mark_arc(innerRadius=58)
        .encode(
            theta=alt.Theta(field=values, type="quantitative"),
            color=alt.Color(
                field=names,
                type="nominal",
                scale=alt.Scale(range=["#3b82f6", "#f59e0b", "#ef4444", "#10b981", "#8b5cf6"]),
            ),
            tooltip=[names, values],
        )
    )
    st.altair_chart(_style_altair_dark(chart, title), use_container_width=True)


def render_histogram_chart(
    df: pd.DataFrame, x: str, color_col: str, title: str
) -> None:
    """Render score histogram using Plotly if installed, else Altair binned bar chart."""
    if _HAS_PLOTLY and px is not None:
        fig = px.histogram(df, x=x, color=color_col, nbins=20, title=title)
        st.plotly_chart(style_plotly_dark(fig), use_container_width=True)
        return

    chart = (
        alt.Chart(df)
        .mark_bar(cornerRadiusTopLeft=3, cornerRadiusTopRight=3)
        .encode(
            x=alt.X(x, bin=alt.Bin(maxbins=20)),
            y=alt.Y("count()", title="Count"),
            color=alt.Color(
                color_col,
                type="nominal",
                scale=alt.Scale(range=["#ef4444", "#f59e0b", "#8b5cf6", "#10b981"]),
            ),
            tooltip=[color_col, "count()"],
        )
    )
    st.altair_chart(_style_altair_dark(chart, title), use_container_width=True)


def render_scatter_timeline(
    df: pd.DataFrame,
    x: str,
    y: str,
    color_col: str,
    hover_cols: list[str],
    title: str,
) -> None:
    """Render incident timeline scatter plot using Plotly if installed, else Altair."""
    if _HAS_PLOTLY and px is not None:
        fig = px.scatter(
            df, x=x, y=y, color=color_col, hover_data=hover_cols, title=title
        )
        fig.update_traces(marker=dict(size=12))
        st.plotly_chart(style_plotly_dark(fig), use_container_width=True)
        return

    chart = (
        alt.Chart(df)
        .mark_circle(size=130)
        .encode(
            x=alt.X(x, type="temporal"),
            y=alt.Y(y, type="nominal"),
            color=alt.Color(
                color_col,
                type="nominal",
                scale=alt.Scale(range=["#ef4444", "#f59e0b", "#3b82f6", "#10b981"]),
            ),
            tooltip=[x, y, color_col, *hover_cols],
        )
    )
    st.altair_chart(_style_altair_dark(chart, title), use_container_width=True)


def risk_badge_html(risk_level: str) -> str:
    """Render styled HTML badge for incident risk level."""
    lvl = (risk_level or "LOW").upper()
    cls = {
        "CRITICAL": "badge-critical",
        "HIGH": "badge-high",
        "MEDIUM": "badge-medium",
        "LOW": "badge-low",
    }.get(lvl, "badge-low")
    return f'<span class="soc-badge {cls}">{lvl}</span>'

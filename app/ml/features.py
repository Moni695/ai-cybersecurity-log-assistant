"""Feature extraction module converting normalized log events into ML feature matrices."""

import numpy as np
import pandas as pd


NUMERIC_FEATURES = [
    "event_freq",
    "sequence_freq",
    "delta_seconds",
    "error_freq_window",
    "auth_failure_freq",
    "user_activity_freq",
    "ip_activity_freq",
    "template_freq",
    "hour_sin",
    "hour_cos",
    "repeated_event_streak",
    "rolling_window_count",
    "msg_length",
]

CATEGORICAL_FEATURES = [
    "event_type",
    "severity",
    "source_dataset",
]


def extract_features_dataframe(events_df: pd.DataFrame) -> pd.DataFrame:
    """Compute numerical and categorical features from a normalized log events DataFrame."""
    if events_df.empty:
        return pd.DataFrame(columns=NUMERIC_FEATURES + CATEGORICAL_FEATURES)

    df = events_df.copy()

    # Preserve deterministic order (timestamp when available, fallback row id)
    df["_ts"] = pd.to_datetime(df["timestamp"], errors="coerce")
    has_ts = df["_ts"].notna()
    df = df.sort_values(by=["_ts", "id"], kind="mergesort", na_position="last").reset_index(drop=True)

    df["event_type"] = df["event_type"].fillna("unknown").astype(str)
    df["severity"] = df["severity"].fillna("UNSPECIFIED").astype(str)
    df["source_dataset"] = df["source_dataset"].fillna("unknown").astype(str)
    tmpl_series = df["event_template"].fillna(df["message"].fillna("")).astype(str)

    # Frequency features
    df["event_freq"] = df["event_type"].map(df["event_type"].value_counts()).astype(float)
    df["template_freq"] = tmpl_series.map(tmpl_series.value_counts()).astype(float)

    prev_types = df["event_type"].shift(1).fillna("START")
    seq_pairs = prev_types + "->" + df["event_type"]
    df["sequence_freq"] = seq_pairs.map(seq_pairs.value_counts()).astype(float)

    # Time interval between consecutive events (unit-safe across Pandas versions)
    epoch = pd.Timestamp("1970-01-01")
    ts_seconds = (df["_ts"] - epoch).dt.total_seconds()
    delta = ts_seconds.diff()
    median_delta = float(delta.median()) if delta.notna().any() else 1.0
    if np.isnan(median_delta):
        median_delta = 1.0
    df["delta_seconds"] = delta.fillna(median_delta).clip(lower=0.0, upper=86400.0)

    # Rolling window activity (10-event sliding window for timestamp-agnostic robustness)
    is_err = df["severity"].isin(["ERROR", "CRITICAL", "WARNING"]).astype(float)
    is_auth_fail = df["event_type"].isin(["auth_failure", "invalid_user", "access_denied"]).astype(float)

    df["error_freq_window"] = is_err.rolling(window=10, min_periods=1).sum()
    df["auth_failure_freq"] = is_auth_fail.rolling(window=10, min_periods=1).sum()

    # Rolling 5-minute count if timestamps exist, else 10-event window count
    if has_ts.sum() >= max(2, len(df) // 2):
        valid_ts = df["_ts"].ffill().bfill()
        # Use numpy searchsorted for O(N log N) 5-minute rolling density
        ts_sec_arr = (valid_ts - epoch).dt.total_seconds().to_numpy()
        window_sec = 300.0
        left_indices = np.searchsorted(ts_sec_arr, ts_sec_arr - window_sec, side="left")
        right_indices = np.arange(len(ts_sec_arr)) + 1
        df["rolling_window_count"] = (right_indices - left_indices).astype(float)
    else:
        df["rolling_window_count"] = np.minimum(np.arange(1, len(df) + 1), 10).astype(float)

    # Conditional user & IP frequencies (0 when field absent)
    user_counts = df["username"].dropna().value_counts()
    df["user_activity_freq"] = (
        0.0
        if user_counts.empty
        else pd.to_numeric(df["username"].map(user_counts), errors="coerce").fillna(0.0).astype(float)
    )

    ip_counts = df["ip_address"].dropna().value_counts()
    df["ip_activity_freq"] = (
        0.0
        if ip_counts.empty
        else pd.to_numeric(df["ip_address"].map(ip_counts), errors="coerce").fillna(0.0).astype(float)
    )

    # Time-of-day cyclical encoding
    hours = df["_ts"].dt.hour.fillna(0).astype(float)
    df["hour_sin"] = np.where(df["_ts"].notna(), np.sin(2 * np.pi * hours / 24.0), 0.0)
    df["hour_cos"] = np.where(df["_ts"].notna(), np.cos(2 * np.pi * hours / 24.0), 0.0)

    # Consecutive repeated template streak
    streaks = np.ones(len(df), dtype=float)
    tmpl_vals = tmpl_series.to_numpy()
    for i in range(1, len(tmpl_vals)):
        if tmpl_vals[i] == tmpl_vals[i - 1]:
            streaks[i] = streaks[i - 1] + 1.0
    df["repeated_event_streak"] = streaks

    df["msg_length"] = df["message"].fillna("").astype(str).str.len().astype(float)

    return df[NUMERIC_FEATURES + CATEGORICAL_FEATURES].copy()

"""Shared Pydantic v2 API models."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class DatasetDownloadRequest(BaseModel):
    datasets: list[str] | None = Field(default=None, description="Specific LogHub dataset names")
    download_all: bool = Field(default=False)
    small_first: bool = Field(default=True)
    skip_existing: bool = Field(default=True)
    retry_failed: bool = Field(default=False)
    mode: str = Field(default="sample", pattern="^(sample|full)$")


class ParseLogsRequest(BaseModel):
    dataset_id: int | None = None
    uploaded_file_id: int | None = None
    parser_name: str | None = None
    max_lines: int | None = Field(default=20000, ge=1, le=500000)
    clear_existing: bool = True


class AnalysisRunRequest(BaseModel):
    dataset_id: int | None = None
    uploaded_file_id: int | None = None
    algorithm: str = Field(
        default="isolation_forest",
        pattern="^(isolation_forest|lof|statistical|supervised_rf)$",
    )
    contamination: float = Field(default=0.05, gt=0.001, lt=0.49)
    retrain: bool = True
    run_correlation: bool = True
    correlation_window_minutes: int = Field(default=10, ge=1, le=1440)


class CorrelateRequest(BaseModel):
    dataset_id: int | None = None
    uploaded_file_id: int | None = None
    window_minutes: int = Field(default=10, ge=1, le=1440)
    min_events_per_incident: int = Field(default=3, ge=2, le=100)


class AIExplainRequest(BaseModel):
    target_type: str = Field(
        default="incident", pattern="^(event|anomaly|incident|sequence)$"
    )
    log_event_id: int | None = None
    incident_id: int | None = None
    event_ids: list[int] | None = None
    use_rag: bool = True


class AIChatRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=2000)
    session_id: str | None = None
    dataset_id: int | None = None
    uploaded_file_id: int | None = None
    incident_id: int | None = None
    use_rag: bool = True


class ReportGenerateRequest(BaseModel):
    report_type: str = Field(
        default="incident",
        pattern="^(incident|dataset_analysis|anomaly_detection|security_summary)$",
    )
    export_format: str = Field(default="pdf", pattern="^(pdf|csv)$")
    dataset_id: int | None = None
    uploaded_file_id: int | None = None
    incident_id: int | None = None


class IncidentStatusUpdate(BaseModel):
    analyst_status: str = Field(
        ..., pattern="^(open_review|investigating|false_positive|closed)$"
    )


class HealthResponse(BaseModel):
    status: str
    app_name: str
    app_version: str
    database_connected: bool
    llm_mode: str
    rag_backend: str
    timestamp: datetime

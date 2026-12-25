"""Typed HTTP client for communicating between Streamlit frontend and FastAPI backend."""

import os
from typing import Any

import requests


def get_api_base_url() -> str:
    """Resolve FastAPI base URL from environment or default localhost."""
    return os.getenv("API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")


class APIClient:
    """Lightweight REST client wrapping FastAPI endpoints."""

    def __init__(self, base_url: str | None = None, timeout: float = 30.0) -> None:
        self.base_url = (base_url or get_api_base_url()).rstrip("/")
        self.timeout = timeout

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        url = f"{self.base_url}{path}"
        timeout = kwargs.pop("timeout", self.timeout)
        resp = requests.request(method, url, timeout=timeout, **kwargs)
        if not resp.ok:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            raise RuntimeError(f"API error {resp.status_code}: {detail}")
        content_type = resp.headers.get("content-type", "")
        if "application/json" in content_type:
            return resp.json()
        return resp.content

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health", timeout=10.0)

    def settings_info(self) -> dict[str, Any]:
        return self._request("GET", "/settings/info")

    def list_datasets(self) -> dict[str, Any]:
        return self._request("GET", "/datasets")

    def refresh_datasets(self) -> dict[str, Any]:
        return self._request("POST", "/datasets/refresh")

    def download_datasets(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/datasets/download", json=payload)

    def download_status(self, job_uuid: str | None = None) -> dict[str, Any]:
        params = {"job_uuid": job_uuid} if job_uuid else None
        return self._request("GET", "/datasets/download/status", params=params)

    def upload_log(
        self, filename: str, file_bytes: bytes, auto_parse: bool = True, parser_name: str | None = None
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"auto_parse": auto_parse}
        if parser_name and parser_name != "auto":
            params["parser_name"] = parser_name
        files = {"file": (filename, file_bytes)}
        return self._request("POST", "/logs/upload", params=params, files=files, timeout=120.0)

    def list_uploads(self) -> dict[str, Any]:
        return self._request("GET", "/logs/uploads")

    def parse_logs(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/logs/parse", json=payload, timeout=180.0)

    def query_logs(self, params: dict[str, Any]) -> dict[str, Any]:
        cleaned = {k: v for k, v in params.items() if v not in (None, "", "All")}
        return self._request("GET", "/logs", params=cleaned)

    def get_eda(
        self, dataset_id: int | None = None, uploaded_file_id: int | None = None
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if dataset_id is not None:
            params["dataset_id"] = dataset_id
        if uploaded_file_id is not None:
            params["uploaded_file_id"] = uploaded_file_id
        return self._request("GET", "/logs/eda", params=params)

    def run_analysis(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/analysis/run", json=payload, timeout=180.0)

    def get_analysis_results(
        self, dataset_id: int | None = None, uploaded_file_id: int | None = None
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if dataset_id is not None:
            params["dataset_id"] = dataset_id
        if uploaded_file_id is not None:
            params["uploaded_file_id"] = uploaded_file_id
        return self._request("GET", "/analysis/results", params=params)

    def list_anomalies(self, params: dict[str, Any]) -> dict[str, Any]:
        cleaned = {k: v for k, v in params.items() if v not in (None, "", "All")}
        return self._request("GET", "/analysis/anomalies", params=cleaned)

    def list_incidents(
        self,
        dataset_id: int | None = None,
        uploaded_file_id: int | None = None,
        risk_level: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if dataset_id is not None:
            params["dataset_id"] = dataset_id
        if uploaded_file_id is not None:
            params["uploaded_file_id"] = uploaded_file_id
        if risk_level and risk_level != "All":
            params["risk_level"] = risk_level
        return self._request("GET", "/incidents", params=params)

    def get_incident(self, incident_id: int) -> dict[str, Any]:
        return self._request("GET", f"/incidents/{incident_id}")

    def update_incident_status(self, incident_id: int, status: str) -> dict[str, Any]:
        return self._request(
            "PATCH", f"/incidents/{incident_id}", json={"analyst_status": status}
        )

    def correlate_incidents(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/incidents/correlate", json=payload, timeout=120.0)

    def ai_explain(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/ai/explain", json=payload, timeout=60.0)

    def ai_chat(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/ai/chat", json=payload, timeout=60.0)

    def generate_report(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/reports/generate", json=payload, timeout=90.0)

    def list_reports(self) -> dict[str, Any]:
        return self._request("GET", "/reports")

    def download_report_bytes(self, report_id: str) -> bytes:
        return self._request("GET", f"/reports/download/{report_id}", timeout=60.0)

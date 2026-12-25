"""Single-container cloud launcher running FastAPI (internal :8000) and Streamlit (public $PORT)."""

import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.db.init_db import init_database


def _wait_for_api(url: str, timeout_sec: float = 45.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def main() -> None:
    os.environ.setdefault("VECTOR_BACKEND", "tfidf")
    os.environ.setdefault("API_BASE_URL", "http://127.0.0.1:8000")

    init_database(seed_datasets=True)
    port = os.environ.get("PORT", "8501")

    api_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        "8000",
    ]
    ui_cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        "frontend/app.py",
        "--server.address",
        "0.0.0.0",
        "--server.port",
        str(port),
        "--server.headless",
        "true",
    ]

    api_proc = subprocess.Popen(api_cmd, cwd=str(ROOT_DIR))
    if not _wait_for_api("http://127.0.0.1:8000/health"):
        print("[WARN] FastAPI health check timed out; starting Streamlit anyway.")

    ui_proc = subprocess.Popen(ui_cmd, cwd=str(ROOT_DIR))
    try:
        while api_proc.poll() is None and ui_proc.poll() is None:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        for proc in (ui_proc, api_proc):
            if proc.poll() is None:
                proc.terminate()
        for proc in (ui_proc, api_proc):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()

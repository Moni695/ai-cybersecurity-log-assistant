"""Run both FastAPI backend and Streamlit frontend in a single terminal window."""

import subprocess
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.db.init_db import init_database


def _check_streamlit_ready() -> tuple[bool, str]:
    """Verify Streamlit imports cleanly without Starlette version mismatch."""
    proc = subprocess.run(
        [sys.executable, "-c", "import streamlit"],
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        return True, ""
    return False, (proc.stderr or proc.stdout).strip()


def main() -> None:
    init_database(seed_datasets=True)
    print("[OK] Database initialized.")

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
        "--server.port",
        "8501",
    ]

    procs: list[subprocess.Popen] = []
    try:
        print("[START] Launching FastAPI backend at http://127.0.0.1:8000 (Docs: /docs)")
        api_proc = subprocess.Popen(api_cmd, cwd=str(ROOT_DIR))
        procs.append(api_proc)
        time.sleep(2.5)

        if api_proc.poll() is not None:
            print(
                f"\n[ERROR] FastAPI backend exited immediately (code {api_proc.returncode}). "
                "Check whether port 8000 is already in use."
            )
            return

        st_ok, st_err = _check_streamlit_ready()
        if st_ok:
            print("[START] Launching Streamlit SOC Dashboard at http://localhost:8501")
            ui_proc = subprocess.Popen(ui_cmd, cwd=str(ROOT_DIR))
            procs.append(ui_proc)
        else:
            print("\n[WARN] Streamlit could not start due to a package mismatch:")
            print(st_err.splitlines()[-1] if st_err else "Unknown import error")
            print(
                "[FIX] Once connected to the internet, run:\n"
                "      python -m pip install --upgrade fastapi starlette\n"
                "      FastAPI backend remains running at http://127.0.0.1:8000/docs\n"
            )

        print("[INFO] Press Ctrl+C in this window to stop running services.")
        while all(p.poll() is None for p in procs):
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[STOP] Shutting down services...")
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    main()

@echo off
echo ============================================================================
echo  Starting AI Cybersecurity Log Analysis Assistant (FastAPI + Streamlit)
echo ============================================================================
cd /d "%~dp0\.."

if exist ".venv\Scripts\activate.bat" (
    call ".venv\Scripts\activate.bat"
)

python scripts\init_db.py
start "FastAPI Backend" cmd /k "python -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
python -c "import time; time.sleep(3)"
start "Streamlit SOC UI" cmd /k "python -m streamlit run frontend/app.py --server.port 8501"
echo Application starting. Open http://localhost:8501 in your browser.

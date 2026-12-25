FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VECTOR_BACKEND=tfidf \
    API_BASE_URL=http://127.0.0.1:8000

WORKDIR /app

COPY requirements-core.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements-core.txt plotly

COPY . .

EXPOSE 8000 8501 10000

CMD ["python", "scripts/run_cloud.py"]

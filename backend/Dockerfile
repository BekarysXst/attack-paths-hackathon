FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    AUTO_CHECK=1 \
    CONFIG_DIR=/app/config \
    DB_PATH=/app/data/attack_paths.sqlite3

WORKDIR /app

COPY backend/pyproject.toml /app/backend/pyproject.toml

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir \
        "fastapi>=0.115,<1" \
        "pydantic>=2.9,<3" \
        "pyyaml>=6.0,<7" \
        "uvicorn>=0.32,<1" \
        "httpx>=0.27,<1"

COPY backend /app/backend
COPY config /app/config

RUN mkdir -p /app/data

EXPOSE 8000

CMD ["uvicorn", "backend.api.app:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-server-header"]

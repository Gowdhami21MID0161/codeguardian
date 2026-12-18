# syntax=docker/dockerfile:1
# CodeGuardian Orchestrator (LangGraph + FastAPI, the only service with ingress). Build from the repository root:
#   docker build -f services/orchestrator/Dockerfile -t codeguardian/orchestrator:dev .
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    OTEL_INSTRUMENTATION_A2A_SDK_ENABLED=false
WORKDIR /app
# Shared, pinned dependencies first: this layer is identical (cached) across all CodeGuardian images.
COPY requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt
COPY services/orchestrator/requirements.txt /app/services/orchestrator/requirements.txt
RUN pip install -r /app/services/orchestrator/requirements.txt
COPY common/ /app/common/
COPY mcp_servers/ /app/mcp_servers/
COPY memory/ /app/memory/
COPY rag/ /app/rag/
COPY services/ /app/services/
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && mkdir -p /app/.reports /uploads && chown 10001 /app/.reports /uploads
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=6 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]
CMD ["uvicorn", "services.orchestrator.app:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]

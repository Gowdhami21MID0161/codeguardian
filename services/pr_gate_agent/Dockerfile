# syntax=docker/dockerfile:1
# CodeGuardian PR Gate Agent (A2A service, policy code only). Build from the repository root:
#   docker build -f services/pr_gate_agent/Dockerfile -t codeguardian/pr-gate-agent:dev .
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    OTEL_INSTRUMENTATION_A2A_SDK_ENABLED=false
WORKDIR /app
# Shared, pinned dependencies first: this layer is identical (cached) across all CodeGuardian images.
COPY requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt
COPY services/pr_gate_agent/requirements.txt /app/services/pr_gate_agent/requirements.txt
RUN pip install -r /app/services/pr_gate_agent/requirements.txt
COPY common/ /app/common/
COPY mcp_servers/ /app/mcp_servers/
COPY memory/ /app/memory/
COPY rag/ /app/rag/
COPY services/ /app/services/
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
USER 10001
EXPOSE 8205
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=6 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8205/health', timeout=2)"]
CMD ["uvicorn", "services.pr_gate_agent.app:app", "--host", "0.0.0.0", "--port", "8205", "--no-access-log"]

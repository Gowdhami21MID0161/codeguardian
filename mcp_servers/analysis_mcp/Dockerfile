# syntax=docker/dockerfile:1
# analysis-mcp: static analysers over MCP (Semgrep, Bandit, pip-audit, Gitleaks, Ruff). Build from the repository root:
#   docker build -f mcp_servers/analysis_mcp/Dockerfile -t codeguardian/analysis-mcp:dev .
FROM ghcr.io/gitleaks/gitleaks:v8.24.0 AS gitleaks

FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    OTEL_INSTRUMENTATION_A2A_SDK_ENABLED=false
WORKDIR /app
# Shared, pinned dependencies first: this layer is identical (cached) across all CodeGuardian images.
COPY requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt
COPY mcp_servers/analysis_mcp/requirements.txt /app/mcp_servers/analysis_mcp/requirements.txt
RUN pip install -r /app/mcp_servers/analysis_mcp/requirements.txt
# Analysers get their own virtualenv: semgrep pins mcp<2, which would break this MCP server.
COPY requirements-tools.txt /app/requirements-tools.txt
RUN python -m venv /opt/tools && /opt/tools/bin/pip install -r /app/requirements-tools.txt
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY common/ /app/common/
COPY mcp_servers/ /app/mcp_servers/
ENV REPO_WORK_ROOT=/work ANALYSIS_TOOLS_DIR=/opt/tools/bin GITLEAKS_BIN=/usr/local/bin/gitleaks HOME=/tmp \
    SEMGREP_SEND_METRICS=off
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && mkdir -p /work && chown 10001 /work
USER 10001
EXPOSE 8102
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=6 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8102/health', timeout=2)"]
CMD ["python", "-m", "mcp_servers.analysis_mcp.server", "--host", "0.0.0.0", "--port", "8102"]

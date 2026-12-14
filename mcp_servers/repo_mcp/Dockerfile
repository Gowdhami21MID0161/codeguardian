# syntax=docker/dockerfile:1
# repo-mcp: read-only repository tools over MCP (clone, list, read, search). Build from the repository root:
#   docker build -f mcp_servers/repo_mcp/Dockerfile -t codeguardian/repo-mcp:dev .
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    OTEL_INSTRUMENTATION_A2A_SDK_ENABLED=false
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# Shared, pinned dependencies first: this layer is identical (cached) across all CodeGuardian images.
COPY requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt
COPY mcp_servers/repo_mcp/requirements.txt /app/mcp_servers/repo_mcp/requirements.txt
RUN pip install -r /app/mcp_servers/repo_mcp/requirements.txt
COPY common/ /app/common/
COPY mcp_servers/ /app/mcp_servers/
ENV REPO_WORK_ROOT=/work
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && mkdir -p /work && chown 10001 /work
USER 10001
EXPOSE 8101
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=6 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8101/health', timeout=2)"]
CMD ["python", "-m", "mcp_servers.repo_mcp.server", "--host", "0.0.0.0", "--port", "8101"]

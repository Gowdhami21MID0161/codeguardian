# syntax=docker/dockerfile:1
# github-mcp: PR reads and check-run / review writes over MCP (GitHub App tokens, separately scoped).
# Build from the repository root:
#   docker build -f mcp_servers/github_mcp/Dockerfile -t codeguardian/github-mcp:dev .
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
# Shared, pinned dependencies first: this layer is identical (cached) across all CodeGuardian images.
COPY requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt
COPY mcp_servers/github_mcp/requirements.txt /app/mcp_servers/github_mcp/requirements.txt
RUN pip install -r /app/mcp_servers/github_mcp/requirements.txt
COPY common/ /app/common/
COPY mcp_servers/ /app/mcp_servers/
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
USER 10001
EXPOSE 8103
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=6 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8103/health', timeout=2)"]
CMD ["python", "-m", "mcp_servers.github_mcp.server", "--host", "0.0.0.0", "--port", "8103"]

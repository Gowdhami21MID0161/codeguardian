"""A2A service: uvicorn services.scanner_agent.app:app (agent "scanner")."""

from services.agent_host import create_service

app = create_service("scanner")

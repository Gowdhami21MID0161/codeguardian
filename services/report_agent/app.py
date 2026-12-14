"""A2A service: uvicorn services.report_agent.app:app (agent "report")."""

from services.agent_host import create_service

app = create_service("report")

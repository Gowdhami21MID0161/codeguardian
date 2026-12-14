"""A2A service: uvicorn services.report_validator_agent.app:app (agent "report-validator")."""

from services.agent_host import create_service

app = create_service("report-validator")

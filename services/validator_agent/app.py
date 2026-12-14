"""A2A service: uvicorn services.validator_agent.app:app (agent "validator")."""

from services.agent_host import create_service

app = create_service("validator")

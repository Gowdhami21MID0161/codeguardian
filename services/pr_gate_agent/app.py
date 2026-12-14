"""A2A service: uvicorn services.pr_gate_agent.app:app (agent "pr-gate")."""

from services.agent_host import create_service

app = create_service("pr-gate")

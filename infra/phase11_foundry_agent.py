"""Phase 11A: publish (or update) the Report Validator prompt agent in your Foundry project, then smoke it.

    .\\.venv\\Scripts\\python.exe infra\\phase11_foundry_agent.py            # create a new version + test
    .\\.venv\\Scripts\\python.exe infra\\phase11_foundry_agent.py --test-only

Needs: az login, FOUNDRY_PROJECT_ENDPOINT, CHAT_DEPLOYMENT, and the "Azure AI User" role on the project.
Creates an agent *version* inside the existing project (no Azure resource is created). The version's
metadata carries prompt_sha, which the Orchestrator checks before trusting the agent.
Test: one good finding (judgement should pass) and one corrupted finding (should be flagged).
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.config import get_settings
from services.report_validator_agent.foundry import PROMPT_SHA, FoundryJudge, agent_definition
from services.report_validator_agent.validator import SYSTEM, USER

CODE = """<untrusted_file path="app/db/users.py">
12: def find_user(name):
13:     query = f"SELECT * FROM users WHERE name = '{name}'"
14:     return conn.execute(query).fetchall()
</untrusted_file>"""
GOOD = dict(id="f1", category="vulnerability", severity="critical", title="SQL injection", cwe="CWE-89",
            start=13, end=14, explanation="User input is formatted into the SQL string and executed.",
            fix="Use a parameterised query: conn.execute('...name = ?', (name,)).", code=CODE)  # fmt: skip
BAD = {**GOOD, "id": "f2", "explanation": "The function writes the password to a log file.",
       "fix": "Delete the logging configuration."}  # fmt: skip


async def deploy(s) -> None:
    from azure.ai.projects.aio import AIProjectClient

    from common.azure_clients import get_async_credential

    async with (
        get_async_credential() as cred,
        AIProjectClient(endpoint=s.foundry_project_endpoint, credential=cred) as p,
    ):
        v = await p.agents.create_version(
            s.foundry_report_validator_agent,
            definition=agent_definition(s),
            description="CodeGuardian AI report validator: judges one finding against the code.",
            metadata={"prompt_sha": PROMPT_SHA, "app": "codeguardian"},
        )
        print(f"published {v.name} version {v.version} (prompt_sha {PROMPT_SHA})")


async def test(s) -> bool:
    judge = FoundryJudge(s)
    try:
        good = await judge.ask(SYSTEM, USER.format(**GOOD))
        bad = await judge.ask(SYSTEM, USER.format(**BAD))
    finally:
        await judge.aclose()
    print(f"good finding      -> {good.model_dump()}")
    print(f"corrupted finding -> {bad.model_dump()}")
    ok = (
        good.explanation_matches_code
        and good.fix_appropriate
        and not (bad.explanation_matches_code and bad.fix_appropriate)
    )
    verdict = "OK" if ok else "UNEXPECTED"
    print(f"\nFoundry report validator {verdict} (agent {s.foundry_report_validator_agent} v{judge.version})")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--test-only", action="store_true")
    a = ap.parse_args()
    s = get_settings()
    if not s.foundry_project_endpoint:
        print("Set FOUNDRY_PROJECT_ENDPOINT in .env (Foundry portal -> project -> Overview -> endpoint).")
        return 2
    if not a.test_only:
        asyncio.run(deploy(s))
    return 0 if asyncio.run(test(s)) else 1


if __name__ == "__main__":
    sys.exit(main())

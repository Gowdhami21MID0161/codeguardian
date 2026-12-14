"""Phase 1 checkpoint: call the chat and embedding deployments.

Auth: AOAI_API_KEY from .env if set, else your Azure login / service principal. Run from the project folder:
    .\\.venv\\Scripts\\python.exe infra\\test_chat.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from common.azure_clients import get_openai_client  # noqa: E402
from common.config import get_settings  # noqa: E402

s = get_settings()
if not s.aoai_endpoint:
    raise SystemExit("AOAI_ENDPOINT is empty: paste your Foundry endpoint into infra/phase1-outputs.env")
print("Endpoint   :", s.aoai_endpoint)
print("Deployments:", s.chat_deployment, "/", s.embed_deployment)

print("Auth       :", "API key" if s.aoai_api_key else "Entra ID (az login / service principal)")
client = get_openai_client(s)

reply = client.chat.completions.create(
    model=s.chat_deployment,
    messages=[{"role": "user", "content": "Say 'CodeGuardian AI is online' and nothing else."}],
)
print("CHAT  :", reply.choices[0].message.content)

emb = client.embeddings.create(model=s.embed_deployment, input="SQL injection")
print("EMBED : vector length", len(emb.data[0].embedding))
print("\nPhase 1 checkpoint PASSED")

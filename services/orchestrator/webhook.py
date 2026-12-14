"""GitHub webhook (spec 4.4 / Phase 10). The Orchestrator is the only service with ingress.

POST /webhooks/github
  1. X-Hub-Signature-256 = HMAC-SHA256(secret, raw body), checked with hmac.compare_digest BEFORE the
     body is parsed. Missing / bad signature -> 401; no secret configured -> 503 (fail closed).
  2. Only pull_request opened / synchronize / reopened from our installation are scanned.
  3. Deduplicated by X-GitHub-Delivery (redeliveries) and by head commit (same PR, same SHA).
  4. Returns 202 at once; the scan runs in the background and reports back through the check run.
PR titles, bodies and branch names are untrusted data: none of them is used except as identifiers.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Callable

from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse

from common.config import Settings
from common.logging import get_logger

log = get_logger("orchestrator.webhook")
MAX_BODY_BYTES = 5 * 1024 * 1024
PR_ACTIONS = {"opened", "synchronize", "reopened"}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
DELIVERY_RE = re.compile(r"^[A-Za-z0-9-]{1,100}$")


def signature_ok(secret: str, body: bytes, header: str | None) -> bool:
    if not secret or not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header.strip())


def parse_pr_event(payload: dict) -> dict:
    """Pick only identifiers from the event (validated); raises ValueError on anything unexpected."""
    pr = payload["pull_request"]
    repo = payload["repository"]
    owner, name = repo["owner"]["login"], repo["name"]
    head_sha, number = pr["head"]["sha"], int(payload.get("number") or pr["number"])
    if not (NAME_RE.match(owner) and NAME_RE.match(name)) or not SHA_RE.match(head_sha) or number < 1:
        raise ValueError("unexpected repository, PR number or head SHA")
    inst = (payload.get("installation") or {}).get("id")
    return {"owner": owner, "repo": name, "number": number, "head_sha": head_sha, "installation_id": inst}


def build_webhook_router(get_orch: Callable[[], object], settings: Settings) -> APIRouter:
    router = APIRouter(tags=["github"])

    @router.post("/webhooks/github", status_code=status.HTTP_202_ACCEPTED)
    async def github_webhook(request: Request):
        secret = settings.webhook_secret.get_secret_value() if settings.webhook_secret else ""
        if not secret:
            return JSONResponse(
                {"error": "webhook secret not configured"}, status.HTTP_503_SERVICE_UNAVAILABLE
            )
        if int(request.headers.get("content-length") or 0) > MAX_BODY_BYTES:
            return JSONResponse({"error": "payload too large"}, status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            return JSONResponse({"error": "payload too large"}, status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
        if not signature_ok(secret, body, request.headers.get("x-hub-signature-256")):
            log.warning(
                "webhook rejected: bad signature", extra={"client": request.client and request.client.host}
            )
            return JSONResponse({"error": "invalid signature"}, status.HTTP_401_UNAUTHORIZED)

        event = request.headers.get("x-github-event", "")
        delivery = request.headers.get("x-github-delivery", "")
        if delivery and not DELIVERY_RE.match(delivery):
            return JSONResponse({"error": "bad delivery id"}, status.HTTP_400_BAD_REQUEST)
        if event == "ping":
            return JSONResponse({"pong": True}, status.HTTP_200_OK)
        if event != "pull_request":
            return JSONResponse({"ignored": f"event {event!r}"}, status.HTTP_200_OK)
        try:
            payload = json.loads(body)
            action = payload.get("action")
            if action not in PR_ACTIONS:
                return JSONResponse({"ignored": f"action {action!r}"}, status.HTTP_200_OK)
            pr = parse_pr_event(payload)
        except (ValueError, KeyError, TypeError) as e:
            return JSONResponse(
                {"error": f"malformed pull_request event: {e}"[:200]}, status.HTTP_400_BAD_REQUEST
            )

        if settings.github_installation_id and pr["installation_id"] != settings.github_installation_id:
            log.warning(
                "webhook from another installation ignored", extra={"installation": pr["installation_id"]}
            )
            return JSONResponse({"ignored": "unknown installation"}, status.HTTP_200_OK)
        orch = get_orch()
        try:
            scan_id, duplicate = await orch.start_pr(
                pr["owner"], pr["repo"], pr["number"], pr["head_sha"], delivery=delivery or None
            )
        except PermissionError as e:
            return JSONResponse({"ignored": str(e)}, status.HTTP_200_OK)
        log.info(
            "webhook accepted",
            extra={"delivery": delivery, "scan_id": scan_id, "pr": pr["number"], "duplicate": duplicate},
        )
        return {"scan_id": scan_id, "duplicate": duplicate}

    return router

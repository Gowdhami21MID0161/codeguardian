"""Structured JSON logging with a scan_id correlation id and secret masking.

Usage:
    from common.logging import get_logger, scan_context
    log = get_logger(__name__)
    with scan_context("scan-123"):
        log.info("scan started", extra={"repo": "org/app"})
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import logging
import re
import sys
from collections.abc import Iterator
from datetime import UTC, datetime

_scan_id: contextvars.ContextVar[str | None] = contextvars.ContextVar("scan_id", default=None)

# Values that must never reach logs (rule 6: mask secrets in reports and logs).
_SECRET_PATTERNS = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),  # GitHub tokens
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),  # AWS access key id
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|token|accountkey)\b(\s*[=:]\s*)([^\s,;\"']+)"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),  # JWT / bearer tokens
]

_STD_ATTRS = set(logging.makeLogRecord({}).__dict__) | {"message", "asctime"}


_QUOTED_LITERAL = re.compile(r"""(["'`])([^"'`\s]{4,})\1""")
SECRET_CWE_IDS = {"CWE-259", "CWE-798", "CWE-321", "CWE-522"}


def mask_finding_text(text: str, cwe: str | None = None, rule_id: str = "") -> str:
    """Free text written about a finding (validator notes, rejection reasons). For a secret finding the
    model tends to quote the value back, so every quoted literal is masked too ("Mai****")."""
    text = mask_secrets(text or "")
    if cwe in SECRET_CWE_IDS or rule_id.startswith("gitleaks:"):
        text = _QUOTED_LITERAL.sub(lambda m: f"{m.group(1)}{m.group(2)[:3]}****{m.group(1)}", text)
    return text


def mask_secrets(text: str) -> str:
    """Replace anything that looks like a credential with a placeholder."""
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 3:
            text = pat.sub(lambda m: f"{m.group(1)}{m.group(2)}***", text)
        else:
            text = pat.sub("***", text)
    return text


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if (sid := _scan_id.get()) is not None:
            entry["scan_id"] = sid
        entry.update(_trace_ids())
        for key, value in record.__dict__.items():
            if key not in _STD_ATTRS and not key.startswith("_"):
                entry[key] = value
        if record.exc_info:
            entry["exc"] = self.formatException(record.exc_info)
        return mask_secrets(json.dumps(entry, default=str))


def _trace_ids() -> dict[str, str]:
    """trace_id / span_id of the current OpenTelemetry span (links a log line to its trace)."""
    try:
        from opentelemetry import trace
    except ImportError:  # pragma: no cover - opentelemetry-api is in requirements.txt
        return {}
    ctx = trace.get_current_span().get_span_context()
    if not ctx.is_valid:
        return {}
    return {"trace_id": format(ctx.trace_id, "032x"), "span_id": format(ctx.span_id, "016x")}


@contextlib.contextmanager
def scan_context(scan_id: str) -> Iterator[None]:
    """Attach scan_id to every log line emitted inside the block (also across await)."""
    token = _scan_id.set(scan_id)
    try:
        yield
    finally:
        _scan_id.reset(token)


def current_scan_id() -> str | None:
    """The correlation id of the current task (propagated to A2A calls)."""
    return _scan_id.get()


def get_logger(name: str, level: str | None = None) -> logging.Logger:
    root = logging.getLogger("codeguardian")
    if not root.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JsonFormatter())
        root.addHandler(handler)
        root.propagate = False
        from common.config import get_settings

        root.setLevel(level or get_settings().log_level)
    return root.getChild(name)

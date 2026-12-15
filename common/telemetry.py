"""Phase 13: OpenTelemetry -> Azure Monitor (Application Insights).

`setup(service)` is called once per process (orchestrator, agents). Without
APPLICATIONINSIGHTS_CONNECTION_STRING it does nothing (local dev, tests) and the metric calls below are
no-ops of the OpenTelemetry API. Metric names match the workbook in infra/phase13_workbook.json.

Spec 9.1 metrics: scan duration, tokens, tool calls, findings by severity, gate decisions; plus validator
rejections and report rebuilds for the dashboard. Attributes never contain code, secrets or file contents.
"""

from __future__ import annotations

import os
from collections import Counter

from opentelemetry import metrics

from common.logging import get_logger

log = get_logger("telemetry")
_configured = False
_meter = metrics.get_meter("codeguardian")

SCAN_DURATION = _meter.create_histogram("codeguardian.scan.duration", unit="s", description="Scan wall time")
SCANS = _meter.create_counter("codeguardian.scans", description="Finished scans by status and mode")
DECISIONS = _meter.create_counter("codeguardian.gate.decisions", description="PR gate decisions")
FINDINGS = _meter.create_counter(
    "codeguardian.findings", description="Validated findings by severity/category"
)
TOKENS = _meter.create_counter("codeguardian.llm.tokens", unit="token", description="LLM tokens per scan")
TOOL_CALLS = _meter.create_counter("codeguardian.tool_calls", description="LLM tool calls during the scan")
AGENT_CALLS = _meter.create_counter("codeguardian.a2a.calls", description="A2A agent calls (hops)")
REJECTED = _meter.create_counter(
    "codeguardian.validator.rejected", description="Findings rejected by the validator"
)
REPORT_ATTEMPTS = _meter.create_histogram(
    "codeguardian.report.attempts", description="Report builds per scan"
)


def setup(service: str) -> bool:
    """Configure Azure Monitor export for this process. Returns True when telemetry is exported."""
    global _configured
    conn = os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING")
    if _configured or not conn:
        return _configured
    os.environ.setdefault("OTEL_SERVICE_NAME", service)
    from azure.monitor.opentelemetry import configure_azure_monitor

    configure_azure_monitor(
        connection_string=conn,
        logger_name="codeguardian",  # our JSON logs (already secret-masked) become App Insights traces
        enable_live_metrics=False,
    )
    _configured = True
    log.info("telemetry exporting to Azure Monitor", extra={"service": service})
    return True


def scan_metrics(state: dict, duration_s: float) -> dict:
    """Pure: the numbers recorded for one finished scan (unit-tested; also logged)."""
    mode = state.get("mode") or "full"
    status = state.get("status") or "failed"
    findings = state.get("validated_findings") or []
    tokens = {"input": 0, "output": 0, "tool_calls": 0}
    for t in state.get("token_usage") or []:
        for k in tokens:
            tokens[k] += int(t.get(k, 0))
    decision = (state.get("decision") or {}).get("decision")
    return {
        "mode": mode,
        "status": status,
        "decision": decision,
        "duration_s": round(duration_s, 2),
        "findings": dict(Counter((f.get("severity"), f.get("category")) for f in findings)),
        "tokens_input": tokens["input"],
        "tokens_output": tokens["output"],
        "tool_calls": tokens["tool_calls"],
        "agent_calls": len(state.get("hops") or []),
        "rejected": len((state.get("validation") or {}).get("rejected") or []),
        "report_attempts": len(state.get("verdicts") or []),
    }


def record_scan(state: dict, duration_s: float) -> dict:
    m = scan_metrics(state, duration_s)
    base = {"mode": m["mode"]}
    SCAN_DURATION.record(m["duration_s"], {**base, "status": m["status"]})
    SCANS.add(1, {**base, "status": m["status"]})
    if m["decision"]:
        DECISIONS.add(1, {**base, "decision": m["decision"]})
    for (severity, category), n in m["findings"].items():
        FINDINGS.add(n, {**base, "severity": str(severity), "category": str(category)})
    TOKENS.add(m["tokens_input"], {**base, "kind": "input"})
    TOKENS.add(m["tokens_output"], {**base, "kind": "output"})
    TOOL_CALLS.add(m["tool_calls"], base)
    AGENT_CALLS.add(m["agent_calls"], base)
    REJECTED.add(m["rejected"], base)
    REPORT_ATTEMPTS.record(m["report_attempts"], base)
    log.info("scan metrics", extra={k: v for k, v in m.items() if k != "findings"})
    return m

"""Phase 13: OpenTelemetry -> Azure Monitor (Application Insights) and/or Prometheus (+ Grafana),
traces -> Application Insights, any OTLP backend (OTEL_EXPORTER_OTLP_ENDPOINT), and/or one JSON log line
per span (TRACES_TO_LOGS=true: Docker -> Filebeat -> Elasticsearch, so Kibana shows traces).
All off by default.

`setup(service)` is called once per process (orchestrator, agents). Without
APPLICATIONINSIGHTS_CONNECTION_STRING it does nothing (local dev, tests) and the metric calls below are
no-ops of the OpenTelemetry API. Metric names match the workbook in infra/phase13_workbook.json.

Spec 9.1 metrics: scan duration, tokens, tool calls, findings by severity, gate decisions; plus validator
rejections and report rebuilds for the dashboard. Attributes never contain code, secrets or file contents.
"""

from __future__ import annotations

import os
from collections import Counter

from opentelemetry import metrics, trace

from common.logging import get_logger

log = get_logger("telemetry")
_configured = False
_meter = metrics.get_meter("codeguardian")
tracer = trace.get_tracer("codeguardian")  # no-op until setup() installs a TracerProvider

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
AGENT_CALL_DURATION = _meter.create_histogram(
    "codeguardian.agent.call.duration", unit="s", description="A2A call time per agent (ok = success)"
)
NODE_DURATION = _meter.create_histogram(
    "codeguardian.node.duration", unit="s", description="Time per pipeline step (LangGraph node)"
)


def setup(service: str, *, prometheus: bool = False) -> bool:
    """Configure metric export for this process. Returns True when telemetry is exported.

    Azure Monitor when APPLICATIONINSIGHTS_CONNECTION_STRING is set; Prometheus (pull, served at
    /metrics by the caller via `prometheus_metrics_app()`) when `prometheus` is true. Both may be on.
    """
    global _configured
    conn = os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING")
    traces = tracing_enabled() and not conn  # with Azure Monitor, App Insights already gets the traces
    if _configured or not (conn or prometheus or traces):
        return _configured
    os.environ.setdefault("OTEL_SERVICE_NAME", service)
    if traces:
        _setup_tracing(service)
    readers = []
    if prometheus:
        from opentelemetry.exporter.prometheus import PrometheusMetricReader

        readers.append(PrometheusMetricReader())
    if conn:
        from azure.monitor.opentelemetry import configure_azure_monitor

        configure_azure_monitor(
            connection_string=conn,
            logger_name="codeguardian",  # our JSON logs (already secret-masked) become App Insights traces
            enable_live_metrics=False,
            metric_readers=readers,
        )
    else:
        from opentelemetry.sdk.metrics import MeterProvider
        from opentelemetry.sdk.resources import Resource

        metrics.set_meter_provider(
            MeterProvider(metric_readers=readers, resource=Resource.create({"service.name": service}))
        )
    _configured = True
    if prometheus:
        _prime()
    log.info(
        "telemetry exporting",
        extra={
            "service": service,
            "azure_monitor": bool(conn),
            "prometheus": prometheus,
            "traces": traces,
        },
    )
    return True


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


def _otlp_endpoint() -> bool:
    return bool(os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip())


def tracing_enabled() -> bool:
    return _otlp_endpoint() or _flag("TRACES_TO_LOGS")


def span_record(span) -> dict:
    """Pure: the log fields for one finished span (ids, name, timing, status; never code or secrets)."""
    ctx = span.context
    attrs = span.attributes or {}
    rec = {
        "kind": "span",
        "span_name": span.name,
        "trace_id": format(ctx.trace_id, "032x"),
        "span_id": format(ctx.span_id, "016x"),
        "parent_span_id": format(span.parent.span_id, "016x") if span.parent else None,
        "duration_ms": round(((span.end_time or 0) - (span.start_time or 0)) / 1e6, 2),
        "span_status": span.status.status_code.name,
    }
    if attrs.get("scan.id"):
        rec["scan_id"] = str(attrs["scan.id"])
    return rec


def _setup_tracing(service: str) -> None:
    """Spans -> OTLP/HTTP (OTEL_EXPORTER_OTLP_ENDPOINT) and/or JSON log lines (TRACES_TO_LOGS).

    httpx is instrumented, so every A2A / MCP call carries a W3C `traceparent` header and the called
    service continues the same trace: one trace_id per scan across all agents. Span attributes hold ids
    and names only, never code or secrets.
    """
    from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter, SpanExportResult

    class LogSpanExporter(SpanExporter):
        """One INFO line "span <name>" per finished span; Kibana groups them by trace_id."""

        def export(self, spans):
            for sp in spans:
                rec = span_record(sp)
                log.info(f"span {sp.name}", extra=rec)
            return SpanExportResult.SUCCESS

        def shutdown(self):
            return None

    provider = TracerProvider(resource=Resource.create({"service.name": service}))
    if _otlp_endpoint():
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    if _flag("TRACES_TO_LOGS"):
        provider.add_span_processor(BatchSpanProcessor(LogSpanExporter()))
    trace.set_tracer_provider(provider)
    HTTPXClientInstrumentor().instrument()


def instrument_app(app) -> None:
    """Server spans for a FastAPI app (joins the caller's trace). Call right after creating the app."""
    if not tracing_enabled() or os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING"):
        return
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

    FastAPIInstrumentor.instrument_app(app, excluded_urls="health,metrics")


# Every label combination the counters can take. Prometheus' increase() cannot see the first increment
# of a series that appears mid-way (1 with no earlier sample), so after each (re)start the series are
# created at 0. Then "scans in the last 6 h" is right across orchestrator restarts.
MODE_STATUSES = {"full": ("approved", "failed"), "pr": ("passed", "blocked", "failed", "overridden")}
DECISION_VALUES = ("block", "approve_with_warnings", "approve")
SEVERITIES = ("critical", "major", "minor", "info")
CATEGORIES = ("vulnerability", "bug", "error", "code_smell")


def _prime() -> None:
    for mode, statuses in MODE_STATUSES.items():
        base = {"mode": mode}
        for status in statuses:
            SCANS.add(0, {**base, "status": status})
        for decision in DECISION_VALUES:
            DECISIONS.add(0, {**base, "decision": decision})
        for severity in SEVERITIES:
            for category in CATEGORIES:
                FINDINGS.add(0, {**base, "severity": severity, "category": category})
        for kind in ("input", "output"):
            TOKENS.add(0, {**base, "kind": kind})
        for counter in (TOOL_CALLS, AGENT_CALLS, REJECTED):
            counter.add(0, base)


def prometheus_metrics_app():
    """ASGI app that serves the Prometheus text format (mounted at /metrics when enabled)."""
    from prometheus_client import make_asgi_app

    return make_asgi_app()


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
    for hop in state.get("hops") or []:  # one record per agent call: agent name and success only
        AGENT_CALL_DURATION.record(
            float(hop.get("ms", 0)) / 1000,
            {"agent": str(hop.get("agent", "unknown")), "ok": "true" if hop.get("ok") else "false"},
        )
    by_severity = Counter()
    for (severity, _category), n in m["findings"].items():
        by_severity[str(severity)] += n
    log.info(
        "scan metrics",
        extra={
            "kind": "scan",
            **{k: v for k, v in m.items() if k != "findings"},
            "findings_total": sum(by_severity.values()),
            **{f"findings_{sev}": by_severity.get(sev, 0) for sev in SEVERITIES},
        },
    )
    return m

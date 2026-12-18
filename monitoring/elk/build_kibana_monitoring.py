# ruff: noqa: E501
"""The Grafana dashboard "CodeGuardian AI - monitoring", rebuilt in Kibana from the same Prometheus queries.

Kibana cannot read Prometheus. So Metricbeat (prometheus module, `query` metricset) runs the PromQL of the
Grafana panels against Prometheus every 30 s / 60 s and sends each result through Logstash into the index
codeguardian-metrics-* (7 days). One list below (QUERIES) produces both sides, so they cannot drift:

  monitoring/elk/metricbeat.yml          - the queries Metricbeat runs       (written by this file)
  Kibana objects (build_kibana_objects)  - data view codeguardian-metrics + dashboard
                                           "CodeGuardian AI - monitoring (Kibana)", same 5 sections as Grafana

Differences from Grafana: Grafana's `$__range` (the time picker) is fixed to 24 h here, so the tiles read
"last 24 h"; the charts draw the values Metricbeat stored over the chosen time range. Prices: gpt-4.1-mini
list price (0.40 / 1.60 USD per 1M tokens), the Grafana default. Log panels read codeguardian-logs-*.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).parent
METRICBEAT_YML = HERE / "metricbeat.yml"
FIELDS_JSON = HERE / "metrics_fields.json"  # mapping of every metric field (elk-setup)
DV = "codeguardian-metrics"  # data view id (index codeguardian-metrics-*)
LOGS_DV = "codeguardian-logs"
NOW = "2m"  # "current state" tiles only look at the last 2 minutes (Metricbeat runs every 30 s)
PRICE_IN, PRICE_OUT = 0.40, 1.60
W = "24h"  # Grafana's $__range

SVC = 'label_replace({m}, "service", "$1", "container_label_com_docker_compose_service", "(.+)")'
TOK_IN = f'(sum(increase(codeguardian_llm_tokens_token_total{{kind="input"}}[{W}])) or vector(0))'
TOK_OUT = f'(sum(increase(codeguardian_llm_tokens_token_total{{kind="output"}}[{W}])) or vector(0))'
SCANS = f"sum(increase(codeguardian_scans_total[{W}]))"


def total(selector: str) -> str:
    return f"round(sum(increase({selector}[{W}]))) or vector(0)"


def ratio(num: str, den: str) -> str:
    """num / den, 0 when den is 0 (NaN cannot be stored)."""
    return f"(({num}) / (({den}) > 0)) or vector(0)"


@dataclass
class Q:
    """One Prometheus query = one Kibana panel."""

    name: str  # field prometheus.query.<name>
    title: str
    promql: str
    kind: str = "tile"  # tile | tiles_by | bars_by | pie_by | line | lines_by | stack_by
    by: str = ""  # label for the *_by kinds
    unit: str = ""  # "" | "%" | "s" | "bytes" | "usd"
    now: bool = False  # current state: last 2 min only, queried every 30 s
    desc: str = ""
    w: int = 8
    h: int = 0
    extra: list[str] = field(default_factory=list)  # more queries drawn in the same line chart


SECTIONS: list[tuple[str, str, list[Q]]] = [
    (
        "Platform Health",
        "Is everything running, and does the machine have enough CPU, memory and disk? (now)",
        [
            Q(
                "orchestrator_up",
                "Orchestrator (1 = UP, 0 = DOWN)",
                'max(up{job="codeguardian-orchestrator"}) or vector(0)',
                now=True,
                desc="Prometheus can read the orchestrator's /metrics.",
            ),
            Q(
                "targets_up",
                "Monitoring targets up",
                "sum(up)",
                now=True,
                desc="Orchestrator, node-exporter, cAdvisor, Alertmanager, Prometheus.",
            ),
            Q(
                "containers_running",
                "Containers running",
                'count(time() - container_last_seen{container_label_com_docker_compose_service!=""} < 60) or vector(0)',
                now=True,
                desc="CodeGuardian containers seen in the last minute.",
            ),
            Q(
                "machine_cpu",
                "Machine CPU",
                '100 * (1 - avg(rate(node_cpu_seconds_total{mode="idle"}[2m])))',
                unit="%",
                now=True,
                desc="Alert above 85 % for 5 min.",
            ),
            Q(
                "machine_memory",
                "Machine memory",
                "100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)",
                unit="%",
                now=True,
                desc="Alert when less than 10 % is free.",
            ),
            Q(
                "disk_used",
                "Disk used",
                'max(100 * (1 - node_filesystem_avail_bytes{fstype=~"ext4|xfs"} / node_filesystem_size_bytes{fstype=~"ext4|xfs"}) and node_filesystem_size_bytes{fstype=~"ext4|xfs"} > 10e9)',
                unit="%",
                now=True,
                desc="Alert when less than 10 % is free.",
            ),
            Q(
                "service_up",
                "Service status (1 = UP, 0 = DOWN per container)",
                "time() - max by (service) ("
                + SVC.format(
                    m='max_over_time(container_last_seen{container_label_com_docker_compose_service!~"|elk-setup|kibana-setup"}[1h])'
                )
                + ") < bool 60",
                kind="tiles_by",
                by="service",
                now=True,
                w=48,
                h=10,
                desc="Red 0 = stopped or crashed (same rule as the ContainerDown alert).",
            ),
            Q(
                "cpu_per_container",
                "CPU per container (%)",
                "sum by (service) ("
                + SVC.format(
                    m='rate(container_cpu_usage_seconds_total{container_label_com_docker_compose_service!=""}[2m])'
                )
                + ") * 100",
                kind="lines_by",
                by="service",
                unit="%",
                now=True,
                w=24,
                h=12,
            ),
            Q(
                "memory_per_container",
                "Memory per container",
                "sum by (service) ("
                + SVC.format(
                    m='container_memory_working_set_bytes{container_label_com_docker_compose_service!=""}'
                )
                + ")",
                kind="lines_by",
                by="service",
                unit="bytes",
                now=True,
                w=24,
                h=12,
            ),
        ],
    ),
    (
        "Agent Performance",
        "How long each agent and each pipeline step takes, and whether calls succeed (last 24 h).",
        [
            Q("agent_calls", "Agent calls", total("codeguardian_agent_call_duration_seconds_count")),
            Q(
                "failed_agent_calls",
                "Failed agent calls",
                total('codeguardian_agent_call_duration_seconds_count{ok="false"}'),
            ),
            Q(
                "avg_scan_time",
                "Average scan time",
                ratio(
                    f"sum(increase(codeguardian_scan_duration_seconds_sum[{W}]))",
                    f"sum(increase(codeguardian_scan_duration_seconds_count[{W}]))",
                ),
                unit="s",
            ),
            Q(
                "p95_scan_time",
                "Slowest scans (95 %)",
                f"(histogram_quantile(0.95, sum by (le) (increase(codeguardian_scan_duration_seconds_bucket[{W}]))) >= 0) or vector(0)",
                unit="s",
            ),
            Q(
                "avg_agent_call",
                "Average agent call",
                ratio(
                    f"sum(increase(codeguardian_agent_call_duration_seconds_sum[{W}]))",
                    f"sum(increase(codeguardian_agent_call_duration_seconds_count[{W}]))",
                ),
                unit="s",
            ),
            Q("steps_run", "Pipeline steps run", total("codeguardian_node_duration_seconds_count")),
            Q(
                "time_per_agent",
                "Average time per agent (s)",
                f"(sum by (agent) (increase(codeguardian_agent_call_duration_seconds_sum[{W}])) / (sum by (agent) (increase(codeguardian_agent_call_duration_seconds_count[{W}])) > 0)) or (sum by (agent) (codeguardian_agent_call_duration_seconds_count) * 0)",
                kind="bars_by",
                by="agent",
                unit="s",
                w=16,
                h=12,
            ),
            Q(
                "calls_per_agent",
                "Calls per agent",
                f"round(sum by (agent) (increase(codeguardian_agent_call_duration_seconds_count[{W}])))",
                kind="bars_by",
                by="agent",
                w=16,
                h=12,
            ),
            Q(
                "time_per_step",
                "Average time per pipeline step (s)",
                f"(sum by (node) (increase(codeguardian_node_duration_seconds_sum[{W}])) / (sum by (node) (increase(codeguardian_node_duration_seconds_count[{W}])) > 0)) or (sum by (node) (codeguardian_node_duration_seconds_count) * 0)",
                kind="bars_by",
                by="node",
                unit="s",
                w=16,
                h=12,
            ),
            Q(
                "scan_duration_avg",
                "Scan duration (s): average and 95 %",
                ratio(
                    "sum(rate(codeguardian_scan_duration_seconds_sum[15m]))",
                    "sum(rate(codeguardian_scan_duration_seconds_count[15m]))",
                ),
                kind="line",
                unit="s",
                w=24,
                h=12,
                extra=["scan_duration_p95"],
            ),
            Q(
                "agent_call_time",
                "Agent call time over time (s)",
                "(sum by (agent) (rate(codeguardian_agent_call_duration_seconds_sum[15m])) / (sum by (agent) (rate(codeguardian_agent_call_duration_seconds_count[15m])) > 0)) or (sum by (agent) (codeguardian_agent_call_duration_seconds_count) * 0)",
                kind="lines_by",
                by="agent",
                unit="s",
                w=24,
                h=12,
            ),
        ],
    ),
    (
        "LLM Usage and Cost",
        f"Tokens sent to / received from the model and the estimated cost (last 24 h; {PRICE_IN} / {PRICE_OUT} USD per 1M tokens).",
        [
            Q("tokens_in", "Tokens in (prompt)", total('codeguardian_llm_tokens_token_total{kind="input"}')),
            Q(
                "tokens_out",
                "Tokens out (answer)",
                total('codeguardian_llm_tokens_token_total{kind="output"}'),
            ),
            Q("tool_calls", "AI tool calls", total("codeguardian_tool_calls_total")),
            Q(
                "cost",
                "Estimated cost",
                f"{TOK_IN} / 1e6 * {PRICE_IN} + {TOK_OUT} / 1e6 * {PRICE_OUT}",
                unit="usd",
            ),
            Q(
                "cost_per_scan",
                "Cost per scan",
                ratio(f"{TOK_IN} / 1e6 * {PRICE_IN} + {TOK_OUT} / 1e6 * {PRICE_OUT}", SCANS),
                unit="usd",
            ),
            Q(
                "tokens_per_scan",
                "Tokens per scan",
                ratio(f"sum(increase(codeguardian_llm_tokens_token_total[{W}]))", SCANS),
            ),
            Q(
                "tokens_5m",
                "Tokens over time (per 5 min)",
                "sum by (kind) (increase(codeguardian_llm_tokens_token_total[5m]))",
                kind="stack_by",
                by="kind",
                w=24,
                h=12,
            ),
            Q(
                "cost_per_hour",
                "Estimated cost over time (USD per hour)",
                f'(sum(increase(codeguardian_llm_tokens_token_total{{kind="input"}}[1h])) or vector(0)) / 1e6 * {PRICE_IN} + (sum(increase(codeguardian_llm_tokens_token_total{{kind="output"}}[1h])) or vector(0)) / 1e6 * {PRICE_OUT}',
                kind="line",
                unit="usd",
                w=24,
                h=12,
            ),
        ],
    ),
    (
        "PR Gate and Quality",
        "What the gate decided (rule-based, in code) and what the scans found (last 24 h).",
        [
            Q("scans", "Scans finished", total("codeguardian_scans_total")),
            Q("blocked", "Blocked", total('codeguardian_gate_decisions_total{decision="block"}')),
            Q(
                "approved_warn",
                "Approved with warnings",
                total('codeguardian_gate_decisions_total{decision="approve_with_warnings"}'),
            ),
            Q("approved", "Approved", total('codeguardian_gate_decisions_total{decision="approve"}')),
            Q(
                "block_rate",
                "Block rate",
                ratio(
                    f'100 * sum(increase(codeguardian_gate_decisions_total{{decision="block"}}[{W}]))',
                    f"sum(increase(codeguardian_gate_decisions_total[{W}]))",
                ),
                unit="%",
            ),
            Q("overrides", "Reviewer overrides", total('codeguardian_scans_total{status="overridden"}')),
            Q(
                "decisions",
                "Gate decisions",
                f"round(sum by (decision) (increase(codeguardian_gate_decisions_total[{W}])))",
                kind="pie_by",
                by="decision",
                w=16,
                h=12,
            ),
            Q(
                "findings_by_severity",
                "Findings by severity",
                f"round(sum by (severity) (increase(codeguardian_findings_total[{W}])))",
                kind="bars_by",
                by="severity",
                w=16,
                h=12,
            ),
            Q(
                "findings_by_type",
                "Findings by type",
                f"round(sum by (category) (increase(codeguardian_findings_total[{W}])))",
                kind="bars_by",
                by="category",
                w=16,
                h=12,
            ),
            Q(
                "scans_5m",
                "Scans over time (per 5 min, by result)",
                "sum by (status) (increase(codeguardian_scans_total[5m]))",
                kind="stack_by",
                by="status",
                w=24,
                h=12,
            ),
            Q("false_alarms", "False alarms removed", total("codeguardian_validator_rejected_total"), w=6),
            Q(
                "report_builds",
                "Report builds per scan",
                ratio(
                    f"sum(increase(codeguardian_report_attempts_sum[{W}]))",
                    f"sum(increase(codeguardian_report_attempts_count[{W}]))",
                ),
                w=6,
            ),
            Q("validated_findings", "Validated findings", total("codeguardian_findings_total"), w=6),
            Q(
                "agent_calls_per_scan",
                "Agent calls per scan",
                ratio(f"sum(increase(codeguardian_a2a_calls_total[{W}]))", SCANS),
                w=6,
            ),
        ],
    ),
    (
        "Errors and Logs",
        "Failed scans, failed steps and agent calls, alerts firing, and the error lines from the logs.",
        [
            Q(
                "scans_failed",
                "Scans failed (fail closed)",
                total('codeguardian_scans_total{status="failed"}'),
                w=6,
            ),
            Q(
                "failed_steps",
                "Failed pipeline steps",
                total('codeguardian_node_duration_seconds_count{outcome="failed"}'),
                w=6,
            ),
            Q(
                "failed_agent_calls_2",
                "Failed agent calls",
                total('codeguardian_agent_call_duration_seconds_count{ok="false"}'),
                w=6,
            ),
            Q(
                "alerts_firing",
                "Alerts firing now",
                'count(ALERTS{alertstate="firing"}) or vector(0)',
                now=True,
                w=6,
                desc="The same alerts go to Slack; details in CodeGuardian - alerts.",
            ),
        ],
    ),
]
# second query of the scan duration chart
EXTRA = {
    "scan_duration_p95": Q(
        "scan_duration_p95",
        "95 % faster than",
        "(histogram_quantile(0.95, sum by (le) (rate(codeguardian_scan_duration_seconds_bucket[15m]))) >= 0) or vector(0)",
        unit="s",
    ),
}
QUERIES = [q for _, _, qs in SECTIONS for q in qs] + list(EXTRA.values())


# ------------------------------------------------------------------ metricbeat.yml
def metricbeat_yml() -> str:
    def block(period: str, qs: list[Q]) -> list[str]:
        out = [
            "  - module: prometheus",
            f"    period: {period}",
            '    hosts: ["prometheus:9090"]',
            '    metricsets: ["query"]',
            "    queries:",
        ]
        for q in qs:
            out += [
                f"      - name: {q.name}",
                "        path: /api/v1/query",
                "        params:",
                f"          query: {json.dumps(q.promql)}",
            ]
        return out

    lines = [
        "# GENERATED by monitoring/elk/build_kibana_monitoring.py - do not edit by hand.",
        "# Metricbeat runs the Grafana dashboard's Prometheus queries and sends the results via Logstash to",
        "# Elasticsearch (index codeguardian-metrics-*), so Kibana can show the same monitoring dashboard.",
        "metricbeat.modules:",
        *block("30s", [q for q in QUERIES if q.now]),
        *block("60s", [q for q in QUERIES if not q.now]),
        "",
        "output.logstash:",
        '  hosts: ["logstash:5044"]',
        "",
        "processors:",
        "  - drop_fields:",
        '      fields: ["host", "agent", "ecs", "service.address", "metricset.period"]',
        "      ignore_missing: true",
        "",
        "logging.level: warning",
        "monitoring.enabled: false",
        "http.enabled: false",
        "",
    ]
    return "\n".join(lines)


def fields_json() -> str:
    """Mapping for codeguardian-metrics-*: every query field exists from the start, so Kibana knows it even
    before its first value (otherwise a panel says "field not found" until the data view is refreshed)."""
    labels = sorted({q.by for q in QUERIES if q.by})
    mapping = {
        "properties": {
            "@timestamp": {"type": "date"},
            "prometheus": {
                "properties": {
                    "query": {"properties": {q.name: {"type": "double"} for q in QUERIES}},
                    "labels": {"properties": {lbl: {"type": "keyword"} for lbl in labels}},
                }
            },
        }
    }
    return json.dumps(mapping, indent=1) + "\n"


# ------------------------------------------------------------------ Kibana objects
def _fmt(unit: str) -> dict:
    if unit == "bytes":
        return {"format": {"id": "bytes", "params": {"decimals": 1}}}
    if unit == "%":
        return {"format": {"id": "number", "params": {"decimals": 1, "suffix": " %"}}}
    if unit == "s":
        return {"format": {"id": "number", "params": {"decimals": 1, "suffix": " s"}}}
    if unit == "usd":
        return {"format": {"id": "number", "params": {"decimals": 4, "suffix": " USD"}}}
    return {"format": {"id": "number", "params": {"decimals": 0}}}


def _field(name: str) -> str:
    return f"prometheus.query.{name}"


def col_last(q: Q, label: str | None = None) -> dict:
    col = {
        "label": label or q.title,
        "customLabel": True,
        "dataType": "number",
        "operationType": "last_value",
        "sourceField": _field(q.name),
        "isBucketed": False,
        "scale": "ratio",
        "filter": {"query": f'"{_field(q.name)}": *', "language": "kuery"},
        "params": {"sortField": "@timestamp", "showArrayValues": False, **_fmt(q.unit)},
    }
    if q.now:
        col["reducedTimeRange"] = NOW
    return col


def col_avg(q: Q, label: str | None = None) -> dict:
    return {
        "label": label or q.title,
        "customLabel": True,
        "dataType": "number",
        "operationType": "average",
        "sourceField": _field(q.name),
        "isBucketed": False,
        "scale": "ratio",
        "filter": {"query": f'"{_field(q.name)}": *', "language": "kuery"},
        "params": {**_fmt(q.unit)},
    }


def col_terms(label_field: str, order_by: str, size: int = 25) -> dict:
    f = f"prometheus.labels.{label_field}"
    return {
        "label": label_field,
        "customLabel": True,
        "dataType": "string",
        "operationType": "terms",
        "sourceField": f,
        "isBucketed": True,
        "scale": "ordinal",
        "params": {
            "size": size,
            "orderBy": {"type": "alphabetical", "fallback": True}
            if order_by == "alpha"
            else {"type": "column", "columnId": order_by},
            "orderDirection": "asc" if order_by == "alpha" else "desc",
            "otherBucket": False,
            "missingBucket": False,
        },
    }


DATE = {
    "label": "@timestamp",
    "dataType": "date",
    "operationType": "date_histogram",
    "sourceField": "@timestamp",
    "isBucketed": True,
    "scale": "interval",
    "params": {"interval": "auto"},
}

GREEN_RED = {
    "type": "palette",
    "name": "custom",
    "params": {
        "name": "custom",
        "reverse": False,
        "rangeType": "number",
        "rangeMin": 0,
        "rangeMax": 1,
        "progression": "fixed",
        "continuity": "all",
        "steps": 2,
        "stops": [{"color": "#E7664C", "stop": 0.5}, {"color": "#54B399", "stop": 1}],
        "colorStops": [{"color": "#E7664C", "stop": 0}, {"color": "#54B399", "stop": 0.5}],
    },
}


def lens(
    oid: str,
    title: str,
    vis_type: str,
    columns: dict,
    order: list[str],
    visualization: dict,
    dv: str = DV,
    desc: str = "",
    query: str = "",
) -> dict:
    return {
        "type": "lens",
        "id": oid,
        "attributes": {
            "title": title,
            "description": desc,
            "visualizationType": vis_type,
            "state": {
                "datasourceStates": {
                    "formBased": {
                        "layers": {"l1": {"columnOrder": order, "columns": columns, "incompleteColumns": {}}}
                    }
                },
                "visualization": visualization,
                "query": {"query": query, "language": "kuery"},
                "filters": [],
            },
        },
        "references": [{"type": "index-pattern", "id": dv, "name": "indexpattern-datasource-layer-l1"}],
    }


def xy(series_type: str, x: str, accessors: list[str], split: str | None = None) -> dict:
    layer = {
        "layerId": "l1",
        "layerType": "data",
        "seriesType": series_type,
        "xAccessor": x,
        "accessors": accessors,
    }
    if split:
        layer["splitAccessor"] = split
    return {
        "preferredSeriesType": series_type,
        "legend": {"isVisible": True, "position": "right"},
        "valueLabels": "show" if series_type.startswith("bar_horizontal") else "hide",
        "layers": [layer],
    }


def panel_for(q: Q) -> dict:
    oid = f"cg-mon-{q.name.replace('_', '-')}"
    only = f'"{_field(q.name)}": *'  # breakdowns (terms) see only this query's documents
    if q.kind == "tile":
        vis = {"layerId": "l1", "layerType": "data", "metricAccessor": "v"}
        if q.name in ("orchestrator_up",):
            vis["palette"] = GREEN_RED
        if q.desc:
            vis["subtitle"] = q.desc[:60]
        return lens(oid, q.title, "lnsMetric", {"v": col_last(q)}, ["v"], vis, desc=q.desc)
    if q.kind == "tiles_by":
        vis = {
            "layerId": "l1",
            "layerType": "data",
            "metricAccessor": "v",
            "breakdownByAccessor": "b",
            "maxCols": 6,
            "palette": GREEN_RED,
        }
        return lens(
            oid,
            q.title,
            "lnsMetric",
            {"b": col_terms(q.by, "alpha", 30), "v": col_last(q, "status")},
            ["b", "v"],
            vis,
            desc=q.desc,
            query=only,
        )
    if q.kind == "bars_by":
        return lens(
            oid,
            q.title,
            "lnsXY",
            {"b": col_terms(q.by, "v"), "v": col_last(q, q.title)},
            ["b", "v"],
            xy("bar_horizontal", "b", ["v"]),
            desc=q.desc,
            query=only,
        )
    if q.kind == "pie_by":
        vis = {
            "shape": "donut",
            "layers": [
                {
                    "layerId": "l1",
                    "layerType": "data",
                    "primaryGroups": ["b"],
                    "metrics": ["v"],
                    "numberDisplay": "value",
                    "categoryDisplay": "default",
                    "legendDisplay": "default",
                }
            ],
        }
        return lens(
            oid,
            q.title,
            "lnsPie",
            {"b": col_terms(q.by, "v"), "v": col_last(q, "scans")},
            ["b", "v"],
            vis,
            desc=q.desc,
            query=only,
        )
    if q.kind == "line":
        cols = {"t": DATE, "v": col_avg(q, "average" if q.extra else q.title)}
        acc = ["v"]
        for i, name in enumerate(q.extra):
            cols[f"e{i}"] = col_avg(EXTRA[name])
            acc.append(f"e{i}")
        return lens(oid, q.title, "lnsXY", cols, ["t", *acc], xy("line", "t", acc), desc=q.desc)
    if q.kind in ("lines_by", "stack_by"):
        cols = {"b": col_terms(q.by, "v", 20), "t": DATE, "v": col_avg(q, q.title)}
        return lens(
            oid,
            q.title,
            "lnsXY",
            cols,
            ["b", "t", "v"],
            xy("line" if q.kind == "lines_by" else "bar_stacked", "t", ["v"], "b"),
            desc=q.desc,
            query=only,
        )
    raise ValueError(q.kind)


def markdown(oid: str, text: str) -> dict:
    vis_state = {
        "title": oid,
        "type": "markdown",
        "params": {"markdown": text, "fontSize": 12, "openLinksInNewTab": False},
        "aggs": [],
    }
    return {
        "type": "visualization",
        "id": oid,
        "attributes": {
            "title": oid,
            "description": "",
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "kibanaSavedObjectMeta": {"searchSourceJSON": "{}"},
        },
        "references": [],
    }


def log_count(oid: str, title: str, query: str) -> dict:
    col = {
        "label": title,
        "customLabel": True,
        "dataType": "number",
        "operationType": "count",
        "sourceField": "___records___",
        "isBucketed": False,
        "scale": "ratio",
    }
    return lens(
        oid,
        title,
        "lnsMetric",
        {"v": col},
        ["v"],
        {"layerId": "l1", "layerType": "data", "metricAccessor": "v"},
        dv=LOGS_DV,
        query=query,
    )


def _own_title(o: dict) -> bool:
    """Section headers and single-number tiles show their title themselves (no second panel title)."""
    if o["type"] == "visualization":
        return True
    vis = o["attributes"].get("state", {}).get("visualization", {})
    return o["attributes"].get("visualizationType") == "lnsMetric" and "breakdownByAccessor" not in vis


def objects(log_panels: dict) -> tuple[list[dict], dict]:
    """(new objects, dashboard). log_panels: existing log objects by id (charts and saved searches)."""
    objs: list[dict] = []
    grid: list[tuple[dict, int, int, int, int]] = []
    y = 0
    for i, (section, about, qs) in enumerate(SECTIONS):
        head = markdown(f"cg-mon-section-{i + 1}", f"### {section}\n{about}")
        objs.append(head)
        grid.append((head, 0, y, 48, 5))
        y += 5
        x, row_h = 0, 0
        items = [(q, panel_for(q)) for q in qs]
        if section == "Errors and Logs":
            items += [
                (
                    Q("x", "", "", w=12, h=6),
                    log_count("cg-mon-error-lines", "Error log lines", 'level : "ERROR"'),
                ),
                (Q("x", "", "", w=12, h=6), log_count("cg-mon-log-lines", "Log lines", 'not kind : "span"')),
                (Q("x", "", "", w=24, h=12), log_panels["cg-lens-level-over-time"]),
                (Q("x", "", "", w=24, h=12), log_panels["cg-lens-lines-per-service"]),
                (Q("x", "", "", w=48, h=14), log_panels["cg-search-errors"]),
                (Q("x", "", "", w=48, h=10), log_panels["cg-search-alerts"]),
            ]
        for q, obj in items:
            if obj["id"].startswith("cg-mon-"):
                objs.append(obj)
            h = q.h or 6
            if x + q.w > 48:
                x, y = 0, y + row_h
                row_h = 0
            grid.append((obj, x, y, q.w, h))
            x += q.w
            row_h = max(row_h, h)
        y += row_h
    dashboard = {
        "type": "dashboard",
        "id": "cg-dashboard-monitoring",
        "attributes": {
            "title": "CodeGuardian AI - monitoring (Kibana)",
            "description": "The Grafana dashboard CodeGuardian AI - monitoring, from the same Prometheus queries (Metricbeat -> codeguardian-metrics-*). Tiles = last 24 h or now.",
            "timeRestore": True,
            "timeFrom": "now-1h",
            "timeTo": "now",
            "refreshInterval": {"pause": False, "value": 30000},
            "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
            "panelsJSON": json.dumps(
                [
                    {
                        "type": o["type"],
                        "gridData": {"x": x, "y": yy, "w": w, "h": h, "i": f"p{n}"},
                        "panelIndex": f"p{n}",
                        "embeddableConfig": {"hidePanelTitles": True} if _own_title(o) else {},
                        "panelRefName": f"panel_p{n}",
                    }
                    for n, (o, x, yy, w, h) in enumerate(grid)
                ]
            ),
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})
            },
        },
        "references": [
            {"name": f"p{n}:panel_p{n}", "type": o["type"], "id": o["id"]} for n, (o, *_r) in enumerate(grid)
        ],
    }
    return objs, dashboard


if __name__ == "__main__":
    METRICBEAT_YML.write_text(metricbeat_yml(), encoding="utf-8", newline="\n")
    FIELDS_JSON.write_text(fields_json(), encoding="utf-8", newline="\n")
    print(f"wrote {METRICBEAT_YML} ({len(QUERIES)} queries)")
